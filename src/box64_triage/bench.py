# SPDX-License-Identifier: MIT
"""Standalone runtime & codegen profiler / benchmark harness for Box64 optimization work.

Supports two complementary modes without modifying upstream Box64:
1. Micro-kernel codegen & A/B suite: runs curated x86_64 and Box32 kernels through
   box64-dynarec-oracle, enforcing correctness (status == 'pass') while reporting
   side-by-side codegen metrics (emitted host instructions, RVV vsetvli/vector ops,
   branches, fences, memory ops, native_bytes, table64_bytes, callrets_bytes).
2. Macro workload profiler: executes real guest binaries under Box64 (+ auto-QEMU
   for cross-arch), captures BOX64_DYNAREC_MISSING=1 fallback opcode hotspots and
   BOX64_DYNAREC_LOG=1 aggregate block emission statistics, supports optional QEMU
   TCG instruction counting (libinsn.so) and bare-metal `perf stat`, and computes
   median/min/max wall-clock timings and A/B deltas.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import time
from typing import Any, Sequence

from .qemu import inspect_guest_elf, resolve_qemu_prefix
from .router import run_ab_pipeline

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
BOX_PREFIX_RE = re.compile(r"^\[BOX(?:64|32)\]\s*")

# Matches src/dynarec/dynarec_native.c:
#   "%s%04d|Emitting %zu bytes for %u %s bytes (native=%zu, table64=%zu, instsize=%zu, arch=%zu, callrets=%zu, entry=%p)"
EMITTING_BLOCK_RE = re.compile(
    r"^(?:\d+\|)?Emitting\s+(\d+)\s+bytes\s+for\s+(\d+)\s+(x64|x86)\s+bytes\s*"
    r"\(native=(\d+),\s*table64=(\d+),\s*instsize=(\d+),\s*arch=(\d+),\s*callrets=(\d+),\s*entry=(0x[0-9a-fA-F]+|\(nil\))\)"
)

# Matches src/dynarec/dynarec_native_functions.c:
#   "%p: Dynarec stopped because of %s Opcode %s => %s\n"
MISSING_OPCODE_RE = re.compile(
    r"^(?:0x)?([0-9a-fA-F]+):\s*Dynarec stopped because of\s+(x64|x86)\s+Opcode\s+(.+?)(?:\s*=>\s*(.*))?$"
)

# Matches QEMU contrib/plugins/insn.c (libinsn.so) summary output
QEMU_TOTAL_INSNS_RE = re.compile(r"total\s+insns:\s*(\d+)", re.IGNORECASE)

DEFAULT_QEMU_INSN_PLUGIN_PATHS: tuple[str, ...] = (
    "/usr/lib/qemu/libinsn.so",
    "/usr/local/lib/qemu/libinsn.so",
    "/usr/lib/x86_64-linux-gnu/qemu/libinsn.so",
    "/usr/lib64/qemu/libinsn.so",
)


@dataclass(frozen=True)
class MicroKernelSpec:
    """Built-in x86_64 or Box32 micro-kernel for codegen & A/B regression benchmarking."""

    name: str
    category: str
    description: str
    asm: str
    m32: bool = False
    scratch_reg: str | None = None
    seed: int = 42
    seed_avx: bool = False
    default: bool = True

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "category": self.category,
            "description": self.description,
            "asm": self.asm,
            "m32": self.m32,
            "scratch_reg": self.scratch_reg,
            "seed": self.seed,
            "seed_avx": self.seed_avx,
            "default": self.default,
        }


MICRO_KERNELS: dict[str, MicroKernelSpec] = {
    "alu_flags_loop": MicroKernelSpec(
        name="alu_flags_loop",
        category="alu",
        description="Integer ALU + deferred EFLAGS producer/consumer chain (nativeflags optimization target)",
        asm="add rax, rbx; adc rcx, rdx; cmp rax, rcx; setg dl; cmovl rsi, rbx; sbb rcx, rax",
    ),
    "sse_fma_vec": MicroKernelSpec(
        name="sse_fma_vec",
        category="simd",
        description="Consecutive 128-bit SSE packed FP ops (RVV vsetvli hoisting & vector reg cache target)",
        asm="addps xmm0, xmm1; mulps xmm0, xmm2; subps xmm0, xmm3; maxps xmm0, xmm1",
    ),
    "avx2_shuffle_perm": MicroKernelSpec(
        name="avx2_shuffle_perm",
        category="avx2",
        description="256-bit AVX2 FMA + shuffle + lane permute (VLEN=256 RVV vs scalar fallback target)",
        asm="vfmadd213ps ymm0, ymm1, ymm2; vpshufb ymm0, ymm1, ymm2; vperm2i128 ymm0, ymm1, ymm2, 0x21",
        seed_avx=True,
    ),
    "fp_rounding_zfa": MicroKernelSpec(
        name="fp_rounding_zfa",
        category="fp",
        description="IEEE-754 rounding, min/max, and FP-to-int conversion (RV64 Zfa FROUND/FMAXM target)",
        asm="cvtsi2sd xmm0, eax; roundss xmm1, xmm2, 0; roundsd xmm2, xmm0, 1; maxsd xmm0, xmm2; cvttsd2si rax, xmm0",
    ),
    "bitmanip_cond": MicroKernelSpec(
        name="bitmanip_cond",
        category="bitmanip",
        description="Bit manipulation and conditional select (Zba/Zbb CPOP/CTZ/REV8 and Zicond CZERO target)",
        asm="popcnt rax, rbx; tzcnt rcx, rdx; bswap rsi; cmp rax, rcx; cmovne rdx, rsi",
    ),
    "lock_atomic_cas": MicroKernelSpec(
        name="lock_atomic_cas",
        category="atomic",
        description="LOCK CMPXCHG + LOCK XADD atomics (Zacas AMOCAS vs LR/SC and STRONGMEM fence target)",
        asm="lock cmpxchg qword ptr [rdi], rbx; lock xadd qword ptr [rdi+8], rax",
        scratch_reg="rdi",
    ),
    "rep_string_ops": MicroKernelSpec(
        name="rep_string_ops",
        category="string",
        description="REP MOVSQ string memory copy inside scratch buffer (loop/barrier codegen target)",
        asm="mov ecx, 8; cld; lea rsi, [rdi+64]; rep movsq",
        scratch_reg="rdi",
    ),
    "call_ret_chain": MicroKernelSpec(
        name="call_ret_chain",
        category="control",
        description="Local CALL + RET pair exercising Box64 callret table emission",
        asm="call .Lbench_fn; jmp .Lbench_done; .Lbench_fn: add rax, rbx; ret; .Lbench_done: nop",
    ),
    "box32_x87_stack": MicroKernelSpec(
        name="box32_x87_stack",
        category="box32",
        description="32-bit Box32 x87 FPU stack push/add/sqrt/store sequence (opt-in via --box32 or 'all')",
        asm="fld1; fldz; faddp st(1), st(0); fsqrt; fistp dword ptr [esp-8]",
        m32=True,
        default=False,
    ),
    "vex128_fma_loop": MicroKernelSpec(
        name="vex128_fma_loop",
        category="avx",
        description="128-bit VEX.128 FMA hot loop (VLEN=128 AVX enablement + simd_transform backedge spill & vsetvli ping-pong target)",
        asm=(
            "vxorps xmm0, xmm0, xmm0; mov ecx, 4; "
            ".Lvex_fma_loop: vmovups xmm3, xmmword ptr [rdi]; vmovups xmm4, xmmword ptr [rdi+16]; "
            "vfmadd231ps xmm0, xmm3, xmm4; dec ecx; jg .Lvex_fma_loop"
        ),
        scratch_reg="rdi",
        seed_avx=True,
        default=False,
    ),
    "sse41_dppd_loop": MicroKernelSpec(
        name="sse41_dppd_loop",
        category="simd",
        description="SSE4.1 DPPD + ADDSD hot loop (tracks remaining 66 0F 3A 41 scalar fallback and vector spill overhead)",
        asm=(
            "pxor xmm0, xmm0; mov ecx, 4; "
            ".Ldppd_loop: movupd xmm1, xmmword ptr [rdi]; movupd xmm2, xmmword ptr [rdi+16]; "
            "dppd xmm1, xmm2, 0x31; addsd xmm0, xmm1; dec ecx; jg .Ldppd_loop"
        ),
        scratch_reg="rdi",
        default=False,
    ),
    "vex128_vlen128_hazards": MicroKernelSpec(
        name="vex128_vlen128_hazards",
        category="avx",
        description="VEX.128 opcodes covering audited VLEN=128 RVV hazards (VUNPCKHPS, VPUNPCKH*, VPACKUS*, VHADD/SUBPS, VPHMINPOSUW, VMPSADBW)",
        asm=(
            "vunpckhps xmm0, xmm1, xmm2; vpunpckhbw xmm3, xmm1, xmm2; vpunpckhwd xmm4, xmm1, xmm2; "
            "vpunpckhdq xmm5, xmm1, xmm2; vpackuswb xmm0, xmm3, xmm4; vpackusdw xmm0, xmm0, xmm5; "
            "vhaddps xmm1, xmm1, xmm2; vhsubps xmm2, xmm1, xmm2; vphminposuw xmm3, xmm0; "
            "vmpsadbw xmm0, xmm3, xmm4, 0x00"
        ),
        seed_avx=True,
        default=False,
    ),
    "arm64_fma3_gaps": MicroKernelSpec(
        name="arm64_fma3_gaps",
        category="avx2",
        description="6 VEX 66 0F 38 opcodes missing in ARM64 DynaRec (VPERMILPD, VFMADDSUB132, VFMSUBADD132/213, VFNMSUB132/231SS)",
        asm=(
            "vpermilpd ymm0, ymm1, ymm2; vfmaddsub132ps ymm0, ymm1, ymm2; "
            "vfmsubadd132ps ymm3, ymm1, ymm2; vfnmsub132ps ymm4, ymm1, ymm2; "
            "vfmsubadd213ps ymm5, ymm1, ymm2; vfnmsub231ss xmm0, xmm1, xmm2"
        ),
        seed_avx=True,
        default=False,
    ),
    "lock_atomic_suite": MicroKernelSpec(
        name="lock_atomic_suite",
        category="atomic",
        description="32/64-bit LOCK CMPXCHG/XADD/ADD/INC/DEC + XCHG (tracks BOX64_DYNAREC_ALIGNED_ATOMICS & Zacas impact)",
        asm=(
            "lock cmpxchg qword ptr [rdi], rbx; lock xadd qword ptr [rdi+8], rax; "
            "lock add dword ptr [rdi+16], 1; lock inc qword ptr [rdi+24]; "
            "lock dec dword ptr [rdi+32]; xchg qword ptr [rdi+40], rcx"
        ),
        scratch_reg="rdi",
        default=False,
    ),
    "rv64_zfa_scalar_round": MicroKernelSpec(
        name="rv64_zfa_scalar_round",
        category="fp",
        description="SSE4.1/AVX ROUNDSS/SD/PS/PD & VROUNDSS/SD (tracks RV64 Zfa FROUNDS/FROUNDD adoption on scalar/VLEN=128 paths)",
        asm=(
            "roundss xmm0, xmm1, 0; roundsd xmm2, xmm3, 1; "
            "roundps xmm4, xmm1, 2; roundpd xmm5, xmm3, 3; "
            "vroundss xmm0, xmm0, xmm1, 0; vroundsd xmm2, xmm2, xmm3, 1"
        ),
        default=False,
    ),
    "rv64_x87_frndint": MicroKernelSpec(
        name="rv64_x87_frndint",
        category="fp",
        description="x87 FRNDINT rounding sequence (tracks RV64 Zfa FROUNDS/FROUNDD fast path in dynarec_rv64_d9.c)",
        asm="fld1; fadd st(0), st(0); fsqrt; frndint; fstp qword ptr [rdi]",
        scratch_reg="rdi",
        default=False,
    ),
    "rv64_simd_upper_zero": MicroKernelSpec(
        name="rv64_simd_upper_zero",
        category="avx",
        description="VEX.128 loop dirtying 2 YMM uppers (triggers RV64 simd_flush_zero_uppers count<4 scalar SD xZR fallback)",
        asm=(
            "vxorps xmm0, xmm0, xmm0; vxorps xmm1, xmm1, xmm1; mov ecx, 4; "
            ".L_uz_loop: vaddps xmm0, xmm0, xmmword ptr [rdi]; "
            "vmulps xmm1, xmm1, xmmword ptr [rdi+16]; dec ecx; jg .L_uz_loop"
        ),
        scratch_reg="rdi",
        seed_avx=True,
        default=False,
    ),
    "push_pop_prologue": MicroKernelSpec(
        name="push_pop_prologue",
        category="control",
        description="Consecutive PUSH/POP prologue & epilogue (tracks updateRspMerge parity on ARM64 vs RV64/LA64)",
        asm="push rbx; push r12; push r13; push r14; add rax, rbx; pop r14; pop r13; pop r12; pop rbx",
        default=False,
    ),
    "fp_ucomis_branch": MicroKernelSpec(
        name="fp_ucomis_branch",
        category="fp",
        description="UCOMISD/UCOMISS + JA/JB FP branch pair (tracks RV64 COMIS_MARK/COMIS_JCC fusion parity with LA64 & ARM64)",
        asm="ucomisd xmm0, xmm1; ja .L_u1; add rax, 1; .L_u1: ucomiss xmm2, xmm3; jb .L_u2; add rbx, 1; .L_u2: nop",
        default=False,
    ),
    "rv64_dec_jg_loop": MicroKernelSpec(
        name="rv64_dec_jg_loop",
        category="alu",
        description="Signed countdown loop DEC ecx + JG (tracks RV64 nat_flags_sign fusion gap vs DEC+JNE and ARM64)",
        asm="mov ecx, 4; .L_djg: add rax, rbx; dec ecx; jg .L_djg",
        default=False,
    ),
    "vex256_fma_loop": MicroKernelSpec(
        name="vex256_fma_loop",
        category="avx2",
        description="256-bit AVX2 VFMADD231PS loop (tracks RV64 VEX.256 LMUL=2 on VLEN=128 vs VLEN=256 and ARM64)",
        asm=(
            "vxorps ymm0, ymm0, ymm0; mov ecx, 4; "
            ".L256_loop: vmovups ymm1, ymmword ptr [rdi]; vmovups ymm2, ymmword ptr [rdi+32]; "
            "vfmadd231ps ymm0, ymm1, ymm2; dec ecx; jne .L256_loop"
        ),
        scratch_reg="rdi",
        seed_avx=True,
        default=False,
    ),
    "strongmem_stack_spills": MicroKernelSpec(
        name="strongmem_stack_spills",
        category="strongmem",
        description="Freshly allocated non-escaping stack frame spills/reloads in a loop (positive target for RV64 FSM STRONGMEM fence elision)",
        asm=(
            "mov ecx, 4; "
            ".L_sm_spills: sub rsp, 32; mov qword ptr [rsp+8], rax; mov qword ptr [rsp+16], rbx; "
            "movups xmmword ptr [rsp], xmm0; add rax, qword ptr [rsp+8]; mov qword ptr [rsp+24], rax; "
            "add rsp, 32; dec ecx; jnz .L_sm_spills"
        ),
        default=False,
    ),
    "strongmem_stack_escape": MicroKernelSpec(
        name="strongmem_stack_escape",
        category="strongmem",
        description="Stack frame escaped via LEA rdx, [rsp+8] before stores (negative safety guard: STRONGMEM fences must be preserved)",
        asm=(
            "mov ecx, 4; "
            ".L_sm_esc: sub rsp, 32; lea rdx, [rsp+8]; mov qword ptr [rsp+8], rax; "
            "mov qword ptr [rdx+8], rbx; add rax, qword ptr [rsp+8]; mov qword ptr [rsp+24], rax; "
            "sub rdx, rsp; add rsp, 32; dec ecx; jnz .L_sm_esc"
        ),
        default=False,
    ),
}

QUICKWIN_KERNEL_NAMES: tuple[str, ...] = (
    "arm64_fma3_gaps",
    "lock_atomic_suite",
    "rv64_zfa_scalar_round",
    "rv64_x87_frndint",
    "rv64_simd_upper_zero",
    "push_pop_prologue",
)

BATCH2_KERNEL_NAMES: tuple[str, ...] = (
    "fp_ucomis_branch",
    "rv64_dec_jg_loop",
    "vex256_fma_loop",
    "alu_flags_loop",
    "box32_x87_stack",
)


def resolve_micro_kernels(spec: str = "default", *, include_box32: bool = False) -> list[MicroKernelSpec]:
    """Resolve a kernel selection ('default', 'all', 'quickwins', 'batch2', or comma-separated names) into MicroKernelSpecs."""
    raw = spec.strip()
    if not raw or raw.lower() == "default":
        return [
            k for k in MICRO_KERNELS.values()
            if k.default or (include_box32 and k.m32)
        ]
    if raw.lower() == "all":
        return list(MICRO_KERNELS.values())
    if raw.lower() == "quickwins":
        return [MICRO_KERNELS[name] for name in QUICKWIN_KERNEL_NAMES]
    if raw.lower() == "batch2":
        return [MICRO_KERNELS[name] for name in BATCH2_KERNEL_NAMES]

    selected: list[MicroKernelSpec] = []
    seen: set[str] = set()
    for token in raw.split(","):
        name = token.strip()
        if not name or name in seen:
            continue
        if name not in MICRO_KERNELS:
            raise ValueError(
                f"Unknown micro-kernel {name!r}; choose from {sorted(MICRO_KERNELS.keys())}"
            )
        seen.add(name)
        selected.append(MICRO_KERNELS[name])
    if not selected:
        raise ValueError("Empty --kernels specification")
    return selected


def _strip_log_prefix(line: str) -> str:
    return BOX_PREFIX_RE.sub("", ANSI_RE.sub("", line)).strip()


def parse_dynarec_missing_opcodes(log_text: str, *, top_n: int = 25) -> dict[str, object]:
    """Parse BOX64_DYNAREC_MISSING=1 output into a ranked opcode fallback frequency table."""
    counts: dict[tuple[str, str], dict[str, Any]] = {}
    total_stops = 0

    for raw_line in log_text.splitlines():
        line = _strip_log_prefix(raw_line)
        m = MISSING_OPCODE_RE.match(line)
        if not m:
            continue
        total_stops += 1
        addr = f"0x{m.group(1)}"
        mode = m.group(2)
        raw_opcode = " ".join(m.group(3).split())
        detail = " ".join((m.group(4) or "").split())

        if detail:
            # Group by instruction mnemonic when Zydis disassembly is available.
            opcode_key = detail.split()[0].lower()
        else:
            # Group by leading hex opcode bytes (up to 4 bytes) when raw hex only.
            opcode_key = " ".join(raw_opcode.split()[:4]).upper()

        key = (mode, opcode_key)
        bucket = counts.get(key)
        if bucket is None:
            counts[key] = {
                "opcode": opcode_key,
                "mode": mode,
                "count": 1,
                "sample_addr": addr,
                "sample_bytes": raw_opcode,
                "sample_detail": detail,
            }
        else:
            bucket["count"] += 1

    ranked = sorted(counts.values(), key=lambda x: (-int(x["count"]), str(x["opcode"])))
    return {
        "total_stops": total_stops,
        "unique_opcodes": len(counts),
        "top_opcodes": ranked[:top_n],
    }


def parse_dynarec_block_stats(log_text: str) -> dict[str, object]:
    """Aggregate BOX64_DYNAREC_LOG=1 / BOX64_DYNAREC_DUMP=1 'Emitting ...' block statistics."""
    block_count = 0
    total_emitted_bytes = 0
    native_bytes = 0
    x86_bytes = 0
    table64_bytes = 0
    instsize_bytes = 0
    arch_bytes = 0
    callrets_bytes = 0
    x64_blocks = 0
    x86_blocks = 0

    for raw_line in log_text.splitlines():
        line = _strip_log_prefix(raw_line)
        m = EMITTING_BLOCK_RE.match(line)
        if not m:
            continue
        block_count += 1
        total_emitted_bytes += int(m.group(1))
        x86_bytes += int(m.group(2))
        if m.group(3) == "x64":
            x64_blocks += 1
        else:
            x86_blocks += 1
        native_bytes += int(m.group(4))
        table64_bytes += int(m.group(5))
        instsize_bytes += int(m.group(6))
        arch_bytes += int(m.group(7))
        callrets_bytes += int(m.group(8))

    return {
        "block_count": block_count,
        "x64_blocks": x64_blocks,
        "x86_blocks": x86_blocks,
        "total_emitted_bytes": total_emitted_bytes,
        "native_bytes": native_bytes,
        "x86_bytes": x86_bytes,
        "table64_bytes": table64_bytes,
        "instsize_bytes": instsize_bytes,
        "arch_bytes": arch_bytes,
        "callrets_bytes": callrets_bytes,
        "expansion_ratio": round(native_bytes / x86_bytes, 3) if x86_bytes > 0 else None,
        "avg_native_bytes_per_block": (
            round(native_bytes / block_count, 2) if block_count > 0 else None
        ),
    }


def detect_qemu_insn_plugin(explicit_path: str | None = None) -> str | None:
    """Locate QEMU's TCG instruction-counting plugin (libinsn.so) if installed."""
    if explicit_path:
        p = Path(explicit_path)
        if not p.is_file():
            raise FileNotFoundError(f"QEMU plugin not found: {explicit_path}")
        return str(p)
    env_p = os.environ.get("QEMU_INSN_PLUGIN")
    if env_p and Path(env_p).is_file():
        return env_p
    for cand in DEFAULT_QEMU_INSN_PLUGIN_PATHS:
        if Path(cand).is_file():
            return cand
    return None


def parse_qemu_insn_plugin_output(text: str) -> int | None:
    """Extract total executed guest-host TCG instructions from QEMU libinsn.so output."""
    matches = QEMU_TOTAL_INSNS_RE.findall(text)
    if not matches:
        return None
    return int(matches[-1])


def parse_perf_stat_csv(stderr_text: str) -> dict[str, int | float]:
    """Parse `perf stat -x,` CSV counters into {event_name: value}."""
    metrics: dict[str, int | float] = {}
    for line in stderr_text.splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 3:
            continue
        raw_val, _unit, event = parts[0], parts[1], parts[2]
        if not event or raw_val.startswith("<") or not raw_val:
            continue
        clean_val = raw_val.replace(" ", "")
        try:
            if "." in clean_val:
                metrics[event] = float(clean_val)
            else:
                metrics[event] = int(clean_val)
        except ValueError:
            continue
    return metrics


def _extract_primary_entry_metrics(
    payload: dict[str, Any],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None, int | None, int | None, int | None]:
    """Extract (a_metrics, b_metrics, codegen_deltas, a_insts, b_insts, inst_delta) from an oracle report."""
    mode = payload.get("mode")
    if mode == "ab_harness":
        entries = payload.get("entries") or []
        for e in entries:
            if isinstance(e, dict) and e.get("status") != "skipped":
                a_m = e.get("a_codegen_metrics")
                b_m = e.get("b_codegen_metrics")
                deltas = e.get("codegen_deltas")
                a_i = e.get("a_host_inst_count")
                b_i = e.get("b_host_inst_count")
                d_i = e.get("emitted_inst_delta")
                return (
                    a_m if isinstance(a_m, dict) else None,
                    b_m if isinstance(b_m, dict) else None,
                    deltas if isinstance(deltas, dict) else None,
                    a_i if isinstance(a_i, int) else None,
                    b_i if isinstance(b_i, int) else None,
                    d_i if isinstance(d_i, int) else None,
                )
        return None, None, None, None, None, None

    # Single-run or batch mode (no box64_b and no rv64_profiles sweep)
    m = payload.get("codegen_metrics")
    a_m = m if isinstance(m, dict) else None
    a_i = a_m.get("host_inst_count") if a_m and isinstance(a_m.get("host_inst_count"), int) else None
    return a_m, None, None, a_i, None, None


def run_micro_bench(
    *,
    arch: str = "rv64",
    box64_bin: str | Path,
    box64_b: str | Path | None = None,
    kernels_spec: str = "default",
    include_box32: bool = False,
    rv64_profile: str | None = None,
    rv64_profiles: str | None = None,
    qemu_cpu: str | None = None,
    nativeflags: int | None = None,
    no_dynarec_test: bool = False,
    no_check_flags: bool = False,
    compare_native: bool = True,
    ignore_mxcsr_flags: bool = True,
    extra_env: dict[str, str] | None = None,
    jobs: int | None = None,
    tools_root: str | Path | None = None,
    timeout: float = 120.0,
) -> dict[str, object]:
    """Run the curated micro-kernel codegen & A/B benchmark suite through box64-dynarec-oracle."""
    kernels = resolve_micro_kernels(kernels_spec, include_box32=include_box32)
    rows: list[dict[str, object]] = []
    passed = 0
    failed = 0
    errored = 0

    total_a_insts = 0
    total_b_insts = 0
    total_a_vsetvli = 0
    total_b_vsetvli = 0
    total_a_branches = 0
    total_b_branches = 0
    total_a_fences = 0
    total_b_fences = 0
    total_a_ct_insts = 0
    total_b_ct_insts = 0
    total_a_zero_stores = 0
    total_b_zero_stores = 0
    total_a_native_bytes = 0
    total_b_native_bytes = 0
    have_b_totals = False

    suite_t0 = time.perf_counter()
    effective_jobs = max(1, int(jobs)) if jobs is not None else 1
    kernel_workers = min(effective_jobs, len(kernels)) if len(kernels) > 1 else 1
    oracle_jobs = max(1, effective_jobs // kernel_workers) if jobs is not None else None

    def _run_one(kernel: MicroKernelSpec) -> tuple[MicroKernelSpec, int, dict[str, object], float]:
        kt0 = time.perf_counter()
        rc, payload = run_ab_pipeline(
            arch=arch,
            box64_bin=box64_bin,
            box64_b=box64_b,
            asm=kernel.asm,
            box32=kernel.m32,
            rv64_profile=rv64_profile,
            rv64_profiles=rv64_profiles,
            qemu_cpu=qemu_cpu,
            nativeflags=nativeflags,
            no_dynarec_test=no_dynarec_test,
            no_check_flags=no_check_flags,
            seed=kernel.seed,
            seed_avx=kernel.seed_avx,
            compare_native=compare_native and not kernel.m32,
            ignore_mxcsr_flags=ignore_mxcsr_flags and not kernel.m32,
            scratch_reg=kernel.scratch_reg,
            extra_env=extra_env,
            jobs=oracle_jobs,
            tools_root=tools_root,
            timeout=timeout,
        )
        return kernel, rc, payload, round(time.perf_counter() - kt0, 3)

    if kernel_workers > 1:
        with ThreadPoolExecutor(max_workers=kernel_workers) as pool:
            completed = list(pool.map(_run_one, kernels))
    else:
        completed = [_run_one(k) for k in kernels]

    for kernel, rc, payload, elapsed in completed:
        status = str(payload.get("status", "error"))
        if status == "pass" and rc == 0:
            passed += 1
        elif status == "fail":
            failed += 1
        else:
            errored += 1

        a_m, b_m, deltas, a_insts, b_insts, inst_delta = _extract_primary_entry_metrics(payload)
        if a_m:
            total_a_insts += int(a_m.get("host_inst_count", 0) or 0)
            total_a_vsetvli += int(a_m.get("vsetvli_count", 0) or 0)
            total_a_branches += int(a_m.get("branch_count", 0) or 0)
            total_a_fences += int(a_m.get("fence_count", 0) or 0)
            total_a_ct_insts += int(a_m.get("cache_transform_inst_count", 0) or 0)
            total_a_zero_stores += int(a_m.get("emu_zero_store_count", 0) or 0)
            total_a_native_bytes += int(a_m.get("snippet_native_bytes", 0) or 0)
        if b_m:
            have_b_totals = True
            total_b_insts += int(b_m.get("host_inst_count", 0) or 0)
            total_b_vsetvli += int(b_m.get("vsetvli_count", 0) or 0)
            total_b_branches += int(b_m.get("branch_count", 0) or 0)
            total_b_fences += int(b_m.get("fence_count", 0) or 0)
            total_b_ct_insts += int(b_m.get("cache_transform_inst_count", 0) or 0)
            total_b_zero_stores += int(b_m.get("emu_zero_store_count", 0) or 0)
            total_b_native_bytes += int(b_m.get("snippet_native_bytes", 0) or 0)

        row: dict[str, object] = {
            "kernel": kernel.name,
            "category": kernel.category,
            "description": kernel.description,
            "m32": kernel.m32,
            "status": status,
            "returncode": rc,
            "elapsed_sec": elapsed,
            "a_host_inst_count": a_insts,
            "a_codegen_metrics": a_m,
        }
        if box64_b:
            row["b_host_inst_count"] = b_insts
            row["b_codegen_metrics"] = b_m
            row["emitted_inst_delta"] = inst_delta
            row["codegen_deltas"] = deltas
            # Surface ab_verdict from first non-skipped entry if present
            entries = payload.get("entries")
            if isinstance(entries, list) and entries and isinstance(entries[0], dict):
                row["ab_verdict"] = entries[0].get("ab_verdict")
        if payload.get("error"):
            row["error"] = payload["error"]
        rows.append(row)

    total_elapsed = round(time.perf_counter() - suite_t0, 3)
    overall = "pass" if (failed == 0 and errored == 0) else ("fail" if failed > 0 else "error")

    summary: dict[str, object] = {
        "total_kernels": len(kernels),
        "passed": passed,
        "failed": failed,
        "errored": errored,
        "all_passed": passed == len(kernels),
        "elapsed_sec": total_elapsed,
        "a_totals": {
            "host_inst_count": total_a_insts,
            "vsetvli_count": total_a_vsetvli,
            "branch_count": total_a_branches,
            "fence_count": total_a_fences,
            "cache_transform_inst_count": total_a_ct_insts,
            "emu_zero_store_count": total_a_zero_stores,
            "snippet_native_bytes": total_a_native_bytes,
        },
    }
    if box64_b and have_b_totals:
        summary["b_totals"] = {
            "host_inst_count": total_b_insts,
            "vsetvli_count": total_b_vsetvli,
            "branch_count": total_b_branches,
            "fence_count": total_b_fences,
            "cache_transform_inst_count": total_b_ct_insts,
            "emu_zero_store_count": total_b_zero_stores,
            "snippet_native_bytes": total_b_native_bytes,
        }
        summary["delta_totals"] = {
            "host_inst_count": total_b_insts - total_a_insts,
            "vsetvli_count": total_b_vsetvli - total_a_vsetvli,
            "branch_count": total_b_branches - total_a_branches,
            "fence_count": total_b_fences - total_a_fences,
            "cache_transform_inst_count": total_b_ct_insts - total_a_ct_insts,
            "emu_zero_store_count": total_b_zero_stores - total_a_zero_stores,
            "snippet_native_bytes": total_b_native_bytes - total_a_native_bytes,
        }

    return {
        "mode": "bench_micro",
        "status": overall,
        "arch": arch,
        "box64_a": str(box64_bin),
        "box64_b": str(box64_b) if box64_b else None,
        "rv64_profile": rv64_profile,
        "rv64_profiles": rv64_profiles,
        "summary": summary,
        "kernels": rows,
    }


def _profile_single_macro_binary(
    box64_bin: str | Path,
    target_cmd: Sequence[str],
    *,
    arch: str,
    exec_prefix: list[str],
    base_env: dict[str, str],
    runs: int,
    warmup: int,
    profile_pass: bool,
    qemu_plugin: str | None,
    use_perf: bool,
    timeout: float,
    top_missing: int = 20,
) -> dict[str, object]:
    """Profile one Box64 binary on a macro guest command."""
    cmd = [*exec_prefix, str(box64_bin), *target_cmd]
    notes: list[str] = []

    missing_opcodes: dict[str, object] | None = None
    block_stats: dict[str, object] | None = None
    profile_rc: int | None = None

    if profile_pass:
        prof_env = os.environ.copy()
        prof_env.update(base_env)
        prof_env.update(
            {
                "BOX64_NOBANNER": "1",
                "BOX64_DYNAREC": "1",
                "BOX64_DYNAREC_MISSING": "1",
                "BOX64_DYNAREC_DUMP": "1",
                "BOX64_DYNAREC_LOG": "0",
                "BOX64_LOG": "0",
            }
        )
        # Stream line-by-line so large macro workloads with BOX64_DYNAREC_DUMP=1 use O(1) RAM.
        missing_lines: list[str] = []
        emitting_lines: list[str] = []
        with subprocess.Popen(
            cmd,
            env=prof_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
        ) as pproc:
            deadline = time.monotonic() + timeout
            try:
                assert pproc.stdout is not None
                for raw_line in pproc.stdout:
                    if "Emitting " in raw_line:
                        emitting_lines.append(raw_line)
                    elif "Dynarec stopped because of" in raw_line:
                        missing_lines.append(raw_line)
                    if time.monotonic() > deadline:
                        pproc.kill()
                        raise subprocess.TimeoutExpired(cmd, timeout)
                profile_rc = pproc.wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                pproc.kill()
                pproc.wait()
                raise
        missing_opcodes = parse_dynarec_missing_opcodes("\n".join(missing_lines), top_n=top_missing)
        block_stats = parse_dynarec_block_stats("\n".join(emitting_lines))

    qemu_total_insns: int | None = None
    if qemu_plugin:
        if exec_prefix:
            plugin_cmd = [
                exec_prefix[0],
                "-plugin",
                qemu_plugin,
                "-d",
                "plugin",
                *exec_prefix[1:],
                str(box64_bin),
                *target_cmd,
            ]
            qenv = os.environ.copy()
            qenv.update(base_env)
            qenv.update(
                {
                    "BOX64_NOBANNER": "1",
                    "BOX64_LOG": "0",
                    "BOX64_DYNAREC_DUMP": "0",
                    "BOX64_DYNAREC_LOG": "0",
                    "BOX64_DYNAREC_MISSING": "0",
                }
            )
            qproc = subprocess.run(
                plugin_cmd,
                env=qenv,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                timeout=timeout,
                check=False,
            )
            qemu_total_insns = parse_qemu_insn_plugin_output(qproc.stdout or "")
            if qemu_total_insns is None:
                notes.append(f"QEMU plugin {qemu_plugin} ran but did not report 'total insns'.")
        else:
            notes.append("QEMU plugin skipped because execution is native (no QEMU prefix).")

    perf_bin = shutil.which("perf") if use_perf else None
    if use_perf and not perf_bin:
        notes.append("--perf requested, but 'perf' binary is not installed on PATH.")

    clean_env = os.environ.copy()
    clean_env.update(base_env)
    clean_env.update(
        {
            "BOX64_NOBANNER": "1",
            "BOX64_LOG": "0",
            "BOX64_DYNAREC_DUMP": "0",
            "BOX64_DYNAREC_LOG": "0",
            "BOX64_DYNAREC_MISSING": "0",
        }
    )

    # Warmup runs (unmeasured)
    for _ in range(max(0, warmup)):
        subprocess.run(
            cmd,
            env=clean_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )

    durations: list[float] = []
    returncodes: list[int] = []
    perf_samples: list[dict[str, int | float]] = []

    for _ in range(max(1, runs)):
        run_cmd = (
            [perf_bin, "stat", "-x,", "-e", "cycles,instructions,branches,branch-misses", "--", *cmd]
            if perf_bin
            else cmd
        )
        t0 = time.perf_counter()
        rproc = subprocess.run(
            run_cmd,
            env=clean_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE if perf_bin else subprocess.DEVNULL,
            text=bool(perf_bin),
            errors="replace" if perf_bin else None,
            timeout=timeout,
            check=False,
        )
        dt = time.perf_counter() - t0
        durations.append(round(dt, 6))
        returncodes.append(rproc.returncode)
        if perf_bin and rproc.stderr:
            parsed_perf = parse_perf_stat_csv(rproc.stderr)
            if parsed_perf:
                perf_samples.append(parsed_perf)

    perf_median: dict[str, float | int] | None = None
    if perf_samples:
        perf_median = {}
        all_keys = sorted({k for sample in perf_samples for k in sample.keys()})
        for k in all_keys:
            vals = [sample[k] for sample in perf_samples if k in sample]
            if vals:
                med = statistics.median(vals)
                perf_median[k] = int(med) if all(isinstance(v, int) for v in vals) else round(float(med), 3)

    all_zero = all(rc == 0 for rc in returncodes) and (profile_rc in (None, 0))
    return {
        "box64_bin": str(box64_bin),
        "arch": arch,
        "command": cmd,
        "status": "pass" if all_zero else "fail",
        "returncodes": returncodes,
        "profile_returncode": profile_rc,
        "runs": len(durations),
        "warmup": max(0, warmup),
        "wall_seconds": {
            "samples": durations,
            "median": round(statistics.median(durations), 6),
            "min": round(min(durations), 6),
            "max": round(max(durations), 6),
            "mean": round(statistics.mean(durations), 6),
        },
        "missing_opcodes": missing_opcodes,
        "block_stats": block_stats,
        "qemu_total_insns": qemu_total_insns,
        "perf_stat": perf_median,
        "notes": notes,
    }


def run_macro_bench(
    box64_bin: str | Path,
    target_cmd: Sequence[str],
    *,
    box64_b: str | Path | None = None,
    arch: str = "rv64",
    box64_repo: str | Path | None = None,
    qemu_bin: str | None = None,
    qemu_cpu: str | None = None,
    rv64_profile: str | None = None,
    sysroot: str | None = None,
    no_qemu: bool = False,
    qemu_plugin: str | None = None,
    use_perf: bool = False,
    runs: int = 3,
    warmup: int = 1,
    profile_pass: bool = True,
    extra_env: dict[str, str] | None = None,
    timeout: float = 120.0,
) -> dict[str, object]:
    """Profile a real guest binary under Box64 A (and optional Box64 B) with opcode & block stats."""
    if not target_cmd:
        raise ValueError("Provide a guest command after '--' for macro benchmarking.")

    exec_prefix_a = resolve_qemu_prefix(
        arch,
        box64_bin=box64_bin,
        qemu_bin=qemu_bin,
        qemu_cpu=qemu_cpu,
        rv64_profile=rv64_profile,
        sysroot=sysroot,
        use_qemu=not no_qemu,
    )

    guest_info = inspect_guest_elf(target_cmd[0])
    eff_env: dict[str, str] = dict(extra_env or {})
    if guest_info.is_32bit and box64_repo and "BOX64_LD_LIBRARY_PATH" not in eff_env and not os.environ.get("BOX64_LD_LIBRARY_PATH"):
        x86lib = Path(box64_repo).resolve() / "x86lib"
        if x86lib.is_dir():
            eff_env["BOX64_LD_LIBRARY_PATH"] = str(x86lib)

    resolved_plugin = detect_qemu_insn_plugin(qemu_plugin)

    prof_a = _profile_single_macro_binary(
        box64_bin,
        target_cmd,
        arch=arch,
        exec_prefix=exec_prefix_a,
        base_env=eff_env,
        runs=runs,
        warmup=warmup,
        profile_pass=profile_pass,
        qemu_plugin=resolved_plugin,
        use_perf=use_perf,
        timeout=timeout,
    )

    prof_b: dict[str, object] | None = None
    comparison: dict[str, object] | None = None

    if box64_b:
        exec_prefix_b = resolve_qemu_prefix(
            arch,
            box64_bin=box64_b,
            qemu_bin=qemu_bin,
            qemu_cpu=qemu_cpu,
            rv64_profile=rv64_profile,
            sysroot=sysroot,
            use_qemu=not no_qemu,
        )
        prof_b = _profile_single_macro_binary(
            box64_b,
            target_cmd,
            arch=arch,
            exec_prefix=exec_prefix_b,
            base_env=eff_env,
            runs=runs,
            warmup=warmup,
            profile_pass=profile_pass,
            qemu_plugin=resolved_plugin,
            use_perf=use_perf,
            timeout=timeout,
        )

        a_med = float(prof_a["wall_seconds"]["median"])  # type: ignore[index]
        b_med = float(prof_b["wall_seconds"]["median"])  # type: ignore[index]
        speedup = round(a_med / b_med, 3) if b_med > 0 else None
        wall_delta_pct = round(((b_med - a_med) / a_med) * 100.0, 2) if a_med > 0 else None

        a_miss = prof_a.get("missing_opcodes")
        b_miss = prof_b.get("missing_opcodes")
        missing_delta = (
            int(b_miss["total_stops"]) - int(a_miss["total_stops"])  # type: ignore[index]
            if isinstance(a_miss, dict) and isinstance(b_miss, dict)
            else None
        )

        a_blk = prof_a.get("block_stats")
        b_blk = prof_b.get("block_stats")
        blocks_delta = (
            int(b_blk["block_count"]) - int(a_blk["block_count"])  # type: ignore[index]
            if isinstance(a_blk, dict) and isinstance(b_blk, dict)
            else None
        )
        native_bytes_delta = (
            int(b_blk["native_bytes"]) - int(a_blk["native_bytes"])  # type: ignore[index]
            if isinstance(a_blk, dict) and isinstance(b_blk, dict)
            else None
        )
        table64_delta = (
            int(b_blk["table64_bytes"]) - int(a_blk["table64_bytes"])  # type: ignore[index]
            if isinstance(a_blk, dict) and isinstance(b_blk, dict)
            else None
        )

        a_qi = prof_a.get("qemu_total_insns")
        b_qi = prof_b.get("qemu_total_insns")
        qemu_insns_delta = (
            int(b_qi) - int(a_qi)
            if isinstance(a_qi, int) and isinstance(b_qi, int)
            else None
        )

        comparison = {
            "wall_speedup": speedup,
            "wall_delta_pct": wall_delta_pct,
            "missing_opcode_delta": missing_delta,
            "blocks_delta": blocks_delta,
            "native_bytes_delta": native_bytes_delta,
            "table64_bytes_delta": table64_delta,
            "qemu_insns_delta": qemu_insns_delta,
        }

    overall_pass = prof_a["status"] == "pass" and (prof_b is None or prof_b["status"] == "pass")
    return {
        "mode": "bench_macro",
        "status": "pass" if overall_pass else "fail",
        "arch": arch,
        "guest": guest_info.to_dict(),
        "target_cmd": list(target_cmd),
        "box64_a": prof_a,
        "box64_b": prof_b,
        "comparison": comparison,
    }


def _fmt_delta(val: object) -> str:
    if not isinstance(val, int):
        return "-"
    if val > 0:
        return f"+{val}"
    return str(val)


def render_bench_markdown(report: dict[str, object]) -> str:
    """Render a compact Markdown report for either bench_micro or bench_macro output."""
    mode = report.get("mode")
    lines: list[str] = []

    if mode == "bench_micro":
        has_b = bool(report.get("box64_b"))
        summary = report.get("summary") or {}
        assert isinstance(summary, dict)
        lines.append(f"# Box64 Micro-Kernel Codegen Benchmark (`{report.get('arch')}`)")
        lines.append("")
        lines.append(f"- **Status**: `{report.get('status')}` ({summary.get('passed')}/{summary.get('total_kernels')} passed in {summary.get('elapsed_sec')}s)")
        lines.append(f"- **Box64 A**: `{report.get('box64_a')}`")
        if has_b:
            lines.append(f"- **Box64 B**: `{report.get('box64_b')}`")
        if report.get("rv64_profile"):
            lines.append(f"- **RV64 Profile**: `{report.get('rv64_profile')}`")
        lines.append("")

        if has_b:
            lines.append("| Kernel | Status | A Insts | B Insts | Δ Insts | Δ `vsetvli` | Δ CT Spills | Δ Zero SD | Δ Branch | Δ Fence | Δ Bytes |")
            lines.append("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        else:
            lines.append("| Kernel | Category | Status | Host Insts | `vsetvli` | RVV | CT Spills | Zero SD | Branches | Fences | Native Bytes |")
            lines.append("| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")

        for row in report.get("kernels") or []:
            assert isinstance(row, dict)
            a_m = row.get("a_codegen_metrics") or {}
            deltas = row.get("codegen_deltas") or {}
            assert isinstance(a_m, dict) and isinstance(deltas, dict)
            if has_b:
                lines.append(
                    f"| `{row.get('kernel')}` | `{row.get('status')}` "
                    f"| {row.get('a_host_inst_count', '-')} | {row.get('b_host_inst_count', '-')} "
                    f"| {_fmt_delta(row.get('emitted_inst_delta'))} "
                    f"| {_fmt_delta(deltas.get('vsetvli_count'))} "
                    f"| {_fmt_delta(deltas.get('cache_transform_inst_count'))} "
                    f"| {_fmt_delta(deltas.get('emu_zero_store_count'))} "
                    f"| {_fmt_delta(deltas.get('branch_count'))} "
                    f"| {_fmt_delta(deltas.get('fence_count'))} "
                    f"| {_fmt_delta(deltas.get('snippet_native_bytes'))} |"
                )
            else:
                lines.append(
                    f"| `{row.get('kernel')}` | `{row.get('category')}` | `{row.get('status')}` "
                    f"| {a_m.get('host_inst_count', '-')} | {a_m.get('vsetvli_count', '-')} "
                    f"| {a_m.get('rvv_inst_count', '-')} "
                    f"| {a_m.get('cache_transform_inst_count', '-')} "
                    f"| {a_m.get('emu_zero_store_count', '-')} "
                    f"| {a_m.get('branch_count', '-')} "
                    f"| {a_m.get('fence_count', '-')} | {a_m.get('snippet_native_bytes', '-')} |"
                )
        lines.append("")
        return "\n".join(lines)

    # Macro workload report
    prof_a = report.get("box64_a") or {}
    prof_b = report.get("box64_b")
    comp = report.get("comparison")
    assert isinstance(prof_a, dict)

    lines.append(f"# Box64 Macro Workload Profile (`{report.get('arch')}`)")
    lines.append("")
    lines.append(f"- **Status**: `{report.get('status')}`")
    lines.append(f"- **Command**: `{' '.join(str(x) for x in (report.get('target_cmd') or []))}`")
    lines.append(f"- **Box64 A**: `{prof_a.get('box64_bin')}`")
    if isinstance(prof_b, dict):
        lines.append(f"- **Box64 B**: `{prof_b.get('box64_bin')}`")
    lines.append("")

    a_ws = prof_a.get("wall_seconds") or {}
    a_blk = prof_a.get("block_stats") or {}
    a_miss = prof_a.get("missing_opcodes") or {}
    assert isinstance(a_ws, dict) and isinstance(a_blk, dict) and isinstance(a_miss, dict)

    if isinstance(prof_b, dict) and isinstance(comp, dict):
        b_ws = prof_b.get("wall_seconds") or {}
        b_blk = prof_b.get("block_stats") or {}
        b_miss = prof_b.get("missing_opcodes") or {}
        assert isinstance(b_ws, dict) and isinstance(b_blk, dict) and isinstance(b_miss, dict)
        lines.append("| Metric | Box64 A | Box64 B | Delta / Speedup |")
        lines.append("| :--- | ---: | ---: | ---: |")
        lines.append(
            f"| Wall Median (s) | {a_ws.get('median')} | {b_ws.get('median')} "
            f"| {comp.get('wall_speedup')}x ({comp.get('wall_delta_pct')}%) |"
        )
        lines.append(
            f"| Emitted Blocks | {a_blk.get('block_count', '-')} | {b_blk.get('block_count', '-')} "
            f"| {_fmt_delta(comp.get('blocks_delta'))} |"
        )
        lines.append(
            f"| Native Code Bytes | {a_blk.get('native_bytes', '-')} | {b_blk.get('native_bytes', '-')} "
            f"| {_fmt_delta(comp.get('native_bytes_delta'))} |"
        )
        lines.append(
            f"| `table64` Bytes | {a_blk.get('table64_bytes', '-')} | {b_blk.get('table64_bytes', '-')} "
            f"| {_fmt_delta(comp.get('table64_bytes_delta'))} |"
        )
        lines.append(
            f"| Expansion Ratio | {a_blk.get('expansion_ratio', '-')} | {b_blk.get('expansion_ratio', '-')} | - |"
        )
        lines.append(
            f"| Missing-Opcode Stops | {a_miss.get('total_stops', '-')} | {b_miss.get('total_stops', '-')} "
            f"| {_fmt_delta(comp.get('missing_opcode_delta'))} |"
        )
        if prof_a.get("qemu_total_insns") is not None or prof_b.get("qemu_total_insns") is not None:
            lines.append(
                f"| QEMU Total Insns | {prof_a.get('qemu_total_insns', '-')} | {prof_b.get('qemu_total_insns', '-')} "
                f"| {_fmt_delta(comp.get('qemu_insns_delta'))} |"
            )
    else:
        lines.append("| Metric | Value |")
        lines.append("| :--- | ---: |")
        lines.append(f"| Wall Median (s) | {a_ws.get('median')} (min={a_ws.get('min')}, max={a_ws.get('max')}) |")
        lines.append(f"| Emitted Blocks | {a_blk.get('block_count', '-')} |")
        lines.append(f"| Native Code Bytes | {a_blk.get('native_bytes', '-')} |")
        lines.append(f"| x86/x64 Code Bytes | {a_blk.get('x86_bytes', '-')} |")
        lines.append(f"| Expansion Ratio | {a_blk.get('expansion_ratio', '-')} |")
        lines.append(f"| `table64` / `callrets` Bytes | {a_blk.get('table64_bytes', '-')} / {a_blk.get('callrets_bytes', '-')} |")
        lines.append(f"| Missing-Opcode Stops | {a_miss.get('total_stops', '-')} ({a_miss.get('unique_opcodes', 0)} unique) |")
        if prof_a.get("qemu_total_insns") is not None:
            lines.append(f"| QEMU Total Insns | {prof_a.get('qemu_total_insns')} |")

    top_ops = a_miss.get("top_opcodes") or []
    if isinstance(top_ops, list) and top_ops:
        lines.append("")
        lines.append("## Top Dynarec Missing-Opcode Fallbacks (Box64 A)")
        lines.append("")
        lines.append("| Rank | Opcode | Mode | Stops | Sample |")
        lines.append("| ---: | :--- | :--- | ---: | :--- |")
        for idx, item in enumerate(top_ops[:10], start=1):
            assert isinstance(item, dict)
            sample = item.get("sample_detail") or item.get("sample_bytes") or ""
            lines.append(
                f"| {idx} | `{item.get('opcode')}` | `{item.get('mode')}` | {item.get('count')} | `{sample}` |"
            )

    lines.append("")
    return "\n".join(lines)


def compare_bench_reports(
    base_report: dict[str, object],
    cand_report: dict[str, object],
    *,
    base_label: str = "baseline",
    cand_label: str = "candidate",
) -> dict[str, object]:
    """Compare two saved box64-triage bench JSON reports (micro or macro)."""
    mode_a = base_report.get("mode")
    mode_b = cand_report.get("mode")
    if mode_a != mode_b or mode_a not in ("bench_micro", "bench_macro"):
        raise ValueError(
            f"Cannot compare incompatible bench report modes: {mode_a!r} vs {mode_b!r}"
        )

    if mode_a == "bench_micro":
        base_rows = {
            str(r["kernel"]): r
            for r in (base_report.get("kernels") or [])
            if isinstance(r, dict) and "kernel" in r
        }
        cand_rows = {
            str(r["kernel"]): r
            for r in (cand_report.get("kernels") or [])
            if isinstance(r, dict) and "kernel" in r
        }
        ordered_names = list(base_rows.keys()) + [
            k for k in cand_rows.keys() if k not in base_rows
        ]
        metric_keys = (
            "host_inst_count",
            "vsetvli_count",
            "rvv_inst_count",
            "cache_transform_inst_count",
            "emu_zero_store_count",
            "branch_count",
            "fence_count",
            "snippet_native_bytes",
        )
        totals_a = {k: 0 for k in metric_keys}
        totals_b = {k: 0 for k in metric_keys}
        rows_out: list[dict[str, object]] = []
        regressions = 0
        fixes = 0
        passed = 0

        for name in ordered_names:
            ra = base_rows.get(name)
            rb = cand_rows.get(name)
            st_a = str(ra.get("status", "missing")) if ra else "missing"
            st_b = str(rb.get("status", "missing")) if rb else "missing"
            if st_a == "pass" and st_b != "pass":
                regressions += 1
                verdict = "regressed"
            elif st_a != "pass" and st_b == "pass":
                fixes += 1
                verdict = "improved"
            elif st_a == "pass" and st_b == "pass":
                verdict = "both_pass"
            else:
                verdict = "both_fail"
            if st_b == "pass":
                passed += 1

            ma = (ra.get("a_codegen_metrics") if ra else None) or {}
            mb = (rb.get("a_codegen_metrics") if rb else None) or {}
            assert isinstance(ma, dict) and isinstance(mb, dict)
            deltas: dict[str, int] = {}
            for mk in metric_keys:
                va = ma.get(mk)
                vb = mb.get(mk)
                if isinstance(va, int):
                    totals_a[mk] += va
                if isinstance(vb, int):
                    totals_b[mk] += vb
                if isinstance(va, int) and isinstance(vb, int):
                    deltas[mk] = vb - va

            a_insts = ra.get("a_host_inst_count") if ra else None
            b_insts = rb.get("a_host_inst_count") if rb else None
            inst_delta = (
                int(b_insts) - int(a_insts)
                if isinstance(a_insts, int) and isinstance(b_insts, int)
                else None
            )
            rows_out.append(
                {
                    "kernel": name,
                    "category": (rb or ra or {}).get("category"),
                    "status_a": st_a,
                    "status_b": st_b,
                    "status": st_b,
                    "ab_verdict": verdict,
                    "a_host_inst_count": a_insts,
                    "b_host_inst_count": b_insts,
                    "emitted_inst_delta": inst_delta,
                    "a_codegen_metrics": ma or None,
                    "b_codegen_metrics": mb or None,
                    "codegen_deltas": deltas,
                }
            )

        overall_ok = regressions == 0 and all(r["status_b"] == "pass" for r in rows_out)
        return {
            "mode": "bench_micro",
            "compared_from_json": True,
            "status": "pass" if overall_ok else "fail",
            "arch": cand_report.get("arch") or base_report.get("arch"),
            "box64_a": f"{base_label} ({base_report.get('box64_a')})",
            "box64_b": f"{cand_label} ({cand_report.get('box64_a')})",
            "rv64_profile": cand_report.get("rv64_profile") or base_report.get("rv64_profile"),
            "summary": {
                "total_kernels": len(rows_out),
                "passed": passed,
                "regressions": regressions,
                "fixes": fixes,
                "elapsed_sec": 0.0,
                "a_totals": totals_a,
                "b_totals": totals_b,
                "delta_totals": {k: totals_b[k] - totals_a[k] for k in metric_keys},
            },
            "kernels": rows_out,
        }

    # Macro comparison
    prof_a = base_report.get("box64_a")
    prof_b = cand_report.get("box64_a")
    if not isinstance(prof_a, dict) or not isinstance(prof_b, dict):
        raise ValueError("Macro bench JSON reports must contain 'box64_a' objects.")

    a_med = (prof_a.get("wall_seconds") or {}).get("median")  # type: ignore[union-attr]
    b_med = (prof_b.get("wall_seconds") or {}).get("median")  # type: ignore[union-attr]
    speedup = round(a_med / b_med, 4) if a_med and b_med and b_med > 0 else None
    wall_delta_pct = round(((b_med - a_med) / a_med) * 100.0, 2) if a_med and b_med else None

    a_miss = prof_a.get("missing_opcodes")
    b_miss = prof_b.get("missing_opcodes")
    missing_delta = (
        int(b_miss["total_stops"]) - int(a_miss["total_stops"])  # type: ignore[index]
        if isinstance(a_miss, dict) and isinstance(b_miss, dict)
        else None
    )
    a_blk = prof_a.get("block_stats")
    b_blk = prof_b.get("block_stats")
    blocks_delta = (
        int(b_blk["block_count"]) - int(a_blk["block_count"])  # type: ignore[index]
        if isinstance(a_blk, dict) and isinstance(b_blk, dict)
        else None
    )
    native_bytes_delta = (
        int(b_blk["native_bytes"]) - int(a_blk["native_bytes"])  # type: ignore[index]
        if isinstance(a_blk, dict) and isinstance(b_blk, dict)
        else None
    )
    table64_delta = (
        int(b_blk["table64_bytes"]) - int(a_blk["table64_bytes"])  # type: ignore[index]
        if isinstance(a_blk, dict) and isinstance(b_blk, dict)
        else None
    )
    a_qi = prof_a.get("qemu_total_insns")
    b_qi = prof_b.get("qemu_total_insns")
    qemu_insns_delta = (
        int(b_qi) - int(a_qi) if isinstance(a_qi, int) and isinstance(b_qi, int) else None
    )
    overall_pass = prof_a.get("status") == "pass" and prof_b.get("status") == "pass"
    return {
        "mode": "bench_macro",
        "compared_from_json": True,
        "status": "pass" if overall_pass else "fail",
        "arch": cand_report.get("arch") or base_report.get("arch"),
        "target_cmd": cand_report.get("target_cmd") or base_report.get("target_cmd"),
        "box64_a": prof_a,
        "box64_b": prof_b,
        "comparison": {
            "wall_speedup": speedup,
            "wall_delta_pct": wall_delta_pct,
            "missing_opcode_delta": missing_delta,
            "blocks_delta": blocks_delta,
            "native_bytes_delta": native_bytes_delta,
            "table64_bytes_delta": table64_delta,
            "qemu_insns_delta": qemu_insns_delta,
        },
    }
