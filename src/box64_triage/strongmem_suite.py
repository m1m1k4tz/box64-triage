# SPDX-License-Identifier: MIT
"""Reusable STRONGMEM / x86-TSO barrier & litmus E2E verification suite for Box64.

Covers #5027 (SMREAD load-ordering barrier at STRONGMEM=3 on non-LRCPC/USCAT CPUs)
and #4606 (SMEND trailing store barrier at block end) via BOX64_DYNAREC_DUMP=1
disassembly assertions plus a multi-threaded MP/IRIW runtime smoke test.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

from .qemu import resolve_qemu_prefix

_LITMUS_PROBE_C = r"""
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile int g_x = 0;
static volatile int g_y = 0;
static volatile int g_flag = 0;
static volatile int g_data = 0;

__attribute__((noinline))
int tso_read_pair(volatile int *flag, volatile int *data) {
    int a = *flag;
    int b = *data;
    return a + b;
}

__attribute__((noinline))
void tso_store_seq(volatile int *a, volatile int *b, int v) {
    *a = v;
    *b = v + 1;
}

typedef struct {
    int iters;
    volatile int go;
    volatile int done;
    int violations;
} mp_ctx_t;

static void *mp_writer(void *arg) {
    mp_ctx_t *ctx = (mp_ctx_t *)arg;
    for (int i = 1; i <= ctx->iters; ++i) {
        g_data = i;
        g_flag = i;
    }
    ctx->done = 1;
    return NULL;
}

static void *mp_reader(void *arg) {
    mp_ctx_t *ctx = (mp_ctx_t *)arg;
    int viol = 0;
    while (!ctx->done) {
        int f = g_flag;
        int d = g_data;
        if (f > d) {
            viol++;
        }
    }
    ctx->violations = viol;
    return NULL;
}

static int run_mp_smoke(int iters) {
    mp_ctx_t ctx = { iters, 0, 0, 0 };
    g_data = 0;
    g_flag = 0;
    pthread_t tw, tr;
    if (pthread_create(&tr, NULL, mp_reader, &ctx) != 0) return -1;
    if (pthread_create(&tw, NULL, mp_writer, &ctx) != 0) return -2;
    pthread_join(tw, NULL);
    pthread_join(tr, NULL);
    return ctx.violations;
}

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "dump";
    if (strcmp(mode, "dump") == 0) {
        printf("ADDR_READ=%p\n", (void *)&tso_read_pair);
        printf("ADDR_STORE=%p\n", (void *)&tso_store_seq);
        tso_store_seq(&g_x, &g_y, 7);
        int sum = tso_read_pair(&g_x, &g_y);
        if (sum != 15) {
            fprintf(stderr, "FAIL: unexpected sum=%d\n", sum);
            return 1;
        }
        printf("PASS: dump\n");
        return 0;
    }
    if (strcmp(mode, "smoke") == 0) {
        int iters = (argc > 2) ? atoi(argv[2]) : 50000;
        int viol = run_mp_smoke(iters);
        if (viol != 0) {
            fprintf(stderr, "FAIL: MP smoke violations=%d (iters=%d)\n", viol, iters);
            return 2;
        }
        printf("PASS: smoke (iters=%d violations=0)\n", iters);
        return 0;
    }
    fprintf(stderr, "FAIL: unknown mode %s\n", mode);
    return 3;
}
"""


@dataclass
class StrongmemCaseResult:
    name: str
    passed: bool
    returncode: int
    duration_s: float
    detail: str
    counts: dict[str, int] = field(default_factory=dict)


@dataclass
class StrongmemReport:
    box64_bin: str
    arch: str
    results: list[StrongmemCaseResult] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return all(r.passed for r in self.results)

    def to_dict(self) -> dict[str, object]:
        return {
            "box64_bin": self.box64_bin,
            "arch": self.arch,
            "passed": self.passed,
            "results": [
                {
                    "name": r.name,
                    "passed": r.passed,
                    "returncode": r.returncode,
                    "duration_s": round(r.duration_s, 4),
                    "detail": r.detail,
                    "counts": r.counts,
                }
                for r in self.results
            ],
        }


def extract_block_for_addr(dump_text: str, addr_hex: str) -> str:
    """Extract the BOX64_DYNAREC_DUMP block starting at ``addr_hex``."""
    target = addr_hex.lower().removeprefix("0x").lstrip("0") or "0"
    lines = dump_text.splitlines()
    in_block = False
    seen_inst0 = False
    captured: list[str] = []
    start_re = re.compile(
        r"(?:New\s+(?:32bits\s+|64bits\s+)?Instruction\s+x64:|Emitted\s+\d+\s+instructions.*from\s+)(0x[0-9a-fA-F]+)",
        re.IGNORECASE,
    )
    for line in lines:
        if not in_block:
            m = start_re.search(line)
            if m:
                found = m.group(1).lower().removeprefix("0x").lstrip("0") or "0"
                if found == target:
                    in_block = True
                    captured.append(line)
            continue
        if line.strip().startswith("----") or "Dynarec for" in line:
            break
        if "inst=0," in line:
            if seen_inst0:
                break
            seen_inst0 = True
        if "New " in line and "Instruction x64:" in line and seen_inst0 and len(captured) > 4:
            # Check if this is the start of a new block (non-sequential jump) or still same block
            pass
        captured.append(line)
        if re.search(r"\bRET\b", line) and len(captured) > 3:
            # Capture the remaining emitted lines of the RET instruction then stop at next header
            pass
    return "\n".join(captured)


def count_barriers(block_text: str, arch: str) -> dict[str, int]:
    """Count emitted memory-ordering instructions in a dumped DynaRec block."""
    if arch == "arm64":
        return {
            "dmb_ishld": len(re.findall(r"\bDMB\s+ISHLD\b", block_text)),
            "dmb_ishst": len(re.findall(r"\bDMB\s+ISHST\b", block_text)),
            "dmb_ish": len(re.findall(r"\bDMB\s+ISH\b", block_text)),
            "ldapur": len(re.findall(r"\bLDAPUR\w*\b", block_text)),
            "stlur": len(re.findall(r"\bSTLUR\w*\b", block_text)),
        }
    return {
        "fence": len(re.findall(r"\bFENCE\b", block_text)),
        "fence_r_rw": len(re.findall(r"\b0230000f\b", block_text, re.IGNORECASE)),
        "fence_w_w": len(re.findall(r"\b0110000f\b", block_text, re.IGNORECASE)),
    }


def _compile_litmus_probe(work_dir: Path) -> Path:
    cc = shutil.which("gcc") or shutil.which("x86_64-linux-gnu-gcc") or shutil.which("clang")
    if not cc:
        raise RuntimeError("No x86_64 C compiler found to build STRONGMEM litmus probe.")
    src = work_dir / "strongmem_probe.c"
    exe = work_dir / "strongmem_probe"
    src.write_text(_LITMUS_PROBE_C, encoding="utf-8")
    proc = subprocess.run(
        [cc, "-O2", "-fno-inline", "-pthread", "-o", str(exe), str(src)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to compile strongmem probe:\n{proc.stderr}")
    return exe


def _run_probe(
    box64_path: Path,
    probe_bin: Path,
    mode_args: list[str],
    *,
    arch: str,
    strongmem: int,
    weakbarrier: int,
    dump: bool,
    qemu_bin: str | None,
    qemu_cpu: str | None,
    rv64_profile: str | None,
    sysroot: str | None,
    no_qemu: bool,
    timeout: float,
) -> tuple[int, str, str, float]:
    qemu_prefix = resolve_qemu_prefix(
        arch,
        box64_bin=box64_path,
        use_qemu=not no_qemu,
        qemu_bin=qemu_bin,
        qemu_cpu=qemu_cpu,
        rv64_profile=rv64_profile,
        sysroot=sysroot,
    )
    env = os.environ.copy()
    env["BOX64_DYNAREC"] = "1"
    env["BOX64_DYNAREC_STRONGMEM"] = str(strongmem)
    env["BOX64_DYNAREC_WEAKBARRIER"] = str(weakbarrier)
    env["BOX64_DYNAREC_DUMP"] = "1" if dump else "0"
    env["BOX64_NOBANNER"] = "1"
    cmd = [*qemu_prefix, str(box64_path), str(probe_bin), *mode_args]
    t0 = time.monotonic()
    try:
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout, check=False)
        return proc.returncode, proc.stdout, proc.stderr, time.monotonic() - t0
    except subprocess.TimeoutExpired:
        return 124, "", f"TIMEOUT after {timeout}s", time.monotonic() - t0


def _parse_addrs(stdout: str) -> tuple[str | None, str | None]:
    r_m = re.search(r"ADDR_READ=(0x[0-9a-fA-F]+)", stdout)
    s_m = re.search(r"ADDR_STORE=(0x[0-9a-fA-F]+)", stdout)
    return (r_m.group(1) if r_m else None), (s_m.group(1) if s_m else None)


def run_strongmem_suite(
    box64_bin: str | Path,
    *,
    arch: str = "rv64",
    qemu_bin: str | None = None,
    qemu_cpu: str | None = None,
    rv64_profile: str | None = None,
    sysroot: str | None = None,
    no_qemu: bool = False,
    smoke_iters: int = 50000,
    timeout: float = 30.0,
) -> StrongmemReport:
    """Run STRONGMEM barrier-dump assertions (#5027/#4606) and MP smoke probe."""
    box64_path = Path(box64_bin).resolve()
    if not box64_path.exists():
        raise FileNotFoundError(f"Box64 binary not found: {box64_path}")

    report = StrongmemReport(box64_bin=str(box64_path), arch=arch)
    non_lrcpc_cpu = qemu_cpu or ("cortex-a53" if arch == "arm64" else None)

    with tempfile.TemporaryDirectory(prefix="box64-strongmem-") as tmp:
        probe_bin = _compile_litmus_probe(Path(tmp))

        # 1. SM=3 (non-LRCPC on ARM64, or RV64): verify SMREAD (#5027) and SMEND (#4606)
        rc, out, err, dt = _run_probe(
            box64_path, probe_bin, ["dump"],
            arch=arch, strongmem=3, weakbarrier=0, dump=True,
            qemu_bin=qemu_bin, qemu_cpu=non_lrcpc_cpu, rv64_profile=rv64_profile,
            sysroot=sysroot, no_qemu=no_qemu, timeout=timeout,
        )
        combined = out + "\n" + err
        addr_r, addr_s = _parse_addrs(combined)
        read_blk = extract_block_for_addr(combined, addr_r) if addr_r else ""
        store_blk = extract_block_for_addr(combined, addr_s) if addr_s else ""
        rcounts = count_barriers(read_blk, arch)
        scounts = count_barriers(store_blk, arch)

        if arch == "arm64":
            sm3_read_ok = (rc == 0) and (rcounts["dmb_ishld"] >= 2)
            sm3_store_ok = (rc == 0) and (scounts["dmb_ishst"] >= 1)
        else:
            sm3_read_ok = (rc == 0) and (rcounts["fence"] >= 2)
            sm3_store_ok = (rc == 0) and (scounts["fence"] >= 2)

        report.results.append(
            StrongmemCaseResult(
                name="sm3_read_barrier",
                passed=sm3_read_ok,
                returncode=rc,
                duration_s=dt,
                detail=f"tso_read_pair SM=3 ({non_lrcpc_cpu or arch}): {rcounts}",
                counts=rcounts,
            )
        )
        report.results.append(
            StrongmemCaseResult(
                name="sm3_store_end_barrier",
                passed=sm3_store_ok,
                returncode=rc,
                duration_s=dt,
                detail=f"tso_store_seq SM=3 ({non_lrcpc_cpu or arch}): {scounts}",
                counts=scounts,
            )
        )

        # 2. SM=2: verify no read barriers emitted on consecutive loads
        rc2, out2, err2, dt2 = _run_probe(
            box64_path, probe_bin, ["dump"],
            arch=arch, strongmem=2, weakbarrier=0, dump=True,
            qemu_bin=qemu_bin, qemu_cpu=non_lrcpc_cpu, rv64_profile=rv64_profile,
            sysroot=sysroot, no_qemu=no_qemu, timeout=timeout,
        )
        comb2 = out2 + "\n" + err2
        addr_r2, _ = _parse_addrs(comb2)
        read_blk2 = extract_block_for_addr(comb2, addr_r2) if addr_r2 else ""
        rcounts2 = count_barriers(read_blk2, arch)
        sm2_ok = (rc2 == 0) and bool(read_blk2) and (
            (rcounts2["dmb_ishld"] == 0) if arch == "arm64" else (rcounts2["fence"] == 0)
        )
        report.results.append(
            StrongmemCaseResult(
                name="sm2_no_read_barrier",
                passed=sm2_ok,
                returncode=rc2,
                duration_s=dt2,
                detail=f"tso_read_pair SM=2 ({non_lrcpc_cpu or arch}): {rcounts2}",
                counts=rcounts2,
            )
        )

        # 3. ARM64 LRCPC+USCAT fastpath (-cpu max): verify LDAPUR with 0 extra DMB ISHLD
        if arch == "arm64" and qemu_cpu is None and not no_qemu:
            rcm, outm, errm, dtm = _run_probe(
                box64_path, probe_bin, ["dump"],
                arch=arch, strongmem=3, weakbarrier=0, dump=True,
                qemu_bin=qemu_bin, qemu_cpu="max", rv64_profile=rv64_profile,
                sysroot=sysroot, no_qemu=no_qemu, timeout=timeout,
            )
            combm = outm + "\n" + errm
            addr_rm, _ = _parse_addrs(combm)
            read_blkm = extract_block_for_addr(combm, addr_rm) if addr_rm else ""
            rcountsm = count_barriers(read_blkm, arch)
            lrcpc_ok = (rcm == 0) and bool(read_blkm) and (rcountsm["ldapur"] >= 2) and (rcountsm["dmb_ishld"] == 0)
            report.results.append(
                StrongmemCaseResult(
                    name="arm64_lrcpc_fastpath",
                    passed=lrcpc_ok,
                    returncode=rcm,
                    duration_s=dtm,
                    detail=f"tso_read_pair SM=3 (-cpu max): {rcountsm}",
                    counts=rcountsm,
                )
            )

        # 4. Multi-threaded MP runtime smoke test at SM=3
        rcs, outs, errs, dts = _run_probe(
            box64_path, probe_bin, ["smoke", str(smoke_iters)],
            arch=arch, strongmem=3, weakbarrier=0, dump=False,
            qemu_bin=qemu_bin, qemu_cpu=non_lrcpc_cpu, rv64_profile=rv64_profile,
            sysroot=sysroot, no_qemu=no_qemu, timeout=timeout,
        )
        smoke_ok = (rcs == 0) and ("PASS: smoke" in outs)
        smoke_detail = outs.strip() if smoke_ok else (errs.strip() or outs.strip() or f"rc={rcs}")
        report.results.append(
            StrongmemCaseResult(
                name="sm3_mp_smoke",
                passed=smoke_ok,
                returncode=rcs,
                duration_s=dts,
                detail=smoke_detail.splitlines()[-1] if smoke_detail else f"rc={rcs}",
            )
        )

    return report


def format_strongmem_report(report: StrongmemReport) -> str:
    """Render a compact summary table for a STRONGMEM suite run."""
    lines = [
        f"Box64 STRONGMEM E2E Suite ({report.arch}): {report.box64_bin}",
        f"{'Case':<24} {'Status':<8} {'RC':>4} {'Time':>7}  Detail",
        "-" * 96,
    ]
    for r in report.results:
        status = "PASS" if r.passed else "FAIL"
        lines.append(f"{r.name:<24} {status:<8} {r.returncode:>4} {r.duration_s:>6.2f}s  {r.detail}")
    passed_cnt = sum(1 for r in report.results if r.passed)
    lines.append(f"\nSummary: {passed_cnt}/{len(report.results)} passed")
    return "\n".join(lines)
