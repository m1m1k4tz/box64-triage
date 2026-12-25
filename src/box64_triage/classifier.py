# SPDX-License-Identifier: MIT
"""Phase 2 Step 1: Baseline capture (BOX64_LOG=1, BOX64_SHOWSEGV=1) and deterministic crash classification."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import subprocess
import time

_RE_SIG_HEADER = re.compile(
    r"(?P<tid>\d+)\|(?P<sig>SIGSEGV|SIGILL|SIGBUS|SIGABRT|SIGFPE)\s+@(?P<host_pc>0x[0-9a-fA-F]+)"
    r".*?(?P<pc_kind>x64pc|x86pc|eip)=(?P<x64_pc>0x[0-9a-fA-F]+)(?:/\"(?P<sym>[^\"]*)\")?"
    r"(?:,\s*(?:rsp|esp)=(?P<rsp>0x[0-9a-fA-F]+))?"
    r"(?:.*?\bfor accessing\s+(?P<fault_addr>0x[0-9a-fA-F]+|\(nil\)))?"
)
_RE_REG = re.compile(
    r"\b([RE](?:AX|CX|DX|BX|SP|BP|SI|DI|IP)|R(?:8|9|10|11|12|13|14|15)):(0x[0-9a-fA-F]+)"
)
_RE_X64_HEX = re.compile(
    r"(?:x64opcode|x86opcode)=((?:[0-9A-Fa-f]{2}\s+){2,15}[0-9A-Fa-f]{2})"
)
_RE_SIGILL_X64_HEX = re.compile(
    r"opcode=(?:[0-9A-Fa-f]{2}\s+){4,8}\(((?:[0-9A-Fa-f]{2}\s+){2,15}[0-9A-Fa-f]{2})\)"
)
_RE_OPCODE_TEXT = re.compile(r"(?:x64opcode|x86opcode)=([^;\n]+);")
_RE_WRAPPER_SYM = re.compile(
    r"(?:Error:\s*(?:PltResolver(?:32)?:|Global)?\s*Symbol\s+(?:(?:Local|Weak)\s+)?(?:sym=)?(?P<sym>[^\s(]+)"
    r"(?:\([^)]*\))?\s+not found|"
    r'Symbol\s+"(?P<dlsym>[^"]+)"\s+not found in\s+0x[0-9a-fA-F]+)'
)
_RE_DLOPEN_FAIL = re.compile(r'(?:Cannot dlopen\("([^"]+)"|Error loading needed lib\s+(\S+))')
_RE_NATIVE_WRAPPED = re.compile(r"Using native\(wrapped\)\s+(\S+)")
_RE_UNIMPL_OPCODE = re.compile(r"(?:Unimplemented Opcode|Illegal instruction)", re.IGNORECASE)
_RE_MMAP_32BIT_EXHAUSTION = re.compile(
    r"(?:"
    r"Warning,\s*pointer\s+0x[0-9a-fA-F]+\s+is\s+not\s+a\s+32bits?\s+value|"
    r"MAP_32BIT.*?(?:MAP_FAILED|ENOMEM|failed)|"
    r"(?:mmap|box_mmap|my32_mmap(?:64)?).*?(?:0xc0000000|0xffffffff|32-?bit.*?(?:exhaust|fail|out of|above|range))|"
    r"(?:Not enough|Cannot allocate|Failed to allocate).*?32-?bits?.*?(?:memory|address|block)|"
    r"find31bitBlockNearHint.*?NULL"
    r")",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class CrashClassification:
    """Deterministic classification extracted from a Box64 stderr log."""

    signal_kind: str  # "passed", "wrapper_gap", "mmap_32bit_exhaustion", "crash_signal", "exit_error", "timeout"
    returncode: int
    timed_out: bool = False
    crash_signal: str | None = None
    faulting_rip: str | None = None
    faulting_eip: str | None = None
    faulting_symbol: str | None = None
    fault_addr: str | None = None
    faulting_opcode_hex: str | None = None
    faulting_opcode_text: str | None = None
    registers: dict[str, str] = field(default_factory=dict)
    missing_symbols: list[str] = field(default_factory=list)
    dlopen_failures: list[str] = field(default_factory=list)
    native_wrapped_libs: list[str] = field(default_factory=list)
    unimplemented_opcode: bool = False
    mmap_32bit_exhaustion: bool = False
    mmap_32bit_notes: list[str] = field(default_factory=list)
    tail_lines: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        out: dict[str, object] = {
            "signal_kind": self.signal_kind,
            "returncode": self.returncode,
            "timed_out": self.timed_out,
            "crash_signal": self.crash_signal,
            "faulting_rip": self.faulting_rip,
            "faulting_eip": self.faulting_eip,
            "faulting_symbol": self.faulting_symbol,
            "fault_addr": self.fault_addr,
            "faulting_opcode_hex": self.faulting_opcode_hex,
            "faulting_opcode_text": self.faulting_opcode_text,
            "registers": self.registers,
            "missing_symbols": self.missing_symbols,
            "dlopen_failures": self.dlopen_failures,
            "native_wrapped_libs": self.native_wrapped_libs,
            "unimplemented_opcode": self.unimplemented_opcode,
            "mmap_32bit_exhaustion": self.mmap_32bit_exhaustion,
            "mmap_32bit_notes": self.mmap_32bit_notes,
        }
        return out


@dataclass(frozen=True)
class BaselineCapture:
    """Captured baseline run artifacts and parsed crash classification."""

    command: list[str]
    env_overrides: dict[str, str]
    returncode: int
    duration_seconds: float
    timed_out: bool
    stdout_log: str
    stderr_log: str
    classification: CrashClassification

    def to_dict(self) -> dict[str, object]:
        return {
            "command": self.command,
            "env_overrides": self.env_overrides,
            "returncode": self.returncode,
            "duration_seconds": round(self.duration_seconds, 3),
            "timed_out": self.timed_out,
            "stdout_log": self.stdout_log,
            "stderr_log": self.stderr_log,
            "classification": self.classification.to_dict(),
        }


def decode_x86_prefix_and_opcode(hex_bytes: str) -> tuple[str, str] | None:
    """Decode raw x86_64 instruction hex bytes into (prefix, opcode_hex) for box64-opcode-matrix."""
    parts = [p for p in re.split(r"[\s,]+", hex_bytes.strip()) if p]
    try:
        raw = [int(p, 16) for p in parts]
    except ValueError:
        return None
    if not raw:
        return None

    idx = 0
    has_66 = False
    has_f2 = False
    has_f3 = False
    # Consume legacy prefixes (segment, 66, 67, F0, F2, F3) and REX (40-4F)
    while idx < len(raw):
        b = raw[idx]
        if b in (0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x67, 0xF0):
            idx += 1
        elif b == 0x66:
            has_66 = True
            idx += 1
        elif b == 0xF2:
            has_f2 = True
            idx += 1
        elif b == 0xF3:
            has_f3 = True
            idx += 1
        else:
            break

    while idx < len(raw) and 0x40 <= raw[idx] <= 0x4F:
        idx += 1

    if idx >= len(raw):
        return None

    b0 = raw[idx]
    # 2-byte VEX (C5) or 3-byte VEX (C4)
    if b0 == 0xC5 and idx + 2 < len(raw):
        pp = raw[idx + 1] & 0x3
        pp_map = {0: "VEX_0F", 1: "VEX_660F", 2: "VEX_F30F", 3: "VEX_F20F"}
        return (pp_map[pp], f"{raw[idx + 2]:02X}")
    if b0 == 0xC4 and idx + 3 < len(raw):
        mm = raw[idx + 1] & 0x1F
        pp = raw[idx + 2] & 0x3
        mm_map = {1: "0F", 2: "0F38", 3: "0F3A"}
        pp_prefix = {0: "", 1: "66", 2: "F3", 3: "F2"}[pp]
        if mm in mm_map:
            return (f"VEX_{pp_prefix}{mm_map[mm]}", f"{raw[idx + 3]:02X}")

    # Escape 0F / 0F 38 / 0F 3A
    if b0 == 0x0F and idx + 1 < len(raw):
        b1 = raw[idx + 1]
        rep = "F2" if has_f2 else ("F3" if has_f3 else ("66" if has_66 else ""))
        if b1 in (0x38, 0x3A) and idx + 2 < len(raw):
            return (f"{rep}0F{b1:02X}", f"{raw[idx + 2]:02X}")
        return (f"{rep}0F", f"{b1:02X}")

    # Single-byte opcodes (including 66-prefixed or x87 D8-DF)
    if has_66:
        return ("66", f"{b0:02X}")
    return ("00", f"{b0:02X}")


def classify_log(
    stderr_text: str,
    *,
    returncode: int,
    timed_out: bool = False,
    tail_limit: int = 80,
) -> CrashClassification:
    """Classify a Box64 stderr log into wrapper gap, crash signal, exit error, or passed."""
    lines = stderr_text.splitlines()
    tail_lines = lines[-tail_limit:] if tail_limit > 0 else []

    missing_symbols: list[str] = []
    dlopen_failures: list[str] = []
    native_libs: list[str] = []
    crash_signal: str | None = None
    faulting_rip: str | None = None
    faulting_eip: str | None = None
    faulting_symbol: str | None = None
    fault_addr: str | None = None
    opcode_hex: str | None = None
    opcode_text: str | None = None
    registers: dict[str, str] = {}
    unimpl = False
    mmap_32bit_notes: list[str] = []

    for line in lines:
        if m := _RE_NATIVE_WRAPPED.search(line):
            lib = m.group(1)
            if lib not in native_libs:
                native_libs.append(lib)

        if m := _RE_WRAPPER_SYM.search(line):
            sym = m.group("sym") or m.group("dlsym")
            if sym and sym not in missing_symbols:
                missing_symbols.append(sym)

        if m := _RE_DLOPEN_FAIL.search(line):
            lib = m.group(1) or m.group(2)
            if lib and lib not in dlopen_failures:
                dlopen_failures.append(lib)

        if m := _RE_SIG_HEADER.search(line):
            crash_signal = m.group("sig")
            pc_kind = m.group("pc_kind")
            pc_val = m.group("x64_pc")
            if pc_kind in ("x86pc", "eip"):
                faulting_eip = pc_val
            else:
                faulting_rip = pc_val
            faulting_symbol = m.group("sym") or None
            fault_addr = m.group("fault_addr")

        for reg_m in _RE_REG.finditer(line):
            reg_name = reg_m.group(1)
            registers[reg_name] = reg_m.group(2)
            if reg_name == "EIP" and faulting_eip is None:
                faulting_eip = reg_m.group(2)

        if m := _RE_X64_HEX.search(line):
            opcode_hex = " ".join(m.group(1).split())
        elif m := _RE_SIGILL_X64_HEX.search(line):
            opcode_hex = " ".join(m.group(1).split())
        elif m := _RE_OPCODE_TEXT.search(line):
            opcode_text = m.group(1).strip()

        if _RE_UNIMPL_OPCODE.search(line):
            unimpl = True

        if _RE_MMAP_32BIT_EXHAUSTION.search(line):
            stripped = line.strip()[:200]
            if stripped and stripped not in mmap_32bit_notes:
                mmap_32bit_notes.append(stripped)

    # If a 32-bit register dump was captured alongside an x64pc header, mirror to faulting_eip
    if faulting_eip is None and faulting_rip is not None and any(k.startswith("E") for k in registers):
        faulting_eip = faulting_rip

    mmap_32bit_exhaustion = bool(mmap_32bit_notes)

    if timed_out:
        signal_kind = "timeout"
    elif returncode == 0 and not missing_symbols and not crash_signal:
        signal_kind = "passed"
    elif missing_symbols or dlopen_failures:
        signal_kind = "wrapper_gap"
    elif mmap_32bit_exhaustion and not unimpl:
        signal_kind = "mmap_32bit_exhaustion"
    elif crash_signal or returncode < 0 or returncode in (132, 134, 135, 136, 139):
        signal_kind = "crash_signal"
        if crash_signal is None and returncode < 0:
            crash_signal = f"SIGNAL({-returncode})"
        elif crash_signal is None and returncode > 128:
            sig_map = {132: "SIGILL", 134: "SIGABRT", 135: "SIGBUS", 136: "SIGFPE", 139: "SIGSEGV"}
            crash_signal = sig_map.get(returncode, f"SIGNAL({returncode - 128})")
    else:
        signal_kind = "exit_error"

    return CrashClassification(
        signal_kind=signal_kind,
        returncode=returncode,
        timed_out=timed_out,
        crash_signal=crash_signal,
        faulting_rip=faulting_rip,
        faulting_eip=faulting_eip,
        faulting_symbol=faulting_symbol,
        fault_addr=fault_addr,
        faulting_opcode_hex=opcode_hex,
        faulting_opcode_text=opcode_text,
        registers=registers,
        missing_symbols=missing_symbols,
        dlopen_failures=dlopen_failures,
        native_wrapped_libs=native_libs,
        unimplemented_opcode=unimpl,
        mmap_32bit_exhaustion=mmap_32bit_exhaustion,
        mmap_32bit_notes=mmap_32bit_notes,
        tail_lines=tail_lines,
    )


def capture_baseline(
    box64_bin: str | Path,
    target_cmd: list[str],
    out_dir: str | Path,
    *,
    exec_prefix: list[str] | None = None,
    extra_env: dict[str, str] | None = None,
    timeout: float = 60.0,
    tail_lines: int = 80,
) -> BaselineCapture:
    """Run the failing command under Box64 (+ optional QEMU-user prefix) with BOX64_LOG=1 and BOX64_SHOWSEGV=1."""
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    stdout_file = out_path / "baseline.stdout.log"
    stderr_file = out_path / "baseline.stderr.log"

    env_overrides = {
        "BOX64_LOG": "1",
        "BOX64_SHOWSEGV": "1",
        "BOX64_NOBANNER": "1",
    }
    if extra_env:
        env_overrides.update(extra_env)

    env = os.environ.copy()
    env.update(env_overrides)
    full_cmd = [*(exec_prefix or []), str(box64_bin), *target_cmd]

    t0 = time.monotonic()
    timed_out = False
    try:
        proc = subprocess.run(
            full_cmd,
            env=env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )
        rc = proc.returncode
        stdout_text = proc.stdout
        stderr_text = proc.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        rc = 124
        stdout_text = (exc.stdout or b"").decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr_text = (exc.stderr or b"").decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
    duration = time.monotonic() - t0

    stdout_file.write_text(stdout_text, encoding="utf-8")
    stderr_file.write_text(stderr_text, encoding="utf-8")

    # Box64 logs may go to stdout or stderr depending on build/options; combine for classification.
    combined = stderr_text if stderr_text.strip() else stdout_text
    if stderr_text.strip() and stdout_text.strip():
        combined = stderr_text + "\n" + stdout_text

    classification = classify_log(
        combined,
        returncode=rc,
        timed_out=timed_out,
        tail_limit=tail_lines,
    )

    return BaselineCapture(
        command=full_cmd,
        env_overrides=env_overrides,
        returncode=rc,
        duration_seconds=duration,
        timed_out=timed_out,
        stdout_log=str(stdout_file),
        stderr_log=str(stderr_file),
        classification=classification,
    )
