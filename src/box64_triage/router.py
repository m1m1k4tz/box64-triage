# SPDX-License-Identifier: MIT
"""Phase 2 Step 3 & Phase 3: Unified RCA router dispatching to box64-wrapper-diff, box64-opcode-matrix, box64-dynarec-oracle, and wrapperhelper."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

from .bisector import BisectResult, bisect_dynarec_flags
from .builder import configure_and_build_agent
from .classifier import (
    BaselineCapture,
    capture_baseline,
    decode_x86_prefix_and_opcode,
)
from .qemu import (
    check_box64_box32_support,
    inspect_guest_elf,
    map_rv64_profile_for_oracle,
    resolve_qemu_prefix,
)

_RE_SOLVED_LINE = re.compile(
    r"^(?P<comment>//)?(?P<macro>GO(?:W?(?:SM|[2DMS])?)|DATA[BMVR]?)\(\s*(?P<sym>[^,\s)]+)\s*,(?P<rest>.*)\)$"
)
_TRIVIAL_MACROS = frozenset({"GO", "GOW", "DATA", "DATAV"})
# Box32 32-to-64 signature tokens or C decl keywords that require manual GOM/DATAM conversion
_BOX32_COMPLEX_SIG_CHARS = frozenset({"l", "L", "r", "b", "B", "h", "H", "K", "D", "S", "t", "E"})
_RE_BOX32_COMPLEX_DECL = re.compile(
    r"(?:\*\s*\*|\blong\b|\bsize_t\b|\bssize_t\b|\btime_t\b|\boff_t\b|\bstruct\s+\w+|\btimespec\b|\btimeval\b|\bstat\b)"
)
_RE_LOG_IS_32BIT = re.compile(
    r"(?:PltResolver32:|wrapped32|Box32|Using\s+native\(wrapped\)\s+\S+32|x86pc=|EIP:0x)",
    re.IGNORECASE,
)

# Built-in 32-bit Box32 regression presets for `box64-triage ab --box32-preset ...`
BOX32_AB_PRESETS: dict[str, tuple[str, str]] = {
    "x87_fpu": ("fld1; fldpi; faddp st(1), st(0); fstp dword ptr [esp-4]", "x87 FPU stack push/add/pop"),
    "tls_gs": ("mov eax, dword ptr gs:[0x0]", "Segmented GS: TLS linear-address read"),
    "flags32": ("add eax, ebx; pushfd; pop ecx", "32-bit EFLAGS materialize via pushfd/pop"),
}


@dataclass(frozen=True)
class WrapperCandidate:
    """Single symbol classified as trivial primitive vs. complex wrapper."""

    symbol: str
    library_name: str
    private_header: str
    status: str  # "missing", "commented_only", "wrapped", "kind_mismatch"
    classification: str  # "trivial" or "complex"
    reason: str
    stub: str
    solved_line: str | None = None
    declaration_hint: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "symbol": self.symbol,
            "library_name": self.library_name,
            "private_header": self.private_header,
            "status": self.status,
            "classification": self.classification,
            "reason": self.reason,
            "stub": self.stub,
            "solved_line": self.solved_line,
            "declaration_hint": self.declaration_hint,
        }


@dataclass(frozen=True)
class WrapperPipelineResult:
    """Outcome of Phase 3 wrapper triage, stub merge, wrapperhelper solve, and optional auto-apply."""

    log_triage: dict[str, object]
    candidates: list[WrapperCandidate] = field(default_factory=list)
    merged_headers: dict[str, str] = field(default_factory=dict)
    wrapperhelper_ran: bool = False
    wrapperhelper_notes: list[str] = field(default_factory=list)
    auto_applied: list[str] = field(default_factory=list)
    rebuild_seconds: float | None = None
    repro_cleared: bool | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "log_triage": self.log_triage,
            "candidates": [c.to_dict() for c in self.candidates],
            "merged_headers": self.merged_headers,
            "wrapperhelper_ran": self.wrapperhelper_ran,
            "wrapperhelper_notes": self.wrapperhelper_notes,
            "auto_applied": self.auto_applied,
            "rebuild_seconds": round(self.rebuild_seconds, 3) if self.rebuild_seconds is not None else None,
            "repro_cleared": self.repro_cleared,
        }


@dataclass(frozen=True)
class DynarecPipelineResult:
    """Outcome of Route B (box64-opcode-matrix + box64-dynarec-oracle)."""

    decoded_prefix: str | None = None
    decoded_opcode: str | None = None
    matrix_locate: dict[str, object] | None = None
    oracle_report: dict[str, object] | None = None
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "decoded_prefix": self.decoded_prefix,
            "decoded_opcode": self.decoded_opcode,
            "matrix_locate": self.matrix_locate,
            "oracle_report": self.oracle_report,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class TriageBundle:
    """Complete structured output from the box64-triage state machine."""

    route: str  # "passed", "route_a_wrapper_gap", "route_b_dynarec_bug", "route_c_interpreter_or_guest", "route_d_box32_mmap_exhaustion"
    repro_command: str
    baseline: BaselineCapture
    guest_arch: str = "x86_64"
    mode: str = "box64"
    notes: list[str] = field(default_factory=list)
    bisect: BisectResult | None = None
    wrapper_result: WrapperPipelineResult | None = None
    dynarec_result: DynarecPipelineResult | None = None
    report_md: str | None = None
    report_json: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "route": self.route,
            "guest_arch": self.guest_arch,
            "mode": self.mode,
            "notes": self.notes,
            "repro_command": self.repro_command,
            "baseline": self.baseline.to_dict(),
            "bisect": self.bisect.to_dict() if self.bisect else None,
            "wrapper_result": self.wrapper_result.to_dict() if self.wrapper_result else None,
            "dynarec_result": self.dynarec_result.to_dict() if self.dynarec_result else None,
            "report_md": self.report_md,
            "report_json": self.report_json,
        }


def discover_tool(
    repo_name: str,
    script_relpath: str,
    cli_name: str,
    *,
    tools_root: str | Path | None = None,
) -> list[str] | None:
    """Find a sibling Box64 tool script or installed CLI executable."""
    roots: list[Path] = []
    if tools_root:
        roots.append(Path(tools_root))
    roots.append(Path(__file__).resolve().parents[3])  # sibling directory alongside box64-triage

    for root in roots:
        cand = root / repo_name / script_relpath
        if cand.is_file():
            return ["python3", str(cand)]

    which_cli = shutil.which(cli_name)
    if which_cli:
        return [which_cli]
    return None


def _ensure_tmp_wrapperhelper(box64_repo: Path, work_dir: Path) -> tuple[Path | None, str | None]:
    """Copy Box64's wrapperhelper/ into work_dir and build it without touching box64_repo."""
    src_wh = box64_repo / "wrapperhelper"
    if not src_wh.is_dir():
        return None, f"wrapperhelper directory not found at {src_wh}"

    dst_wh = work_dir / "wrapperhelper_tmp"
    bin_wh = dst_wh / "bin" / "wrapperhelper"
    if bin_wh.is_file():
        return bin_wh, None

    if dst_wh.exists():
        shutil.rmtree(dst_wh)
    shutil.copytree(src_wh, dst_wh)

    # Pre-generate machine_*.gen before parallel make to avoid the known Makefile race.
    subprocess.run(
        ["make", "-C", str(dst_wh), "src/machine_x86.gen", "src/machine_x86_64.gen"],
        capture_output=True,
        text=True,
    )
    njobs = os.cpu_count() or 4
    build = subprocess.run(
        ["make", "-C", str(dst_wh), f"-j{njobs}"],
        capture_output=True,
        text=True,
    )
    if build.returncode != 0 or not bin_wh.is_file():
        tail = "\n".join((build.stderr or build.stdout).splitlines()[-15:])
        return None, f"wrapperhelper build failed: {tail}"
    return bin_wh, None


def _extract_c_declaration_hint(support_header: Path, symbol: str) -> str | None:
    """Best-effort extraction of a symbol's C declaration line from a support header."""
    try:
        text = support_header.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    pat = re.compile(rf"[^\n;]*\b{re.escape(symbol)}\s*\([^;]*;", re.MULTILINE)
    if m := pat.search(text):
        return " ".join(m.group(0).split())[:200]
    return None


def resolve_box32_private_header(box64_repo: Path, private_header: str) -> str:
    """Map a 64-bit src/wrapped/ path to its src/wrapped32/ Box32 counterpart when present."""
    p = Path(private_header)
    if "wrapped32" in p.parts:
        return str(p)
    wrapped32_dir = box64_repo / "src" / "wrapped32"
    if not wrapped32_dir.is_dir():
        return str(p)
    # Try exact basename (e.g. wrappedlibc_private.h) and *32_private.h variant
    cand_exact = wrapped32_dir / p.name
    if cand_exact.is_file():
        return str(cand_exact)
    if p.name.endswith("_private.h") and not p.name.endswith("32_private.h"):
        stem = p.name[: -len("_private.h")]
        cand_32 = wrapped32_dir / f"{stem}32_private.h"
        if cand_32.is_file():
            return str(cand_32)
    return str(cand_exact)


def classify_solved_wrapper_line(
    symbol: str,
    solved_line: str | None,
    *,
    fallback_status: str,
    is_32bit: bool = False,
    declaration_hint: str | None = None,
) -> tuple[str, str]:
    """Classify a wrapperhelper output line into ('trivial' | 'complex', reason)."""
    if not solved_line:
        if fallback_status == "commented_only":
            return ("complex", "Already commented in _private.h; likely requires custom GOM/my_* or callback handling")
        return ("complex", "No support header / wrapperhelper could not auto-solve signature")

    line = solved_line.strip()
    m = _RE_SOLVED_LINE.match(line)
    if not m:
        return ("complex", f"Unparsed or unsolved stub: {line}")

    commented = m.group("comment") is not None
    macro = m.group("macro")
    rest = m.group("rest").strip()
    if commented or not rest:
        return ("complex", f"wrapperhelper kept {macro} commented (likely callback, struct alignment, or missing decl)")

    if is_32bit:
        # In Box32, sizeof(long), sizeof(size_t), sizeof(time_t), and sizeof(void*) differ
        # between i386 guest and LP64 host — flag ** / long / size_t / time_t / structs as complex.
        if declaration_hint and _RE_BOX32_COMPLEX_DECL.search(declaration_hint):
            return (
                "complex",
                f"Box32 32-to-64 ABI mismatch risk in C declaration ({declaration_hint[:90]}); "
                "requires GOM/DATAM or verified converter rather than naive GO stub",
            )
        sig_tokens = rest.split("//", 1)[0].strip()
        # Strip leading calling-convention marker (e.g. 'iFp' -> 'ip' after return type + F)
        body = sig_tokens[2:] if len(sig_tokens) >= 2 and sig_tokens[1] in ("F", "E") else sig_tokens
        ret_ch = sig_tokens[0] if sig_tokens else ""
        bad_chars = [ch for ch in (ret_ch + body) if ch in _BOX32_COMPLEX_SIG_CHARS]
        if bad_chars:
            return (
                "complex",
                f"Box32 signature '{sig_tokens}' contains 32-to-64 sensitive tokens ({''.join(sorted(set(bad_chars)))}); "
                "requires GOM/DATAM or struct/pointer conversion",
            )

    if macro in _TRIVIAL_MACROS and "E" not in rest and "!" not in rest and '"' not in rest:
        return ("trivial", f"wrapperhelper solved primitive {macro}({symbol}, {rest})")

    return ("complex", f"Requires custom {macro} implementation ({rest})")


def _synthesize_minimal_libc_support_header(out_path: Path) -> Path:
    """Create a self-contained libc support header in /tmp without optional deps like libevent."""
    h = out_path / "minimal_libc_support.h"
    h.write_text(
        "#include <stdlib.h>\n"
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        "#include <time.h>\n"
        "#include <sys/types.h>\n"
        "#include <sys/stat.h>\n"
        "#include <unistd.h>\n"
        "#include <fcntl.h>\n"
        "#include <math.h>\n",
        encoding="utf-8",
    )
    return h


def run_wrapper_pipeline(
    stderr_log: str | Path,
    box64_repo: str | Path,
    out_dir: str | Path,
    *,
    tools_root: str | Path | None = None,
    support_header: str | Path | None = None,
    bits: int | None = None,
    target_arch: str | None = None,
    so_search_dirs: list[str] | None = None,
    auto_apply: bool = False,
    build_dir: str | Path | None = None,
    repro_box64: str | Path | None = None,
    repro_cmd: list[str] | None = None,
) -> WrapperPipelineResult:
    """Phase 3: Run box64-wrapper-diff from-log -> merge -> wrapperhelper -> trivial/complex triage."""
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    repo = Path(box64_repo).resolve()

    # Auto-detect 32-bit Box32 stderr logs if bits was not explicitly specified
    eff_bits = bits
    if eff_bits is None:
        try:
            log_text = Path(stderr_log).read_text(encoding="utf-8", errors="replace")
            if _RE_LOG_IS_32BIT.search(log_text):
                eff_bits = 32
        except OSError:
            pass

    wdiff_cmd = discover_tool(
        "box64-wrapper-diff",
        "scripts/box64_wrapper_diff.py",
        "box64-wrapper-diff",
        tools_root=tools_root,
    )
    if not wdiff_cmd:
        return WrapperPipelineResult(
            log_triage={"error": "box64-wrapper-diff not found"},
            wrapperhelper_notes=["Install or place box64-wrapper-diff next to box64-triage."],
        )

    cmd = [
        *wdiff_cmd,
        "from-log",
        str(stderr_log),
        "--box64-repo",
        str(repo),
        "--format",
        "json",
    ]
    if eff_bits in (32, 64):
        cmd.extend(["--bits", str(eff_bits)])
    for d in so_search_dirs or []:
        cmd.extend(["--so-search-dir", str(d)])

    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        return WrapperPipelineResult(
            log_triage={"error": proc.stderr.strip() or f"box64-wrapper-diff exited {proc.returncode}"},
        )
    triage_json = json.loads(proc.stdout)
    is_32bit = bool(eff_bits == 32 or triage_json.get("log", {}).get("is_32bit"))

    resolved_matches = triage_json.get("resolved_matches", [])
    if is_32bit:
        for m in resolved_matches:
            if m.get("private_header"):
                m["private_header"] = resolve_box32_private_header(repo, str(m["private_header"]))
    merged_headers: dict[str, str] = {}
    notes: list[str] = []

    # Merge missing stubs per library into out_dir (always non-destructive)
    libs_seen: dict[str, tuple[str, str]] = {}
    for m in resolved_matches:
        lib = m["library_name"]
        libs_seen.setdefault(lib, (m["so_path"], m["private_header"]))

    for lib, (so_path, priv_h) in libs_seen.items():
        merged_file = out_path / f"merged_{Path(priv_h).name}"
        mproc = subprocess.run(
            [*wdiff_cmd, "merge", so_path, priv_h, "-o", str(merged_file)],
            capture_output=True,
            text=True,
        )
        if mproc.returncode == 0 and merged_file.exists():
            merged_headers[lib] = str(merged_file)

    # Optionally solve stubs through Box64's wrapperhelper in /tmp
    solved_by_sym: dict[str, str] = {}
    wrapperhelper_ran = False
    sup_path = Path(support_header).resolve() if support_header else None
    auto_selected_libc_header = False
    if sup_path is None and any(m["library_name"].startswith("libc.so") for m in resolved_matches):
        cand_libc_h = repo / "wrapperhelper" / "example-libc.h"
        if cand_libc_h.is_file():
            sup_path = cand_libc_h
            auto_selected_libc_header = True
        else:
            sup_path = _synthesize_minimal_libc_support_header(out_path)
            auto_selected_libc_header = True

    if sup_path and sup_path.is_file() and resolved_matches:
        bin_wh, wh_err = _ensure_tmp_wrapperhelper(repo, out_path)
        if wh_err:
            notes.append(wh_err)
        elif bin_wh:
            # Build a minimal clean stub-only reference file so pre-existing syntax quirks
            # elsewhere in a large wrapped*_private.h cannot block solving our target symbols.
            # Note: wrapperhelper ignores the first 3 lines of the request file.
            ref_in = out_path / "wh_requests.h"
            ref_out = out_path / "wh_solved.h"
            stub_lines = [
                "// SPDX-License-Identifier: MIT",
                "#if !(defined(GO) && defined(GOM) && defined(GO2) && defined(DATA))",
                "#error Meh",
                "#endif",
                "",
            ]
            for m in resolved_matches:
                elf_sym = m.get("elf_symbol") or {}
                stub = elf_sym.get("stub")
                if stub:
                    stub_lines.append(stub)
            ref_in.write_text("\n".join(stub_lines) + "\n", encoding="utf-8")

            def _invoke_wh(header_path: Path) -> subprocess.CompletedProcess[str]:
                if ref_out.exists():
                    ref_out.unlink()
                wh_cmd = [str(bin_wh)]
                if is_32bit:
                    wh_cmd.append("-32")
                wh_cmd.extend([str(header_path), str(ref_in), str(ref_out)])
                return subprocess.run(
                    wh_cmd,
                    cwd=str(bin_wh.parent.parent),
                    capture_output=True,
                    text=True,
                )

            wh_proc = _invoke_wh(sup_path)
            wrapperhelper_ran = True
            # wrapperhelper can exit 0 without writing ref_out if an optional header (e.g. event.h) is missing
            if (wh_proc.returncode != 0 or not ref_out.exists()) and auto_selected_libc_header:
                fallback_h = _synthesize_minimal_libc_support_header(out_path)
                if fallback_h != sup_path:
                    first_err = (wh_proc.stderr or wh_proc.stdout).strip().splitlines()[:2]
                    notes.append(
                        f"Auto-selected {sup_path.name} failed ({' | '.join(first_err)[:140]}); "
                        "retrying wrapperhelper with minimal stdlib support header."
                    )
                    sup_path = fallback_h
                    wh_proc = _invoke_wh(sup_path)

            if wh_proc.returncode == 0 and ref_out.exists():
                for line in ref_out.read_text(encoding="utf-8", errors="replace").splitlines():
                    lm = _RE_SOLVED_LINE.match(line.strip())
                    if lm:
                        solved_by_sym[lm.group("sym")] = line.strip()
            else:
                notes.append(
                    f"wrapperhelper exited {wh_proc.returncode} (output_written={ref_out.exists()}): "
                    + (wh_proc.stderr or wh_proc.stdout).strip()[:200]
                )

            if target_arch in ("rv64", "la64", "ppc64le"):
                notes.append(
                    f"Upstream wrapperhelper solves against aarch64 LP64 (no native {target_arch} target model); "
                    "human-review va_list, char signedness, and struct/callback ABI details before committing."
                )

    candidates: list[WrapperCandidate] = []
    for m in resolved_matches:
        sym = m["symbol"]
        elf_sym = m.get("elf_symbol") or {}
        stub = elf_sym.get("stub", f"//GO({sym}, ")
        solved_line = solved_by_sym.get(sym)
        decl_hint = _extract_c_declaration_hint(sup_path, sym) if sup_path else None
        cls, reason = classify_solved_wrapper_line(
            sym,
            solved_line,
            fallback_status=m["status"],
            is_32bit=is_32bit,
            declaration_hint=decl_hint,
        )
        candidates.append(
            WrapperCandidate(
                symbol=sym,
                library_name=m["library_name"],
                private_header=m["private_header"],
                status=m["status"],
                classification=cls,
                reason=reason,
                stub=stub,
                solved_line=solved_line,
                declaration_hint=decl_hint if cls == "complex" else None,
            )
        )

    # Optional opt-in auto-apply for trivial primitives ONLY (never touches box64 unless --auto-apply)
    auto_applied: list[str] = []
    rebuild_seconds: float | None = None
    repro_cleared: bool | None = None

    if auto_apply:
        trivials_by_hdr: dict[Path, list[WrapperCandidate]] = {}
        for c in candidates:
            if c.classification == "trivial" and c.solved_line and c.status == "missing":
                trivials_by_hdr.setdefault(Path(c.private_header), []).append(c)

        for hdr_path, items in trivials_by_hdr.items():
            if not hdr_path.exists():
                continue
            orig = hdr_path.read_text(encoding="utf-8", errors="replace")
            addition = "\n".join(item.solved_line for item in items if item.solved_line)
            if not orig.endswith("\n"):
                orig += "\n"
            hdr_path.write_text(orig + addition + "\n", encoding="utf-8")
            auto_applied.extend(item.solved_line for item in items if item.solved_line)

        if auto_applied:
            is_32 = bool(triage_json.get("log", {}).get("is_32bit"))
            gen_script = repo / ("rebuild_wrappers_32.py" if is_32 else "rebuild_wrappers.py")
            if gen_script.is_file():
                subprocess.run(["python3", str(gen_script)], cwd=str(repo), capture_output=True, text=True)

            if build_dir:
                bres = configure_and_build_agent(repo, build_dir)
                rebuild_seconds = bres.build_seconds
                if bres.returncode == 0 and repro_cmd:
                    re_bin = repro_box64 or bres.box64_bin
                    rerun = capture_baseline(re_bin, repro_cmd, out_path / "rerun_after_apply")
                    repro_cleared = (
                        rerun.returncode == 0
                        and not rerun.classification.missing_symbols
                    )

    return WrapperPipelineResult(
        log_triage=triage_json,
        candidates=candidates,
        merged_headers=merged_headers,
        wrapperhelper_ran=wrapperhelper_ran,
        wrapperhelper_notes=notes,
        auto_applied=auto_applied,
        rebuild_seconds=rebuild_seconds,
        repro_cleared=repro_cleared,
    )


def run_dynarec_pipeline(
    baseline: BaselineCapture,
    *,
    box64_repo: str | Path | None = None,
    box64_bin: str | Path | None = None,
    target_arch: str = "arm64",
    tools_root: str | Path | None = None,
    run_oracle: bool = False,
    qemu_cpu: str | None = None,
    rv64_profile: str | None = None,
    nativeflags: int | None = None,
) -> DynarecPipelineResult:
    """Route B: Cross-check faulting opcode in box64-opcode-matrix and optionally box64-dynarec-oracle."""
    notes: list[str] = []
    cls = baseline.classification
    decoded_prefix: str | None = None
    decoded_opcode: str | None = None
    matrix_locate: dict[str, object] | None = None
    oracle_report: dict[str, object] | None = None

    if cls.faulting_opcode_hex:
        decoded = decode_x86_prefix_and_opcode(cls.faulting_opcode_hex)
        if decoded:
            decoded_prefix, decoded_opcode = decoded
        else:
            notes.append(f"Could not decode faulting opcode hex: {cls.faulting_opcode_hex}")
    else:
        notes.append("No faulting x86 opcode bytes captured in baseline stderr (rerun with BOX64_SHOWSEGV=1).")

    if decoded_prefix and decoded_opcode and box64_repo:
        matrix_cmd = discover_tool(
            "box64-opcode-matrix",
            "scripts/box64_matrix.py",
            "box64-matrix",
            tools_root=tools_root,
        )
        if matrix_cmd:
            mproc = subprocess.run(
                [
                    *matrix_cmd,
                    "--repo",
                    str(box64_repo),
                    "locate",
                    "--prefix",
                    decoded_prefix,
                    "--opcode",
                    decoded_opcode,
                    "--arch",
                    target_arch,
                ],
                capture_output=True,
                text=True,
            )
            if mproc.returncode == 0 and mproc.stdout.strip():
                try:
                    matrix_locate = json.loads(mproc.stdout)
                except json.JSONDecodeError:
                    notes.append("box64-opcode-matrix returned non-JSON output.")
            else:
                notes.append(
                    f"box64-opcode-matrix locate exited {mproc.returncode}: "
                    + (mproc.stderr or mproc.stdout).strip()[:160]
                )
        else:
            notes.append("box64-opcode-matrix tool not found alongside box64-triage or on PATH.")

    if run_oracle and cls.faulting_opcode_hex:
        oracle_cmd = discover_tool(
            "box64-dynarec-oracle",
            "scripts/agent_verify_inst.py",
            "box64-oracle",
            tools_root=tools_root,
        )
        if oracle_cmd:
            ocmd = [
                *oracle_cmd,
                "--hex",
                cls.faulting_opcode_hex,
                "--arch",
                target_arch if target_arch != "x86_64" else "native",
                "--compact",
            ]
            if box64_bin:
                ocmd.extend(["--box64", str(box64_bin)])
            if qemu_cpu:
                ocmd.extend(["--qemu-cpu", qemu_cpu])
            elif rv64_profile:
                oracle_prof, fallback_cpu = map_rv64_profile_for_oracle(rv64_profile)
                if oracle_prof:
                    ocmd.extend(["--rv64-profile", oracle_prof])
                elif fallback_cpu:
                    ocmd.extend(["--qemu-cpu", fallback_cpu])
            if nativeflags is not None:
                ocmd.extend(["--nativeflags", str(nativeflags)])
            oproc = subprocess.run(ocmd, capture_output=True, text=True, timeout=60)
            if oproc.stdout.strip():
                try:
                    oracle_report = json.loads(oproc.stdout)
                except json.JSONDecodeError:
                    notes.append("box64-dynarec-oracle returned non-JSON output.")
            if oproc.returncode != 0 and oracle_report is None:
                notes.append(
                    f"box64-dynarec-oracle exited {oproc.returncode}: "
                    + (oproc.stderr or oproc.stdout).strip()[:160]
                )
        else:
            notes.append("box64-dynarec-oracle tool not found alongside box64-triage or on PATH.")

    return DynarecPipelineResult(
        decoded_prefix=decoded_prefix,
        decoded_opcode=decoded_opcode,
        matrix_locate=matrix_locate,
        oracle_report=oracle_report,
        notes=notes,
    )


def run_triage_pipeline(
    box64_bin: str | Path,
    target_cmd: list[str],
    out_dir: str | Path,
    *,
    box64_repo: str | Path | None = None,
    tools_root: str | Path | None = None,
    target_arch: str = "arm64",
    support_header: str | Path | None = None,
    extra_env: dict[str, str] | None = None,
    timeout: float = 60.0,
    run_oracle: bool = False,
    auto_apply: bool = False,
    build_dir: str | Path | None = None,
    skip_bisect: bool = False,
    qemu_bin: str | None = None,
    qemu_cpu: str | None = None,
    rv64_profile: str | None = None,
    sysroot: str | None = None,
    no_qemu: bool = False,
    nativeflags: int | None = None,
) -> TriageBundle:
    """Run the full Phase 2 + Phase 3 automated RCA state machine."""
    import shlex

    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    bundle_notes: list[str] = []

    exec_prefix = resolve_qemu_prefix(
        target_arch,
        box64_bin=box64_bin,
        qemu_bin=qemu_bin,
        qemu_cpu=qemu_cpu,
        rv64_profile=rv64_profile,
        sysroot=sysroot,
        use_qemu=not no_qemu,
    )

    # Inspect guest binary ELF header for ELFCLASS32 / EM_386 (Box32)
    guest_info = inspect_guest_elf(target_cmd[0]) if target_cmd else inspect_guest_elf("")
    is_box32 = guest_info.is_32bit
    guest_arch = guest_info.guest_arch if guest_info.guest_arch != "unknown" else "x86_64"
    mode = "box32" if is_box32 else "box64"

    eff_env: dict[str, str] = dict(extra_env or {})
    if is_box32:
        has_box32, box32_detail = check_box64_box32_support(box64_bin, exec_prefix=exec_prefix or None)
        if has_box32 is False:
            bundle_notes.append(f"Box32 binary check failed: {box32_detail}")
        elif has_box32 is True:
            bundle_notes.append(box32_detail)

        if box64_repo and "BOX64_LD_LIBRARY_PATH" not in eff_env and not os.environ.get("BOX64_LD_LIBRARY_PATH"):
            x86lib_dir = Path(box64_repo).resolve() / "x86lib"
            if x86lib_dir.is_dir():
                eff_env["BOX64_LD_LIBRARY_PATH"] = str(x86lib_dir)
                bundle_notes.append(f"Auto-set BOX64_LD_LIBRARY_PATH={x86lib_dir} for ELFCLASS32 guest")

    repro = " ".join(
        [
            "BOX64_LOG=1",
            "BOX64_SHOWSEGV=1",
            *(f"{k}={shlex.quote(v)}" for k, v in eff_env.items()),
            *(shlex.quote(a) for a in exec_prefix),
            shlex.quote(str(box64_bin)),
            *(shlex.quote(a) for a in target_cmd),
        ]
    )

    # Step 1: Baseline capture
    baseline = capture_baseline(
        box64_bin,
        target_cmd,
        out_path,
        extra_env=eff_env or None,
        exec_prefix=exec_prefix or None,
        timeout=timeout,
    )
    cls = baseline.classification

    # If the log itself indicates Box32 (e.g. non-ELF wrapper script invoking i386 binary), upgrade mode
    if not is_box32 and (cls.faulting_eip is not None or cls.mmap_32bit_exhaustion):
        is_box32 = True
        guest_arch = "i386"
        mode = "box32"

    if cls.signal_kind == "passed":
        return TriageBundle(
            route="passed",
            repro_command=repro,
            baseline=baseline,
            guest_arch=guest_arch,
            mode=mode,
            notes=bundle_notes,
        )

    # Route D: Box32 32-bit address-space / MAP_32BIT mmap exhaustion (do not misclassify as DynaRec op bug)
    if cls.signal_kind == "mmap_32bit_exhaustion":
        bundle_notes.append(
            "Detected 32-bit address-space / MAP_32BIT mmap exhaustion (>0xc0000000 or non-32bit pointer); "
            "skipping DynaRec instruction classification."
        )
        return TriageBundle(
            route="route_d_box32_mmap_exhaustion",
            repro_command=repro,
            baseline=baseline,
            guest_arch=guest_arch,
            mode=mode,
            notes=bundle_notes,
        )

    # Route A: Wrapper Gap (missing symbols or dlopen failure)
    if cls.signal_kind == "wrapper_gap":
        wrapper_res = None
        if box64_repo:
            wrapper_res = run_wrapper_pipeline(
                baseline.stderr_log,
                box64_repo,
                out_path / "wrapper_triage",
                tools_root=tools_root,
                support_header=support_header,
                bits=32 if is_box32 else None,
                target_arch=target_arch,
                auto_apply=auto_apply,
                build_dir=build_dir,
                repro_box64=box64_bin,
                repro_cmd=target_cmd,
            )
        return TriageBundle(
            route="route_a_wrapper_gap",
            repro_command=repro,
            baseline=baseline,
            guest_arch=guest_arch,
            mode=mode,
            notes=bundle_notes,
            wrapper_result=wrapper_res,
        )

    # Step 2: Flag-matrix bisection
    bisect_res = None
    if not skip_bisect:
        bisect_res = bisect_dynarec_flags(
            box64_bin,
            target_cmd,
            out_path / "bisect",
            base_env=eff_env or None,
            exec_prefix=exec_prefix or None,
            target_arch=target_arch,
            is_box32=is_box32,
            timeout=timeout,
        )

    # Route B: DynaRec bug (passes with DYNAREC=0 or masking DynaRec flag)
    if bisect_res is not None and bisect_res.is_dynarec_bug:
        dyn_res = run_dynarec_pipeline(
            baseline,
            box64_repo=box64_repo,
            box64_bin=box64_bin,
            target_arch=target_arch,
            tools_root=tools_root,
            run_oracle=run_oracle,
            qemu_cpu=qemu_cpu,
            rv64_profile=rv64_profile,
            nativeflags=nativeflags,
        )
        return TriageBundle(
            route="route_b_dynarec_bug",
            repro_command=repro,
            baseline=baseline,
            guest_arch=guest_arch,
            mode=mode,
            notes=bundle_notes,
            bisect=bisect_res,
            dynarec_result=dyn_res,
        )

    # Route C: Fails even under interpreter (or bisection skipped) — still run opcode lookup if RIP/EIP bytes exist
    dyn_res = None
    if cls.faulting_opcode_hex and box64_repo:
        dyn_res = run_dynarec_pipeline(
            baseline,
            box64_repo=box64_repo,
            box64_bin=box64_bin,
            target_arch=target_arch,
            tools_root=tools_root,
            run_oracle=False,
        )

    return TriageBundle(
        route="route_c_interpreter_or_guest",
        repro_command=repro,
        baseline=baseline,
        guest_arch=guest_arch,
        mode=mode,
        notes=bundle_notes,
        bisect=bisect_res,
        dynarec_result=dyn_res,
    )


def run_ab_pipeline(
    *,
    arch: str,
    box64_bin: str | Path,
    box64_b: str | Path | None = None,
    asm: str | None = None,
    hex_bytes: str | None = None,
    box32: bool = False,
    rv64_profile: str | None = None,
    rv64_profiles: str | None = None,
    qemu_cpu: str | None = None,
    nativeflags: int | None = None,
    no_dynarec_test: bool = False,
    no_check_flags: bool = False,
    cosim_3527: bool = False,
    seed: int | None = None,
    seed_avx: bool = False,
    seeds: str | None = None,
    fp_edges: bool = False,
    fp_precision: str = "both",
    rounding_modes: bool = False,
    compare_native: bool = False,
    ignore_mxcsr_flags: bool = False,
    scratch_reg: str | None = None,
    extra_env: dict[str, str] | None = None,
    jobs: int | None = None,
    tools_root: str | Path | None = None,
    timeout: float = 120.0,
) -> tuple[int, dict[str, object]]:
    """Invoke box64-dynarec-oracle in RV64/ARM64 A/B, Box32 (--m32), or #3527 cosim harness mode."""
    oracle_cmd = discover_tool(
        "box64-dynarec-oracle",
        "scripts/agent_verify_inst.py",
        "box64-oracle",
        tools_root=tools_root,
    )
    if not oracle_cmd:
        return 2, {
            "mode": "ab_harness",
            "status": "error",
            "error": "box64-dynarec-oracle tool not found alongside box64-triage or on PATH.",
        }

    cmd: list[str] = [
        *oracle_cmd,
        "--arch",
        arch if arch != "x86_64" else "native",
        "--box64",
        str(box64_bin),
    ]
    if box32:
        cmd.append("--m32")
    if box64_b:
        cmd.extend(["--box64-b", str(box64_b)])
    if asm:
        cmd.extend(["--asm", asm])
    elif hex_bytes:
        cmd.extend(["--hex", hex_bytes])
    if qemu_cpu:
        cmd.extend(["--qemu-cpu", qemu_cpu])
    if rv64_profile:
        oracle_prof, fallback_cpu = map_rv64_profile_for_oracle(rv64_profile)
        if oracle_prof:
            cmd.extend(["--rv64-profile", oracle_prof])
        elif fallback_cpu and not qemu_cpu:
            cmd.extend(["--qemu-cpu", fallback_cpu])
    if rv64_profiles:
        if rv64_profiles.strip().lower() in ("default", "all"):
            cmd.extend(["--rv64-profiles", rv64_profiles])
        else:
            mapped_list = [
                map_rv64_profile_for_oracle(p.strip())[0] or p.strip()
                for p in rv64_profiles.split(",")
                if p.strip()
            ]
            cmd.extend(["--rv64-profiles", ",".join(mapped_list)])
    if nativeflags is not None:
        cmd.extend(["--nativeflags", str(nativeflags)])
    if no_dynarec_test:
        cmd.append("--no-dynarec-test")
    if no_check_flags:
        cmd.append("--no-check-flags")
    if cosim_3527:
        cmd.append("--cosim-3527")
    if seed is not None:
        cmd.extend(["--seed", str(seed)])
    if seed_avx:
        cmd.append("--seed-avx")
    if seeds:
        cmd.extend(["--seeds", seeds])
    if fp_edges:
        cmd.extend(["--fp-edges", "--fp-precision", fp_precision])
    if rounding_modes:
        cmd.append("--rounding-modes")
    if compare_native:
        cmd.append("--compare-native")
    if ignore_mxcsr_flags:
        cmd.append("--ignore-mxcsr-flags")
    if scratch_reg:
        cmd.extend(["--scratch-reg", scratch_reg])
    if extra_env:
        for k, v in sorted(extra_env.items()):
            cmd.extend(["--env", f"{k}={v}"])
    if jobs is not None:
        cmd.extend(["--jobs", str(jobs)])

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.stdout.strip():
        try:
            return proc.returncode, json.loads(proc.stdout)
        except json.JSONDecodeError:
            pass
    return proc.returncode or 2, {
        "mode": "ab_harness",
        "status": "error",
        "error": (proc.stderr or proc.stdout).strip() or f"box64-dynarec-oracle exited {proc.returncode}",
    }
