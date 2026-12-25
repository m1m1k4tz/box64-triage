# SPDX-License-Identifier: MIT
"""Phase 2 Step 4: Compact (<4k tokens) Markdown and JSON RCA bundle packager."""

from __future__ import annotations

import json
from pathlib import Path

from .router import TriageBundle

# Keep rca_report.md safely under ~4k tokens (~14,000 chars) so agents never stall on log bloat.
MAX_REPORT_CHARS = 14000


def render_rca_markdown(bundle: TriageBundle, *, max_chars: int = MAX_REPORT_CHARS) -> str:
    """Render a compact, agent-ready Markdown RCA report from a TriageBundle."""
    cls = bundle.baseline.classification
    lines: list[str] = [
        "# Box64 Triage RCA Report",
        "",
        f"- **Route:** `{bundle.route}`",
        f"- **Guest Arch / Mode:** `{bundle.guest_arch}` (`{bundle.mode}`)",
        f"- **Signal / Kind:** `{cls.signal_kind}` (exit code `{cls.returncode}`"
        + (f", signal `{cls.crash_signal}`" if cls.crash_signal else "")
        + ")",
        f"- **Reproducer:** `{bundle.repro_command}`",
        f"- **Baseline Logs:** `{bundle.baseline.stderr_log}`",
    ]
    for note in bundle.notes:
        lines.append(f"- **Note:** {note}")

    if cls.mmap_32bit_exhaustion:
        lines.extend(["", "## Box32 Address-Space / `mmap` Exhaustion", ""])
        for mnote in cls.mmap_32bit_notes[:8]:
            lines.append(f"- `{mnote}`")

    if cls.faulting_eip or cls.faulting_rip or cls.faulting_opcode_hex or cls.faulting_opcode_text:
        lines.extend(["", "## Faulting Location & Registers", ""])
        if cls.faulting_eip:
            sym_note = f" (`{cls.faulting_symbol}`)" if cls.faulting_symbol else ""
            lines.append(f"- **Faulting EIP:** `{cls.faulting_eip}`{sym_note}")
        elif cls.faulting_rip:
            sym_note = f" (`{cls.faulting_symbol}`)" if cls.faulting_symbol else ""
            lines.append(f"- **Faulting RIP:** `{cls.faulting_rip}`{sym_note}")
        if cls.fault_addr:
            lines.append(f"- **Fault Address:** `{cls.fault_addr}`")
        if cls.faulting_opcode_hex:
            lines.append(f"- **x86 Opcode Bytes:** `{cls.faulting_opcode_hex}`")
        if cls.faulting_opcode_text:
            lines.append(f"- **Decoded Instruction:** `{cls.faulting_opcode_text}`")
        if cls.registers:
            reg_items = [f"{k}={v}" for k, v in cls.registers.items()]
            lines.append("- **Registers:** `" + " ".join(reg_items[:16]) + "`")

    if bundle.bisect and bundle.bisect.entries:
        lines.extend(
            [
                "",
                "## Flag-Matrix Bisection",
                "",
                f"- **DynaRec Bug Confirmed:** `{bundle.bisect.is_dynarec_bug}`",
                f"- **Likely Subsystem:** `{bundle.bisect.likely_subsystem}`",
                f"- **Masking Flags:** `{', '.join(bundle.bisect.masking_flags) or 'none'}`",
                "",
                "| Flag | Result | Exit | Time (s) | Notes |",
                "| :--- | :---: | :---: | :---: | :--- |",
            ]
        )
        for e in bundle.bisect.entries:
            status = "PASS" if e.passed else ("TIMEOUT" if e.timed_out else "FAIL")
            lines.append(
                f"| `{e.label}` | **{status}** | `{e.returncode}` | `{e.duration_seconds:.2f}` | {e.description} |"
            )

    if bundle.wrapper_result:
        wr = bundle.wrapper_result
        lines.extend(["", "## Route A: Wrapper Gap Triage (`box64-wrapper-diff` + `wrapperhelper`)", ""])
        if cls.dlopen_failures:
            lines.append(f"- **dlopen / needed-lib failures:** `{', '.join(cls.dlopen_failures)}`")
        if wr.candidates:
            trivials = [c for c in wr.candidates if c.classification == "trivial"]
            complexes = [c for c in wr.candidates if c.classification == "complex"]
            lines.append(
                f"- **Classified Symbols:** `{len(trivials)}` trivial primitives, `{len(complexes)}` complex/manual wrappers"
            )
            lines.extend(
                [
                    "",
                    "| Symbol | Library | Header Status | Triage | Stub / Solved Line |",
                    "| :--- | :--- | :--- | :---: | :--- |",
                ]
            )
            for c in wr.candidates[:30]:
                expr = c.solved_line or c.stub
                lines.append(
                    f"| `{c.symbol}` | `{c.library_name}` | `{c.status}` | **{c.classification}** | `{expr}` |"
                )
            for c in complexes[:10]:
                if c.declaration_hint:
                    lines.append(f"- **C Decl Hint (`{c.symbol}`):** `{c.declaration_hint}`")
        if wr.merged_headers:
            lines.append("- **Merged Staging Headers (`/tmp`):**")
            for lib, path in wr.merged_headers.items():
                lines.append(f"  - `{lib}` → `{path}`")
        if wr.auto_applied:
            lines.append(
                f"- **Auto-Applied Trivial Primitives:** `{len(wr.auto_applied)}` "
                f"(rebuild `{wr.rebuild_seconds}s`, repro_cleared=`{wr.repro_cleared}`)"
            )
        for note in wr.wrapperhelper_notes:
            lines.append(f"- *Note:* {note}")

    if bundle.dynarec_result:
        dr = bundle.dynarec_result
        lines.extend(["", "## Route B: Opcode Matrix & DynaRec Oracle", ""])
        if dr.decoded_prefix and dr.decoded_opcode:
            lines.append(f"- **Decoded Table Key:** prefix `{dr.decoded_prefix}`, opcode `0x{dr.decoded_opcode}`")
        if dr.matrix_locate:
            ml = dr.matrix_locate
            lines.append(
                f"- **Opcode Matrix:** `{ml.get('key', '?')}` (`{ml.get('mnemonic', '?')}`), "
                f"interpreter=`{ml.get('interpreter')}`, dynarec=`{json.dumps(ml.get('dynarec', {}))}`"
            )
            targets = ml.get("targets") or {}
            for arch_name, tinfo in targets.items():
                lines.append(f"  - Target `{arch_name}` implemented=`{tinfo.get('implemented')}`")
                for pt in (tinfo.get("insertion_points") or [])[:3]:
                    lines.append(
                        f"    - Insertion: `{pt.get('file')}` (switch L{pt.get('switch_line')})"
                    )
        if dr.oracle_report:
            lines.append(
                f"- **DynaRec Oracle:** `{json.dumps(dr.oracle_report)[:600]}`"
            )
        for note in dr.notes:
            lines.append(f"- *Note:* {note}")

    # Compact tail of stderr (keep last 40 non-empty lines within char budget)
    tail = cls.tail_lines[-40:]
    if tail:
        lines.extend(["", "## Baseline Stderr Tail", "", "```text"])
        lines.extend(tail)
        lines.append("```")

    rendered = "\n".join(lines) + "\n"
    if len(rendered) > max_chars:
        cutoff = max_chars - 80
        rendered = rendered[:cutoff].rstrip() + "\n```\n\n*(Truncated to stay under 4k-token RCA budget.)*\n"
    return rendered


def write_rca_bundle(bundle: TriageBundle, out_dir: str | Path) -> tuple[Path, Path]:
    """Write rca_report.md and rca_report.json into out_dir."""
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    md_path = out_path / "rca_report.md"
    json_path = out_path / "rca_report.json"

    md_text = render_rca_markdown(bundle)
    md_path.write_text(md_text, encoding="utf-8")

    payload = bundle.to_dict()
    payload["report_md"] = str(md_path)
    payload["report_json"] = str(json_path)
    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return md_path, json_path
