# box64-triage Architecture & Design

`box64-triage` is a zero-dependency (Python 3.10+ standard library only) orchestration layer that connects [Box64](https://github.com/ptitSeb/box64) builds, crash reproduction, deterministic flag bisection, and the companion Box64 analysis tools:

- **[box64-wrapper-diff](https://github.com/m1m1k4tz/box64-wrapper-diff)** — parses Box64 stderr logs to map missing symbols to host `.so` files and `wrapped*_private.h` headers, and stages non-destructive stub merges.
- **[box64-opcode-matrix](https://github.com/m1m1k4tz/box64-opcode-matrix)** — maps decoded x86/x86_64 `(prefix, opcode)` pairs to interpreter and DynaRec backend coverage (`arm64`, `rv64`, `la64`, `ppc64le`) plus exact switch-table insertion points.
- **[box64-dynarec-oracle](https://github.com/m1m1k4tz/box64-dynarec-oracle)** — assembles minimal x86/x86_64 ELFs, runs `BOX64_DYNAREC_TEST` / `BOX64_DYNAREC_DUMP` / native `x86_64` state diffs, sweeps RV64 CPU extension profiles, and runs `#3527` (`SPILL_NF_REGISTERS`) cosimulation matrices.
- **Box64 `wrapperhelper`** (in upstream `wrapperhelper/`) — compiled in an isolated `/tmp/` copy to automatically solve C signatures into `GO`/`GOW`/`GOM`/`DATA` wrapper lines.

By design, `box64-triage` is **read-only against your Box64 checkout by default**. All build directories, logs, merged staging headers, and `wrapperhelper` builds live under `/tmp/` (or `--out-dir` / `--build-dir`). The Box64 source tree is modified **only** if `--auto-apply` is explicitly passed for trivial primitives.

---

## Module Map

```text
box64-triage/
├── scripts/
│   └── box64_triage.py        # Direct standalone CLI wrapper (inserts src/ on sys.path)
├── src/box64_triage/
│   ├── __init__.py            # Public Python API re-exports
│   ├── cli.py                 # argparse subcommands: build, wine-env, wrapper-flow, run, rv64-profiles, ab, bench
│   ├── bench.py               # Runtime & codegen profiler: curated micro-kernels + macro workload profiling (DYNAREC_MISSING/DUMP, QEMU plugin, perf)
│   ├── builder.py             # Phase 1: Ninja + mold + ccache (-O1 -g1) CMake builder, Box32 profile, CoW Wine script
│   ├── qemu.py                # Cross-arch toolchain metadata, ELF e_machine/EI_CLASS inspection, RV64 CPU profiles, QEMU prefix resolver
│   ├── classifier.py          # Phase 2 Step 1: Baseline execution (BOX64_LOG=1, BOX64_SHOWSEGV=1), regex crash classifier, x86 prefix/opcode decoder
│   ├── bisector.py            # Phase 2 Step 2: Deterministic DynaRec flag-matrix sweep + subsystem inference
│   ├── router.py              # Phase 2 Step 3 & Phase 3: Unified RCA state machine, companion-tool discovery/dispatch, wrapperhelper pipeline, ab forwarding
│   └── report.py              # Phase 2 Step 4: Compact (<4k-token / 14,000-char) Markdown & JSON RCA bundle writer
└── tests/
    ├── test_triage.py         # Unit + synthetic routing + live Box64 / RV64 E2E tests
    ├── test_qemu_and_bisect.py# RV64 profiles, ELF e_machine, and NATIVEFLAGS bisection tests
    ├── test_box32_triage.py   # Box32 build, ELFCLASS32 detection, mmap32, wrapped32, and ab --m32 tests
    └── test_bench.py          # Unit + live RV64 micro-kernel & macro workload profiler tests
```

### Module Responsibilities

| Module | Phase | Key Responsibilities |
| :--- | :--- | :--- |
| `builder.py` | Phase 1 | Host arch detection, cross-compiler auto-detection, Box32 validation, isolated `*_box32` default build dirs, fast Ninja + mold + ccache `-O1 -g1` CMake invocation, and CoW (`fuse-overlayfs` / `cp --reflink=auto`) warm Wine prefix script generation. |
| `qemu.py` | Cross-arch & Box32 | Inspects host Box64 ELF `e_machine` (`detect_elf_arch`) and guest ELF `EI_CLASS`/`e_machine` (`inspect_guest_elf`), verifies compiled Box32 support (`check_box64_box32_support`), resolves QEMU-user command prefixes and sysroots (`resolve_qemu_prefix`), and probes named RV64 CPU extension profiles (`probe_qemu_cpu_spec`, `probe_all_rv64_profiles`). |
| `classifier.py` | Phase 2 Step 1 | Executes baseline reproducer with `BOX64_LOG=1`, `BOX64_SHOWSEGV=1`, `BOX64_NOBANNER=1`, writes full stdout/stderr logs to disk, classifies stderr into `signal_kind`, extracts RIP/EIP/registers/opcodes/missing symbols/dlopen/Box32 mmap errors, and decodes x86/VEX bytes via `decode_x86_prefix_and_opcode`. |
| `bisector.py` | Phase 2 Step 2 | Builds architecture- and Box32-aware flag sweep (`DYNAREC=0`, `STRONGMEM=2`, optional `ALIGNED_ATOMICS=1`, `SAFEFLAGS=2`, optional `NATIVEFLAGS=0`, `BIGBLOCK=0`), short-circuits if `DYNAREC=0` fails, and infers `likely_subsystem`. |
| `router.py` | Phase 2 Step 3 & Phase 3 | Orchestrates `run_triage_pipeline()`, `run_wrapper_pipeline()`, `run_dynarec_pipeline()`, and `run_ab_pipeline()`, discovers sibling tools (`discover_tool`), builds `/tmp/` copies of `wrapperhelper`, classifies trivial vs. complex wrappers, and handles opt-in `--auto-apply`. |
| `bench.py` | Runtime & Codegen Profiling | Runs curated x86_64/Box32 micro-kernel codegen & A/B benchmarks (`run_micro_bench`) and macro guest profiling (`run_macro_bench`) with streaming `BOX64_DYNAREC_MISSING=1`/`BOX64_DYNAREC_DUMP=1` parsers, optional QEMU `libinsn.so` / `perf stat`, and Markdown/JSON reporting. |
| `report.py` | Phase 2 Step 4 | Formats a `TriageBundle` into `rca_report.md` (strictly capped at `MAX_REPORT_CHARS = 14000` chars) and `rca_report.json`. |
| `cli.py` | Interface | Exposes `box64-triage` console script (`build`, `wine-env`, `wrapper-flow`, `run`, `rv64-profiles`, `ab`, `bench`) with normalized exit codes (`0`, `1`, `2`). |

---

## Unified RCA State Machine (`run_triage_pipeline`)

When `box64-triage run` executes, `router.py` drives a deterministic state machine that routes every failure into one of five terminal outcomes:

```mermaid
flowchart TD
    Start["box64-triage run"] --> Qemu["Resolve QEMU-user prefix\n(inspect Box64 ELF e_machine)"]
    Qemu --> Guest["Inspect guest ELF header\n(ELFCLASS32 / EM_386 -> box32)"]
    Guest --> Env["If Box32: verify binary support\n+ auto-inject BOX64_LD_LIBRARY_PATH=<repo>/x86lib"]
    Env --> Step1["Step 1: Baseline Capture\nBOX64_LOG=1 BOX64_SHOWSEGV=1 BOX64_NOBANNER=1"]
    Step1 --> Upgrade["Upgrade mode -> box32 if log shows\nfaulting_eip or mmap_32bit_exhaustion"]
    Upgrade --> Kind{"signal_kind?"}

    Kind -->|"passed"| RPass["route: passed\n(exit 0)"]
    Kind -->|"mmap_32bit_exhaustion"| RD["route: route_d_box32_mmap_exhaustion\nSkip DynaRec opcode triage (exit 1)"]
    Kind -->|"wrapper_gap"| RA["Route A: run_wrapper_pipeline()\nbox64-wrapper-diff + wrapperhelper\nroute: route_a_wrapper_gap (exit 1)"]
    Kind -->|"crash_signal / exit_error / timeout"| SkipB{"--skip-bisect?"}

    SkipB -->|"No"| Step2["Step 2: Flag-Matrix Bisection\nDYNAREC=0 -> STRONGMEM=2 -> (ALIGNED_ATOMICS=1)\n-> SAFEFLAGS=2 -> (NATIVEFLAGS=0) -> BIGBLOCK=0"]
    SkipB -->|"Yes"| RC["Route C: route_c_interpreter_or_guest\nOptional opcode-matrix lookup (no oracle) (exit 1)"]

    Step2 --> IsDyn{"is_dynarec_bug?\n(DYNAREC=0 or any flag passed)"}
    IsDyn -->|"Yes"| RB["Route B: run_dynarec_pipeline()\nbox64-opcode-matrix locate\n+ optional box64-dynarec-oracle (--run-oracle)\nroute: route_b_dynarec_bug (exit 1)"]
    IsDyn -->|"No (fails under DYNAREC=0)"| RC

    RPass --> Bundle["Step 4: write_rca_bundle()\nrca_report.md (<14k chars) + rca_report.json"]
    RD --> Bundle
    RA --> Bundle
    RB --> Bundle
    RC --> Bundle
```

### Terminal Routes Summary

| `TriageBundle.route` | CLI Exit | Trigger Condition | Downstream Tools Invoked |
| :--- | :---: | :--- | :--- |
| `passed` | `0` | Baseline exit code `0`, no missing symbols, no crash signal | None |
| `route_d_box32_mmap_exhaustion` | `1` | Log matches 32-bit `MAP_32BIT` / `>0xc0000000` / non-32-bit pointer exhaustion (and not `Unimplemented Opcode`) | None (intentionally skips DynaRec classification) |
| `route_a_wrapper_gap` | `1` | Log contains `missing_symbols` or `dlopen_failures` | `box64-wrapper-diff` (`from-log`, `merge`) + `/tmp/` `wrapperhelper` (when `--box64-repo` is set) |
| `route_b_dynarec_bug` | `1` | Step 2 bisection passes under `DYNAREC=0` or at least one DynaRec flag | `box64-opcode-matrix locate` (when `--box64-repo` + opcode hex exist) + `box64-dynarec-oracle` (when `--run-oracle` is set) |
| `route_c_interpreter_or_guest` | `1` | Fails even with `DYNAREC=0` (or `--skip-bisect` used) | `box64-opcode-matrix locate` only (if opcode hex + `--box64-repo` exist; oracle is not run) |

---

## Companion Tool Discovery (`discover_tool`)

`router.py` locates companion repositories without requiring `pip install` or hard-coded paths via `discover_tool(repo_name, script_relpath, cli_name, tools_root=None)`:

1. **`--tools-root <dir>`** (highest priority, if provided): checks `<tools_root>/<repo_name>/<script_relpath>` and invokes `["python3", "<script>"]`.
2. **Sibling workspace auto-discovery**: resolves `Path(__file__).resolve().parents[3]` (the parent directory containing `box64-triage/`) and checks `<sibling_root>/<repo_name>/<script_relpath>`.
3. **`PATH` fallback**: calls `shutil.which(cli_name)` and invokes `[<cli_path>]`.

| Companion Tool | `repo_name` | `script_relpath` | `cli_name` |
| :--- | :--- | :--- | :--- |
| Wrapper Diff | `box64-wrapper-diff` | `scripts/box64_wrapper_diff.py` | `box64-wrapper-diff` |
| Opcode Matrix | `box64-opcode-matrix` | `scripts/box64_matrix.py` | `box64-matrix` |
| DynaRec Oracle | `box64-dynarec-oracle` | `scripts/agent_verify_inst.py` | `box64-oracle` |

If a companion tool is not found, `box64-triage` degrades gracefully: it records a diagnostic note in `wrapperhelper_notes` / `dynarec_result.notes` (or returns exit code `2` with a structured JSON error in `ab` mode) rather than crashing.

---

## Output Directory Layout

Running `box64-triage run --out-dir <OUT>` produces a deterministic artifact tree:

```text
<OUT>/
├── baseline.stdout.log              # Full captured stdout from Step 1
├── baseline.stderr.log              # Full captured stderr from Step 1
├── rca_report.md                    # Compact agent-ready report (<= 14,000 chars)
├── rca_report.json                  # Full structured TriageBundle JSON
├── bisect/                          # Created when Step 2 runs (Routes B & C)
│   ├── bisect_1_dynarec_0.stderr.log
│   ├── bisect_2_strongmem_2.stderr.log
│   ├── bisect_3_aligned_atomics_1.stderr.log   # Box32 guests only
│   ├── bisect_4_safeflags_2.stderr.log
│   ├── bisect_5_nativeflags_0.stderr.log       # rv64 / la64 / ppc64le only
│   └── bisect_6_bigblock_0.stderr.log
└── wrapper_triage/                  # Created on Route A (when --box64-repo is set)
    ├── merged_<header>_private.h    # Non-destructive merged stubs per library
    ├── wrapperhelper_tmp/           # Isolated copy + compiled bin/wrapperhelper
    ├── minimal_libc_support.h       # Auto-synthesized if example-libc.h fails/missing
    ├── wh_requests.h                # Clean stub-only request file for wrapperhelper
    ├── wh_solved.h                  # Raw wrapperhelper output
    └── rerun_after_apply/           # Created only when --auto-apply succeeds & retests
        ├── baseline.stdout.log
        └── baseline.stderr.log
```

---

## Context Budget & Log Hygiene

Box64 with `BOX64_LOG=1` can emit megabytes of dynamic-linker and dynablock noise. To prevent LLM agents and human readers from drowning in log spam:

1. Full baseline and per-bisect logs are always written to disk (`baseline.stderr.log`, `bisect_*.stderr.log`) for deep inspection.
2. `classify_log()` retains only the last `80` lines (`tail_limit=80`) in memory, and `render_rca_markdown()` includes at most the last `40` lines of the stderr tail.
3. `render_rca_markdown()` enforces a hard ceiling of `MAX_REPORT_CHARS = 14000` (~3.5k–4k tokens). If exceeded, it cleanly truncates and closes the fenced code block with `*(Truncated to stay under 4k-token RCA budget.)*`.
4. Tables in `rca_report.md` are bounded: up to 30 wrapper candidates, 10 complex C declaration hints, 8 Box32 mmap notes, 3 opcode insertion points per architecture, 16 registers, and 600 chars of compact oracle JSON summary.

---

## Python API Reference

The top-level package `box64_triage` exports the primary dataclasses and pipeline entrypoints:

```python
from box64_triage import (
    BaselineCapture,
    BisectEntry,
    BisectResult,
    BuildResult,
    CrashClassification,
    TriageBundle,
    bisect_dynarec_flags,
    capture_baseline,
    classify_log,
    configure_and_build_agent,
    generate_warm_wine_script,
    render_rca_markdown,
    run_triage_pipeline,
    run_wrapper_pipeline,
    write_rca_bundle,
)
```

Additional lower-level helpers are importable directly from their submodules:

- `box64_triage.builder`: `ARCH_CMAKE_FLAGS`, `ARCH_CROSS_COMPILERS`, `BOX32_DYNAREC_ARCHES`, `detect_host_arch()`, `detect_cross_compiler()`, `validate_box32_support()`, `default_build_dir()`, `build_cmake_command()`
- `box64_triage.qemu`: `CROSS_ARCH_SPECS`, `RV64_CPU_PROFILES`, `DEFAULT_RV64_PROFILE`, `ELF_MACHINE_TO_ARCH`, `GuestElfInfo`, `detect_elf_arch()`, `inspect_guest_elf()`, `check_box64_box32_support()`, `probe_qemu_cpu_spec()`, `resolve_rv64_cpu_spec()`, `resolve_qemu_prefix()`, `probe_all_rv64_profiles()`
- `box64_triage.classifier`: `decode_x86_prefix_and_opcode()`
- `box64_triage.bisector`: `DEFAULT_BISECT_MATRIX`, `default_bisect_matrix_for_arch()`
- `box64_triage.router`: `BOX32_AB_PRESETS`, `WrapperCandidate`, `WrapperPipelineResult`, `DynarecPipelineResult`, `discover_tool()`, `resolve_box32_private_header()`, `classify_solved_wrapper_line()`, `run_dynarec_pipeline()`, `run_ab_pipeline()`
