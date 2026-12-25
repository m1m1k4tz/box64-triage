# box64-triage CLI & JSON Schema Reference

`box64-triage` can be invoked either as an installed console script (`box64-triage`, via `pip install -e .`) or directly from a checkout without installation (`./scripts/box64_triage.py`).

## Global Exit Code Semantics

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Success: `build` succeeded, `run` routed to `passed`, `wrapper-flow`/`wine-env`/`rv64-profiles` completed, or `ab` passed/skipped. |
| `1` | Triage detected a failure (`run` routed to Route A, B, C, or D), or `ab` reported a DynaRec/native mismatch. |
| `2` | Invalid arguments (`ValueError`), I/O error (`OSError`), missing `--box64-repo` / `-- <cmd>`, or companion tool unavailable (`ab`). |
| `124` | Subprocess timeout inside `capture_baseline` or `bisect_dynarec_flags` (recorded in the report; `run` itself still exits `1`). |

## Environment Variables Read by `box64-triage`

| Variable | Consumed By | Effect |
| :--- | :--- | :--- |
| `BOX64_REPO` | `build`, `run`, `wrapper-flow` | Default value for `--box64-repo`. |
| `BOX64_LD_LIBRARY_PATH` | `run` (Box32 guests) | If unset both in the environment and in `--env`, `run` auto-sets it to `<box64-repo>/x86lib` for `ELFCLASS32` guests when that directory exists. |

---

## Subcommand: `build`

Configures (when `CMakeCache.txt` is missing or `--reconfigure` is passed) and builds Box64 out-of-tree using the fast agent profile (`Ninja` + `mold` + `ccache` at `-O1 -g1`).

```bash
box64-triage build [OPTIONS]
```

### Options

| Flag | Type / Choices | Default | Description |
| :--- | :--- | :--- | :--- |
| `--box64-repo` | `PATH` | `$BOX64_REPO` | **Required.** Path to the Box64 Git checkout. |
| `--build-dir` | `PATH` | Auto (see table below) | Out-of-tree CMake build directory. |
| `--arch` | `x86_64`, `arm64`, `rv64`, `la64`, `ppc64le` | Host arch | Target Box64 architecture. |
| `--box32` | flag | `False` | Passes `-DBOX32=ON`, isolates default build dir with `_box32`, and validates Box32 support. |
| `--box32-binfmt` | flag | `False` | Passes `-DBOX32_BINFMT=ON` on **native** builds only (forced `-DBOX32_BINFMT=OFF` when cross-compiling). |
| `--cc` | `STR` | Auto-detected | Explicit C compiler (overrides auto-detected cross-compiler). |
| `--c-flags` | `STR` | `"-O1 -g1"` | Passed to **both** `CMAKE_C_FLAGS` and `CMAKE_C_FLAGS_RELWITHDEBINFO` (prevents CMake's `RelWithDebInfo` from silently overriding `-O1` with `-O2`). |
| `-j`, `--jobs` | `INT` | `os.cpu_count() or 4` | Parallel build jobs passed to `cmake --build <dir> -j<N>`. |
| `--reconfigure` | flag | `False` | Forces re-running CMake configure even if `CMakeCache.txt` already exists. |
| `--cmake-arg` | `STR` (repeatable) | `[]` | Raw extra CMake flag appended to the configure command (e.g. `--cmake-arg=-DBAD_SIGNAL=ON`). |
| `--format` | `text`, `json` | `text` | Output format (`json` emits `BuildResult.to_dict()`). |

### Default Build Directory & Toolchain Matrix

`default_build_dir(box32=..., arch=...)` isolates native, cross-arch, and Box32 builds so they never clobber one another's `CMakeCache.txt`:

| Host → Target | `--box32` | Default `--build-dir` | Architecture CMake Flags | Auto-Detected Cross-Compiler Candidates | `mold` Used? |
| :--- | :---: | :--- | :--- | :--- | :---: |
| Native (`arch == host`) | No | `/tmp/box64-build-agent` | Host arch flags (e.g. `-DLD80BITS=1 -DNOALIGN=1` on `x86_64`) | None (host `cc`) | Yes (if installed) |
| Native (`arch == host`) | Yes | `/tmp/box64-build-agent_box32` | Host arch flags + `-DBOX32=ON` | None (host `cc`) | Yes (if installed) |
| Cross → `arm64` | No / Yes | `/tmp/box64-build-arm64[_box32]` | `-DARM64=1` | `aarch64-linux-gnu-gcc-14`, `aarch64-linux-gnu-gcc` | **No** (disabled on cross) |
| Cross → `rv64` | No / Yes | `/tmp/box64-build-rv64[_box32]` | `-DRV64=1` | `riscv64-linux-gnu-gcc-14`, `riscv64-linux-gnu-gcc` | **No** (disabled on cross) |
| Cross → `la64` | No / Yes | `/tmp/box64-build-la64[_box32]` | `-DLARCH64=1` | `loongarch64-linux-gnu-gcc` | **No** (disabled on cross) |
| Cross → `ppc64le` | No / Yes | `/tmp/box64-build-ppc64le[_box32]` | `-DPPC64LE=1` | `powerpc64le-linux-gnu-gcc` | **No** (disabled on cross) |

> **Why `mold` is disabled on cross-compiles:** passing `-DWITH_MOLD=ON` / `-DCMAKE_EXE_LINKER_FLAGS=-fuse-ld=mold` breaks cross-GCC CMake compiler sanity checks on common Linux toolchains. On native builds, `-DWITH_MOLD=ON` is paired with `-fuse-ld=mold` so Box64 emits mold-compatible `-no-pie` / `--image-base` flags instead of GNU `ld`'s `-Ttext-segment`.

---

## Subcommand: `wine-env`

Generates a bash script that mounts or clones a clean base Wine prefix using copy-on-write and starts a persistent `wineserver` so repeated bisection runs avoid cold-boot overhead without mutating the base prefix.

```bash
box64-triage wine-env --prefix <CLEAN_PREFIX> --work <WORK_DIR> [OPTIONS]
```

| Flag | Type / Choices | Default | Description |
| :--- | :--- | :--- | :--- |
| `--prefix` | `PATH` | **Required** | Clean read-only base Wine prefix directory. |
| `--work` | `PATH` | **Required** | Scratch directory holding `merged/`, `upper/`, and `ovl_work/`. |
| `--mode` | `auto`, `overlayfs`, `reflink` | `auto` | `auto` uses `fuse-overlayfs` if on `PATH`, else falls back to `cp -a --reflink=auto`. |
| `--persist` | `INT` | `300` | Seconds passed to `wineserver -p<N>`. |
| `-o`, `--output` | `PATH` | stdout | Writes script to file with `0755` permissions; omits stdout emission. |

---

## Subcommand: `run`

Runs the full Phase 2 + Phase 3 automated RCA state machine on a failing guest command, writes `rca_report.md` and `rca_report.json` to `--out-dir`, and prints the report to stdout.

```bash
box64-triage run [OPTIONS] -- <TARGET_CMD> [ARGS...]
```

| Flag | Type / Choices | Default | Description |
| :--- | :--- | :--- | :--- |
| `--box64` | `PATH` | `<build-dir>/box64` if present, else `"box64"` | Path to the Box64 binary under test. |
| `--box64-repo` | `PATH` | `$BOX64_REPO` | Path to Box64 source checkout (enables Route A wrapper triage, Route B/C opcode-matrix lookup, and Box32 `x86lib` auto-injection). |
| `--build-dir` | `PATH` | `/tmp/box64-build-agent` | Fallback directory to locate `box64`, and rebuild target if `--auto-apply` is set. |
| `--out-dir` | `PATH` | `/tmp/box64-triage-out` | Directory where baseline logs, bisection logs, wrapper artifacts, and `rca_report.{md,json}` are written. |
| `--tools-root` | `PATH` | Sibling dir of `box64-triage` | Explicit parent directory containing sibling `box64-*` repositories. |
| `--arch` | `arm64`, `rv64`, `la64`, `ppc64le`, `x86_64` | `arm64` | Target Box64 architecture (used for QEMU wrapping, RV64/LA64/PPC64LE `NATIVEFLAGS=0` bisection, opcode-matrix lookup, and oracle invocation). |
| `--qemu` | `PATH` | Auto-detected | Explicit QEMU user-mode binary path. |
| `--qemu-cpu` | `STR` | None | Explicit QEMU `-cpu` string (or RV64 profile alias) forwarded to QEMU and `box64-dynarec-oracle`. |
| `--rv64-profile` | `STR` | `rvv256-zfa` (when wrapping RV64) | Named RV64 QEMU profile from `qemu.py` forwarded to QEMU and oracle. |
| `--sysroot` | `PATH` | Auto-detected (`/usr/<triple>`) | Sysroot passed to QEMU `-L`. |
| `--no-qemu` | flag | `False` | Disables automatic QEMU-user wrapping for cross-arch binaries. |
| `--nativeflags` | `0`, `1` | None | Forwarded as `--nativeflags` to `box64-dynarec-oracle` when `--run-oracle` is enabled. |
| `--support-header` | `PATH` | None | Optional C support header passed to `wrapperhelper` on Route A. |
| `--env` | `KEY=VAL` (repeatable) | `[]` | Extra environment variable overrides injected into baseline and bisection runs. |
| `--timeout` | `FLOAT` | `60.0` | Per-invocation subprocess timeout in seconds. |
| `--run-oracle` | flag | `False` | On Route B crashes with captured opcode hex, invokes `box64-dynarec-oracle --hex <bytes>`. |
| `--auto-apply` | flag | `False` | On Route A, appends solved **trivial** missing primitives to `wrapped*_private.h`, runs `rebuild_wrappers[_32].py`, rebuilds `--build-dir`, and retests the reproducer. |
| `--skip-bisect` | flag | `False` | Skips Step 2 flag-matrix bisection (non-wrapper/non-mmap32 failures route directly to Route C). |
| `--format` | `markdown`, `json` | `markdown` | Stdout format (both `rca_report.md` and `rca_report.json` are always saved to `--out-dir`). |
| `-- <cmd...>` | positional (`REMAINDER`) | **Required** | Failing guest binary and its arguments. Leading `--` is stripped automatically. |

---

## Subcommand: `wrapper-flow`

Runs Phase 3 wrapper triage directly against a saved Box64 stderr log (without re-running the failing application). Emits `WrapperPipelineResult.to_dict()` as pretty JSON to stdout.

```bash
box64-triage wrapper-flow --log <STDERR_LOG> --box64-repo <REPO> [OPTIONS]
```

| Flag | Type / Choices | Default | Description |
| :--- | :--- | :--- | :--- |
| `--log` | `PATH` | **Required** | Path to captured Box64 stderr log. |
| `--box64-repo` | `PATH` | `$BOX64_REPO` | **Required.** Path to Box64 checkout. |
| `--out-dir` | `PATH` | `/tmp/box64-triage-wrapper` | Working directory for merged headers and `/tmp` `wrapperhelper` build. |
| `--tools-root` | `PATH` | Sibling dir | Explicit directory containing sibling `box64-*` repos. |
| `--support-header` | `PATH` | Auto for `libc.so*` | Optional C header declaring missing symbols for `wrapperhelper`. |
| `--bits` | `32`, `64` | Auto-detected from log | Forces 32-bit (`src/wrapped32/`, `wrapperhelper -32`) or 64-bit wrapper resolution. |
| `--arch` | `arm64`, `rv64`, `la64`, `ppc64le`, `x86_64` | None | Target architecture; non-ARM64 LP64 targets (`rv64`, `la64`, `ppc64le`) emit an explicit ABI review note because upstream `wrapperhelper` models `aarch64` LP64. |
| `--so-search-dir` | `PATH` (repeatable) | `[]` | Extra host directories forwarded to `box64-wrapper-diff from-log --so-search-dir`. |
| `--auto-apply` | flag | `False` | Appends solved trivial missing stubs, runs `rebuild_wrappers[_32].py`, and rebuilds `--build-dir`. |
| `--build-dir` | `PATH` | `/tmp/box64-build-agent` | Build directory rebuilt when `--auto-apply` modifies headers. |

---

## Subcommand: `rv64-profiles`

Lists and probes all built-in RV64 QEMU CPU profiles in `qemu.py` against the local `qemu-riscv64` binary.

```bash
box64-triage rv64-profiles [--qemu <PATH>] [--format text|json]
```

| Flag | Type / Choices | Default | Description |
| :--- | :--- | :--- | :--- |
| `--qemu` | `PATH` | `qemu-riscv64-static` / `qemu-riscv64` on `PATH` | Explicit QEMU binary to probe. |
| `--format` | `text`, `json` | `text` | `text` prints the detected QEMU binary/version plus one line per profile; `json` prints the `probe_all_rv64_profiles()` dictionary (`qemu_bin`, `qemu_version`, `default_profile`, `profiles[]`). |

---

## Subcommand: `ab`

Forwards instruction-level A/B binary diffs (`--box64` vs. `--box64-b`), multi-profile RV64 extension sweeps (`--rv64-profiles`), Box32 presets (`--box32-preset`), and 3-way `#3527` (`SPILL_NF_REGISTERS`) cosimulation directly to `box64-dynarec-oracle`, printing its JSON report and propagating its exit code (`0` pass/skip, `1` fail, `2` error).

```bash
box64-triage ab (--asm <ASM> | --hex <HEX> | --box32-preset <PRESET>) [OPTIONS]
```

| Flag | Type / Choices | Default | Description |
| :--- | :--- | :--- | :--- |
| `--asm` | `STR` | Mutually exclusive (1 required) | Intel-syntax x86_64 / i386 assembly snippet. |
| `--hex` | `STR` | Mutually exclusive (1 required) | Raw machine-code hex bytes. |
| `--box32-preset` | `flags32`, `tls_gs`, `x87_fpu` | Mutually exclusive (1 required) | Expands to a curated 32-bit Box32 snippet and implies `--box32`. |
| `--box32`, `--m32` | flag | `False` | Forwards `--m32` to `box64-dynarec-oracle`. |
| `--arch` | `rv64`, `arm64`, `la64`, `ppc64le`, `x86_64` | `rv64` | Target host architecture (`x86_64` maps to `--arch native` in the oracle). |
| `--box64` | `PATH` | `<build-dir>/box64` or `"box64"` | Primary Box64 binary (A). |
| `--box64-b` | `PATH` | None | Candidate Box64 binary (B) for A/B diffing (`emitted_inst_delta`, `ab_verdict`). |
| `--build-dir` | `PATH` | `/tmp/box64-build-rv64` | Fallback build directory to locate `--box64`. |
| `--tools-root` | `PATH` | Sibling dir | Directory containing sibling `box64-*` repos. |
| `--qemu-cpu` | `STR` | None | Explicit QEMU `-cpu` string forwarded to oracle. |
| `--rv64-profile` | `STR` | None | Single oracle RV64 profile name (e.g. `vlen256_zfa`). |
| `--rv64-profiles` | `STR` | None | Multi-profile sweep spec (`default`, `all`, or comma-separated oracle profile names). |
| `--nativeflags` | `0`, `1` | None | Forwarded as `--nativeflags`. |
| `--no-dynarec-test` | flag | `False` | Forwarded as `--no-dynarec-test` (typically paired with `--compare-native`). |
| `--cosim-3527` | flag | `False` | Runs the 3-way `#3527` (`SPILL_NF_REGISTERS`) diagnostic matrix. |
| `--seed` | `INT` | None | Single PRNG seed for deterministic register initialization. |
| `--seeds` | `STR` | None | Batch seed spec (e.g. `5`, `1,7,42`, `10..15`). |
| `--fp-edges` | flag | `False` | Enables curated IEEE-754 FP edge-case sweep. |
| `--fp-precision` | `f32`, `f64`, `both` | `both` | Precision set forwarded with `--fp-edges`. |
| `--rounding-modes` | flag | `False` | Sweeps all 4 MXCSR rounding modes (RNE, RDN, RUP, RTZ). |
| `--compare-native` | flag | `False` | Compares Box64 final register/memory state against native x86_64 silicon. |
| `--ignore-mxcsr-flags` | flag | `False` | Masks sticky MXCSR exception bits (0–5) during `--compare-native`. |
| `--scratch-reg` | `STR` | None | Points a GPR at the center of a 4 KB writable scratch buffer. |
| `-j`, `--jobs` | `INT` | Oracle default (`min(4, cpu_count)`) | Parallel worker threads forwarded to `box64-dynarec-oracle --jobs`. |
| `--timeout` | `FLOAT` | `120.0` | Overall oracle subprocess timeout in seconds. |
| `--compact` | flag | `False` | Emits single-line compact JSON instead of indented JSON. |

---

## Subcommand: `bench`

Standalone runtime & codegen profiler / A/B benchmark harness supporting two modes:

1. **Micro-kernel codegen & A/B suite** (no `-- <cmd>`): runs curated x86_64 and Box32 kernels (`alu_flags_loop`, `sse_fma_vec`, `avx2_shuffle_perm`, `fp_rounding_zfa`, `bitmanip_cond`, `lock_atomic_cas`, `rep_string_ops`, `call_ret_chain`, `box32_x87_stack`) through `box64-dynarec-oracle`, gating on correctness (`status == "pass"`) and reporting host instruction counts, `vsetvli`/RVV/branch/fence/memory op counts, native bytes, and A/B `codegen_deltas`.
2. **Macro workload profiler** (`-- <cmd...>`): runs a real guest binary under Box64 A (and optional Box64 B), executes a streaming `BOX64_DYNAREC_MISSING=1` + `BOX64_DYNAREC_DUMP=1` profiling pass to capture ranked interpreter-fallback opcodes and emitted JIT block statistics (`block_count`, `native_bytes`, `x86_bytes`, `expansion_ratio`, `table64_bytes`, `callrets_bytes`), optionally counts QEMU TCG instructions (`libinsn.so`) or bare-metal `perf stat` counters, and records median/min/max wall-clock timings across `--runs N`.

```bash
# Micro-kernel A/B codegen benchmark (RV64)
box64-triage bench --arch rv64 --box64 /tmp/box64-build-rv64/box64 --box64-b /path/to/candidate/box64 \
  --rv64-profile vlen256_zfa --nativeflags 0 --kernels all

# Macro workload profile (ranked missing-opcode fallbacks, block bytes, median wall time)
box64-triage bench --arch rv64 --box64 /tmp/box64-build-rv64/box64 --rv64-profile vlen256_zfa \
  --runs 3 -- /path/to/workload [args...]
```

| Flag | Type / Choices | Default | Description |
| :--- | :--- | :--- | :--- |
| `--list-kernels` | flag | `False` | List all built-in micro-kernels and exit. |
| `--kernels` | `STR` | `default` | Micro-kernel selection (`default`, `all`, or comma-separated kernel names). |
| `--box32` | flag | `False` | Include Box32 32-bit micro-kernels (`box32_x87_stack`) when using `--kernels default`. |
| `--arch` | `rv64`, `arm64`, `la64`, `ppc64le`, `x86_64` | `rv64` | Target Box64 architecture. |
| `--box64` | `PATH` | `<build-dir>/box64` or `"box64"` | Primary Box64 binary (A). |
| `--box64-b` | `PATH` | None | Candidate Box64 binary (B) for side-by-side A/B comparison. |
| `--build-dir` | `PATH` | `/tmp/box64-build-rv64` | Fallback build directory for `--box64`. |
| `--box64-repo` | `PATH` | `$BOX64_REPO` | Optional Box64 checkout (auto-sets `BOX64_LD_LIBRARY_PATH=<repo>/x86lib` for Box32 macro guests). |
| `--tools-root` | `PATH` | Sibling dir | Directory containing sibling `box64-*` repos. |
| `--qemu` / `--qemu-cpu` / `--rv64-profile` / `--rv64-profiles` / `--sysroot` / `--no-qemu` | various | Auto-detected | Cross-arch QEMU wrapping and RV64 extension profile controls. |
| `--qemu-plugin` | `PATH` | Auto-detect `libinsn.so` | Optional QEMU TCG instruction-counting plugin (`-plugin <so> -d plugin`). |
| `--perf` | flag | `False` | Wrap timed macro runs with `perf stat -x,` (bare-metal Linux hosts with `perf` installed). |
| `--runs` / `--warmup` | `INT` | `3` / `1` | Number of measured timed macro runs and untimed warmup runs per binary. |
| `--no-profile-pass` | flag | `False` | Skip the `BOX64_DYNAREC_MISSING=1` + `BOX64_DYNAREC_DUMP=1` profiling pass on macro runs. |
| `--nativeflags` / `--no-dynarec-test` / `--no-compare-native` / `--strict-mxcsr-flags` | various | `None` / `False` | Micro-kernel oracle verification flags. |
| `-j`, `--jobs` | `INT` | Oracle default | Parallel worker threads forwarded to `box64-dynarec-oracle --jobs`. |
| `--env` | `KEY=VAL` (repeatable) | `[]` | Extra environment overrides for macro runs. |
| `--format` | `markdown`, `json` | `markdown` | Stdout report format (`--compact` emits single-line JSON). |
| `-o`, `--out` | `PATH` | None | Optional path to save the structured JSON report while printing Markdown to stdout. |
| `-- <cmd...>` | positional (`REMAINDER`) | None | Switches `bench` from micro-kernel mode into macro workload profiling mode. |

---

## `rca_report.json` Schema

Every `box64-triage run` writes `<out-dir>/rca_report.json` with the following top-level structure (`TriageBundle.to_dict()` + file paths):

```json
{
  "route": "route_b_dynarec_bug",
  "guest_arch": "x86_64",
  "mode": "box64",
  "notes": [],
  "repro_command": "BOX64_LOG=1 BOX64_SHOWSEGV=1 /path/to/box64 /path/to/app",
  "baseline": {
    "command": ["/path/to/box64", "/path/to/app"],
    "env_overrides": {"BOX64_LOG": "1", "BOX64_SHOWSEGV": "1", "BOX64_NOBANNER": "1"},
    "returncode": 139,
    "duration_seconds": 0.142,
    "timed_out": false,
    "stdout_log": "/tmp/out/baseline.stdout.log",
    "stderr_log": "/tmp/out/baseline.stderr.log",
    "classification": {
      "signal_kind": "crash_signal",
      "returncode": 139,
      "timed_out": false,
      "crash_signal": "SIGSEGV",
      "faulting_rip": "0x402000",
      "faulting_eip": null,
      "faulting_symbol": "movntdqa_loop",
      "fault_addr": "0x0",
      "faulting_opcode_hex": "66 0F 38 2A 07 90 90 90",
      "faulting_opcode_text": null,
      "registers": {"RAX": "0x0000000000000000"},
      "missing_symbols": [],
      "dlopen_failures": [],
      "native_wrapped_libs": [],
      "unimplemented_opcode": false,
      "mmap_32bit_exhaustion": false,
      "mmap_32bit_notes": []
    }
  },
  "bisect": {
    "is_dynarec_bug": true,
    "masking_flags": ["DYNAREC=0", "STRONGMEM=2"],
    "likely_subsystem": "memory_ordering_strongmem",
    "entries": [
      {
        "label": "DYNAREC=0",
        "env_overrides": {"BOX64_DYNAREC": "0"},
        "description": "Interpreter-only isolation (DynaRec disabled)",
        "returncode": 0,
        "passed": true,
        "timed_out": false,
        "duration_seconds": 0.011,
        "stderr_log": "/tmp/out/bisect/bisect_1_dynarec_0.stderr.log"
      }
    ]
  },
  "wrapper_result": null,
  "dynarec_result": {
    "decoded_prefix": "660F38",
    "decoded_opcode": "2A",
    "matrix_locate": { "...": "raw JSON from box64-opcode-matrix locate" },
    "oracle_report": null,
    "notes": []
  },
  "report_md": "/tmp/out/rca_report.md",
  "report_json": "/tmp/out/rca_report.json"
}
```

On **Route A** (`route_a_wrapper_gap`), `bisect` and `dynarec_result` are `null`, and `wrapper_result` is populated with `log_triage`, `candidates[]`, `merged_headers`, `wrapperhelper_ran`, `wrapperhelper_notes`, `auto_applied`, `rebuild_seconds`, and `repro_cleared`.

---

## `box64-triage bench --compare-json`

Compare two previously saved `bench` JSON reports (micro-kernel or macro workload) without re-running QEMU or Box64:

```bash
box64-triage bench --compare-json /tmp/base.json /tmp/cand.json [--format markdown|json] [-o /tmp/diff.json]
```

Micro-kernel runs also parallelize across kernels automatically when `-j N` (`N > 1`) is specified while preserving kernel order.

---

## `box64-triage pr-test`

Automate out-of-tree exact-base vs. PR-head regression testing without modifying your local Box64 checkout:

```bash
box64-triage pr-test \
  --pr <NUMBER> \
  --box64-repo /path/to/box64 \
  [--arch rv64|arm64|x86_64] \
  [--box32] \
  [--ctest-regex <REGEX> | --skip-ctest] \
  [--asm "<SNIPPET>" | --box32-preset x87_fpu] \
  [--bench-kernels default] \
  [--format markdown|json] [-o /tmp/pr_report.json]
```

Key flags:
- `--pr <NUMBER>` / `--remote-url <URL>`: fetches `pull/<N>/head` into an isolated shared clone under `--work-dir` (default `/tmp/box64-pr-test-pr-<N>`).
- `--base-ref` / `--head-ref`: compare any two local git refs/commits offline instead of fetching a GitHub PR.
- Builds both exact base (`merge-base` or `HEAD^1`) and PR head via `Ninja` + `ccache`, runs `ctest --output-on-failure` on both to flag `newly_failed` / `newly_fixed` tests, and optionally runs `ab` or `bench` A/B diffs.

