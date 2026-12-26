# box64-triage

Thin, zero-dependency orchestration layer that routes failing [Box64](https://github.com/ptitSeb/box64) runs automatically into the companion Box64 tool suite—[box64-wrapper-diff](https://github.com/m1m1k4tz/box64-wrapper-diff), [box64-opcode-matrix](https://github.com/m1m1k4tz/box64-opcode-matrix), and [box64-dynarec-oracle](https://github.com/m1m1k4tz/box64-dynarec-oracle)—paired with a fast incremental agent build profile (`Ninja` + `mold` + `ccache` at `-O1 -g1`).

Zero third-party Python dependencies (Python 3.10+ stdlib only) and **read-only against your Box64 checkout by default** (mutations happen only in `/tmp/` unless `--auto-apply` is explicitly enabled).

## Pipeline Overview

### Phase 1: Fast Incremental Agent Build & Warm Wine Prefix
- **`box64-triage build`**: Configures an out-of-tree `build_agent` (`-G Ninja`, `-DWITH_MOLD=ON`, `-DCMAKE_EXE_LINKER_FLAGS=-fuse-ld=mold`, `-DCMAKE_C_COMPILER_LAUNCHER=ccache`, `-DCMAKE_C_FLAGS="-O1 -g1"`), bringing incremental wrapper/DynaRec edits to ~1–3 seconds while keeping stack traces readable.
- **`box64-triage wine-env`**: Generates a copy-on-write (`fuse-overlayfs` or `cp --reflink=auto` btrfs/xfs) Wine prefix + persistent `wineserver -p` environment script so Wine/WoW64/Box64EC triage runs skip cold-boot overhead.

### Phase 2: Unified Agentic RCA Router (`box64-triage run`)

| Step | Automated Action | Signal / Outcome | Next Route |
| :--- | :--- | :--- | :--- |
| **1. Baseline Capture** | Runs with `BOX64_LOG=1` & `BOX64_SHOWSEGV=1` (full stderr to disk, tailing last 80 lines) | `Error: Symbol ... not found` or `Cannot dlopen` | **Route A: Wrapper Gap** |
| **2. Flag-Matrix Bisection** | Sweeps `DYNAREC=0` → `STRONGMEM=2` → `SAFEFLAGS=2` → (`NATIVEFLAGS=0` on RV64/LA64/PPC64LE) → `BIGBLOCK=0` | Passes with `DYNAREC=0`, fails with default DynaRec | **Route B: DynaRec Bug** |
| **3. Tool Dispatch** | Dispatches to `box64-wrapper-diff` + `wrapperhelper` (Route A) or `box64-opcode-matrix` + `box64-dynarec-oracle` (Route B) | Trivial vs. complex wrapper / opcode status + oracle diff | **RCA Bundle** |
| **4. Context Packaging** | Bundles failing RIP, decoded opcode, bisection table, tool findings, and repro command into `rca_report.md` (<4k tokens) + `rca_report.json` | Compact high-signal root cause | Human / Agent Fix |

### RV64 Cross-Build, QEMU Auto-Wrapping & A/B Harness (`box64-triage rv64-profiles` / `ab`)
- **Cross-compile auto-detection**: `box64-triage build --arch rv64` (or `arm64`/`la64`/`ppc64le`) auto-detects the cross-compiler (e.g. `riscv64-linux-gnu-gcc`), disables `mold` when cross-compiling, and overrides `CMAKE_C_FLAGS_RELWITHDEBINFO` so `-O1 -g1` is preserved instead of falling back to `-O2 -g`.
- **Transparent QEMU-user wrapping**: `box64-triage run` inspects the Box64 binary's ELF `e_machine` header and wraps cross-arch binaries with `qemu-riscv64` / `qemu-aarch64` automatically (override with `--qemu`, `--qemu-cpu`, `--rv64-profile`, `--sysroot`, or `--no-qemu`).
- **`box64-triage rv64-profiles`**: Lists and probes local `qemu-riscv64` support for named RV64 CPU profiles (VLEN=128/256, `Zba`/`Zbb`/`Zbs`, `Zfa`, `Zacas`).
- **`box64-triage ab`**: Forwards A/B binary comparisons, RV64 profile matrix sweeps, and 3-way `#3527` (`SPILL_NF_REGISTERS`) nativeflags cosim checks directly to `box64-dynarec-oracle`.

### Phase 3: End-to-End Wrapper Addition Pipeline (`box64-triage wrapper-flow`)
1. Parses Box64 stderr via `box64-wrapper-diff from-log --format json` to identify the host `.so`, `wrapped*_private.h`, and whether each missing symbol is absent or already commented (`//GO`).
2. Stages merged stubs into `/tmp/` via `box64-wrapper-diff merge` and (when a C support header is provided) compiles `wrapperhelper` in `/tmp/` to solve signatures automatically.
3. Separates **trivial primitives** (`GO`, `GOW`, `DATA`, `DATAV`) from **complex wrappers** (`GOM`, `DATAM`, callbacks, struct translations—extracting C declaration hints). Opt-in `--auto-apply` applies trivial primitives, rebuilds `build_agent` via Ninja, and re-runs the reproducer.

## Quick Start

```bash
# 1. Configure & build fast out-of-tree build_agent (Ninja + mold + ccache at -O1 -g1)
./scripts/box64_triage.py build --box64-repo /path/to/box64 --build-dir /tmp/box64-build-agent

# 2. Run automated RCA triage on a failing guest command
./scripts/box64_triage.py run \
  --box64 /tmp/box64-build-agent/box64 \
  --box64-repo /path/to/box64 \
  --out-dir /tmp/triage-out \
  -- /path/to/failing_app --arg1

# 3. Run Phase 3 wrapper triage directly on a saved crash log
./scripts/box64_triage.py wrapper-flow \
  --log /tmp/triage-out/baseline.stderr.log \
  --box64-repo /path/to/box64 \
  --support-header /path/to/support.h

# 4. Generate a CoW Wine prefix + warm wineserver helper script
./scripts/box64_triage.py wine-env --prefix ~/.wine-clean --work /tmp/wine-triage -o /tmp/warm_wine.sh

# 5. Cross-compile RV64 Box64 (auto-detects riscv64-linux-gnu-gcc, preserves -O1 -g1)
./scripts/box64_triage.py build --box64-repo /path/to/box64 --build-dir /tmp/box64-build-rv64 --arch rv64

# 6. Probe local qemu-riscv64 support for named RV64 CPU extension profiles
./scripts/box64_triage.py rv64-profiles

# 7. Triage a cross-compiled RV64 binary transparently under qemu-riscv64
./scripts/box64_triage.py run \
  --arch rv64 \
  --rv64-profile rvv256-zfa \
  --box64 /tmp/box64-build-rv64/box64 \
  --box64-repo /path/to/box64 \
  --run-oracle \
  --out-dir /tmp/triage-rv64 \
  -- /path/to/failing_app

# 8. Sweep RV64 extension profiles or A/B compare two Box64 binaries
./scripts/box64_triage.py ab \
  --arch rv64 \
  --box64 /tmp/box64-build-rv64/box64 \
  --rv64-profiles vlen128,vlen256,vlen256_zfa \
  --asm "roundsd xmm0, xmm1, 0" \
  --compare-native --ignore-mxcsr-flags

# 9. Run the 3-way #3527 (SPILL_NF_REGISTERS) nativeflags cosim check
./scripts/box64_triage.py ab \
  --arch rv64 \
  --box64 /tmp/box64-build-rv64/box64 \
  --rv64-profile vlen256_zfa \
  --asm "test rax, rax; jz 1f; mov rbx, 1; 1: nop" \
  --cosim-3527 --compare-native

# 10. Build a separate Box32 profile (defaults to /tmp/box64-build-agent_box32)
./scripts/box64_triage.py build --box64-repo /path/to/box64 --box32 --arch rv64

# 11. Triage a 32-bit i386 guest (auto-detects ELFCLASS32, injects x86lib, parses EIP, routes wrapped32/)
./scripts/box64_triage.py run \
  --box64 /tmp/box64-build-agent_box32/box64 \
  --box64-repo /path/to/box64 \
  --out-dir /tmp/triage-box32 \
  -- /path/to/game_i386

# 12. Run 32-bit Box32 cosimulation presets (x87_fpu, tls_gs, flags32) or custom --m32 snippets
./scripts/box64_triage.py ab \
  --arch rv64 \
  --box64 /tmp/box64-build-rv64_box32/box64 \
  --box32-preset x87_fpu

# 13. Run micro-kernel codegen & A/B benchmarks in parallel (gating correctness + RVV/branch/fence/byte deltas)
./scripts/box64_triage.py bench \
  --arch rv64 \
  --box64 /tmp/box64-build-rv64/box64 \
  --box64-b /tmp/box64-build-rv64-opt/box64 \
  --rv64-profile vlen256_zfa \
  --nativeflags 0 \
  -j 4 \
  -o /tmp/bench_rv64.json

# 13b. Benchmark quick-win targets (ARM64 FMA3 gaps, aligned_atomics, Zfa scalar round, YMM upper-zero, RSP merge) with --env overrides
./scripts/box64_triage.py bench \
  --arch rv64 \
  --box64 /tmp/box64-build-rv64/box64 \
  --kernels quickwins \
  --rv64-profile vlen256_zfa \
  --nativeflags 0 \
  --env BOX64_DYNAREC_ALIGNED_ATOMICS=1 \
  -j 4

# 14. Diff two saved baseline/candidate benchmark JSON reports offline
./scripts/box64_triage.py bench --compare-json /tmp/bench_base.json /tmp/bench_cand.json

# 15. Profile a real guest binary (missing-opcode hotspots, emitted block stats, median wall time)
./scripts/box64_triage.py bench \
  --arch rv64 \
  --box64 /tmp/box64-build-rv64/box64 \
  --rv64-profile vlen256_zfa \
  --runs 3 \
  -- /path/to/benchmark_app --iters 1000

# 16. Automate out-of-tree exact-base vs. PR-head regression testing (build + ctest + optional bench/AB)
./scripts/box64_triage.py pr-test \
  --pr 4962 \
  --box64-repo /path/to/box64 \
  --box32 \
  --ctest-regex "test0[1-9]"

# 17. Run reusable Box32 (i386) runtime regression probes (mmap32, time64, float128/strtold)
./scripts/box64_triage.py box32-test \
  --arch x86_64 \
  --box64 /tmp/box64-build-agent_box32/box64 \
  --box64-repo /path/to/box64
```

Or install as a CLI command:

```bash
pip install -e .
box64-triage --help
```

## PR Regression Testing Examples (`box64-triage pr-test`)

`box64-triage pr-test` automates out-of-tree **exact-base vs. PR-head** verification without ever modifying or switching branches in your main Box64 checkout. It creates isolated shared clones under `/tmp/`, builds both commits with `Ninja` + `ccache` (`-O1 -g1`), diffs `ctest` results to isolate `newly_failed` / `newly_fixed` tests, and optionally runs `box64-dynarec-oracle` A/B or `bench` micro-kernel comparisons.

### 1. Regression-Test an Upstream Box32 PR (`ctest` Base vs. Head Diff)
Verify a Box32 wrapper/loader PR (such as `ptitSeb/box64#4962`) against its exact base commit without pre-existing test noise:
```bash
./scripts/box64_triage.py pr-test \
  --pr 4962 \
  --box64-repo /path/to/box64 \
  --box32 \
  --ctest-regex "test0[1-9]|test1[0-9]" \
  -j "$(nproc)"
```

### 2. Verify an RV64 DynaRec Fix Across VLEN & Extension Profiles
Cross-compile both exact base and PR head for RV64 and A/B-verify a specific x86_64 instruction across `vlen128`, `vlen256`, and `vlen256_zfa` under `qemu-riscv64`:
```bash
./scripts/box64_triage.py pr-test \
  --pr 4957 \
  --box64-repo /path/to/box64 \
  --arch rv64 \
  --skip-ctest \
  --rv64-profiles vlen128,vlen256,vlen256_zfa \
  --nativeflags 0 \
  --asm "dppd xmm0, xmm1, 0x33"
```

### 3. Gate an Optimization PR on Correctness + Emitted Codegen Deltas
Ensure an RV64/ARM64 optimization PR stays bit-identical on curated micro-kernels while reporting exact `Δ host insts`, `Δ vsetvli`, `Δ branches`, `Δ fences`, and `Δ native bytes`:
```bash
./scripts/box64_triage.py pr-test \
  --pr 5001 \
  --box64-repo /path/to/box64 \
  --arch rv64 \
  --skip-ctest \
  --rv64-profile vlen256_zfa \
  --nativeflags 0 \
  --bench-kernels default \
  -j 4 \
  -o /tmp/pr5001_bench.json
```

### 4. Compare Local Branches or Commits Offline (Before Opening a PR)
Test a local feature branch against `main` (or any two commits) without fetching from GitHub:
```bash
./scripts/box64_triage.py pr-test \
  --box64-repo /path/to/box64 \
  --base-ref main \
  --head-ref my-rv64-fix \
  --arch rv64 \
  --box32 \
  --skip-ctest \
  --box32-preset x87_fpu
```

### 5. Pipe PR Regression Output into Signal-Only CI RCA (`box64-ci-rca`)
Save structured JSON with `-o` and strip all noise (including pre-existing base failures) via [box64-ci-rca](https://github.com/m1m1k4tz/box64-ci-rca):
```bash
./scripts/box64_triage.py pr-test \
  --pr 4962 \
  --box64-repo /path/to/box64 \
  --box32 \
  --format json \
  -o /tmp/pr_test.json

box64-ci-rca extract /tmp/pr_test.json --annotations --fail-on-error
```

## Box32 Support
- **`build --box32` / `--box32-binfmt`**: Appends `-DBOX32=ON` (and `-DBOX32_BINFMT=ON` on native builds only, forced `OFF` on cross-compiles), isolates the default build directory to `*_box32`, and warns early if a target architecture (such as `ppc64le`) lacks Box32 DynaRec tables.
- **Automatic `ELFCLASS32` (`EM_386`) guest triage**: `run` tags `rca_report.json`/`rca_report.md` with `"guest_arch": "i386"`, `"mode": "box32"`, verifies the Box64 binary includes Box32 support, auto-sets `BOX64_LD_LIBRARY_PATH=<repo>/x86lib` when unset, extracts 32-bit `EIP` / `EAX`–`EDI` registers, routes 32-bit `MAP_32BIT` / `>0xc0000000` exhaustion to `route_d_box32_mmap_exhaustion`, and adds `BOX64_DYNAREC_ALIGNED_ATOMICS=1` to Step 2 bisection.
- **Box32 wrapper routing (`src/wrapped32/`) & `-32` fallback solving**: `wrapper-flow` passes `--bits 32` for Box32 logs, resolves headers under `src/wrapped32/`, runs `wrapperhelper -32` in `/tmp/` (falling back automatically to a minimal stdlib header if `example-libc.h` fails to parse due to missing optional deps like `event.h`), emits an explicit ABI review note when `--arch rv64`/`la64`/`ppc64le` is passed, and flags 32-to-64 ABI-sensitive signatures (`**`, `long`, `size_t`, `time_t`, structs) as `complex` (`GOM`/`DATAM`) instead of trivial `GO` stubs.
- **`ab --box32` / `--m32` & `--box32-preset`**: Forwards `--m32` to `box64-dynarec-oracle` and includes built-in presets for `x87_fpu`, `tls_gs`, and `flags32`.
- **`box32-test` runtime regression suite**: Compiles and executes self-contained i386 C probes (`mmap32_boundary`, `time64_stat_utimens`, `time64_mktime_ctime`, `float128_convert`, `strtold_convert`, `madvise_subpage`, `mmap2_pgoff`) under Box64/QEMU with optional `--box64-b` A/B verdicts.

## Use Cases for Maintainers

### General
- **Triage incoming GitHub crash reports in one command**: Point `box64-triage run` at a failing app or reproducer to automatically capture `BOX64_LOG=1`/`BOX64_SHOWSEGV=1`, classify whether it is a missing wrapper (Route A) or DynaRec bug (Route B), bisect `DYNAREC=0` / `STRONGMEM=2` / `SAFEFLAGS=2` / `BIGBLOCK=0`, and emit a compact `rca_report.md` ready to paste into an issue comment.
- **Separate wrapper gaps from DynaRec bugs quickly**: When a game or app crashes with `Symbol ... not found` or `Cannot dlopen`, `wrapper-flow` identifies the host `.so`, checks whether the symbol is missing or commented out (`//GO`), stages stubs in `/tmp/`, and flags complex wrappers (`GOM`/`DATAM`, callbacks, struct conversions) that need human review—without modifying your checkout.
- **Automate exact-base vs. PR-head regression testing**: Run `box64-triage pr-test --pr <N> --box64-repo /path/to/box64` to clone both commits into isolated `/tmp/` workspaces, build with `Ninja` + `ccache`, diff `ctest` failures (`newly_failed` / `newly_fixed`), and optionally gate on oracle A/B or `bench` codegen deltas—without touching your main checkout.
- **Fast Wine / WoW64 repro loops**: Use `box64-triage wine-env` to spin up a throwaway CoW overlay prefix with a warm `wineserver`, avoiding cold-boot overhead when iterating on Windows game reports.

### 32-bit (Box32) Specific
- **Triage legacy 32-bit Linux & non-WoW64 Wine games automatically**: `box64-triage run` detects `ELFCLASS32` / `EM_386` binaries, verifies the target `box64` has Box32 compiled in, auto-injects `BOX64_LD_LIBRARY_PATH=<repo>/x86lib`, and parses 32-bit `EIP` / `EAX`–`EDI` registers from `BOX64_SHOWSEGV=1` logs.
- **Avoid misclassifying 32-bit `MAP_32BIT` / `>0xc0000000` exhaustion as DynaRec bugs**: Address-space failures (like `#4951`'s `box_mmap` upper-limit issues) route directly to `route_d_box32_mmap_exhaustion`, while Step 2 bisection adds `BOX64_DYNAREC_ALIGNED_ATOMICS=1` to catch unaligned `LOCK` prefixes in 32-bit games.
- **Automate `src/wrapped32/` stub triage safely without upstream changes**: `wrapper-flow --bits 32` (with `--arch rv64` when targeting RISC-V) stages merged headers in `/tmp/`, solves via `wrapperhelper -32` with an automatic stdlib fallback header when `event.h` isn't installed, and flags `**`, `long`, `size_t`, `time_t`, and `struct` signatures as `complex` (`GOM`/`DATAM`) so naive `GO` stubs can't silently corrupt 32-to-64 calls.
- **Smoke-test Box32 edge cases with `ab --box32-preset`**: Quickly exercise `x87_fpu`, `tls_gs`, and `flags32` (`pushfd`/`popfd`) snippets across 32-bit Box32 builds.

### RISC-V (RV64) Specific
- **Review and iterate on RV64 PRs without physical boards**: `box64-triage pr-test --pr <N> --arch rv64` (or `build --arch rv64`) cross-compiles cleanly with `riscv64-linux-gnu-gcc` (preserving `-O1 -g1`), and `run`/`ab`/`bench` auto-detect the ELF `e_machine` header and wrap execution under `qemu-riscv64`.
- **Catch `VLEN=128` vs. `VLEN=256` & extension-gated regressions**: Run `box64-triage ab --rv64-profiles vlen128,vlen256,vlen256_zfa` to test a PR across StarFive/Milk-V-class (`VLEN=128`), SpacemiT/BPI-F3-class (`VLEN=256`), and Zfa/non-Zfa targets in a single sweep.
- **Isolate RV64 `NATIVEFLAGS` / `#3527` failures**: Route B bisection automatically inserts `NATIVEFLAGS=0` on RV64/LA64/PPC64LE, and `box64-triage ab --cosim-3527` distinguishes `env.c` forcing `nativeflags=0` under `BOX64_DYNAREC_TEST` from real `SPILL_NF_REGISTERS` divergence.
- **Pre-screen board-specific extension bugs**: Run `box64-triage rv64-profiles` to see which extensions your local QEMU supports (`Zba`/`Zbb`/`Zbc`/`Zbs`, `Zfa`, `Zicond`, `Zvkned`, `Zacas`) before filing or reviewing hardware-dependent issues.

## Documentation

Detailed guides covering internals, CLI schemas, heuristics, Box32, RV64 cross-builds, and troubleshooting live in [`docs/`](docs/):

| Guide | Contents |
| :--- | :--- |
| [Architecture & Design](docs/ARCHITECTURE.md) | Module map, unified RCA state machine (Routes A–D + `passed`), companion tool discovery, output tree, 4k-token budget, and Python API. |
| [CLI & JSON Schema Reference](docs/CLI_REFERENCE.md) | Every subcommand (`build`, `wine-env`, `run`, `wrapper-flow`, `rv64-profiles`, `ab`, `bench`, `pr-test`), all flags/defaults/exit codes, CMake matrix, and `rca_report.json` schema. |
| [Classification & Bisection](docs/CLASSIFICATION_AND_BISECTION.md) | Step 1 log regexes and signal priority, x86/VEX prefix-opcode decoder, Step 2 flag-sweep matrices, early-stop rule, and subsystem inference. |
| [Wrapper Pipeline & Box32 Guide](docs/WRAPPER_AND_BOX32_GUIDE.md) | Phase 3 `box64-wrapper-diff` + `/tmp/` `wrapperhelper` flow, minimal `libc` fallback, trivial vs. complex rules, `--auto-apply`, `src/wrapped32/`, and `ab --box32-preset`. |
| [RV64 & Cross-Arch Workflows](docs/RV64_AND_CROSS_ARCH.md) | Cross-compiler & QEMU auto-wrapping (`e_machine`), RV64 CPU profiles (`run` vs. `ab`), `#3527` (`SPILL_NF_REGISTERS`) workflows, and maintainer recipes. |
| [Testing & Troubleshooting](docs/TESTING_AND_TROUBLESHOOTING.md) | Test inventory (including live RV64 `bench`, `ab`, and `pr-test` suites), environment gates, and common operational fixes. |

## Running Tests

```bash
# Unit tests (standalone)
PYTHONPATH=src python3 -m unittest discover -s tests -v

# Include live end-to-end triage validation against Box64 & build_agent
BOX64_REPO=/path/to/box64 BOX64_BIN=/tmp/box64-build-agent/box64 \
  PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
