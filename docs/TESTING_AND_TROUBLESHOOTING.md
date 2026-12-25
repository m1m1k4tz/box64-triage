# Testing & Troubleshooting

## Test Suite Overview

`box64-triage` ships with 29 unit and live end-to-end tests using Python's standard `unittest` framework (zero external test dependencies).

### Running Tests

```bash
# 1. Standalone unit tests (zero external binaries or Box64 checkout required)
PYTHONPATH=src python3 -m unittest discover -s tests -v

# 2. Full suite including live x86_64 Box64 Route A & wrapperhelper E2E
BOX64_REPO=/path/to/box64 \
BOX64_BIN=/tmp/box64-build-agent/box64 \
  PYTHONPATH=src python3 -m unittest discover -s tests -v

# 3. Full suite including live RV64 A/B, bench, #3527 cosim, and incremental ccache rebuild E2E
BOX64_REPO=/path/to/box64 \
BOX64_BIN=/tmp/box64-build-agent/box64 \
BOX64_RV64_BIN=/tmp/box64-build-rv64/box64 \
  PYTHONPATH=src python3 -m unittest discover -s tests -v
```

### Test Inventory

| File | Test Class | Scope | Environment Gate |
| :--- | :--- | :--- | :--- |
| `tests/test_triage.py` | `ClassifierAndBuilderTests` | x86/VEX prefix decoding, Route A & SIGSEGV classification, trivial/complex wrapper classification, native & RV64 CMake flags, CoW Wine script generation | Always runs |
| `tests/test_triage.py` | `SyntheticRoutingTests` | End-to-end Route B bisection (`DYNAREC=0` / `STRONGMEM=2`), `box64-opcode-matrix` dispatch, `rca_report.md` (<14k chars) & JSON output | Always runs (`BOX64_REPO` optional for matrix lookup) |
| `tests/test_triage.py` | `LiveBox64EndToEndTests` | Compiles a real C test binary linking a missing `libz.so.1` symbol, runs real `box64`, validates Route A + `box64-wrapper-diff` + `/tmp/` `wrapperhelper` solving | Requires `BOX64_REPO`, `BOX64_BIN`, `gcc`, `libz.so.1` |
| `tests/test_triage.py` | `TestLiveRv64Triage` | Live `box64-triage ab` RV64 profile sweep + `--box64-b` A/B diff (`emitted_inst_delta`, `ab_verdict`), `--cosim-3527`, and `box64-triage build --arch rv64` incremental ccache rebuild | Requires `BOX64_RV64_BIN` + `qemu-riscv64` (+ `BOX64_REPO` & `riscv64-linux-gnu-gcc` for rebuild test) |
| `tests/test_qemu_and_bisect.py` | `TestQemuAndRv64Bisect` | `RV64_CPU_PROFILES`, cross-tool profile aliasing (`rvv256-zfa` ↔ `vlen256_zfa`), `rv64-profiles` CLI text/JSON output, standalone script entrypoint, ELF `e_machine` detection, `NATIVEFLAGS=0` bisection | Always runs |
| `tests/test_box32_triage.py` | `TestBox32BuildProfile` | `build --box32` / `--box32-binfmt` flags, `*_box32` default dir isolation, `ppc64le` Box32 warning | Always runs |
| `tests/test_box32_triage.py` | `TestBox32GuestDetectionAndBisect` | `inspect_guest_elf` (`ELFCLASS32`/`EM_386`), `check_box64_box32_support`, `ALIGNED_ATOMICS=1` bisection, 32-bit EIP + `MAP_32BIT` Route D classification, `x86lib` auto-injection | Always runs |
| `tests/test_box32_triage.py` | `TestBox32WrapperRoutingAndAbForwarding` | `resolve_box32_private_header` (`src/wrapped32/`), Box32 complex-signature detection, `ab --m32` & `--box32-preset` forwarding, minimal `libc` header fallback & RV64 ABI review note | Always runs |
| `tests/test_bench.py` | `TestBenchParsersAndUnit` | Micro-kernel selection, `BOX64_DYNAREC_MISSING=1` + `Emitting ...` block stats parsers, QEMU `libinsn.so` / `perf stat -x,` parsers, synthetic macro A/B bench + Markdown renderer, CLI flag parsing | Always runs |
| `tests/test_bench.py` | `TestLiveRv64Bench` | Live RV64 micro-kernel A/B suite (including `box32_x87_stack`) and live RV64 macro workload profiling | Requires `BOX64_RV64_BIN` + `qemu-riscv64` |

---

## Troubleshooting

### `No QEMU user-mode binary found for arch='rv64'`
- Install `qemu-user` (or `qemu-user-static`) so `qemu-riscv64-static` or `qemu-riscv64` is on `PATH`, or pass `--qemu /path/to/qemu-riscv64`.
- If running natively on an RV64 host, omit `--qemu` (host arch auto-detection skips QEMU) or pass `--no-qemu`.

### Cross-Compile Fails Linking `Scrt1.o` or Missing Cross Headers
- Installing `gcc-14-riscv64-linux-gnu` with `--no-install-recommends` on Debian/Ubuntu omits the cross C library runtime. Install `libc6-dev-riscv64-cross` (or `libc6-dev-arm64-cross` for ARM64) so `/usr/riscv64-linux-gnu/lib/Scrt1.o` and sysroot libraries exist.

### `wrapperhelper` Exits 0 Without Writing `wh_solved.h`
- Upstream `wrapperhelper/example-libc.h` includes optional system headers (such as `<event.h>`). When `example-libc.h` was auto-selected for `libc.so*`, `box64-triage` automatically falls back to a synthesized `minimal_libc_support.h` and retries.
- If you passed a custom `--support-header`, verify that all `#include`d headers in it exist on the host (install the matching `-dev` package or trim optional includes).

### `box64-triage ab` Cannot Find `box64-dynarec-oracle` (Exit Code 2)
- `discover_tool()` looks in `--tools-root`, then the parent directory of `box64-triage` (`../box64-dynarec-oracle/scripts/agent_verify_inst.py`), then `PATH` (`box64-oracle`).
- Either clone sibling companion repos side-by-side, pass `--tools-root /path/to/parent`, or `pip install -e` each companion repo.

### `box64-triage run` Skips Route B Even Though a Crash Occurred
- Check `rca_report.md` → **Flag-Matrix Bisection**: if `DYNAREC=0` also failed, Step 2 stops early and routes to `route_c_interpreter_or_guest` (the bug reproduces in the interpreter or guest itself).
- Check `baseline.stderr.log`: if a missing symbol or `Cannot dlopen` appeared alongside a crash, Route A (`wrapper_gap`) takes priority over crash classification.
- For Box32 guests, check if `MAP_32BIT` / `>0xc0000000` exhaustion triggered Route D (`route_d_box32_mmap_exhaustion`).

### Older `qemu-riscv64` Rejects `zacas=true`
- `box64-triage` prefers `qemu-riscv64-static` over `qemu-riscv64` when both are on `PATH`, and automatically falls back `zacas=true` → `x-zacas=true` for QEMU 9.0.
- On hosts with only QEMU 8.2, install QEMU 10.0 as `/usr/local/bin/qemu-riscv64-static` (or pass `--qemu /path/to/qemu-10`) to run `rvv128-zacas` / `rvv256-zacas`.
