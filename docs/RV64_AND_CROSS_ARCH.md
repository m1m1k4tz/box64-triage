# Cross-Architecture Builds, QEMU Auto-Wrapping & RV64 Workflows

`box64-triage` enables full build, crash triage, bisection, and instruction-level A/B verification for non-x86 host architectures (`rv64`, `arm64`, `la64`, `ppc64le`) directly from an `x86_64` workstation using cross-compilers and `qemu-user`.

---

## Cross-Architecture Toolchain & QEMU Metadata (`qemu.py`)

`CROSS_ARCH_SPECS` defines the compiler, QEMU-user candidates, and sysroot candidates for each cross-build target:

| Target `--arch` | CMake Flag | `e_machine` | Cross-Compiler Auto-Detection (`builder.py`) | QEMU-User Candidates (`qemu.py`) | Default Sysroot |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `arm64` | `-DARM64=1` | `183` | `aarch64-linux-gnu-gcc-14`, `aarch64-linux-gnu-gcc` | `qemu-aarch64`, `qemu-aarch64-static` | `/usr/aarch64-linux-gnu` |
| `rv64` | `-DRV64=1` | `243` | `riscv64-linux-gnu-gcc-14`, `riscv64-linux-gnu-gcc` | `qemu-riscv64-static`, `qemu-riscv64` | `/usr/riscv64-linux-gnu` |
| `la64` | `-DLARCH64=1` | `258` | `loongarch64-linux-gnu-gcc` | `qemu-loongarch64`, `qemu-loongarch64-static` | `/usr/loongarch64-linux-gnu` |
| `ppc64le` | `-DPPC64LE=1` | `21` | `powerpc64le-linux-gnu-gcc` | `qemu-ppc64le`, `qemu-ppc64le-static` | `/usr/powerpc64le-linux-gnu` |

### Transparent QEMU-User Auto-Wrapping (`resolve_qemu_prefix`)

When `box64-triage run` prepares the execution command, `resolve_qemu_prefix()` decides whether to prepend `[<qemu_bin>, "-cpu", <spec>, "-L", <sysroot>]`:

1. **No-wrap fast paths**: returns `[]` if `--no-qemu` is passed, `target_arch == host_arch`, or `target_arch == "x86_64"`.
2. **ELF `e_machine` inspection (`detect_elf_arch`)**: if no explicit QEMU flags (`--qemu`, `--qemu-cpu`, `--rv64-profile`, `--sysroot`) were provided, `resolve_qemu_prefix()` reads the first 20 bytes of `--box64`.
   - If `--box64` is a **native ELF** matching the host or a **non-ELF wrapper script** (such as a test harness `.sh` script), it does **not** wrap with QEMU.
   - If `--box64` is a cross-arch ELF (e.g. `e_machine == 243` for RV64 on an `x86_64` host), it automatically resolves QEMU (preferring `qemu-riscv64-static` over `qemu-riscv64` so newer static QEMU 10.0 builds take priority over distro 8.2), the `-cpu` string (defaulting to `rvv256-zfa` for RV64), and `-L <sysroot>` if `/usr/<triple>` exists.
3. **Propagation**: The resolved `exec_prefix` is threaded transparently into Step 1 (`capture_baseline`), Box32 `--version` inspection (`check_box64_box32_support`), Step 2 (`bisect_dynarec_flags`), and the copy-pasteable `repro_command` in `rca_report.md`.

---

## RV64 CPU Extension Profiles

### Profiles in `box64-triage run` / `rv64-profiles` (`qemu.py`)

`RV64_CPU_PROFILES` provides 9 curated QEMU `-cpu` presets (default: `rvv256-zfa`):

| Profile Name | Oracle Alias | `VLEN` | Extensions | QEMU `-cpu` Spec | Hardware Class / Notes |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `rv64gc` | `scalar` | None | *(none)* | `rv64,v=false,zba=false,zbb=false,zbs=false,zfa=false` | Scalar RV64GC baseline (no RVV, bitmanip, or Zfa) |
| `rvv128` | `vlen128` | 128 | `v, zba, zbb, zbs` | `rv64,v=true,vext_spec=v1.0,vlen=128,zba=true,zbb=true,zbs=true` | 128-bit RVV boards without Zfa |
| `rvv256` | `vlen256` | 256 | `v, zba, zbb, zbs` | `rv64,v=true,vext_spec=v1.0,vlen=256,zba=true,zbb=true,zbs=true` | 256-bit RVV boards (SpacemiT K1 / BPI-F3 class) without Zfa |
| `rvv128-zfa` | `vlen128_zfa` | 128 | `v, zba, zbb, zbs, zfa` | `rv64,v=true,vext_spec=v1.0,vlen=128,zba=true,zbb=true,zbs=true,zfa=true` | 128-bit RVV + Zfa FP rounding/min-max |
| `rvv256-zfa` *(default)* | `vlen256_zfa` | 256 | `v, zba, zbb, zbs, zfa` | `rv64,v=true,vext_spec=v1.0,vlen=256,zba=true,zbb=true,zbs=true,zfa=true` | 256-bit RVV + Zba/Zbb/Zbs + Zfa |
| `rvv128-zacas` | `vlen128_zfa_zacas` | 128 | `v, zba, zbb, zbs, zfa, zacas` | `rv64,v=true,vext_spec=v1.0,vlen=128,zba=true,zbb=true,zbs=true,zfa=true,zacas=true` | Adds Zacas atomics (`amocas`); requires QEMU >= 9.0 |
| `rvv256-zacas` | `vlen256_zfa_zacas` | 256 | `v, zba, zbb, zbs, zfa, zacas` | `rv64,v=true,vext_spec=v1.0,vlen=256,zba=true,zbb=true,zbs=true,zfa=true,zacas=true` | 256-bit RVV + Zfa + Zacas; requires QEMU >= 9.0 |
| `max-v128` | *(via `--qemu-cpu`)* | 128 | `max` | `max,vlen=128` | QEMU `max` CPU with VLEN=128 |
| `max-v256` | *(via `--qemu-cpu`)* | 256 | `max` | `max,vlen=256` | QEMU `max` CPU with VLEN=256 |

> **Automatic QEMU 9.0 `zacas` fallback (`probe_qemu_cpu_spec`)**: When probing a spec containing `zacas=true`, if QEMU rejects it (`can't apply global`, `Property '...'`, or `unable to find CPU model`), `probe_qemu_cpu_spec()` automatically retries with `x-zacas=true` (QEMU 9.0's experimental property name).

### Automatic Cross-Tool Profile Aliasing (`run` & `ab`)

`qemu.py` maintains a bidirectional alias map (`TRIAGE_TO_ORACLE_RV64_PROFILE` / `ORACLE_TO_TRIAGE_RV64_PROFILE` + `map_rv64_profile_for_oracle()`):

- `box64-triage run --rv64-profile` accepts both hyphenated triage names (`rvv256-zfa`) and underscored oracle names (`vlen256_zfa`).
- When `run --run-oracle` or `ab` invokes `box64-dynarec-oracle`, hyphenated triage names (including comma-separated `--rv64-profiles` lists) are automatically translated to the oracle's underscored names (or to `--qemu-cpu` for `max-v128`/`max-v256`).
- Oracle-exclusive profiles (`vlen256_full`, `thead`, `default`, `all`) pass through untouched in `box64-triage ab`.

---

## Isolating RV64 `NATIVEFLAGS` & Issue `#3527` (`SPILL_NF_REGISTERS`)

On RV64 and LA64, upstream Box64 issue [#3527](https://github.com/ptitSeb/box64/issues/3527) (`dynarec_native_pass.c` missing `SPILL_NF_REGISTERS` before `x64test_step`) breaks `BOX64_DYNAREC_TEST=1` when `BOX64_DYNAREC_NATIVEFLAGS=1` is active. `box64-triage` supports three complementary workflows to work around and verify fixes for `#3527`:

1. **Application-level bisection (`box64-triage run --arch rv64`)**:
   Step 2 automatically inserts `NATIVEFLAGS=0` (`BOX64_DYNAREC_NATIVEFLAGS=0`) into the bisection matrix for `rv64`, `la64`, and `ppc64le`. If `NATIVEFLAGS=0` clears the crash while `STRONGMEM=2` and `SAFEFLAGS=2` do not, `likely_subsystem` resolves directly to `nativeflags_fusion`.
2. **3-way `#3527` cosimulation (`box64-triage ab --cosim-3527`)**:
   Runs the same snippet under three configurations:
   - `NATIVEFLAGS=0` + `BOX64_DYNAREC_TEST`
   - `NATIVEFLAGS=1` + `BOX64_DYNAREC_TEST`
   - `NATIVEFLAGS=1` + `--no-dynarec-test --compare-native` (ground truth against native `x86_64`)
   Classifies the verdict as `spill_nf_registers_bug_present`, `spill_nf_registers_fixed`, `real_dynarec_bug_with_nativeflags`, or `real_dynarec_bug`.
3. **Native-comparison testing without `DYNAREC_TEST` (`--no-dynarec-test --compare-native`)**:
   Tests `NATIVEFLAGS=1` execution directly against native `x86_64` silicon snapshots without hitting `#3527`.

---

## Maintainer Recipes

### 1. Cross-Build & Triage an RV64 Crash Without Hardware
```bash
# Step 1: Fast cross-compile (-O1 -g1 preserved via CMAKE_C_FLAGS_RELWITHDEBINFO)
box64-triage build --box64-repo ~/box64 --arch rv64 --build-dir /tmp/box64-build-rv64

# Step 2: Run automated triage under qemu-riscv64 (auto-wrapped via ELF e_machine=243)
box64-triage run \
  --arch rv64 \
  --rv64-profile rvv256-zfa \
  --box64 /tmp/box64-build-rv64/box64 \
  --box64-repo ~/box64 \
  --run-oracle \
  --nativeflags 0 \
  --out-dir /tmp/triage-rv64 \
  -- /path/to/failing_x86_64_app
```

### 2. A/B Regression-Test an RV64 PR Across VLEN=128, VLEN=256, and Zfa
```bash
# Build base and PR branches into separate out-of-tree dirs
box64-triage build --box64-repo ~/box64-base --arch rv64 --build-dir /tmp/box64-rv64-base
box64-triage build --box64-repo ~/box64-pr   --arch rv64 --build-dir /tmp/box64-rv64-pr

# Compare emitted instruction counts (emitted_inst_delta) and correctness (ab_verdict)
box64-triage ab \
  --arch rv64 \
  --box64 /tmp/box64-rv64-base/box64 \
  --box64-b /tmp/box64-rv64-pr/box64 \
  --rv64-profiles scalar,vlen128,vlen256,vlen256_zfa \
  --asm "vfmadd213ps ymm0, ymm1, ymm2" \
  --seeds 5 \
  --no-dynarec-test --compare-native --ignore-mxcsr-flags
```

### 3. Verify a `#3527` (`SPILL_NF_REGISTERS`) Patch Between Two RV64 Binaries
```bash
box64-triage ab \
  --arch rv64 \
  --box64 /tmp/box64-rv64-base/box64 \
  --box64-b /tmp/box64-rv64-pr/box64 \
  --rv64-profile vlen256_zfa \
  --asm "cmp rax, rbx; setg cl; cmovl rdx, rsi; sbb rax, rcx" \
  --seed 7 \
  --cosim-3527 --compare-native
```

### 4. Fast CoW Wine Prefix Triage Loop
```bash
box64-triage wine-env \
  --prefix ~/.wine-clean \
  --work /tmp/wine-triage \
  --mode auto \
  --persist 600 \
  -o /tmp/warm_wine.sh

source /tmp/warm_wine.sh
box64-triage run \
  --box64 /tmp/box64-build-agent/box64 \
  --box64-repo ~/box64 \
  --env "WINEPREFIX=$WINEPREFIX" \
  --out-dir /tmp/triage-wine \
  -- wine /path/to/game.exe
```

### 5. Profile & Benchmark RV64 Codegen and Workloads (`bench`)
```bash
# Micro-kernel A/B codegen benchmark (RV64)
box64-triage bench --arch rv64 --box64 /tmp/box64-build-rv64/box64 --box64-b /path/to/candidate/box64 \
  --rv64-profile vlen256_zfa --nativeflags 0 --kernels all

# Macro workload profile (ranked missing-opcode fallbacks, block bytes, median wall time)
box64-triage bench --arch rv64 --box64 /tmp/box64-build-rv64/box64 --rv64-profile vlen256_zfa \
  --runs 3 -- /path/to/workload [args...]
```
