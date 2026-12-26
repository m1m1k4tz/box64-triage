# Wrapper Triage Pipeline (Phase 3) & Box32 Guide

This guide covers two tightly integrated subsystems in `box64-triage`:
1. **Phase 3 (`wrapper-flow` / Route A)** — automating missing-symbol discovery, non-destructive header staging, `/tmp/` `wrapperhelper` signature solving, and trivial vs. complex classification.
2. **Box32 (32-bit i386 guest support)** — end-to-end 32-bit builds, ELF detection, `x86lib` injection, `MAP_32BIT` exhaustion routing, `src/wrapped32/` mapping, 32-to-64 ABI safety checks, and `ab --box32-preset`.

---

## Phase 3: End-to-End Wrapper Addition Pipeline (`run_wrapper_pipeline`)

Triggered either automatically on **Route A** (`route_a_wrapper_gap`) during `box64-triage run` or directly on a saved crash log via `box64-triage wrapper-flow`:

```bash
box64-triage wrapper-flow \
  --log /tmp/triage-out/baseline.stderr.log \
  --box64-repo /path/to/box64 \
  --support-header /path/to/libfoo_support.h \
  --arch rv64 \
  --out-dir /tmp/wrapper-out
```

### Step-by-Step Execution Flow

1. **Automatic 32-bit vs. 64-bit Log Detection**:
   If `--bits` is omitted, `run_wrapper_pipeline()` scans the stderr log for `_RE_LOG_IS_32BIT`:
   `PltResolver32:`, `wrapped32`, `Box32`, `Using native(wrapped) <lib>32`, `x86pc=`, or `EIP:0x`.
   A match automatically sets `eff_bits = 32`.

2. **Log Triage via `box64-wrapper-diff from-log`**:
   Runs `box64-wrapper-diff from-log <stderr_log> --box64-repo <repo> --format json` (plus `--bits 32|64` and any `--so-search-dir` flags).
   - For each missing symbol, returns the matched host `.so` (`so_path`), `library_name`, Box64 `private_header`, header status (`missing`, `commented_only`, `wrapped`, `kind_mismatch`), and generated stub line.
   - If `is_32bit` is true, each `private_header` is remapped via `resolve_box32_private_header()` from `src/wrapped/` to `src/wrapped32/`.

3. **Non-Destructive Staging Merges**:
   For every distinct `(library_name, so_path, private_header)` pair, runs:
   ```bash
   box64-wrapper-diff merge <so_path> <private_header> -o <out_dir>/merged_<header_name>
   ```
   Your Box64 checkout is untouched; all merged files live under `<out_dir>/`.

4. **Automatic Support Header Selection & Minimal `libc` Fallback**:
   - If `--support-header` is explicitly passed, that C header is used.
   - Otherwise, if any missing symbol belongs to `libc.so*`, `box64-triage` auto-selects `<box64_repo>/wrapperhelper/example-libc.h` (or synthesizes `<out_dir>/minimal_libc_support.h` if `example-libc.h` does not exist).
   - **Automatic parse-failure fallback**: Upstream `wrapperhelper` can exit `0` *without writing its output file* if an optional header included by `example-libc.h` (such as `event.h` from `libevent-dev`) is not installed on the host. When `auto_selected_libc_header` is active and either `returncode != 0` or `wh_solved.h` was not created, `box64-triage` automatically generates `minimal_libc_support.h` (`stdlib.h`, `stdio.h`, `string.h`, `time.h`, `sys/types.h`, `sys/stat.h`, `unistd.h`, `fcntl.h`, `math.h`), records a note, and retries `wrapperhelper`.

5. **Isolated `/tmp/` `wrapperhelper` Build (`_ensure_tmp_wrapperhelper`)**:
   - Copies `<box64_repo>/wrapperhelper/` into `<out_dir>/wrapperhelper_tmp/` (cached across runs in the same `out_dir`).
   - Pre-generates `src/machine_x86.gen` and `src/machine_x86_64.gen` sequentially *before* running `make -j<N>` to avoid the known upstream `wrapperhelper` parallel-Makefile race.
   - Never writes build artifacts into `<box64_repo>/wrapperhelper/`.

6. **Clean Stub-Only Request File (`wh_requests.h`)**:
   Instead of feeding an entire large `wrapped*_private.h` (where pre-existing syntax quirks elsewhere in the file could block solving), `box64-triage` writes a clean request file containing the required 3-line preamble (upstream `wrapperhelper` skips the first 3 lines) plus only the target stubs:
   ```c
   // SPDX-License-Identifier: MIT
   #if !(defined(GO) && defined(GOM) && defined(GO2) && defined(DATA))
   #error Meh
   #endif

   //GO(target_sym, 
   ```
   Then runs `wrapperhelper [-32] <support_header> wh_requests.h wh_solved.h`.

7. **Non-ARM64 LP64 ABI Review Note**:
   When `--arch` is `rv64`, `la64`, or `ppc64le`, `wrapperhelper_notes` always records an explicit warning:
   > *Upstream wrapperhelper solves against aarch64 LP64 (no native `<arch>` target model); human-review `va_list`, `char` signedness, and struct/callback ABI details before committing.*

---

### Trivial vs. Complex Classification (`classify_solved_wrapper_line`)

Every resolved symbol is classified as either **`trivial`** or **`complex`** before any apply step is considered:

| Check | Result | Reason |
| :--- | :---: | :--- |
| No `solved_line` and `status == "commented_only"` | **complex** | Already commented in `_private.h`; likely requires custom `GOM`/`my_*` or callback handling. |
| No `solved_line` (no support header / unsolved) | **complex** | Could not auto-solve signature. |
| `solved_line` does not match `_RE_SOLVED_LINE` | **complex** | Unparsed or unsolved stub. |
| Solved line remains commented (`//GO(...)`) or has empty signature | **complex** | `wrapperhelper` left it commented (callback, struct alignment, or missing declaration). |
| **Box32 only:** C declaration hint matches `_RE_BOX32_COMPLEX_DECL` (`**`, `long`, `size_t`, `ssize_t`, `time_t`, `off_t`, `struct <name>`, `timespec`, `timeval`, `stat`) | **complex** | 32-to-64 ABI size/layout mismatch risk between i386 guest and LP64 host; requires `GOM`/`DATAM` or verified converter. |
| **Box32 only:** Signature tokens contain any of `_BOX32_COMPLEX_SIG_CHARS` (`l, L, r, b, B, h, H, K, D, S, t, E`) | **complex** | Contains 32-to-64 sensitive pointer/long/struct/emu tokens; unsafe for a naive `GO` stub. |
| Macro in `{GO, GOW, DATA, DATAV}` AND signature contains no `E`, `!`, or `"` | **trivial** | Pure primitive wrapper safe to emit directly. |
| Any other macro (`GOM`, `GO2`, `GOS`, `GOSM`, `DATAM`, `DATAB`, etc.) or `E`/`!`/`"` present | **complex** | Requires custom `my_*` implementation, callback bridge, or struct conversion. |

For every `complex` candidate, `_extract_c_declaration_hint()` extracts a compact (up to 200 chars) C prototype snippet from the support header and attaches it as `declaration_hint` in both `rca_report.json` and `rca_report.md`.

---

### Opt-In `--auto-apply` Safety Contract

`--auto-apply` is **off by default**. When explicitly passed:
1. Only candidates meeting **all three** conditions are applied:
   `classification == "trivial"` AND `solved_line is not None` AND `status == "missing"`.
   (Commented-out symbols and complex wrappers are never touched.)
2. Appends the solved lines to the target `wrapped*_private.h` file.
3. Runs `rebuild_wrappers_32.py` (for 32-bit logs) or `rebuild_wrappers.py` (for 64-bit logs) inside `--box64-repo`.
4. If `--build-dir` is provided, runs an incremental Ninja rebuild via `configure_and_build_agent()` and records `rebuild_seconds`.
5. When invoked through `box64-triage run` (so `repro_cmd` is known) and the rebuild succeeds, re-runs `capture_baseline()` into `wrapper_triage/rerun_after_apply/` and sets `repro_cleared = (returncode == 0 and not missing_symbols)`.

---

## Box32 (32-Bit i386 Guest) End-to-End Support

`box64-triage` treats 32-bit Box32 guests as a first-class workflow across all four phases:

### 1. Isolated Box32 Builds (`build --box32`)
```bash
# Native x86_64/ARM64 Box32 build -> /tmp/box64-build-agent_box32
box64-triage build --box64-repo /path/to/box64 --box32

# Cross-compiled RV64 Box32 build -> /tmp/box64-build-rv64_box32 (-DBOX32_BINFMT=OFF forced)
box64-triage build --box64-repo /path/to/box64 --box32 --arch rv64
```
- **Build dir isolation**: `default_build_dir(box32=True, arch=...)` appends `_box32` so 64-bit and Box32 builds coexist cleanly.
- **`--box32-binfmt` guard**: `-DBOX32_BINFMT=ON` is only emitted on native builds; cross-compiles always force `-DBOX32_BINFMT=OFF`.
- **Architecture validation (`validate_box32_support`)**: Checks `target_arch in BOX32_DYNAREC_ARCHES` (`{"x86_64", "arm64", "rv64", "la64"}`), checks `CMakeLists.txt` for `BOX32`, checks `src/dynarec/<arch>/dynarec_*_helper.c`, and warns early for targets lacking Box32 DynaRec tables (such as `ppc64le`) or missing cross-compilers.

### 2. Automatic Guest Detection & Pre-Flight Checks (`run`)
- `inspect_guest_elf(target_cmd[0])` parses the guest binary's 20-byte ELF header:
  - `EI_CLASS == 1` (`ELFCLASS32`) + `e_machine == 3` (`EM_386`) → `guest_arch="i386"`, `mode="box32"`, `is_32bit=True`.
  - `EI_CLASS == 2` (`ELFCLASS64`) + `e_machine == 62` (`EM_X86_64`) → `guest_arch="x86_64"`, `mode="box64"`, `is_32bit=False`.
- Even when `target_cmd[0]` is a shell wrapper script launching a 32-bit binary, `run_triage_pipeline()` upgrades the bundle to `mode="box32"` / `guest_arch="i386"` if Step 1 logs contain `faulting_eip` or `mmap_32bit_exhaustion`.
- `check_box64_box32_support(box64_bin)` checks the Box64 binary for Box32 markers (`with Box32`, `my32_mmap`, `BOX32`, or `--version` fallback) and records a clear warning note if the binary wasn't compiled with `-DBOX32=ON`.
- If `BOX64_LD_LIBRARY_PATH` is unset and `<box64_repo>/x86lib` exists, `run` automatically injects `BOX64_LD_LIBRARY_PATH=<box64_repo>/x86lib` into both baseline and bisection runs.

### 3. Route D: Box32 `MAP_32BIT` / `>0xc0000000` Exhaustion
Legacy 32-bit applications frequently fail due to 32-bit virtual address-space exhaustion (`box_mmap`, `my32_mmap`, `find31bitBlockNearHint`, or non-32-bit pointer warnings). Rather than misrouting these to DynaRec opcode bisection, `box64-triage` classifies them directly into **`route_d_box32_mmap_exhaustion`** and surfaces the exact log lines in `rca_report.md`.

### 4. Box32 Wrapper Header Mapping (`resolve_box32_private_header`)
Given a 64-bit header path under `src/wrapped/`, `resolve_box32_private_header()` maps it to `src/wrapped32/` by checking:
1. Already under `wrapped32` → return unchanged.
2. Exact basename under `src/wrapped32/` (e.g. `src/wrapped32/wrappedlibc_private.h`).
3. `*32_private.h` variant under `src/wrapped32/` (e.g. `src/wrapped32/wrappedlibfoo32_private.h`).

### 5. Box32 Regression Presets (`ab --box32-preset`)
`BOX32_AB_PRESETS` provides three ready-to-run 32-bit snippets that imply `--box32` / `--m32`:

| Preset | Assembly Snippet | Purpose |
| :--- | :--- | :--- |
| `x87_fpu` | `fld1; fldpi; faddp st(1), st(0); fstp dword ptr [esp-4]` | x87 FPU stack push, add, pop, and 32-bit stack store |
| `tls_gs` | `mov eax, dword ptr gs:[0x0]` | Segmented `GS:` TLS linear-address read |
| `flags32` | `add eax, ebx; pushfd; pop ecx` | 32-bit EFLAGS materialization via `pushfd`/`pop` |

All three presets assemble 32-bit `ELFCLASS32` (`EM_386`) test binaries via `box64-dynarec-oracle --m32`, set `BOX32_PERSONA32BITS=1`, and parse `[BOX32] New Instruction x86:` DynaRec dumps automatically.

### 6. Reusable Box32 Runtime Regression Suite (`box32-test`)
`box64-triage box32-test` compiles and executes self-contained i386 (`-m32`) C probes under Box64 (or cross-arch Box64 via QEMU), auto-injecting `BOX64_LD_LIBRARY_PATH=<box64_repo>/x86lib` and optionally comparing `--box64` (A) vs. `--box64-b` (B):

| Probe | Target Subsystem |
| :--- | :--- |
| `mmap32_boundary` | `MAP_32BIT` / `0xc0000000` upper-limit enforcement across hint addresses |
| `time64_stat_utimens` | 64-bit `time64` `stat`/`utimensat` struct conversion, post-2038 timestamps, and poisoned padding |
| `time64_mktime_ctime` | Post-2038 `__mktime64` writeback (`tm_mday` overflow normalization) and `__ctime64` |
| `float128_convert` | `strtof128` / `strfromf128` hidden-`sret` ABI and `endptr` writeback |
| `strtold_convert` | `strtold` 80-bit `long double` / `HAVE_LD80BITS` wrapper availability and conversion |
| `madvise_subpage` | 4K-subpage `madvise(MADV_DONTNEED)` & `posix_madvise` isolation against 16K/64K host-page clobbering or `EINVAL` |
| `mmap2_pgoff` | Linux i386 `SYS_mmap2` (`192`) 4096-byte page-unit offset (`pgoff << 12`) via both `syscall()` and `int $0x80` |

```bash
# Run all Box32 probes against a Box32 build (add --box64-b for A/B verdicts)
./scripts/box64_triage.py box32-test \
  --arch x86_64 \
  --box64 /tmp/box64-build-agent_box32/box64 \
  --box64-repo /path/to/box64
```
