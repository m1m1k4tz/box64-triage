# Crash Classification, Opcode Decoding & Flag-Matrix Bisection

This document details **Phase 2 Steps 1 and 2** of `box64-triage`: how `classifier.py` deterministically parses Box64 crash logs and decodes faulting x86 bytes, and how `bisector.py` isolates DynaRec regressions down to a specific subsystem.

---

## Step 1: Baseline Capture & Crash Classification (`classifier.py`)

### Baseline Execution (`capture_baseline`)

`capture_baseline()` executes `[*(exec_prefix or []), str(box64_bin), *target_cmd]` with three mandatory logging variables (plus any caller-supplied `--env` / Box32 `BOX64_LD_LIBRARY_PATH` overrides):

| Variable | Value | Purpose |
| :--- | :---: | :--- |
| `BOX64_LOG` | `1` | Emits `Using native(wrapped) ...`, `PltResolver` / `PltResolver32` errors, and `dlopen` failures. |
| `BOX64_SHOWSEGV` | `1` | Emits signal headers (`SIGSEGV`/`SIGILL`/`SIGBUS`/`SIGABRT`/`SIGFPE`), guest `x64pc`/`x86pc`/`eip`, GPR dumps, and `x64opcode`/`x86opcode` hex bytes. |
| `BOX64_NOBANNER` | `1` | Keeps logs compact and deterministic. |

Both `baseline.stdout.log` and `baseline.stderr.log` are written in full to `--out-dir`. Because Box64 log lines can land on either stdout or stderr depending on build options and redirect behavior, `capture_baseline()` combines non-empty stderr and stdout before passing the text to `classify_log()`.

If the process exceeds `--timeout`, `capture_baseline()` sets `timed_out=True` and `returncode=124`.

---

### Deterministic Signal Priority (`classify_log`)

`classify_log()` scans every line of the combined log and then assigns `CrashClassification.signal_kind` using strict precedence (first match wins):

| Priority | `signal_kind` | Condition | Routed To |
| :---: | :--- | :--- | :--- |
| 1 | `timeout` | `timed_out == True` | Step 2 bisection → Route B / C |
| 2 | `passed` | `returncode == 0` AND no `missing_symbols` AND no `crash_signal` | `passed` (exit `0`) |
| 3 | `wrapper_gap` | `missing_symbols` non-empty OR `dlopen_failures` non-empty | **Route A** (`route_a_wrapper_gap`) |
| 4 | `mmap_32bit_exhaustion` | `mmap_32bit_notes` non-empty AND `not unimplemented_opcode` | **Route D** (`route_d_box32_mmap_exhaustion`) |
| 5 | `crash_signal` | `crash_signal` matched OR `returncode < 0` OR `returncode in (132, 134, 135, 136, 139)` | Step 2 bisection → Route B / C |
| 6 | `exit_error` | Any other non-zero exit code | Step 2 bisection → Route B / C |

> **Why `mmap_32bit_exhaustion` checks `not unimplemented_opcode`:** If a Box32 run prints a benign non-32-bit pointer warning earlier in startup and later hits an `Unimplemented Opcode`, `not unimpl` prevents masking the opcode crash as an mmap exhaustion issue.

When `crash_signal` was not printed in the log text (e.g. abrupt signal termination), `classify_log()` infers it from the process return code:

| `returncode` | Inferred `crash_signal` |
| :---: | :--- |
| `< 0` | `SIGNAL(-returncode)` |
| `132` | `SIGILL` |
| `134` | `SIGABRT` |
| `135` | `SIGBUS` |
| `136` | `SIGFPE` |
| `139` | `SIGSEGV` |

---

### Extracted Log Signals & Patterns

`classify_log()` parses the following Box64/Box32 log patterns:

1. **Signal Header (`_RE_SIG_HEADER`)**:
   Matches `<tid>|<SIGSEGV|SIGILL|SIGBUS|SIGABRT|SIGFPE> @<host_pc> ... <x64pc|x86pc|eip>=<pc>[/"<sym>"][, <rsp|esp>=<sp>][... for accessing <addr|(nil)>]`.
   - When `pc_kind` is `x86pc` or `eip`, populates `faulting_eip`.
   - When `pc_kind` is `x64pc`, populates `faulting_rip`.
   - If `faulting_eip` is still `None` but `faulting_rip` was set and any captured register starts with `E` (e.g. `EAX`, `EBX`), `faulting_rip` is mirrored into `faulting_eip`.

2. **Registers (`_RE_REG`)**:
   Extracts 64-bit (`RAX`–`RDI`, `RIP`, `R8`–`R15`) and 32-bit (`EAX`–`EDI`, `EIP`) register values formatted as `REG:0x...`. Capturing `EIP:0x...` also backfills `faulting_eip`.

3. **Faulting Opcode Bytes & Text**:
   - `_RE_X64_HEX`: `x64opcode=<hex bytes>` or `x86opcode=<hex bytes>` (3 to 16 hex bytes).
   - `_RE_SIGILL_X64_HEX`: host+guest SIGILL format `opcode=<host bytes>(<guest x86 hex bytes>)`.
   - `_RE_OPCODE_TEXT`: textual fallback `x64opcode=<text>;` or `x86opcode=<text>;` when raw hex bytes were not printed.

4. **Wrapper Gaps (`_RE_WRAPPER_SYM`, `_RE_DLOPEN_FAIL`, `_RE_NATIVE_WRAPPED`)**:
   - `Error: PltResolver: Symbol <sym>... not found`
   - `Error: PltResolver32: Symbol <sym>... not found`
   - `Error: Global Symbol [Local|Weak] [sym=]<sym>[(version)] not found`
   - `Symbol "<sym>" not found in 0x...` (`dlsym` failures)
   - `Cannot dlopen("<lib>"` and `Error loading needed lib <lib>`
   - `Using native(wrapped) <lib>` (recorded in `native_wrapped_libs`)

5. **Unimplemented Opcodes (`_RE_UNIMPL_OPCODE`)**:
   Matches `Unimplemented Opcode` or `Illegal instruction` (case-insensitive).

6. **Box32 32-Bit Address-Space / `mmap` Exhaustion (`_RE_MMAP_32BIT_EXHAUSTION`)**:
   Matches up to 200-char snippets of:
   - `Warning, pointer 0x... is not a 32bit(s) value`
   - `MAP_32BIT ... MAP_FAILED|ENOMEM|failed`
   - `mmap|box_mmap|my32_mmap[64] ... 0xc0000000|0xffffffff|32-bit exhaust/fail/out of/above/range`
   - `Not enough|Cannot allocate|Failed to allocate ... 32-bit(s) memory|address|block`
   - `find31bitBlockNearHint ... NULL`

---

## x86 / x86_64 Prefix & Opcode Decoder (`decode_x86_prefix_and_opcode`)

To query `box64-opcode-matrix locate --prefix <P> --opcode <O>`, `classifier.py` decodes raw space- or comma-separated hex bytes into Box64's table naming scheme:

1. **Legacy prefixes consumed**: segment overrides (`26`, `2E`, `36`, `3E`, `64`, `65`), address-size (`67`), `LOCK` (`F0`), and operand/repeat prefixes (`66`, `F2`, `F3`, tracked via `has_66`, `has_f2`, `has_f3`).
2. **REX prefixes consumed**: any `0x40`–`0x4F` bytes.
3. **Opcode map dispatch**:

| Leading Byte(s) | Output `(prefix, opcode_hex)` | Example Input | Example Output |
| :--- | :--- | :--- | :--- |
| `C5 <byte1> <op>` (2-byte VEX) | `("VEX_{0F\|660F\|F30F\|F20F}", op)` from `pp = byte1 & 3` | `C5 FA 52 C1` | `("VEX_F30F", "52")` |
| `C4 <b1> <b2> <op>` (3-byte VEX) | `("VEX_{pp}{0F\|0F38\|0F3A}", op)` from `mm = b1 & 0x1F`, `pp = b2 & 3` | `C4 E2 75 A8 C2` | `("VEX_660F38", "A8")` |
| `0F 38 <op>` or `0F 3A <op>` | `("{F2\|F3\|66\|}0F38", op)` / `("{F2\|F3\|66\|}0F3A", op)` | `66 0F 38 2A 07` | `("660F38", "2A")` |
| `0F <op>` | `("{F2\|F3\|66\|}0F", op)` | `F3 0F 51 C1` | `("F30F", "51")` |
| Single-byte with `66` | `("66", b0)` | `66 90` | `("66", "90")` |
| Single-byte without `66` | `("00", b0)` | `48 01 D8` | `("00", "01")` |

> Note: When multiple repeat/size prefixes appear before `0F`, precedence follows x86 SIMD semantics: `F2` > `F3` > `66`.

---

## Step 2: Flag-Matrix Bisection (`bisector.py`)

When Step 1 ends in `crash_signal`, `exit_error`, or `timeout` (and `--skip-bisect` is not set), `bisect_dynarec_flags()` sweeps a deterministic set of Box64 DynaRec environment overrides.

### Sweep Matrices by Target & Guest Mode

`default_bisect_matrix_for_arch(target_arch, is_box32=...)` builds the ordered sweep list:

| Order | Flag Label | Environment Variable | Included When | What Passing Isolates |
| :---: | :--- | :--- | :--- | :--- |
| 1 | `DYNAREC=0` | `BOX64_DYNAREC=0` | Always | Confirms interpreter passes → proves a **DynaRec bug** (Route B). |
| 2 | `STRONGMEM=2` | `BOX64_DYNAREC_STRONGMEM=2` | Always | Missing memory barriers / weak ordering in scalar or SIMD ops. |
| 3 | `ALIGNED_ATOMICS=1` | `BOX64_DYNAREC_ALIGNED_ATOMICS=1` | `is_box32=True` | Unaligned `LOCK`-prefixed atomics common in legacy 32-bit x86 binaries. |
| 4 | `SAFEFLAGS=2` | `BOX64_DYNAREC_SAFEFLAGS=2` | Always | Inter-block flag liveness / premature flag clobbering. |
| 5 | `NATIVEFLAGS=0` | `BOX64_DYNAREC_NATIVEFLAGS=0` | `target_arch in ("rv64", "la64", "ppc64le")` | Native-flags fusion bugs (including RV64/LA64 `#3527` `SPILL_NF_REGISTERS`). |
| 6 | `BIGBLOCK=0` | `BOX64_DYNAREC_BIGBLOCK=0` | Always | Cross-jump block fusion or register/FPU/vector cache coherence across branches. |

### Early-Stop Optimization

If Step 1 (`DYNAREC=0`, interpreter-only) **still fails**, `bisect_dynarec_flags()` **stops immediately** and skips all remaining DynaRec knobs. There is no point sweeping `STRONGMEM`/`SAFEFLAGS`/`BIGBLOCK` when even the x86 interpreter reproduces the failure.

Each step's stderr is saved to `<out-dir>/bisect/bisect_<idx>_<label>.stderr.log`, with `BOX64_NOBANNER=1` and `BOX64_SHOWSEGV=1` enabled plus any inherited `base_env` (such as `--env` overrides and Box32's auto-injected `BOX64_LD_LIBRARY_PATH`). A step counts as `passed=True` if and only if `returncode == 0 and not timed_out`.

### Subsystem Inference Priority (`_infer_dynarec_subsystem`)

When one or more flags mask the crash (`is_dynarec_bug = True`), `bisector.py` assigns `BisectResult.likely_subsystem` using the most specific passing flag first:

| Priority | Passing Flag Present | `likely_subsystem` |
| :---: | :--- | :--- |
| 1 | `ALIGNED_ATOMICS=1` | `unaligned_atomics_box32` |
| 2 | `STRONGMEM=2` | `memory_ordering_strongmem` |
| 3 | `SAFEFLAGS=2` | `flag_liveness_safeflags` |
| 4 | `NATIVEFLAGS=0` | `nativeflags_fusion` |
| 5 | `BIGBLOCK=0` | `cross_block_bigblock_or_cache` |
| 6 | `DYNAREC=0` (only) | `dynarec_opcode_or_state_divergence` |
| — | *(custom matrix flag)* | `dynarec_other` |
| — | *(no flag passed)* | `interpreter_or_guest_bug` |

### Route B Follow-Up (`run_dynarec_pipeline`)

Once `is_dynarec_bug` is confirmed:
1. If `faulting_opcode_hex` was captured, `decode_x86_prefix_and_opcode()` extracts `(prefix, opcode)` and runs `box64-opcode-matrix --repo <repo> locate --prefix <P> --opcode <O> --arch <arch>` to report whether the opcode is implemented in the interpreter and each DynaRec backend, along with exact switch-table insertion lines.
2. If `--run-oracle` was also specified, `box64-triage` invokes `box64-dynarec-oracle --hex <faulting_opcode_hex> --arch <arch> --compact` (forwarding `--box64`, `--qemu-cpu` / `--rv64-profile`, and `--nativeflags`) to test the single faulting instruction in isolation.
3. Even on **Route C** (`route_c_interpreter_or_guest`), if `faulting_opcode_hex` and `--box64-repo` are available, `box64-triage` still runs `box64-opcode-matrix locate` (without the oracle) so the RCA report shows whether the interpreter itself lacks the opcode.
