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
| **2. Flag-Matrix Bisection** | Sweeps `DYNAREC=0` → `STRONGMEM=2` → `SAFEFLAGS=2` → `BIGBLOCK=0` | Passes with `DYNAREC=0`, fails with default DynaRec | **Route B: DynaRec Bug** |
| **3. Tool Dispatch** | Dispatches to `box64-wrapper-diff` + `wrapperhelper` (Route A) or `box64-opcode-matrix` + `box64-dynarec-oracle` (Route B) | Trivial vs. complex wrapper / opcode status + oracle diff | **RCA Bundle** |
| **4. Context Packaging** | Bundles failing RIP, decoded opcode, bisection table, tool findings, and repro command into `rca_report.md` (<4k tokens) + `rca_report.json` | Compact high-signal root cause | Human / Agent Fix |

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
```

Or install as a CLI command:

```bash
pip install -e .
box64-triage --help
```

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
