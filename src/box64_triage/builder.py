# SPDX-License-Identifier: MIT
"""Phase 1: Fast incremental Box64 agent build profile (Ninja + mold + ccache) and warm Wine prefix helper."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import functools
import os
from pathlib import Path
import platform
import shlex
import shutil
import subprocess
import tempfile
import time

ARCH_CMAKE_FLAGS: dict[str, list[str]] = {
    "x86_64": ["-DLD80BITS=1", "-DNOALIGN=1"],
    "arm64": ["-DARM64=1"],
    "rv64": ["-DRV64=1"],
    "la64": ["-DLARCH64=1"],
    "ppc64le": ["-DPPC64LE=1"],
}

ARCH_CROSS_COMPILERS: dict[str, tuple[str, ...]] = {
    "arm64": ("aarch64-linux-gnu-gcc-14", "aarch64-linux-gnu-gcc-13", "aarch64-linux-gnu-gcc"),
    "rv64": ("riscv64-linux-gnu-gcc-14", "riscv64-linux-gnu-gcc-13", "riscv64-linux-gnu-gcc"),
    "la64": ("loongarch64-linux-gnu-gcc",),
    "ppc64le": ("powerpc64le-linux-gnu-gcc",),
}

# Architectures with Box32 DynaRec tables in Box64 (ppc64le currently lacks Box32 DynaRec).
BOX32_DYNAREC_ARCHES: frozenset[str] = frozenset({"x86_64", "arm64", "rv64", "la64"})


@dataclass(frozen=True)
class BuildResult:
    """Outcome and timing metadata from configuring/building Box64's build_agent."""

    box64_repo: str
    build_dir: str
    box64_bin: str
    arch: str
    used_ninja: bool
    used_mold: bool
    used_ccache: bool
    configure_cmd: list[str]
    configure_seconds: float
    build_seconds: float
    returncode: int
    c_compiler: str | None = None
    box32: bool = False
    warnings: list[str] = ()  # type: ignore[assignment]
    stderr_tail: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "box64_repo": self.box64_repo,
            "build_dir": self.build_dir,
            "box64_bin": self.box64_bin,
            "arch": self.arch,
            "c_compiler": self.c_compiler,
            "box32": self.box32,
            "used_ninja": self.used_ninja,
            "used_mold": self.used_mold,
            "used_ccache": self.used_ccache,
            "configure_cmd": self.configure_cmd,
            "configure_seconds": round(self.configure_seconds, 3),
            "build_seconds": round(self.build_seconds, 3),
            "returncode": self.returncode,
            "warnings": list(self.warnings),
        }


def detect_host_arch() -> str:
    m = platform.machine().lower()
    if m in ("x86_64", "amd64"):
        return "x86_64"
    if m in ("aarch64", "arm64"):
        return "arm64"
    if m.startswith("riscv64"):
        return "rv64"
    if m.startswith("loongarch64"):
        return "la64"
    if m.startswith("ppc64"):
        return "ppc64le"
    return "x86_64"


def detect_cross_compiler(
    target_arch: str,
    *,
    host_arch: str | None = None,
    c_compiler: str | None = None,
) -> str | None:
    """Resolve explicit or auto-detected cross-compiler when target_arch != host_arch."""
    if c_compiler:
        return c_compiler
    host = host_arch or detect_host_arch()
    if target_arch == host:
        return None
    for cand in ARCH_CROSS_COMPILERS.get(target_arch, ()):
        if shutil.which(cand):
            return cand
    return None


@functools.lru_cache(maxsize=16)
def compiler_supports_mold(c_compiler: str) -> bool:
    """Probe whether `c_compiler` can link an executable with `-fuse-ld=mold`."""
    if not c_compiler or shutil.which("mold") is None or shutil.which(c_compiler) is None:
        return False
    try:
        with tempfile.TemporaryDirectory(prefix="box64-mold-probe-") as td:
            out = Path(td) / "probe"
            proc = subprocess.run(
                [c_compiler, "-x", "c", "-", "-fuse-ld=mold", "-o", str(out)],
                input="int main(void) { return 0; }\n",
                text=True,
                capture_output=True,
                timeout=10,
            )
            return proc.returncode == 0 and out.is_file()
    except (OSError, subprocess.SubprocessError):
        return False


def build_ccache_env(
    box64_repo: str | Path,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return a worktree-portable ccache environment so cross/PR builds share cache entries."""
    env = dict(os.environ if base_env is None else base_env)
    env.setdefault("CCACHE_BASEDIR", str(Path(box64_repo).resolve()))
    env.setdefault("CCACHE_NOHASHDIR", "1")
    env.setdefault(
        "CCACHE_SLOPPINESS",
        "time_macros,file_macro,include_file_mtime,include_file_ctime",
    )
    env.setdefault("CCACHE_COMPRESS", "1")
    return env


def validate_box32_support(
    box64_repo: str | Path,
    target_arch: str,
    *,
    is_cross: bool = False,
) -> list[str]:
    """Validate whether target_arch and the Box64 checkout support Box32 builds; return warnings."""
    warnings: list[str] = []
    repo = Path(box64_repo)

    if target_arch not in BOX32_DYNAREC_ARCHES:
        warnings.append(
            f"Target arch {target_arch!r} lacks Box32 DynaRec tables in Box64; "
            "32-bit guests may fall back to interpreter or fail to configure with -DBOX32=ON."
        )

    cmake_lists = repo / "CMakeLists.txt"
    if cmake_lists.is_file():
        text = cmake_lists.read_text(encoding="utf-8", errors="replace")
        if "option(BOX32" not in text and "BOX32" not in text:
            warnings.append(f"CMakeLists.txt at {cmake_lists} does not appear to define a BOX32 option.")
    if target_arch in ("arm64", "rv64", "la64", "ppc64le"):
        dyn_dir = repo / "src" / "dynarec" / target_arch
        if dyn_dir.is_dir():
            # Check for Box32 helper/pass references in the arch backend
            has_box32_ref = any(
                "BOX32" in p.read_text(encoding="utf-8", errors="replace")
                for p in list(dyn_dir.glob("dynarec_*_helper.c"))[:2]
            )
            if not has_box32_ref and target_arch not in BOX32_DYNAREC_ARCHES:
                warnings.append(f"No BOX32 DynaRec helper references found under {dyn_dir}.")
    if is_cross and target_arch != "x86_64":
        if not detect_cross_compiler(target_arch):
            warnings.append(
                f"No cross-compiler found on PATH for arch={target_arch!r} "
                f"(tried {', '.join(ARCH_CROSS_COMPILERS.get(target_arch, ()))})."
            )
    return warnings


def default_build_dir(*, box32: bool = False, arch: str | None = None) -> str:
    """Return default out-of-tree build directory so 64-bit and Box32 builds never clobber each other."""
    suffix = "_box32" if box32 else ""
    if arch and arch != detect_host_arch():
        return f"/tmp/box64-build-{arch}{suffix}"
    return f"/tmp/box64-build-agent{suffix}"


def build_cmake_command(
    box64_repo: str | Path,
    build_dir: str | Path,
    *,
    arch: str | None = None,
    c_compiler: str | None = None,
    c_flags: str = "-O1 -g1",
    use_ninja: bool = True,
    use_mold: bool = True,
    use_ccache: bool = True,
    box32: bool = False,
    box32_binfmt: bool = False,
    nogit: bool = True,
    fast: bool = False,
    extra_cmake_args: list[str] | None = None,
) -> tuple[list[str], bool, bool, bool]:
    """Construct the fast incremental agent CMake configure command."""
    target_arch = arch or detect_host_arch()
    if target_arch not in ARCH_CMAKE_FLAGS:
        raise ValueError(
            f"Unsupported arch {target_arch!r}; expected one of {sorted(ARCH_CMAKE_FLAGS)}"
        )

    is_cross = target_arch != detect_host_arch()
    has_ninja = use_ninja and shutil.which("ninja") is not None
    has_ccache = use_ccache and shutil.which("ccache") is not None
    resolved_cc = detect_cross_compiler(target_arch, c_compiler=c_compiler)
    if not is_cross:
        has_mold = use_mold and shutil.which("mold") is not None
    else:
        has_mold = (
            use_mold
            and resolved_cc is not None
            and compiler_supports_mold(resolved_cc)
        )

    eff_c_flags = "-O1 -g0" if (fast and c_flags == "-O1 -g1") else c_flags

    cmd = ["cmake", "-S", str(box64_repo), "-B", str(build_dir)]
    if has_ninja:
        cmd.extend(["-G", "Ninja"])
    cmd.extend(ARCH_CMAKE_FLAGS[target_arch])
    if box32:
        cmd.append("-DBOX32=ON")
        if box32_binfmt and not is_cross:
            cmd.append("-DBOX32_BINFMT=ON")
        elif is_cross:
            cmd.append("-DBOX32_BINFMT=OFF")
    else:
        # Box64's CMakeLists.txt defaults BOX32=ON; explicitly disable it for 64-bit-only
        # builds to avoid compiling ~350 extra wrapped32/dynarec32 translation units.
        cmd.append("-DBOX32=OFF")
        cmd.append("-DBOX32_BINFMT=OFF")
    if nogit:
        cmd.append("-DNOGIT=1")
    if resolved_cc:
        cmd.append(f"-DCMAKE_C_COMPILER={resolved_cc}")
    cmd.append(f"-DCMAKE_C_FLAGS={eff_c_flags}")
    cmd.append(f"-DCMAKE_C_FLAGS_RELWITHDEBINFO={eff_c_flags}")

    if has_ccache:
        cmd.append("-DCMAKE_C_COMPILER_LAUNCHER=ccache")

    if has_mold:
        # Box64's CMakeLists.txt uses -DWITH_MOLD=ON to emit mold-compatible
        # -no-pie / --image-base flags instead of GNU ld's -Ttext-segment.
        cmd.append("-DWITH_MOLD=ON")
        cmd.append("-DCMAKE_EXE_LINKER_FLAGS=-fuse-ld=mold")

    if extra_cmake_args:
        cmd.extend(extra_cmake_args)

    return cmd, has_ninja, has_mold, has_ccache


def configure_and_build_agent(
    box64_repo: str | Path,
    build_dir: str | Path | None = None,
    *,
    arch: str | None = None,
    c_compiler: str | None = None,
    c_flags: str = "-O1 -g1",
    jobs: int | None = None,
    reconfigure: bool = False,
    box32: bool = False,
    box32_binfmt: bool = False,
    nogit: bool = True,
    fast: bool = False,
    extra_cmake_args: list[str] | None = None,
) -> BuildResult:
    """Configure (if needed) and build Box64 with the fast agent profile."""
    repo = Path(box64_repo).resolve()
    target_arch = arch or detect_host_arch()
    eff_build_dir = build_dir if build_dir is not None else default_build_dir(box32=box32, arch=target_arch)
    bdir = Path(eff_build_dir).resolve()
    is_cross = target_arch != detect_host_arch()
    resolved_cc = detect_cross_compiler(target_arch, c_compiler=c_compiler)
    warnings = validate_box32_support(repo, target_arch, is_cross=is_cross) if box32 else []

    cmd, has_ninja, has_mold, has_ccache = build_cmake_command(
        repo,
        bdir,
        arch=target_arch,
        c_compiler=resolved_cc,
        c_flags=c_flags,
        box32=box32,
        box32_binfmt=box32_binfmt,
        nogit=nogit,
        fast=fast,
        extra_cmake_args=extra_cmake_args,
    )
    run_env = build_ccache_env(repo) if has_ccache else None

    cfg_sec = 0.0
    if reconfigure or not (bdir / "CMakeCache.txt").exists():
        t0 = time.monotonic()
        proc = subprocess.run(cmd, capture_output=True, text=True, env=run_env)
        cfg_sec = time.monotonic() - t0
        if proc.returncode != 0:
            tail = "\n".join((proc.stderr or proc.stdout).splitlines()[-40:])
            return BuildResult(
                box64_repo=str(repo),
                build_dir=str(bdir),
                box64_bin=str(bdir / "box64"),
                arch=target_arch,
                used_ninja=has_ninja,
                used_mold=has_mold,
                used_ccache=has_ccache,
                configure_cmd=cmd,
                configure_seconds=cfg_sec,
                build_seconds=0.0,
                returncode=proc.returncode,
                c_compiler=resolved_cc,
                box32=box32,
                warnings=warnings,
                stderr_tail=tail,
            )

    njobs = jobs or os.cpu_count() or 4
    build_cmd = ["cmake", "--build", str(bdir), f"-j{njobs}"]
    t1 = time.monotonic()
    bproc = subprocess.run(build_cmd, capture_output=True, text=True, env=run_env)
    build_sec = time.monotonic() - t1
    tail = "\n".join((bproc.stderr or bproc.stdout).splitlines()[-40:])

    return BuildResult(
        box64_repo=str(repo),
        build_dir=str(bdir),
        box64_bin=str(bdir / "box64"),
        arch=target_arch,
        used_ninja=has_ninja,
        used_mold=has_mold,
        used_ccache=has_ccache,
        configure_cmd=cmd,
        configure_seconds=cfg_sec,
        build_seconds=build_sec,
        returncode=bproc.returncode,
        c_compiler=resolved_cc,
        box32=box32,
        warnings=warnings,
        stderr_tail=tail,
    )


def generate_warm_wine_script(
    base_prefix: str | Path,
    work_dir: str | Path,
    *,
    mode: str = "auto",
    wineserver_bin: str = "wineserver",
    persist_seconds: int = 300,
) -> str:
    """Emit a shell snippet that prepares an isolated CoW Wine prefix + warm wineserver.

    Supports overlayfs (fuse-overlayfs or kernel overlay) or btrfs/reflink copy,
    so Wine/WoW64/Box64EC triage runs avoid cold-boot startup noise and never
    dirty the clean base prefix.
    """
    base_q = shlex.quote(str(Path(base_prefix).resolve()))
    work_q = shlex.quote(str(Path(work_dir).resolve()))
    srv_q = shlex.quote(wineserver_bin)

    return f"""#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Generated by box64-triage wine-env (mode={mode})
set -euo pipefail

BASE_PREFIX={base_q}
WORK_DIR={work_q}
MERGED="$WORK_DIR/merged"
UPPER="$WORK_DIR/upper"
OVL_WORK="$WORK_DIR/ovl_work"

mkdir -p "$WORK_DIR"

if [ "{mode}" = "overlayfs" ] || ([ "{mode}" = "auto" ] && command -v fuse-overlayfs >/dev/null 2>&1); then
    mkdir -p "$MERGED" "$UPPER" "$OVL_WORK"
    if ! mountpoint -q "$MERGED" 2>/dev/null; then
        fuse-overlayfs -o "lowerdir=$BASE_PREFIX,upperdir=$UPPER,workdir=$OVL_WORK" "$MERGED"
    fi
    export WINEPREFIX="$MERGED"
else
    # Fast copy-on-write reflink clone (btrfs/xfs) with standard copy fallback
    rm -rf "$MERGED"
    cp -a --reflink=auto "$BASE_PREFIX" "$MERGED"
    export WINEPREFIX="$MERGED"
fi

# Keep wineserver warm across bisection passes to eliminate cold-boot overhead
if command -v {srv_q} >/dev/null 2>&1; then
    {srv_q} -p{persist_seconds} || true
fi

echo "WINEPREFIX=$WINEPREFIX"
"""
