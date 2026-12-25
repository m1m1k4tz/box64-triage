# SPDX-License-Identifier: MIT
"""Phase 1: Fast incremental Box64 agent build profile (Ninja + mold + ccache) and warm Wine prefix helper."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import platform
import shlex
import shutil
import subprocess
import time

ARCH_CMAKE_FLAGS: dict[str, list[str]] = {
    "x86_64": ["-DLD80BITS=1", "-DNOALIGN=1"],
    "arm64": ["-DARM64=1"],
    "rv64": ["-DRV64=1"],
    "la64": ["-DLARCH64=1"],
    "ppc64le": ["-DPPC64LE=1"],
}

ARCH_CROSS_COMPILERS: dict[str, tuple[str, ...]] = {
    "arm64": ("aarch64-linux-gnu-gcc-14", "aarch64-linux-gnu-gcc"),
    "rv64": ("riscv64-linux-gnu-gcc-14", "riscv64-linux-gnu-gcc"),
    "la64": ("loongarch64-linux-gnu-gcc",),
    "ppc64le": ("powerpc64le-linux-gnu-gcc",),
}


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
    stderr_tail: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "box64_repo": self.box64_repo,
            "build_dir": self.build_dir,
            "box64_bin": self.box64_bin,
            "arch": self.arch,
            "c_compiler": self.c_compiler,
            "used_ninja": self.used_ninja,
            "used_mold": self.used_mold,
            "used_ccache": self.used_ccache,
            "configure_cmd": self.configure_cmd,
            "configure_seconds": round(self.configure_seconds, 3),
            "build_seconds": round(self.build_seconds, 3),
            "returncode": self.returncode,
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
    extra_cmake_args: list[str] | None = None,
) -> tuple[list[str], bool, bool, bool]:
    """Construct the fast incremental agent CMake configure command."""
    target_arch = arch or detect_host_arch()
    if target_arch not in ARCH_CMAKE_FLAGS:
        raise ValueError(
            f"Unsupported arch {target_arch!r}; expected one of {sorted(ARCH_CMAKE_FLAGS)}"
        )

    has_ninja = use_ninja and shutil.which("ninja") is not None
    has_mold = use_mold and shutil.which("mold") is not None
    has_ccache = use_ccache and shutil.which("ccache") is not None
    resolved_cc = detect_cross_compiler(target_arch, c_compiler=c_compiler)

    cmd = ["cmake", "-S", str(box64_repo), "-B", str(build_dir)]
    if has_ninja:
        cmd.extend(["-G", "Ninja"])
    cmd.extend(ARCH_CMAKE_FLAGS[target_arch])
    if resolved_cc:
        cmd.append(f"-DCMAKE_C_COMPILER={resolved_cc}")
    cmd.append(f"-DCMAKE_C_FLAGS={c_flags}")
    cmd.append(f"-DCMAKE_C_FLAGS_RELWITHDEBINFO={c_flags}")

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
    build_dir: str | Path,
    *,
    arch: str | None = None,
    c_compiler: str | None = None,
    c_flags: str = "-O1 -g1",
    jobs: int | None = None,
    reconfigure: bool = False,
    extra_cmake_args: list[str] | None = None,
) -> BuildResult:
    """Configure (if needed) and build Box64 with the fast agent profile."""
    repo = Path(box64_repo).resolve()
    bdir = Path(build_dir).resolve()
    target_arch = arch or detect_host_arch()
    resolved_cc = detect_cross_compiler(target_arch, c_compiler=c_compiler)
    cmd, has_ninja, has_mold, has_ccache = build_cmake_command(
        repo,
        bdir,
        arch=target_arch,
        c_compiler=resolved_cc,
        c_flags=c_flags,
        extra_cmake_args=extra_cmake_args,
    )

    cfg_sec = 0.0
    if reconfigure or not (bdir / "CMakeCache.txt").exists():
        t0 = time.monotonic()
        proc = subprocess.run(cmd, capture_output=True, text=True)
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
                stderr_tail=tail,
            )

    njobs = jobs or os.cpu_count() or 4
    build_cmd = ["cmake", "--build", str(bdir), f"-j{njobs}"]
    t1 = time.monotonic()
    bproc = subprocess.run(build_cmd, capture_output=True, text=True)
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
