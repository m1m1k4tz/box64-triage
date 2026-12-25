# SPDX-License-Identifier: MIT
"""Cross-architecture toolchain metadata, QEMU-user resolution, and RV64 CPU profiles."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import shutil
import subprocess

from .builder import detect_host_arch


@dataclass(frozen=True)
class CrossArchSpec:
    """Toolchain, QEMU-user, and sysroot metadata for a Box64 target architecture."""

    arch: str
    cmake_processor: str
    cross_compiler: str
    qemu_candidates: tuple[str, ...]
    sysroot_candidates: tuple[str, ...]


CROSS_ARCH_SPECS: dict[str, CrossArchSpec] = {
    "arm64": CrossArchSpec(
        arch="arm64",
        cmake_processor="aarch64",
        cross_compiler="aarch64-linux-gnu-gcc",
        qemu_candidates=("qemu-aarch64", "qemu-aarch64-static"),
        sysroot_candidates=("/usr/aarch64-linux-gnu",),
    ),
    "rv64": CrossArchSpec(
        arch="rv64",
        cmake_processor="riscv64",
        cross_compiler="riscv64-linux-gnu-gcc",
        qemu_candidates=("qemu-riscv64-static", "qemu-riscv64"),
        sysroot_candidates=("/usr/riscv64-linux-gnu",),
    ),
    "la64": CrossArchSpec(
        arch="la64",
        cmake_processor="loongarch64",
        cross_compiler="loongarch64-linux-gnu-gcc",
        qemu_candidates=("qemu-loongarch64", "qemu-loongarch64-static"),
        sysroot_candidates=("/usr/loongarch64-linux-gnu",),
    ),
    "ppc64le": CrossArchSpec(
        arch="ppc64le",
        cmake_processor="ppc64le",
        cross_compiler="powerpc64le-linux-gnu-gcc",
        qemu_candidates=("qemu-ppc64le", "qemu-ppc64le-static"),
        sysroot_candidates=("/usr/powerpc64le-linux-gnu",),
    ),
}


@dataclass(frozen=True)
class Rv64CpuProfile:
    """Named QEMU -cpu preset for deterministic RV64 extension testing."""

    name: str
    cpu_spec: str
    description: str
    vlen: int | None
    extensions: tuple[str, ...]


# Curated RV64 presets spanning scalar RV64GC, RVV VLEN=128/256, Zba/Zbb/Zbs, Zfa, and Zacas.
RV64_CPU_PROFILES: dict[str, Rv64CpuProfile] = {
    "rv64gc": Rv64CpuProfile(
        name="rv64gc",
        cpu_spec="rv64,v=false,zba=false,zbb=false,zbs=false,zfa=false",
        description="Scalar RV64GC baseline (no vector, bitmanip, or Zfa)",
        vlen=None,
        extensions=(),
    ),
    "rvv128": Rv64CpuProfile(
        name="rvv128",
        cpu_spec="rv64,v=true,vext_spec=v1.0,vlen=128,zba=true,zbb=true,zbs=true",
        description="RVV 1.0 VLEN=128 + Zba/Zbb/Zbs (no Zfa)",
        vlen=128,
        extensions=("v", "zba", "zbb", "zbs"),
    ),
    "rvv256": Rv64CpuProfile(
        name="rvv256",
        cpu_spec="rv64,v=true,vext_spec=v1.0,vlen=256,zba=true,zbb=true,zbs=true",
        description="RVV 1.0 VLEN=256 + Zba/Zbb/Zbs (no Zfa)",
        vlen=256,
        extensions=("v", "zba", "zbb", "zbs"),
    ),
    "rvv128-zfa": Rv64CpuProfile(
        name="rvv128-zfa",
        cpu_spec="rv64,v=true,vext_spec=v1.0,vlen=128,zba=true,zbb=true,zbs=true,zfa=true",
        description="RVV 1.0 VLEN=128 + Zba/Zbb/Zbs + Zfa",
        vlen=128,
        extensions=("v", "zba", "zbb", "zbs", "zfa"),
    ),
    "rvv256-zfa": Rv64CpuProfile(
        name="rvv256-zfa",
        cpu_spec="rv64,v=true,vext_spec=v1.0,vlen=256,zba=true,zbb=true,zbs=true,zfa=true",
        description="RVV 1.0 VLEN=256 + Zba/Zbb/Zbs + Zfa (default RV64 profile)",
        vlen=256,
        extensions=("v", "zba", "zbb", "zbs", "zfa"),
    ),
    "rvv128-zvbb": Rv64CpuProfile(
        name="rvv128-zvbb",
        cpu_spec="rv64,v=true,vext_spec=v1.0,vlen=128,zba=true,zbb=true,zbs=true,zvbb=true",
        description="RVV 1.0 VLEN=128 + Zba/Zbb/Zbs + Zvbb (VUNPCKHPS / VPHMINPOSUW fast paths)",
        vlen=128,
        extensions=("v", "zba", "zbb", "zbs", "zvbb"),
    ),
    "rvv256-zvbb": Rv64CpuProfile(
        name="rvv256-zvbb",
        cpu_spec="rv64,v=true,vext_spec=v1.0,vlen=256,zba=true,zbb=true,zbs=true,zvbb=true",
        description="RVV 1.0 VLEN=256 + Zba/Zbb/Zbs + Zvbb (VUNPCKHPS / VPHMINPOSUW fast paths)",
        vlen=256,
        extensions=("v", "zba", "zbb", "zbs", "zvbb"),
    ),
    "rvv128-zacas": Rv64CpuProfile(
        name="rvv128-zacas",
        cpu_spec="rv64,v=true,vext_spec=v1.0,vlen=128,zba=true,zbb=true,zbs=true,zfa=true,zacas=true",
        description="RVV 1.0 VLEN=128 + Zba/Zbb/Zbs + Zfa + Zacas (requires QEMU >= 9.0)",
        vlen=128,
        extensions=("v", "zba", "zbb", "zbs", "zfa", "zacas"),
    ),
    "rvv256-zacas": Rv64CpuProfile(
        name="rvv256-zacas",
        cpu_spec="rv64,v=true,vext_spec=v1.0,vlen=256,zba=true,zbb=true,zbs=true,zfa=true,zacas=true",
        description="RVV 1.0 VLEN=256 + Zba/Zbb/Zbs + Zfa + Zacas (requires QEMU >= 9.0)",
        vlen=256,
        extensions=("v", "zba", "zbb", "zbs", "zfa", "zacas"),
    ),
    "max-v128": Rv64CpuProfile(
        name="max-v128",
        cpu_spec="max,vlen=128",
        description="QEMU max RV64 CPU with VLEN=128",
        vlen=128,
        extensions=("max",),
    ),
    "max-v256": Rv64CpuProfile(
        name="max-v256",
        cpu_spec="max,vlen=256",
        description="QEMU max RV64 CPU with VLEN=256",
        vlen=256,
        extensions=("max",),
    ),
}

DEFAULT_RV64_PROFILE = "rvv256-zfa"

# Bidirectional mapping between box64-triage hyphenated names and box64-dynarec-oracle underscored names.
TRIAGE_TO_ORACLE_RV64_PROFILE: dict[str, str] = {
    "rv64gc": "scalar",
    "rvv128": "vlen128",
    "rvv256": "vlen256",
    "rvv128-zfa": "vlen128_zfa",
    "rvv256-zfa": "vlen256_zfa",
    "rvv128-zvbb": "vlen128_zvbb",
    "rvv256-zvbb": "vlen256_zvbb",
    "rvv128-zacas": "vlen128_zfa_zacas",
    "rvv256-zacas": "vlen256_zfa_zacas",
}
ORACLE_TO_TRIAGE_RV64_PROFILE: dict[str, str] = {
    v: k for k, v in TRIAGE_TO_ORACLE_RV64_PROFILE.items()
}


def map_rv64_profile_for_oracle(profile_name: str) -> tuple[str | None, str | None]:
    """Translate a box64-triage or oracle RV64 profile name to (oracle_profile, fallback_qemu_cpu).

    Returns (oracle_profile_name, None) when directly supported by box64-dynarec-oracle,
    or (None, qemu_cpu_spec) for triage-only profiles such as max-v128/max-v256.
    """
    if profile_name in TRIAGE_TO_ORACLE_RV64_PROFILE:
        return TRIAGE_TO_ORACLE_RV64_PROFILE[profile_name], None
    if profile_name in RV64_CPU_PROFILES:
        return None, RV64_CPU_PROFILES[profile_name].cpu_spec
    return profile_name, None


def probe_qemu_cpu_spec(qemu_bin: str, cpu_spec: str) -> tuple[bool, str, str | None]:
    """Check whether qemu_bin accepts cpu_spec; auto-fall back zacas=true -> x-zacas=true for QEMU 9.0."""
    candidates = [cpu_spec]
    if "zacas=true" in cpu_spec and "x-zacas=true" not in cpu_spec:
        candidates.append(cpu_spec.replace("zacas=true", "x-zacas=true"))

    last_err = ""
    for cand in candidates:
        try:
            proc = subprocess.run(
                [qemu_bin, "-cpu", cand, "/bin/true"],
                capture_output=True,
                text=True,
                timeout=5.0,
            )
            output = (proc.stderr or "") + (proc.stdout or "")
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, cpu_spec, str(exc)

        if "can't apply global" in output or "Property '" in output or "unable to find CPU model" in output:
            last_err = output.strip().splitlines()[0] if output.strip() else "Unsupported QEMU CPU property"
            continue
        return True, cand, None

    return False, cpu_spec, last_err or f"QEMU rejected -cpu {cpu_spec}"


def resolve_rv64_cpu_spec(
    *,
    qemu_cpu: str | None = None,
    rv64_profile: str | None = None,
    qemu_bin: str | None = None,
    probe: bool = False,
) -> tuple[str, str | None]:
    """Resolve an RV64 QEMU -cpu string from explicit --qemu-cpu or named --rv64-profile."""
    if qemu_cpu:
        alias = ORACLE_TO_TRIAGE_RV64_PROFILE.get(qemu_cpu, qemu_cpu)
        spec = RV64_CPU_PROFILES[alias].cpu_spec if alias in RV64_CPU_PROFILES else qemu_cpu
    else:
        raw_name = rv64_profile or DEFAULT_RV64_PROFILE
        prof_name = ORACLE_TO_TRIAGE_RV64_PROFILE.get(raw_name, raw_name)
        if prof_name not in RV64_CPU_PROFILES:
            raise ValueError(
                f"Unknown RV64 profile {raw_name!r}; choose from {sorted(RV64_CPU_PROFILES)}"
            )
        spec = RV64_CPU_PROFILES[prof_name].cpu_spec

    if probe and qemu_bin:
        ok, resolved, err = probe_qemu_cpu_spec(qemu_bin, spec)
        if not ok:
            return spec, err
        return resolved, None
    return spec, None


ELF_MACHINE_TO_ARCH: dict[int, str] = {
    3: "i386",
    62: "x86_64",
    183: "arm64",
    243: "rv64",
    258: "la64",
    21: "ppc64le",
}


@dataclass(frozen=True)
class GuestElfInfo:
    """Guest binary ELF class and Box32/Box64 mode metadata."""

    path: str
    elf_class: int | None  # 1=ELFCLASS32, 2=ELFCLASS64
    e_machine: int | None  # 3=EM_386, 62=EM_X86_64
    guest_arch: str  # "i386", "x86_64", or "unknown"
    mode: str  # "box32" or "box64"
    is_32bit: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "elf_class": self.elf_class,
            "e_machine": self.e_machine,
            "guest_arch": self.guest_arch,
            "mode": self.mode,
            "is_32bit": self.is_32bit,
        }


def detect_elf_arch(binary_path: str | Path) -> str | None:
    """Inspect an ELF header's e_machine field; return Box64 arch name or None if not an ELF."""
    try:
        with open(binary_path, "rb") as fh:
            hdr = fh.read(20)
    except OSError:
        return None
    if len(hdr) < 20 or hdr[:4] != b"\x7fELF":
        return None
    endian = "<" if hdr[5] == 1 else ">"
    e_machine = int.from_bytes(hdr[18:20], "little" if endian == "<" else "big")
    return ELF_MACHINE_TO_ARCH.get(e_machine)


def inspect_guest_elf(binary_path: str | Path) -> GuestElfInfo:
    """Inspect a guest binary's ELF EI_CLASS and e_machine to detect Box32 (i386) vs Box64 (x86_64)."""
    p = str(binary_path)
    try:
        with open(binary_path, "rb") as fh:
            hdr = fh.read(20)
    except OSError:
        return GuestElfInfo(p, None, None, "unknown", "box64", False)
    if len(hdr) < 20 or hdr[:4] != b"\x7fELF":
        return GuestElfInfo(p, None, None, "unknown", "box64", False)
    elf_class = hdr[4]  # 1 = ELFCLASS32, 2 = ELFCLASS64
    endian = "<" if hdr[5] == 1 else ">"
    e_machine = int.from_bytes(hdr[18:20], "little" if endian == "<" else "big")
    if elf_class == 1 and e_machine == 3:
        return GuestElfInfo(p, elf_class, e_machine, "i386", "box32", True)
    if elf_class == 2 and e_machine == 62:
        return GuestElfInfo(p, elf_class, e_machine, "x86_64", "box64", False)
    arch = ELF_MACHINE_TO_ARCH.get(e_machine, "unknown")
    return GuestElfInfo(p, elf_class, e_machine, arch, "box32" if elf_class == 1 else "box64", elf_class == 1)


def check_box64_box32_support(
    box64_bin: str | Path,
    *,
    exec_prefix: list[str] | None = None,
) -> tuple[bool | None, str]:
    """Check whether box64_bin was compiled with Box32 support (via --version banner or binary strings).

    Returns (True/False/None, detail). None means non-ELF script / indeterminate.
    """
    p = Path(box64_bin)
    if not p.is_file():
        return None, f"Box64 binary not found at {p}"

    # Fast check: inspect binary bytes for Box32 markers if it's an ELF
    try:
        with open(p, "rb") as fh:
            magic = fh.read(4)
        if magic == b"\x7fELF":
            data = p.read_bytes()
            if b"with Box32" in data or b"my32_mmap" in data or b"BOX32" in data:
                return True, "Box32 support detected in Box64 binary"
            # Fall back to --version check before concluding False
            cmd = [*(exec_prefix or []), str(p), "--version"]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5.0)
                out = (proc.stdout or "") + (proc.stderr or "")
                if "box32" in out.lower():
                    return True, f"Box32 support detected in --version banner: {out.strip().splitlines()[0][:120]}"
            except (OSError, subprocess.TimeoutExpired):
                pass
            return False, (
                f"{p} does not appear to be compiled with -DBOX32=ON "
                "(rebuild with `box64-triage build --box32`)."
            )
    except OSError:
        return None, f"Could not inspect {p}"

    return None, "Non-ELF wrapper script; skipping static Box32 binary check"


def resolve_qemu_prefix(
    target_arch: str,
    *,
    box64_bin: str | Path | None = None,
    host_arch: str | None = None,
    use_qemu: bool = True,
    qemu_bin: str | None = None,
    qemu_cpu: str | None = None,
    rv64_profile: str | None = None,
    sysroot: str | None = None,
    probe_cpu: bool = False,
) -> list[str]:
    """Return the QEMU-user command prefix needed to execute a target_arch Box64 binary."""
    cur_host = host_arch or detect_host_arch()
    if not use_qemu or target_arch == cur_host or target_arch == "x86_64":
        return []

    explicit_qemu_opts = any(x is not None for x in (qemu_bin, qemu_cpu, rv64_profile, sysroot))
    if box64_bin is not None and not explicit_qemu_opts:
        elf_arch = detect_elf_arch(box64_bin)
        # Do not wrap native ELFs or non-ELF wrapper scripts unless QEMU options were explicitly passed.
        if elf_arch is None or elf_arch == cur_host:
            return []

    spec = CROSS_ARCH_SPECS.get(target_arch)
    if spec is None:
        return []

    resolved_qemu = qemu_bin
    if not resolved_qemu:
        for cand in spec.qemu_candidates:
            found = shutil.which(cand)
            if found:
                resolved_qemu = found
                break
    if not resolved_qemu:
        raise FileNotFoundError(
            f"No QEMU user-mode binary found for arch={target_arch!r} "
            f"(tried {', '.join(spec.qemu_candidates)}). "
            "Install qemu-user or pass --qemu / --no-qemu."
        )

    prefix = [resolved_qemu]
    resolved_cpu = qemu_cpu
    if target_arch == "rv64":
        resolved_cpu, probe_err = resolve_rv64_cpu_spec(
            qemu_cpu=qemu_cpu,
            rv64_profile=rv64_profile,
            qemu_bin=resolved_qemu,
            probe=probe_cpu,
        )
        if probe_err:
            raise ValueError(f"QEMU rejected RV64 CPU configuration: {probe_err}")
    if resolved_cpu:
        prefix.extend(["-cpu", resolved_cpu])

    resolved_sysroot = sysroot
    if resolved_sysroot is None:
        for cand in spec.sysroot_candidates:
            if Path(cand).is_dir():
                resolved_sysroot = cand
                break
    if resolved_sysroot:
        prefix.extend(["-L", resolved_sysroot])

    return prefix


def probe_all_rv64_profiles(qemu_bin: str | None = None) -> dict[str, object]:
    """Probe all built-in RV64 CPU profiles against the installed qemu-riscv64 binary."""
    qbin = qemu_bin
    if not qbin:
        for cand in CROSS_ARCH_SPECS["rv64"].qemu_candidates:
            found = shutil.which(cand)
            if found:
                qbin = found
                break
    version_line = None
    if qbin:
        try:
            vproc = subprocess.run([qbin, "--version"], capture_output=True, text=True, timeout=5.0)
            if vproc.stdout.strip():
                version_line = vproc.stdout.strip().splitlines()[0]
        except (OSError, subprocess.TimeoutExpired):
            pass

    results: list[dict[str, object]] = []
    for name, prof in RV64_CPU_PROFILES.items():
        if qbin:
            ok, resolved_spec, err = probe_qemu_cpu_spec(qbin, prof.cpu_spec)
        else:
            ok, resolved_spec, err = False, prof.cpu_spec, "qemu-riscv64 not found on PATH"
        results.append(
            {
                "name": name,
                "supported": ok,
                "vlen": prof.vlen,
                "extensions": list(prof.extensions),
                "cpu_spec": resolved_spec,
                "description": prof.description,
                "error": err,
            }
        )

    return {
        "qemu_bin": qbin,
        "qemu_version": version_line,
        "default_profile": DEFAULT_RV64_PROFILE,
        "profiles": results,
    }
