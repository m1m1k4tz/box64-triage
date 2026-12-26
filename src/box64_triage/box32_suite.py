# SPDX-License-Identifier: MIT
"""Reusable Box32 (i386) runtime regression test harness for Box64/QEMU and A/B PR comparisons."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

from .qemu import resolve_qemu_prefix

_PROBE_MMAP32_BOUNDARY = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>

#ifndef MAP_32BIT
#define MAP_32BIT 0x40
#endif

int main(void) {
    const uintptr_t hints[] = { 0x0U, 0x80000000U, 0xbffe0000U, 0xc0000000U };
    const size_t len = 64 * 1024;
    for (size_t i = 0; i < sizeof(hints) / sizeof(hints[0]); ++i) {
        void *p = mmap((void *)hints[i], len, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
        if (p == MAP_FAILED) {
            fprintf(stderr, "FAIL: mmap(hint=0x%08x) failed errno=%d\n", (unsigned)hints[i], errno);
            return 1;
        }
        uintptr_t start = (uintptr_t)p;
        uintptr_t end = start + len;
        if (end < start || end > 0xc0000000U) {
            fprintf(stderr, "FAIL: mmap(hint=0x%08x) returned [0x%08x..0x%08x] > 0xc0000000\n",
                    (unsigned)hints[i], (unsigned)start, (unsigned)end);
            munmap(p, len);
            return 2;
        }
        ((volatile char *)p)[0] = 0x5a;
        munmap(p, len);
    }
    printf("PASS: mmap32_boundary\n");
    return 0;
}
"""

_PROBE_TIME64_STAT_UTIMENS = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct i386_timespec64 {
    int64_t tv_sec;
    int32_t tv_nsec;
    uint32_t pad;
};

struct i386_stat64_t64 {
    uint64_t st_dev;
    uint32_t __pad1;
    uint32_t __st_ino;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint64_t st_rdev;
    uint32_t __pad2;
    int64_t  st_size;
    int32_t  st_blksize;
    int64_t  st_blocks;
    int64_t  st_atime_sec;
    int32_t  st_atime_nsec;
    int32_t  __pad_a;
    int64_t  st_mtime_sec;
    int32_t  st_mtime_nsec;
    int32_t  __pad_m;
    int64_t  st_ctime_sec;
    int32_t  st_ctime_nsec;
    int32_t  __pad_c;
    uint64_t st_ino;
};

typedef int (*futimens64_fn)(int, const struct i386_timespec64 *);
typedef int (*fstatat64_t64_fn)(int, const char *, struct i386_stat64_t64 *, int);

int main(void) {
    futimens64_fn fn_futimens64 = (futimens64_fn)dlsym(RTLD_DEFAULT, "__futimens64");
    fstatat64_t64_fn fn_fstatat64_t64 = (fstatat64_t64_fn)dlsym(RTLD_DEFAULT, "__fstatat64_time64");
    if (!fn_futimens64 || !fn_fstatat64_t64) {
        fprintf(stderr, "SKIP: __futimens64=%p __fstatat64_time64=%p not present in libc\n",
                (void *)fn_futimens64, (void *)fn_fstatat64_t64);
        return 0;
    }

    char tmpl[] = "/tmp/box32_t64_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        perror("mkstemp");
        return 1;
    }
    const char payload[] = "box32-time64-check";
    if (write(fd, payload, sizeof(payload) - 1) != (ssize_t)(sizeof(payload) - 1)) {
        close(fd);
        unlink(tmpl);
        return 2;
    }

    /* Poison upper 32-bit padding of tv_nsec to verify Box32 masks it to int32_t */
    struct i386_timespec64 ts[2];
    ts[0].tv_sec = 2500000000LL; /* post-2038 */
    ts[0].tv_nsec = 123456000;
    ts[0].pad = 0xdeadbeefU;
    ts[1].tv_sec = 2500000123LL;
    ts[1].tv_nsec = 654321000;
    ts[1].pad = 0xcafebabeU;

    if (fn_futimens64(fd, ts) != 0) {
        fprintf(stderr, "FAIL: __futimens64(poisoned pad) failed errno=%d\n", errno);
        close(fd);
        unlink(tmpl);
        return 3;
    }

    struct i386_stat64_t64 st;
    memset(&st, 0xaa, sizeof(st));
    if (fn_fstatat64_t64(AT_FDCWD, tmpl, &st, 0) != 0) {
        fprintf(stderr, "FAIL: __fstatat64_time64 failed errno=%d\n", errno);
        close(fd);
        unlink(tmpl);
        return 4;
    }

    if (st.st_size != (int64_t)(sizeof(payload) - 1)) {
        fprintf(stderr, "FAIL: st_size=%lld expected=%zu\n", (long long)st.st_size, sizeof(payload) - 1);
        close(fd);
        unlink(tmpl);
        return 5;
    }
    if (st.st_mtime_sec != 2500000123LL) {
        fprintf(stderr, "FAIL: st_mtime_sec=%lld expected=2500000123\n", (long long)st.st_mtime_sec);
        close(fd);
        unlink(tmpl);
        return 6;
    }

    /* Also check NULL times (sets to current time) */
    if (fn_futimens64(fd, NULL) != 0) {
        fprintf(stderr, "FAIL: __futimens64(NULL) failed errno=%d\n", errno);
        close(fd);
        unlink(tmpl);
        return 7;
    }

    close(fd);
    unlink(tmpl);
    printf("PASS: time64_stat_utimens\n");
    return 0;
}
"""

_PROBE_TIME64_MKTIME_CTIME = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef int64_t (*mktime64_fn)(struct tm *);
typedef char *(*ctime64_fn)(const int64_t *);

int main(void) {
    setenv("TZ", "UTC", 1);
    tzset();

    mktime64_fn fn_mktime64 = (mktime64_fn)dlsym(RTLD_DEFAULT, "__mktime64");
    ctime64_fn fn_ctime64 = (ctime64_fn)dlsym(RTLD_DEFAULT, "__ctime64");
    if (!fn_mktime64 || !fn_ctime64) {
        fprintf(stderr, "SKIP: __mktime64=%p __ctime64=%p not present in libc\n",
                (void *)fn_mktime64, (void *)fn_ctime64);
        return 0;
    }

    /* Post-2038 date with out-of-range tm_mday=32 to test struct tm writeback normalization */
    struct tm t;
    memset(&t, 0, sizeof(t));
    t.tm_year = 2045 - 1900;
    t.tm_mon = 0;      /* Jan */
    t.tm_mday = 32;    /* normalizes to Feb 1 */
    t.tm_hour = 12;
    t.tm_min = 34;
    t.tm_sec = 56;

    int64_t epoch = fn_mktime64(&t);
    /* 2045-02-01 12:34:56 UTC == 2369565296 */
    if (epoch != 2369565296LL) {
        fprintf(stderr, "FAIL: __mktime64=%lld expected=2369565296\n", (long long)epoch);
        return 1;
    }
    if (t.tm_mon != 1 || t.tm_mday != 1) {
        fprintf(stderr, "FAIL: struct tm not normalized (mon=%d mday=%d)\n", t.tm_mon, t.tm_mday);
        return 2;
    }

    char *s = fn_ctime64(&epoch);
    if (!s) {
        fprintf(stderr, "FAIL: __ctime64 returned NULL\n");
        return 3;
    }
    if (!strstr(s, "2045") || !strstr(s, "Feb")) {
        fprintf(stderr, "FAIL: __ctime64 returned unexpected string: %s\n", s);
        return 4;
    }

    printf("PASS: time64_mktime_ctime (%lld -> %s)", (long long)epoch, s);
    return 0;
}
"""

_PROBE_FLOAT128_CONVERT = r"""
#define _GNU_SOURCE
#define __STDC_WANT_IEC_60559_TYPES_EXT__ 1
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    /* 1. strtof128: check parsed value, endptr, AND that input buffer is not corrupted */
    char input_buf[64];
    strcpy(input_buf, "3.14159265358979323846 tail");
    char *endp = (char *)0x12345678;
    _Float128 f128 = strtof128(input_buf, &endp);
    if (strcmp(input_buf, "3.14159265358979323846 tail") != 0) {
        fprintf(stderr, "FAIL: strtof128 corrupted input string buffer!\n");
        return 1;
    }
    if (!endp || strcmp(endp, " tail") != 0) {
        fprintf(stderr, "FAIL: strtof128 endp mismatch (got %p)\n", (void *)endp);
        return 2;
    }
    double approx = (double)f128;
    if (fabs(approx - 3.141592653589793) > 1e-12) {
        fprintf(stderr, "FAIL: strtof128 value mismatch (got %.15f)\n", approx);
        return 3;
    }

    /* 2. strfromf128: check formatting & buffer length return */
    char out[64];
    memset(out, 0, sizeof(out));
    int n = strfromf128(out, sizeof(out), "%.10g", f128);
    if (n <= 0 || strncmp(out, "3.14159265", 10) != 0) {
        fprintf(stderr, "FAIL: strfromf128 returned n=%d out='%s'\n", n, out);
        return 4;
    }

    printf("PASS: float128_convert (out=%s)\n", out);
    return 0;
}
"""

_PROBE_STRTOLD_CONVERT = r"""
#define _GNU_SOURCE
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    char ld_buf[64];
    strcpy(ld_buf, "2.718281828459045 end");
    char *ld_end = NULL;
    long double ld = strtold(ld_buf, &ld_end);
    if (!ld_end || strcmp(ld_end, " end") != 0) {
        fprintf(stderr, "FAIL: strtold endp mismatch (got %p)\n", (void *)ld_end);
        return 1;
    }
    if (fabs((double)ld - 2.718281828459045) > 1e-12) {
        fprintf(stderr, "FAIL: strtold value mismatch (got %.15f)\n", (double)ld);
        return 2;
    }
    printf("PASS: strtold_convert (val=%.15f)\n", (double)ld);
    return 0;
}
"""

_PROBE_MADVISE_SUBPAGE = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#ifndef MAP_32BIT
#define MAP_32BIT 0x40
#endif

int main(void) {
    const size_t total = 64 * 1024;
    uint8_t *raw = (uint8_t *)mmap(NULL, total, PROT_READ | PROT_WRITE,
                                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    if (raw == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap(64K) failed errno=%d\n", errno);
        return 1;
    }
    /* Align base to a 16 KiB boundary inside the 64 KiB mapping */
    uintptr_t aligned = ((uintptr_t)raw + 16383U) & ~(uintptr_t)16383U;
    uint8_t *base = (uint8_t *)aligned;

    /* Fill 4x 4 KiB sub-pages inside one 16 KiB window: page 0 = 0xA5, pages 1..3 = 0x5A */
    memset(base, 0xA5, 4096);
    memset(base + 4096, 0x5A, 12288);

    /* 1. madvise(16K-aligned, 4096, MADV_DONTNEED): raw GO(madvise) on 16K kernels wipes all 16 KiB */
    if (madvise(base, 4096, MADV_DONTNEED) != 0) {
        fprintf(stderr, "FAIL: madvise(base, 4096, MADV_DONTNEED) errno=%d\n", errno);
        munmap(raw, total);
        return 2;
    }
    for (size_t i = 0; i < 4096; ++i) {
        if (base[i] != 0) {
            fprintf(stderr, "FAIL: base[%zu]=0x%02x expected 0 after MADV_DONTNEED\n", i, base[i]);
            munmap(raw, total);
            return 3;
        }
    }
    for (size_t i = 4096; i < 16384; ++i) {
        if (base[i] != 0x5A) {
            fprintf(stderr, "FAIL: adjacent sub-page clobbered at +%zu (got 0x%02x, expected 0x5A)\n", i, base[i]);
            munmap(raw, total);
            return 4;
        }
    }

    /* 2. madvise(4K-aligned non-16K-aligned, 4096, MADV_DONTNEED): raw GO(madvise) returns EINVAL on 16K kernels */
    if (madvise(base + 4096, 4096, MADV_DONTNEED) != 0) {
        fprintf(stderr, "FAIL: madvise(base+4096, 4096, MADV_DONTNEED) errno=%d\n", errno);
        munmap(raw, total);
        return 5;
    }
    for (size_t i = 4096; i < 8192; ++i) {
        if (base[i] != 0) {
            fprintf(stderr, "FAIL: base[%zu]=0x%02x expected 0 after sub-page MADV_DONTNEED\n", i, base[i]);
            munmap(raw, total);
            return 6;
        }
    }
    for (size_t i = 8192; i < 16384; ++i) {
        if (base[i] != 0x5A) {
            fprintf(stderr, "FAIL: trailing sub-page clobbered at +%zu (got 0x%02x, expected 0x5A)\n", i, base[i]);
            munmap(raw, total);
            return 7;
        }
    }

    /* 3. posix_madvise(base+4096, 4096, POSIX_MADV_DONTNEED) must succeed on 16K kernels */
    int prc = posix_madvise(base + 4096, 4096, POSIX_MADV_DONTNEED);
    if (prc != 0) {
        fprintf(stderr, "FAIL: posix_madvise(base+4096, 4096, POSIX_MADV_DONTNEED) rc=%d\n", prc);
        munmap(raw, total);
        return 8;
    }

    munmap(raw, total);
    printf("PASS: madvise_subpage\n");
    return 0;
}
"""

_PROBE_MMAP2_PGOFF = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef __NR_mmap2
#define __NR_mmap2 192
#endif

static void *raw_int80_mmap2(void *addr, size_t len, int prot, int flags, int fd, unsigned long pgoff) {
    unsigned long ret;
    __asm__ volatile(
        "pushl %%ebp\n\t"
        "movl %6, %%ebp\n\t"
        "int $0x80\n\t"
        "popl %%ebp\n\t"
        : "=a"(ret)
        : "0"(__NR_mmap2), "b"(addr), "c"(len), "d"(prot), "S"(flags), "g"(pgoff), "D"(fd)
        : "memory", "cc"
    );
    if (ret > (unsigned long)-4096L) {
        errno = (int)(-(long)ret);
        return MAP_FAILED;
    }
    return (void *)ret;
}

int main(void) {
    char tmpl[] = "/tmp/box32_mmap2_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        fprintf(stderr, "FAIL: mkstemp errno=%d\n", errno);
        return 1;
    }
    unlink(tmpl);

    uint8_t buf[8192];
    memset(buf, 'A', 4096);
    memset(buf + 4096, 'B', 4096);
    if (write(fd, buf, sizeof(buf)) != (ssize_t)sizeof(buf)) {
        fprintf(stderr, "FAIL: write errno=%d\n", errno);
        close(fd);
        return 2;
    }

    int failed = 0;

    /* 1. libc syscall(SYS_mmap2, ..., pgoff=1) -> byte offset 4096 ('B') */
    errno = 0;
    long r1 = syscall(__NR_mmap2, NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 1);
    if (r1 == -1 || (void *)r1 == MAP_FAILED) {
        fprintf(stderr, "FAIL: syscall(SYS_mmap2, pgoff=1) failed ret=%ld errno=%d (%s)\n",
                r1, errno, strerror(errno));
        failed = 3;
    } else {
        uint8_t *p1 = (uint8_t *)(uintptr_t)r1;
        if (p1[0] != 'B') {
            fprintf(stderr, "FAIL: syscall(SYS_mmap2, pgoff=1) got 0x%02x expected 'B' (0x42)\n", p1[0]);
            failed = 4;
        }
        munmap(p1, 4096);
    }

    /* 2. raw int $0x80 mmap2 (pgoff=1) -> byte offset 4096 ('B') */
    errno = 0;
    uint8_t *p2 = (uint8_t *)raw_int80_mmap2(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 1);
    if (p2 == MAP_FAILED) {
        fprintf(stderr, "FAIL: int80 mmap2(pgoff=1) failed errno=%d (%s)\n", errno, strerror(errno));
        if (!failed) failed = 5;
    } else {
        if (p2[0] != 'B') {
            fprintf(stderr, "FAIL: int80 mmap2(pgoff=1) got 0x%02x expected 'B' (0x42)\n", p2[0]);
            if (!failed) failed = 6;
        }
        munmap(p2, 4096);
    }

    close(fd);
    if (failed) return failed;
    printf("PASS: mmap2_pgoff\n");
    return 0;
}
"""


@dataclass(frozen=True)
class Box32ProbeSpec:
    name: str
    description: str
    c_source: str
    extra_ldflags: tuple[str, ...] = ()


BOX32_PROBES: dict[str, Box32ProbeSpec] = {
    "mmap32_boundary": Box32ProbeSpec(
        name="mmap32_boundary",
        description="Verify MAP_32BIT allocations stay <= 0xc0000000 across hints (#4951)",
        c_source=_PROBE_MMAP32_BOUNDARY,
    ),
    "time64_stat_utimens": Box32ProbeSpec(
        name="time64_stat_utimens",
        description="Verify __futimens64 (poisoned tv_nsec pad + post-2038) & __fstatat64_time64 (#4951)",
        c_source=_PROBE_TIME64_STAT_UTIMENS,
        extra_ldflags=("-ldl",),
    ),
    "time64_mktime_ctime": Box32ProbeSpec(
        name="time64_mktime_ctime",
        description="Verify __mktime64 (post-2038 + struct tm writeback) & __ctime64 32-bit pointer (#4951)",
        c_source=_PROBE_TIME64_MKTIME_CTIME,
        extra_ldflags=("-ldl",),
    ),
    "float128_convert": Box32ProbeSpec(
        name="float128_convert",
        description="Verify strtof128 (value, endp, input immutability) and strfromf128 (#4951)",
        c_source=_PROBE_FLOAT128_CONVERT,
        extra_ldflags=("-lm",),
    ),
    "strtold_convert": Box32ProbeSpec(
        name="strtold_convert",
        description="Verify 32-bit strtold wrapper across HAVE_LD80BITS and non-LD80BITS hosts (#4951)",
        c_source=_PROBE_STRTOLD_CONVERT,
        extra_ldflags=("-lm",),
    ),
    "madvise_subpage": Box32ProbeSpec(
        name="madvise_subpage",
        description="Verify 4K-subpage madvise(MADV_DONTNEED) & posix_madvise isolation on 16K/64K kernels",
        c_source=_PROBE_MADVISE_SUBPAGE,
    ),
    "mmap2_pgoff": Box32ProbeSpec(
        name="mmap2_pgoff",
        description="Verify i386 SYS_mmap2 (192) multiplies pgoff by 4096 via both syscall() and int $0x80",
        c_source=_PROBE_MMAP2_PGOFF,
    ),
}


@dataclass(frozen=True)
class Box32CaseResult:
    name: str
    description: str
    status: str  # "pass", "fail", "compile_error", "timeout"
    returncode: int
    duration_seconds: float
    stdout: str
    stderr: str

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "description": self.description,
            "status": self.status,
            "returncode": self.returncode,
            "duration_seconds": round(self.duration_seconds, 3),
            "stdout": self.stdout.strip()[:400],
            "stderr": self.stderr.strip()[:400],
        }


def detect_i386_compiler() -> list[str] | None:
    """Find a compiler capable of emitting 32-bit i386 Linux ELFs."""
    if shutil.which("i686-linux-gnu-gcc"):
        return ["i686-linux-gnu-gcc"]
    if shutil.which("gcc"):
        return ["gcc", "-m32"]
    return None


def compile_box32_probe(
    spec: Box32ProbeSpec,
    out_dir: Path,
    *,
    compiler_cmd: list[str] | None = None,
) -> tuple[Path | None, str]:
    """Compile a Box32 C probe into an ELFCLASS32 i386 binary inside out_dir."""
    cc = compiler_cmd or detect_i386_compiler()
    if not cc:
        return None, "No i386 compiler found (install i686-linux-gnu-gcc or gcc-multilib)."
    src_path = out_dir / f"{spec.name}.c"
    bin_path = out_dir / spec.name
    src_path.write_text(spec.c_source, encoding="utf-8")
    cmd = [*cc, "-O1", "-g1", "-Wall", str(src_path), "-o", str(bin_path), *spec.extra_ldflags]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0 or not bin_path.is_file():
        return None, (proc.stderr or proc.stdout).strip()[:400]
    return bin_path, ""


def _run_single_probe(
    bin_path: Path,
    spec: Box32ProbeSpec,
    box64_bin: str | Path,
    *,
    exec_prefix: list[str],
    env: dict[str, str],
    timeout: float,
) -> Box32CaseResult:
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [*exec_prefix, str(box64_bin), str(bin_path)],
            env=env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )
        dur = time.monotonic() - t0
        out_s = proc.stdout or ""
        err_s = proc.stderr or ""
        passed = (
            proc.returncode == 0
            and f"PASS: {spec.name}" in out_s
            and "FAIL:" not in err_s
            and "FAIL:" not in out_s
        )
        status = "pass" if passed else "fail"
        return Box32CaseResult(
            name=spec.name,
            description=spec.description,
            status=status,
            returncode=proc.returncode,
            duration_seconds=dur,
            stdout=out_s,
            stderr=err_s,
        )
    except subprocess.TimeoutExpired as exc:
        dur = time.monotonic() - t0
        return Box32CaseResult(
            name=spec.name,
            description=spec.description,
            status="timeout",
            returncode=124,
            duration_seconds=dur,
            stdout="",
            stderr=f"Timed out after {timeout}s: {exc}",
        )


def run_box32_regression_suite(
    box64_bin: str | Path,
    *,
    box64_b: str | Path | None = None,
    cases: list[str] | None = None,
    box64_repo: str | Path | None = None,
    target_arch: str = "x86_64",
    qemu_bin: str | None = None,
    qemu_cpu: str | None = None,
    rv64_profile: str | None = None,
    sysroot: str | None = None,
    no_qemu: bool = False,
    timeout: float = 30.0,
) -> tuple[int, dict[str, object]]:
    """Compile and run the reusable Box32 regression probes under Box64 (optionally A/B vs box64_b)."""
    selected = cases or list(BOX32_PROBES.keys())
    unknown = [c for c in selected if c not in BOX32_PROBES]
    if unknown:
        return 2, {
            "mode": "box32_suite",
            "status": "error",
            "error": f"Unknown box32 probe(s): {unknown}. Available: {sorted(BOX32_PROBES)}",
        }

    exec_a = resolve_qemu_prefix(
        target_arch,
        box64_bin=box64_bin,
        qemu_bin=qemu_bin,
        qemu_cpu=qemu_cpu,
        rv64_profile=rv64_profile,
        sysroot=sysroot,
        use_qemu=not no_qemu,
    )
    exec_b = (
        resolve_qemu_prefix(
            target_arch,
            box64_bin=box64_b,
            qemu_bin=qemu_bin,
            qemu_cpu=qemu_cpu,
            rv64_profile=rv64_profile,
            sysroot=sysroot,
            use_qemu=not no_qemu,
        )
        if box64_b
        else []
    )

    env = os.environ.copy()
    env["BOX64_NOBANNER"] = "1"
    env["BOX64_SHOWSEGV"] = "1"
    if box64_repo and not env.get("BOX64_LD_LIBRARY_PATH"):
        x86lib = Path(box64_repo).resolve() / "x86lib"
        if x86lib.is_dir():
            env["BOX64_LD_LIBRARY_PATH"] = str(x86lib)

    results: list[dict[str, object]] = []
    passed_a = 0
    failed_a = 0
    ab_summary: dict[str, int] = {"both_pass": 0, "both_fail": 0, "fixed": 0, "regression": 0}

    with tempfile.TemporaryDirectory(prefix="box64-box32-suite-") as td:
        tdp = Path(td)
        for name in selected:
            spec = BOX32_PROBES[name]
            bin_path, cerr = compile_box32_probe(spec, tdp)
            if bin_path is None:
                failed_a += 1
                results.append(
                    Box32CaseResult(
                        name=spec.name,
                        description=spec.description,
                        status="compile_error",
                        returncode=2,
                        duration_seconds=0.0,
                        stdout="",
                        stderr=cerr,
                    ).to_dict()
                )
                continue

            res_a = _run_single_probe(bin_path, spec, box64_bin, exec_prefix=exec_a, env=env, timeout=timeout)
            if res_a.status == "pass":
                passed_a += 1
            else:
                failed_a += 1

            entry = res_a.to_dict()
            if box64_b:
                res_b = _run_single_probe(bin_path, spec, box64_b, exec_prefix=exec_b, env=env, timeout=timeout)
                entry["b"] = res_b.to_dict()
                if res_a.status == "pass" and res_b.status == "pass":
                    verdict = "both_pass"
                elif res_a.status != "pass" and res_b.status == "pass":
                    verdict = "fixed"
                elif res_a.status == "pass" and res_b.status != "pass":
                    verdict = "regression"
                else:
                    verdict = "both_fail"
                entry["ab_verdict"] = verdict
                ab_summary[verdict] += 1
            results.append(entry)

    overall_ok = (failed_a == 0) if not box64_b else (ab_summary["regression"] == 0 and ab_summary["both_fail"] == 0)
    payload: dict[str, object] = {
        "mode": "box32_suite",
        "status": "pass" if overall_ok else "fail",
        "arch": target_arch,
        "box64_bin": str(box64_bin),
        "box64_b": str(box64_b) if box64_b else None,
        "total": len(selected),
        "passed": passed_a,
        "failed": failed_a,
        "cases": results,
    }
    if box64_b:
        payload["ab_summary"] = ab_summary
    return (0 if overall_ok else 1), payload
