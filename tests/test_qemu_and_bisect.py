# SPDX-License-Identifier: MIT
"""Unit tests for QEMU ELF auto-detection, RV64 CPU profiles, and NATIVEFLAGS bisection."""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from box64_triage.bisector import default_bisect_matrix_for_arch
from box64_triage.qemu import (
    DEFAULT_RV64_PROFILE,
    RV64_CPU_PROFILES,
    detect_elf_arch,
    resolve_rv64_cpu_spec,
)


class TestQemuAndRv64Bisect(unittest.TestCase):
    def test_rv64_profiles_and_elf_e_machine_detection(self) -> None:
        spec, err = resolve_rv64_cpu_spec(rv64_profile=DEFAULT_RV64_PROFILE, probe=False)
        self.assertIsNone(err)
        assert spec is not None
        for tok in ("rv64", "v=true", "vlen=256", "zba=true", "zbb=true", "zbs=true", "zfa=true"):
            self.assertIn(tok, spec)

        self.assertIn("rvv128-zfa", RV64_CPU_PROFILES)
        self.assertIn("rvv256-zacas", RV64_CPU_PROFILES)

        with tempfile.TemporaryDirectory() as td:
            rv_elf = Path(td) / "box64_rv64"
            hdr = bytearray(24)
            hdr[0:4] = b"\x7fELF"
            hdr[4] = 2  # ELFCLASS64
            hdr[5] = 1  # ELFDATA2LSB
            struct.pack_into("<H", hdr, 18, 243)  # EM_RISCV
            rv_elf.write_bytes(bytes(hdr))
            self.assertEqual(detect_elf_arch(rv_elf), "rv64")

            arm_elf = Path(td) / "box64_arm64"
            struct.pack_into("<H", hdr, 18, 183)  # EM_AARCH64
            arm_elf.write_bytes(bytes(hdr))
            self.assertEqual(detect_elf_arch(arm_elf), "arm64")

            sh_file = Path(td) / "script.sh"
            sh_file.write_text("#!/bin/sh\n", encoding="utf-8")
            self.assertIsNone(detect_elf_arch(sh_file))

    def test_rv64_bisect_matrix_includes_nativeflags(self) -> None:
        rv_labels = [row[0] for row in default_bisect_matrix_for_arch("rv64")]
        self.assertIn("NATIVEFLAGS=0", rv_labels)

        arm_labels = [row[0] for row in default_bisect_matrix_for_arch("arm64")]
        self.assertNotIn("NATIVEFLAGS=0", arm_labels)


if __name__ == "__main__":
    unittest.main()
