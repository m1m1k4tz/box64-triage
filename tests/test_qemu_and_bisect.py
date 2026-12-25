# SPDX-License-Identifier: MIT
"""Unit tests for QEMU ELF auto-detection, RV64 CPU profiles, and NATIVEFLAGS bisection."""

from __future__ import annotations

import contextlib
import io
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from box64_triage.bisector import default_bisect_matrix_for_arch
from box64_triage.cli import main
from box64_triage.qemu import (
    DEFAULT_RV64_PROFILE,
    RV64_CPU_PROFILES,
    detect_elf_arch,
    map_rv64_profile_for_oracle,
    resolve_rv64_cpu_spec,
)


class TestQemuAndRv64Bisect(unittest.TestCase):
    def test_rv64_profiles_and_elf_e_machine_detection(self) -> None:
        spec, err = resolve_rv64_cpu_spec(rv64_profile=DEFAULT_RV64_PROFILE, probe=False)
        self.assertIsNone(err)
        assert spec is not None
        for tok in ("rv64", "v=true", "vlen=256", "zba=true", "zbb=true", "zbs=true", "zfa=true"):
            self.assertIn(tok, spec)

        # Oracle-style underscored alias resolves identically to hyphenated triage profile
        alias_spec, alias_err = resolve_rv64_cpu_spec(rv64_profile="vlen256_zfa", probe=False)
        self.assertIsNone(alias_err)
        self.assertEqual(alias_spec, spec)

        # Triage-to-oracle mapping translates hyphenated profiles and max-* fallbacks cleanly
        self.assertEqual(map_rv64_profile_for_oracle("rvv256-zfa"), ("vlen256_zfa", None))
        self.assertEqual(map_rv64_profile_for_oracle("rv64gc"), ("scalar", None))
        self.assertEqual(map_rv64_profile_for_oracle("rvv256-zacas"), ("vlen256_zfa_zacas", None))
        self.assertEqual(map_rv64_profile_for_oracle("max-v256"), (None, "max,vlen=256"))
        self.assertEqual(map_rv64_profile_for_oracle("vlen256_full"), ("vlen256_full", None))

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

    def test_rv64_profiles_cli_text_and_json(self) -> None:
        fake_probe = {
            "qemu_bin": "/usr/local/bin/qemu-riscv64-static",
            "qemu_version": "qemu-riscv64 version 10.0.0",
            "default_profile": "rvv256-zfa",
            "profiles": [
                {
                    "name": "rvv256-zfa",
                    "supported": True,
                    "vlen": 256,
                    "extensions": ["v", "zba", "zbb", "zbs", "zfa"],
                    "cpu_spec": "rv64,v=true,vext_spec=v1.0,vlen=256,zba=true,zbb=true,zbs=true,zfa=true",
                    "description": "default",
                    "error": None,
                }
            ],
        }
        with mock.patch("box64_triage.cli.probe_all_rv64_profiles", return_value=fake_probe):
            out_text = io.StringIO()
            with contextlib.redirect_stdout(out_text):
                rc_t = main(["rv64-profiles"])
            self.assertEqual(rc_t, 0)
            self.assertIn("QEMU: /usr/local/bin/qemu-riscv64-static", out_text.getvalue())
            self.assertIn("rvv256-zfa", out_text.getvalue())
            self.assertIn("[OK]", out_text.getvalue())

            out_json = io.StringIO()
            with contextlib.redirect_stdout(out_json):
                rc_j = main(["rv64-profiles", "--format", "json"])
            self.assertEqual(rc_j, 0)
            payload = json.loads(out_json.getvalue())
            self.assertEqual(payload["qemu_bin"], "/usr/local/bin/qemu-riscv64-static")
            self.assertIsInstance(payload["profiles"], list)
            self.assertEqual(payload["profiles"][0]["name"], "rvv256-zfa")

    def test_standalone_script_entrypoint_no_shadowing(self) -> None:
        script = Path(__file__).resolve().parent.parent / "scripts" / "box64_triage.py"
        proc = subprocess.run(
            [sys.executable, str(script), "--help"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("rv64-profiles", proc.stdout)

    def test_rv64_bisect_matrix_includes_nativeflags(self) -> None:
        rv_labels = [row[0] for row in default_bisect_matrix_for_arch("rv64")]
        self.assertIn("NATIVEFLAGS=0", rv_labels)

        arm_labels = [row[0] for row in default_bisect_matrix_for_arch("arm64")]
        self.assertNotIn("NATIVEFLAGS=0", arm_labels)


if __name__ == "__main__":
    unittest.main()
