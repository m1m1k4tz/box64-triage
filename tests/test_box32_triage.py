# SPDX-License-Identifier: MIT
"""Standalone zero-dependency unit tests for Box32 support across box64-triage."""

from __future__ import annotations

import json
import os
import stat
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from box64_triage.bisector import _infer_dynarec_subsystem, default_bisect_matrix_for_arch
from box64_triage.builder import (
    build_cmake_command,
    default_build_dir,
    validate_box32_support,
)
from box64_triage.classifier import classify_log
from box64_triage.cli import build_parser
from box64_triage.qemu import check_box64_box32_support, inspect_guest_elf
from box64_triage.report import render_rca_markdown
from box64_triage.router import (
    BOX32_AB_PRESETS,
    classify_solved_wrapper_line,
    resolve_box32_private_header,
    run_ab_pipeline,
    run_triage_pipeline,
)


def _write_mock_elf(path: Path, *, elf_class: int, e_machine: int, extra: bytes = b"") -> None:
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = elf_class  # 1=ELFCLASS32, 2=ELFCLASS64
    hdr[5] = 1  # ELFDATA2LSB
    struct.pack_into("<H", hdr, 18, e_machine)
    path.write_bytes(bytes(hdr) + extra)


class TestBox32BuildProfile(unittest.TestCase):
    def test_box32_cmake_flags_and_default_dir_isolation(self) -> None:
        self.assertEqual(default_build_dir(box32=False, arch="x86_64"), "/tmp/box64-build-agent")
        self.assertEqual(default_build_dir(box32=True, arch="x86_64"), "/tmp/box64-build-agent_box32")
        self.assertEqual(default_build_dir(box32=True, arch="rv64"), "/tmp/box64-build-rv64_box32")

        cmd_native, _, _, _ = build_cmake_command(
            "/tmp/fake_repo",
            "/tmp/build_box32",
            arch="x86_64",
            box32=True,
            box32_binfmt=True,
        )
        self.assertIn("-DBOX32=ON", cmd_native)
        self.assertIn("-DBOX32_BINFMT=ON", cmd_native)

        cmd_rv64, _, used_mold, _ = build_cmake_command(
            "/tmp/fake_repo",
            "/tmp/build_rv64_box32",
            arch="rv64",
            c_compiler="nonexistent-riscv64-gcc",
            box32=True,
            box32_binfmt=True,
        )
        self.assertIn("-DBOX32=ON", cmd_rv64)
        self.assertIn("-DBOX32_BINFMT=OFF", cmd_rv64)
        self.assertFalse(used_mold)

        cmd_rv64_64only, _, _, _ = build_cmake_command(
            "/tmp/fake_repo",
            "/tmp/build_rv64",
            arch="rv64",
            c_compiler="nonexistent-riscv64-gcc",
            box32=False,
            fast=True,
        )
        self.assertIn("-DBOX32=OFF", cmd_rv64_64only)
        self.assertIn("-DBOX32_BINFMT=OFF", cmd_rv64_64only)
        self.assertIn("-DNOGIT=1", cmd_rv64_64only)
        self.assertIn("-DCMAKE_C_FLAGS=-O1 -g0", cmd_rv64_64only)

    def test_validate_box32_support_warns_for_ppc64le(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "CMakeLists.txt").write_text("option(BOX32 \"box32\" ON)\n", encoding="utf-8")
            warns = validate_box32_support(repo, "ppc64le", is_cross=False)
            self.assertTrue(any("lacks Box32 DynaRec tables" in w for w in warns))

            rv_warns = validate_box32_support(repo, "rv64", is_cross=False)
            self.assertEqual(rv_warns, [])


class TestBox32GuestDetectionAndBisect(unittest.TestCase):
    def test_inspect_guest_elf_and_box32_binary_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            guest32 = tdp / "game_i386"
            _write_mock_elf(guest32, elf_class=1, e_machine=3)
            info32 = inspect_guest_elf(guest32)
            self.assertTrue(info32.is_32bit)
            self.assertEqual(info32.guest_arch, "i386")
            self.assertEqual(info32.mode, "box32")

            guest64 = tdp / "game_x64"
            _write_mock_elf(guest64, elf_class=2, e_machine=62)
            info64 = inspect_guest_elf(guest64)
            self.assertFalse(info64.is_32bit)
            self.assertEqual(info64.guest_arch, "x86_64")
            self.assertEqual(info64.mode, "box64")

            box_with_32 = tdp / "box64_with32"
            _write_mock_elf(box_with_32, elf_class=2, e_machine=62, extra=b"Box64 with Box32 v0.4")
            ok, _ = check_box64_box32_support(box_with_32)
            self.assertTrue(ok)

            box_no_32 = tdp / "box64_no32"
            _write_mock_elf(box_no_32, elf_class=2, e_machine=62, extra=b"Box64 64-bit only")
            ok2, detail2 = check_box64_box32_support(box_no_32)
            self.assertFalse(ok2)
            self.assertIn("-DBOX32=ON", detail2)

    def test_box32_bisect_matrix_includes_aligned_atomics(self) -> None:
        labels = [row[0] for row in default_bisect_matrix_for_arch("rv64", is_box32=True)]
        self.assertIn("ALIGNED_ATOMICS=1", labels)
        self.assertIn("STRONGMEM=2", labels)
        self.assertIn("NATIVEFLAGS=0", labels)
        self.assertEqual(_infer_dynarec_subsystem(["DYNAREC=0", "ALIGNED_ATOMICS=1"]), "unaligned_atomics_box32")

    def test_eip_extraction_and_32bit_mmap_exhaustion_classification(self) -> None:
        segv_log = (
            '1234|SIGSEGV @0x7f123456 (box64) (x86pc=0x08049120/"my_game_loop", esp=0xffd01234) '
            "for accessing 0x0 (code=1)\n"
            "EAX:0x00000001 ECX:0x00000002 EDX:0x00000003 EBX:0x00000004\n"
            "ESP:0xffd01234 EBP:0xffd01250 ESI:0x00000005 EDI:0x00000006 EIP:0x08049120\n"
            "x86opcode=F0 0F B1 17 90 90 90 90\n"
        )
        cls = classify_log(segv_log, returncode=139)
        self.assertEqual(cls.signal_kind, "crash_signal")
        self.assertEqual(cls.faulting_eip, "0x08049120")
        self.assertEqual(cls.registers["EAX"], "0x00000001")
        self.assertEqual(cls.registers["EIP"], "0x08049120")
        self.assertEqual(cls.faulting_opcode_hex, "F0 0F B1 17 90 90 90 90")

        mmap_log = (
            "Warning, pointer 0x7f8812340000 is not a 32bits value\n"
            "box_mmap MAP_32BIT returned above 0xc0000000 -> MAP_FAILED (ENOMEM)\n"
        )
        mcls = classify_log(mmap_log, returncode=139)
        self.assertEqual(mcls.signal_kind, "mmap_32bit_exhaustion")
        self.assertTrue(mcls.mmap_32bit_exhaustion)
        self.assertGreaterEqual(len(mcls.mmap_32bit_notes), 1)

    def test_run_triage_pipeline_box32_injects_x86lib_and_tags_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            fake_repo = tdp / "box64_repo"
            x86lib = fake_repo / "x86lib"
            x86lib.mkdir(parents=True)

            guest32 = tdp / "demo_i386"
            _write_mock_elf(guest32, elf_class=1, e_machine=3)

            env_dump = tdp / "seen_ld_path.txt"
            fake_box = tdp / "fake_box64.sh"
            fake_box.write_text(
                f"""#!/usr/bin/env bash
printf '%s' "${{BOX64_LD_LIBRARY_PATH:-}}" > "{env_dump}"
echo 'Warning, pointer 0x7f9900001000 is not a 32bits value' >&2
echo '999|SIGSEGV @0x7f1 (box64) (x86pc=0x08048100/"alloc32", esp=0xffc01000) for accessing 0x0' >&2
echo 'EAX:0x00000000 EIP:0x08048100' >&2
exit 139
""",
                encoding="utf-8",
            )
            fake_box.chmod(fake_box.stat().st_mode | stat.S_IXUSR)

            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("BOX64_LD_LIBRARY_PATH", None)
                bundle = run_triage_pipeline(
                    fake_box,
                    [str(guest32)],
                    tdp / "out",
                    box64_repo=fake_repo,
                    target_arch="x86_64",
                    no_qemu=True,
                )

            self.assertEqual(bundle.guest_arch, "i386")
            self.assertEqual(bundle.mode, "box32")
            self.assertEqual(bundle.route, "route_d_box32_mmap_exhaustion")
            self.assertEqual(env_dump.read_text(encoding="utf-8"), str(x86lib))
            self.assertEqual(bundle.baseline.classification.faulting_eip, "0x08048100")

            md = render_rca_markdown(bundle)
            self.assertIn("`i386` (`box32`)", md)
            self.assertIn("Faulting EIP:", md)
            self.assertIn("Box32 Address-Space", md)


class TestBox32WrapperRoutingAndAbForwarding(unittest.TestCase):
    def test_resolve_box32_private_header_maps_to_wrapped32(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            w32 = repo / "src" / "wrapped32"
            w32.mkdir(parents=True)
            (w32 / "wrappedlibc_private.h").write_text("// 32-bit libc\n", encoding="utf-8")
            (w32 / "wrappedlibfoo32_private.h").write_text("// 32-bit foo\n", encoding="utf-8")

            mapped_libc = resolve_box32_private_header(
                repo, str(repo / "src" / "wrapped" / "wrappedlibc_private.h")
            )
            self.assertEqual(mapped_libc, str(w32 / "wrappedlibc_private.h"))

            mapped_foo = resolve_box32_private_header(
                repo, str(repo / "src" / "wrapped" / "wrappedlibfoo_private.h")
            )
            self.assertEqual(mapped_foo, str(w32 / "wrappedlibfoo32_private.h"))

    def test_box32_32_to_64_pointer_and_struct_classification(self) -> None:
        # Pure 32-bit int primitive stays trivial in Box32
        cls_ok, _ = classify_solved_wrapper_line(
            "abs", "GO(abs, iFi)", fallback_status="missing", is_32bit=True
        )
        self.assertEqual(cls_ok, "trivial")

        # long / size_t (l / L) in Box32 must be flagged complex
        cls_long, reason_long = classify_solved_wrapper_line(
            "strtol", "GO(strtol, lFppi)", fallback_status="missing", is_32bit=True
        )
        self.assertEqual(cls_long, "complex")
        self.assertIn("32-to-64", reason_long)

        # Pointer-to-pointer (**) or time_t / struct in C declaration must be flagged complex
        cls_pp, _ = classify_solved_wrapper_line(
            "foo_out",
            "GO(foo_out, iFpp)",
            fallback_status="missing",
            is_32bit=True,
            declaration_hint="int foo_out(const char *s, char **endptr);",
        )
        self.assertEqual(cls_pp, "complex")

        cls_time, _ = classify_solved_wrapper_line(
            "my_mktime",
            "GO(my_mktime, iFp)",
            fallback_status="missing",
            is_32bit=True,
            declaration_hint="time_t my_mktime(struct tm *tm);",
        )
        self.assertEqual(cls_time, "complex")

    def test_ab_cli_and_pipeline_forward_m32_and_presets(self) -> None:
        parser = build_parser()
        args = parser.parse_args(
            ["ab", "--arch", "rv64", "--box32-preset", "x87_fpu", "--box64", "/tmp/box64"]
        )
        self.assertEqual(args.box32_preset, "x87_fpu")
        self.assertIn("x87_fpu", BOX32_AB_PRESETS)
        self.assertIn("tls_gs", BOX32_AB_PRESETS)
        self.assertIn("flags32", BOX32_AB_PRESETS)

        args2 = parser.parse_args(["ab", "--arch", "rv64", "--m32", "--asm", "add eax, ebx"])
        self.assertTrue(args2.box32)

        captured_cmd: list[str] = []

        def _fake_run(cmd, **_kw):
            captured_cmd.extend(cmd)
            m = mock.MagicMock()
            m.returncode = 0
            m.stdout = json.dumps({"status": "pass", "mode": "ab_harness"})
            m.stderr = ""
            return m

        with (
            mock.patch("box64_triage.router.discover_tool", return_value=["python3", "/tmp/oracle.py"]),
            mock.patch("box64_triage.router.subprocess.run", side_effect=_fake_run),
        ):
            rc, payload = run_ab_pipeline(
                arch="rv64",
                box64_bin="/tmp/box64",
                asm="add eax, ebx; pushfd; pop ecx",
                box32=True,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(payload["status"], "pass")
        self.assertIn("--m32", captured_cmd)

    def test_wrapper_pipeline_32bit_fallback_and_rv64_note(self) -> None:
        from box64_triage.router import run_wrapper_pipeline

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            repo = tdp / "box64"
            (repo / "src" / "wrapped32").mkdir(parents=True)
            (repo / "src" / "wrapped32" / "wrappedlibc_private.h").write_text("// empty\n", encoding="utf-8")
            (repo / "wrapperhelper").mkdir(parents=True)
            (repo / "wrapperhelper" / "example-libc.h").write_text("#include <event.h>\n", encoding="utf-8")
            log_file = tdp / "crash32.log"
            log_file.write_text("Error: PltResolver32: Symbol abs not found\n", encoding="utf-8")

            fake_wdiff_json = {
                "log": {"is_32bit": True},
                "resolved_matches": [
                    {
                        "symbol": "abs",
                        "library_name": "libc.so.6",
                        "so_path": "/lib32/libc.so.6",
                        "private_header": str(repo / "src" / "wrapped" / "wrappedlibc_private.h"),
                        "status": "missing",
                        "elf_symbol": {"stub": "//GO(abs, "},
                    },
                    {
                        "symbol": "strtol",
                        "library_name": "libc.so.6",
                        "so_path": "/lib32/libc.so.6",
                        "private_header": str(repo / "src" / "wrapped" / "wrappedlibc_private.h"),
                        "status": "missing",
                        "elf_symbol": {"stub": "//GO(strtol, "},
                    },
                ],
            }

            wh_calls: list[list[str]] = []

            def _fake_subproc(cmd, **_kw):
                m = mock.MagicMock()
                m.stderr = ""
                if "from-log" in cmd:
                    m.returncode = 0
                    m.stdout = json.dumps(fake_wdiff_json)
                    return m
                if "merge" in cmd:
                    m.returncode = 0
                    m.stdout = ""
                    return m
                wh_calls.append(list(cmd))
                m.returncode = 0
                # First call with example-libc.h simulates missing event.h (rc=0, no output file)
                if "example-libc.h" in cmd[-3]:
                    m.stdout = "Error: example-libc.h:20: failed to open event.h\n"
                    return m
                # Second call with synthesized minimal_libc_support.h writes solved lines
                Path(cmd[-1]).write_text(
                    "// SPDX\n#if 0\n#endif\nGO(abs, iFi)\nGO(strtol, lFpbp_i)\n",
                    encoding="utf-8",
                )
                m.stdout = ""
                return m

            with (
                mock.patch("box64_triage.router.discover_tool", return_value=["python3", "/tmp/wdiff.py"]),
                mock.patch(
                    "box64_triage.router._ensure_tmp_wrapperhelper",
                    return_value=(tdp / "wh" / "bin" / "wrapperhelper", None),
                ),
                mock.patch("box64_triage.router.subprocess.run", side_effect=_fake_subproc),
            ):
                res = run_wrapper_pipeline(
                    log_file,
                    repo,
                    tdp / "out",
                    target_arch="rv64",
                )

            self.assertTrue(res.wrapperhelper_ran)
            self.assertEqual(len(wh_calls), 2)
            self.assertIn("-32", wh_calls[0])
            self.assertTrue(wh_calls[1][-3].endswith("minimal_libc_support.h"))
            by_sym = {c.symbol: c for c in res.candidates}
            self.assertEqual(by_sym["abs"].classification, "trivial")
            self.assertEqual(by_sym["strtol"].classification, "complex")
            self.assertIn("wrapped32", by_sym["abs"].private_header)
            self.assertTrue(any("minimal stdlib support header" in n for n in res.wrapperhelper_notes))
            self.assertTrue(any("aarch64 LP64" in n and "rv64" in n for n in res.wrapperhelper_notes))

    def test_box32_test_cli_and_ab_verdicts(self) -> None:
        from box64_triage.box32_suite import BOX32_PROBES, Box32CaseResult, run_box32_regression_suite

        parser = build_parser()
        args = parser.parse_args(
            [
                "box32-test",
                "--arch",
                "x86_64",
                "--box64",
                "/tmp/a",
                "--box64-b",
                "/tmp/b",
                "--cases",
                "mmap32_boundary,float128_convert",
                "--format",
                "json",
            ]
        )
        self.assertEqual(args.command, "box32-test")
        self.assertEqual(args.box64_b, "/tmp/b")
        self.assertIn("float128_convert", BOX32_PROBES)
        self.assertIn("strtold_convert", BOX32_PROBES)
        self.assertIn("madvise_subpage", BOX32_PROBES)
        self.assertIn("mmap2_pgoff", BOX32_PROBES)

        def _fake_compile(spec, out_dir, **_kw):
            p = out_dir / spec.name
            p.write_bytes(b"fake")
            return p, ""

        def _fake_run(bin_path, spec, box64_bin, **_kw):
            ok = not (spec.name == "float128_convert" and str(box64_bin) == "/tmp/a")
            return Box32CaseResult(
                name=spec.name,
                description=spec.description,
                status="pass" if ok else "fail",
                returncode=0 if ok else -11,
                duration_seconds=0.01,
                stdout="PASS" if ok else "",
                stderr="" if ok else "SIGSEGV",
            )

        with (
            mock.patch("box64_triage.box32_suite.compile_box32_probe", side_effect=_fake_compile),
            mock.patch("box64_triage.box32_suite._run_single_probe", side_effect=_fake_run),
        ):
            rc, payload = run_box32_regression_suite(
                "/tmp/a",
                box64_b="/tmp/b",
                cases=["mmap32_boundary", "float128_convert"],
                target_arch="x86_64",
                no_qemu=True,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(payload["status"], "pass")
        self.assertEqual(payload["ab_summary"]["both_pass"], 1)
        self.assertEqual(payload["ab_summary"]["fixed"], 1)


if __name__ == "__main__":
    unittest.main()
