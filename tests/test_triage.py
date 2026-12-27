# SPDX-License-Identifier: MIT
"""Unit and live end-to-end tests for box64-triage."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest

from box64_triage.builder import build_cmake_command, generate_warm_wine_script
from box64_triage.classifier import classify_log, decode_x86_prefix_and_opcode
from box64_triage.cli import main
from box64_triage.report import MAX_REPORT_CHARS, render_rca_markdown
from box64_triage.router import classify_solved_wrapper_line, run_triage_pipeline


class ClassifierAndBuilderTests(unittest.TestCase):
    def test_decode_x86_prefixes_and_opcodes(self):
        self.assertEqual(decode_x86_prefix_and_opcode("66 0F 38 2A 07"), ("660F38", "2A"))
        self.assertEqual(decode_x86_prefix_and_opcode("48 01 D8"), ("00", "01"))
        self.assertEqual(decode_x86_prefix_and_opcode("F3 0F 51 C1"), ("F30F", "51"))
        self.assertEqual(decode_x86_prefix_and_opcode("C4 E2 75 A8 C2"), ("VEX_660F38", "A8"))
        self.assertEqual(decode_x86_prefix_and_opcode("C5 FA 52 C1"), ("VEX_F30F", "52"))

    def test_classify_wrapper_gap_and_crash_signal(self):
        wrap_log = (
            "Using native(wrapped) libz.so.1\n"
            "Error: PltResolver: Symbol crc32_combine_gen(ver 2: crc32_combine_gen@ZLIB_1.2.12) "
            "not found, cannot apply R_X86_64_JUMP_SLOT 0x104020 in app\n"
        )
        c1 = classify_log(wrap_log, returncode=127)
        self.assertEqual(c1.signal_kind, "wrapper_gap")
        self.assertEqual(c1.missing_symbols, ["crc32_combine_gen"])
        self.assertEqual(c1.native_wrapped_libs, ["libz.so.1"])

        segv_log = (
            '1234|SIGSEGV @0x7f1000 (dynablock) (x64pc=0x401234/"test_fn", rsp=0x7fff00), '
            "for accessing 0x0 (code=1)\n"
            "RAX:0x0000000000000001 RCX:0x0000000000000002 RDX:0x0000000000000003 RBX:0x0000000000000004 \n"
            " x64opcode=66 0F 38 2A 07 90 90 90 (opcode=d503201f)\n"
        )
        c2 = classify_log(segv_log, returncode=-11)
        self.assertEqual(c2.signal_kind, "crash_signal")
        self.assertEqual(c2.crash_signal, "SIGSEGV")
        self.assertEqual(c2.faulting_rip, "0x401234")
        self.assertEqual(c2.faulting_symbol, "test_fn")
        self.assertEqual(c2.faulting_opcode_hex, "66 0F 38 2A 07 90 90 90")
        self.assertEqual(c2.registers["RAX"], "0x0000000000000001")

    def test_classify_solved_wrapper_line(self):
        self.assertEqual(
            classify_solved_wrapper_line("crc32_combine_gen", "GO(crc32_combine_gen, LFl)", fallback_status="missing")[0],
            "trivial",
        )
        self.assertEqual(
            classify_solved_wrapper_line("my_cb", "//GOM(my_cb, iFEpp)", fallback_status="missing")[0],
            "complex",
        )
        self.assertEqual(
            classify_solved_wrapper_line("gzprintf", None, fallback_status="commented_only")[0],
            "complex",
        )

    def test_build_cmake_command_and_wine_script(self):
        cmd, _ninja, _mold, _ccache = build_cmake_command(
            "/tmp/box64", "/tmp/build_agent", arch="x86_64"
        )
        self.assertIn("-DLD80BITS=1", cmd)
        self.assertIn("-DNOALIGN=1", cmd)
        self.assertIn("-DCMAKE_C_FLAGS=-O1 -g1", cmd)

        rv_cmd, _n, _m, _c = build_cmake_command(
            "/tmp/box64",
            "/tmp/build_rv64",
            arch="rv64",
            c_compiler="riscv64-linux-gnu-gcc-14",
        )
        self.assertIn("-DRV64=1", rv_cmd)
        self.assertIn("-DBOX32=OFF", rv_cmd)
        self.assertIn("-DNOGIT=1", rv_cmd)
        self.assertIn("-DCMAKE_C_COMPILER=riscv64-linux-gnu-gcc-14", rv_cmd)

        from box64_triage.builder import build_ccache_env

        cc_env = build_ccache_env("/tmp/box64", base_env={})
        self.assertEqual(cc_env["CCACHE_BASEDIR"], str(Path("/tmp/box64").resolve()))
        self.assertEqual(cc_env["CCACHE_NOHASHDIR"], "1")
        self.assertIn("time_macros", cc_env["CCACHE_SLOPPINESS"])
        self.assertEqual(cc_env["CCACHE_COMPRESS"], "1")

        script = generate_warm_wine_script("/tmp/clean_wine", "/tmp/work_wine", mode="auto")
        self.assertIn("fuse-overlayfs", script)
        self.assertIn("wineserver -p300", script)


class SyntheticRoutingTests(unittest.TestCase):
    def test_route_b_dynarec_bisection_and_opcode_matrix_dispatch(self):
        box64_repo = os.environ.get("BOX64_REPO")
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            fake_box64 = td_path / "fake_box64.sh"
            fake_box64.write_text(
                """#!/usr/bin/env bash
if [ "${BOX64_DYNAREC:-1}" = "0" ] || [ "${BOX64_DYNAREC_STRONGMEM:-0}" = "2" ]; then
    echo "ok"
    exit 0
fi
cat >&2 <<'EOF'
4201|SIGSEGV @0x7f1122 (dynablock) (x64pc=0x402000/"movntdqa_loop", rsp=0x7fff10), for accessing 0x0 (code=1)
RAX:0x0000000000000000 RCX:0x0000000000000001 RDX:0x0000000000000002 RBX:0x0000000000000003
 x64opcode=66 0F 38 2A 07 90 90 90 (opcode=d503201f)
EOF
exit 139
""",
                encoding="utf-8",
            )
            fake_box64.chmod(fake_box64.stat().st_mode | stat.S_IEXEC)

            out_dir = td_path / "out"
            rc = main(
                [
                    "run",
                    "--box64",
                    str(fake_box64),
                    "--out-dir",
                    str(out_dir),
                    "--arch",
                    "ppc64le",
                    "--format",
                    "json",
                    *(["--box64-repo", box64_repo] if box64_repo else []),
                    "--",
                    "demo_app",
                ]
            )
            self.assertEqual(rc, 1)
            report_json = json.loads((out_dir / "rca_report.json").read_text(encoding="utf-8"))
            report_md = (out_dir / "rca_report.md").read_text(encoding="utf-8")

            self.assertEqual(report_json["route"], "route_b_dynarec_bug")
            self.assertEqual(report_json["bisect"]["likely_subsystem"], "memory_ordering_strongmem")
            self.assertIn("DYNAREC=0", report_json["bisect"]["masking_flags"])
            self.assertIn("STRONGMEM=2", report_json["bisect"]["masking_flags"])
            self.assertEqual(report_json["dynarec_result"]["decoded_prefix"], "660F38")
            self.assertEqual(report_json["dynarec_result"]["decoded_opcode"], "2A")
            self.assertLessEqual(len(report_md), MAX_REPORT_CHARS)

            if box64_repo:
                ml = report_json["dynarec_result"]["matrix_locate"]
                self.assertIsNotNone(ml)
                self.assertEqual(ml["key"], "0x66_0x0F_0x38_0x2A")


class LiveBox64EndToEndTests(unittest.TestCase):
    def test_live_route_a_real_box64_missing_zlib_symbol_and_wrapperhelper(self):
        box64_repo = os.environ.get("BOX64_REPO")
        box64_bin = os.environ.get("BOX64_BIN")
        if not box64_repo or not box64_bin or not Path(box64_bin).is_file():
            self.skipTest("Set BOX64_REPO and BOX64_BIN to run live Box64 Route A E2E test")
        if not Path("/lib/x86_64-linux-gnu/libz.so.1").exists():
            self.skipTest("Requires x86_64 host libz.so.1")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            # Compile a real x86_64 binary calling crc32_combine_gen (missing from wrappedlibz_private.h)
            c_src = td_path / "call_z.c"
            app_bin = td_path / "call_z"
            c_src.write_text(
                """#include <stdio.h>
extern unsigned long crc32_combine_gen(long len2);
int main(void) {
    printf("%lu\\n", crc32_combine_gen(16));
    return 0;
}
""",
                encoding="utf-8",
            )
            subprocess.check_call(
                ["gcc", str(c_src), "-Wl,--no-as-needed", "/lib/x86_64-linux-gnu/libz.so.1", "-o", str(app_bin)]
            )

            sup_h = td_path / "z_support.h"
            sup_h.write_text(
                "typedef unsigned long uLong;\ntypedef long z_off_t;\nuLong crc32_combine_gen(z_off_t len2);\n",
                encoding="utf-8",
            )

            out_dir = td_path / "triage"
            bundle = run_triage_pipeline(
                box64_bin,
                [str(app_bin)],
                out_dir,
                box64_repo=box64_repo,
                support_header=sup_h,
            )
            self.assertEqual(bundle.route, "route_a_wrapper_gap")
            self.assertIsNotNone(bundle.wrapper_result)
            wr = bundle.wrapper_result
            assert wr is not None
            self.assertTrue(wr.wrapperhelper_ran)
            by_sym = {c.symbol: c for c in wr.candidates}
            self.assertIn("crc32_combine_gen", by_sym)
            self.assertEqual(by_sym["crc32_combine_gen"].classification, "trivial")
            self.assertEqual(by_sym["crc32_combine_gen"].solved_line, "GO(crc32_combine_gen, LFl)")

            md = render_rca_markdown(bundle)
            self.assertIn("route_a_wrapper_gap", md)
            self.assertIn("GO(crc32_combine_gen, LFl)", md)
            self.assertLessEqual(len(md), MAX_REPORT_CHARS)


def _has_qemu_riscv64() -> bool:
    return bool(shutil.which("qemu-riscv64") or shutil.which("qemu-riscv64-static"))


@unittest.skipUnless(
    bool(os.environ.get("BOX64_RV64_BIN"))
    and Path(os.environ.get("BOX64_RV64_BIN", "")).is_file()
    and _has_qemu_riscv64(),
    "Set BOX64_RV64_BIN and install qemu-riscv64 to run live RV64 box64-triage E2E tests",
)
class TestLiveRv64Triage(unittest.TestCase):
    def _run_cli_json(self, argv: list[str]) -> tuple[int, dict[str, object]]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(argv)
        raw = buf.getvalue().strip()
        self.assertTrue(raw, f"Expected JSON output from box64-triage {' '.join(argv)}")
        return rc, json.loads(raw)

    def test_live_rv64_ab_profile_sweep_and_binary_diff(self):
        rv64_bin = os.environ["BOX64_RV64_BIN"]
        rc, data = self._run_cli_json(
            [
                "ab",
                "--arch",
                "rv64",
                "--box64",
                rv64_bin,
                "--box64-b",
                rv64_bin,
                "--asm",
                "addps xmm0, xmm1",
                "--seed",
                "42",
                "--rv64-profiles",
                "vlen128,vlen256_zfa,vlen256_zfa_zacas",
                "--nativeflags",
                "0",
                "--compare-native",
                "--ignore-mxcsr-flags",
                "--compact",
            ]
        )
        self.assertEqual(rc, 0, data)
        self.assertEqual(data["mode"], "ab_harness")
        self.assertEqual(data["status"], "pass")
        self.assertEqual(data["box64_a"], rv64_bin)
        self.assertEqual(data["box64_b"], rv64_bin)
        self.assertGreaterEqual(data["passed"], 2)
        self.assertEqual(data["failed"], 0)
        self.assertEqual(data["regressed"], 0)

        by_profile = {e["profile"]: e for e in data["entries"]}
        for prof in ("vlen128", "vlen256_zfa"):
            self.assertIn(prof, by_profile)
            entry = by_profile[prof]
            self.assertEqual(entry["a_status"], "pass")
            self.assertEqual(entry["b_status"], "pass")
            self.assertEqual(entry["ab_verdict"], "both_pass")
            self.assertEqual(entry["emitted_inst_delta"], 0)
            self.assertGreater(entry["a_host_inst_count"], 0)
            self.assertEqual(entry["b_host_inst_count"], entry["a_host_inst_count"])

        self.assertIn("vlen256_zfa_zacas", by_profile)
        zacas_entry = by_profile["vlen256_zfa_zacas"]
        if zacas_entry["status"] == "skipped":
            self.assertIn("zacas", zacas_entry["skip_reason"].lower())
        else:
            self.assertEqual(zacas_entry["ab_verdict"], "both_pass")
            self.assertEqual(zacas_entry["emitted_inst_delta"], 0)

    def test_live_rv64_ab_cosim_3527(self):
        rv64_bin = os.environ["BOX64_RV64_BIN"]
        rc, data = self._run_cli_json(
            [
                "ab",
                "--arch",
                "rv64",
                "--box64",
                rv64_bin,
                "--box64-b",
                rv64_bin,
                "--asm",
                "add rax, rbx; adc rcx, rdx",
                "--seed",
                "7",
                "--rv64-profile",
                "vlen256_zfa",
                "--cosim-3527",
                "--compact",
            ]
        )
        self.assertEqual(rc, 0, data)
        self.assertEqual(data["mode"], "ab_harness")
        self.assertTrue(data["cosim_3527"])
        entry = data["entries"][0]
        self.assertEqual(entry["profile"], "vlen256_zfa")
        self.assertIn(
            entry["cosim_3527"]["verdict"],
            ("spill_nf_registers_fixed", "spill_nf_registers_bug_present"),
        )
        self.assertEqual(entry["cosim_3527"]["nf0_dynarec_test"]["status"], "pass")
        self.assertIn("cosim_3527_b", entry)
        self.assertIn(entry["ab_verdict"], ("both_pass", "both_fail"))

    def test_live_rv64_incremental_ccache_rebuild(self):
        box64_repo = os.environ.get("BOX64_REPO")
        rv64_bin = Path(os.environ["BOX64_RV64_BIN"]).resolve()
        build_dir = Path(os.environ.get("BOX64_RV64_BUILD_DIR", str(rv64_bin.parent))).resolve()

        if not box64_repo or not Path(box64_repo).is_dir():
            self.skipTest("Set BOX64_REPO to run live RV64 incremental build test")
        if not (build_dir / "CMakeCache.txt").is_file():
            self.skipTest(f"Requires pre-configured RV64 build dir with CMakeCache.txt: {build_dir}")
        if not shutil.which("ccache"):
            self.skipTest("Requires ccache on PATH")
        if not (shutil.which("riscv64-linux-gnu-gcc-14") or shutil.which("riscv64-linux-gnu-gcc")):
            self.skipTest("Requires riscv64-linux-gnu-gcc cross-compiler on PATH")

        rc, data = self._run_cli_json(
            [
                "build",
                "--box64-repo",
                box64_repo,
                "--build-dir",
                str(build_dir),
                "--arch",
                "rv64",
                "--format",
                "json",
            ]
        )
        self.assertEqual(rc, 0, data)
        self.assertEqual(data["arch"], "rv64")
        self.assertTrue(data["used_ccache"])
        self.assertTrue(str(data["c_compiler"]).startswith("riscv64-linux-gnu-gcc"))
        self.assertEqual(data["configure_seconds"], 0.0)
        self.assertLess(data["build_seconds"], 30.0)
        self.assertTrue(Path(str(data["box64_bin"])).is_file())


if __name__ == "__main__":
    unittest.main()
