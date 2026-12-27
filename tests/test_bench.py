# SPDX-License-Identifier: MIT
"""Unit and live E2E tests for box64-triage bench runtime & codegen profiler."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

from box64_triage.bench import (
    MICRO_KERNELS,
    parse_dynarec_block_stats,
    parse_dynarec_missing_opcodes,
    parse_perf_stat_csv,
    parse_qemu_insn_plugin_output,
    render_bench_markdown,
    resolve_micro_kernels,
    run_macro_bench,
)
from box64_triage.cli import build_parser

RV64_BOX64 = os.environ.get("BOX64_RV64_BIN")


def _has_qemu_riscv64() -> bool:
    return bool(shutil.which("qemu-riscv64-static") or shutil.which("qemu-riscv64"))


class TestBenchParsersAndUnit(unittest.TestCase):
    def test_resolve_micro_kernels(self) -> None:
        default_k = resolve_micro_kernels("default")
        self.assertGreaterEqual(len(default_k), 7)
        self.assertFalse(any(k.m32 for k in default_k))

        default_b32 = resolve_micro_kernels("default", include_box32=True)
        self.assertTrue(any(k.name == "box32_x87_stack" for k in default_b32))

        all_k = resolve_micro_kernels("all")
        self.assertEqual(len(all_k), len(MICRO_KERNELS))

        custom = resolve_micro_kernels("alu_flags_loop, sse_fma_vec, alu_flags_loop")
        self.assertEqual([k.name for k in custom], ["alu_flags_loop", "sse_fma_vec"])

        rvv_opt = resolve_micro_kernels("vex128_fma_loop,sse41_dppd_loop,vex128_vlen128_hazards")
        self.assertEqual(
            [k.name for k in rvv_opt],
            ["vex128_fma_loop", "sse41_dppd_loop", "vex128_vlen128_hazards"],
        )
        self.assertEqual(rvv_opt[0].scratch_reg, "rdi")
        self.assertTrue(rvv_opt[0].seed_avx)

        qw = resolve_micro_kernels("quickwins")
        self.assertEqual(
            [k.name for k in qw],
            [
                "arm64_fma3_gaps",
                "lock_atomic_suite",
                "rv64_zfa_scalar_round",
                "rv64_x87_frndint",
                "rv64_simd_upper_zero",
                "push_pop_prologue",
            ],
        )
        self.assertTrue(qw[0].seed_avx)
        self.assertEqual(qw[1].scratch_reg, "rdi")

        b2 = resolve_micro_kernels("batch2")
        self.assertEqual(
            [k.name for k in b2],
            [
                "fp_ucomis_branch",
                "rv64_dec_jg_loop",
                "vex256_fma_loop",
                "alu_flags_loop",
                "box32_x87_stack",
            ],
        )
        self.assertTrue(b2[2].seed_avx)
        self.assertTrue(b2[4].m32)

        parser = build_parser()
        ab_args = parser.parse_args(["ab", "--asm", "nop", "--no-check-flags", "--env", "BOX64_DYNAREC_ALIGNED_ATOMICS=1"])
        self.assertEqual(ab_args.env, ["BOX64_DYNAREC_ALIGNED_ATOMICS=1"])
        self.assertTrue(ab_args.no_check_flags)
        bench_args = parser.parse_args(
            ["bench", "--kernels", "quickwins", "--production", "--env", "BOX64_DYNAREC_ALIGNED_ATOMICS=1"]
        )
        self.assertEqual(bench_args.kernels, "quickwins")
        self.assertTrue(bench_args.production)
        self.assertEqual(bench_args.env, ["BOX64_DYNAREC_ALIGNED_ATOMICS=1"])

        from box64_triage.qemu import map_rv64_profile_for_oracle

        self.assertEqual(map_rv64_profile_for_oracle("rvv128-zvbb"), ("vlen128_zvbb", None))
        self.assertEqual(map_rv64_profile_for_oracle("rvv256-zvbb"), ("vlen256_zvbb", None))

        sm_k = resolve_micro_kernels("strongmem_stack_spills,strongmem_stack_escape")
        self.assertEqual(
            [k.name for k in sm_k],
            ["strongmem_stack_spills", "strongmem_stack_escape"],
        )
        self.assertEqual([k.category for k in sm_k], ["strongmem", "strongmem"])

        with self.assertRaises(ValueError):
            resolve_micro_kernels("no_such_kernel")

    def test_parse_dynarec_missing_opcodes_and_block_stats(self) -> None:
        sample = """\
[BOX64] 0001|Emitting 512 bytes for 100 x64 bytes (native=420, table64=24, instsize=40, arch=12, callrets=16, entry=0x2aaaab000000)
[BOX64] 0x401000: Dynarec stopped because of x64 Opcode C4 E2 7D 90 04 2F => vpgatherdd ymm0, dword ptr [rdi+rbp], ymm0
[BOX64] 0x401020: Dynarec stopped because of x64 Opcode C4 E2 7D 90 0C 37 => vpgatherdd ymm1, dword ptr [rdi+rsi], ymm1
[BOX32] 0002|Emitting 256 bytes for 50 x86 bytes (native=200, table64=16, instsize=20, arch=8, callrets=8, entry=0x100201000)
[BOX32] 0x8049100: Dynarec stopped because of x86 Opcode 0F AE 10 => ldmxcsr dword ptr [eax]
[BOX64] 0x402000: Dynarec stopped because of x64 Opcode F3 0F B8 C1
"""
        miss = parse_dynarec_missing_opcodes(sample)
        self.assertEqual(miss["total_stops"], 4)
        self.assertEqual(miss["unique_opcodes"], 3)
        top = miss["top_opcodes"]
        assert isinstance(top, list)
        self.assertEqual(top[0]["opcode"], "vpgatherdd")
        self.assertEqual(top[0]["count"], 2)
        self.assertEqual(top[0]["mode"], "x64")

        stats = parse_dynarec_block_stats(sample)
        self.assertEqual(stats["block_count"], 2)
        self.assertEqual(stats["x64_blocks"], 1)
        self.assertEqual(stats["x86_blocks"], 1)
        self.assertEqual(stats["native_bytes"], 620)
        self.assertEqual(stats["x86_bytes"], 150)
        self.assertEqual(stats["table64_bytes"], 40)
        self.assertEqual(stats["callrets_bytes"], 24)
        self.assertAlmostEqual(stats["expansion_ratio"], round(620 / 150, 3))
        self.assertEqual(stats["avg_native_bytes_per_block"], 310.0)

    def test_parse_qemu_plugin_and_perf_csv(self) -> None:
        self.assertEqual(parse_qemu_insn_plugin_output("cpu 0 insns: 100\ntotal insns: 1234567\n"), 1234567)
        self.assertIsNone(parse_qemu_insn_plugin_output("no stats here"))

        perf_out = (
            "1234567,,cycles,1000,100.00,,\n"
            "2345678,,instructions,1000,100.00,1.90,insn per cycle\n"
            "<not supported>,,branch-misses,0,100.00,,\n"
        )
        parsed = parse_perf_stat_csv(perf_out)
        self.assertEqual(parsed["cycles"], 1234567)
        self.assertEqual(parsed["instructions"], 2345678)
        self.assertNotIn("branch-misses", parsed)

    def test_synthetic_macro_ab_bench_and_markdown(self) -> None:
        with tempfile.TemporaryDirectory(prefix="box64-triage-bench-unit-") as td:
            td_p = Path(td)
            fake_a = td_p / "fake_box64_a.sh"
            fake_b = td_p / "fake_box64_b.sh"

            fake_a.write_text(
                "#!/bin/sh\n"
                'if [ "${BOX64_DYNAREC_DUMP:-0}" = "1" ]; then\n'
                '  echo "[BOX64] 0001|Emitting 400 bytes for 80 x64 bytes (native=320, table64=32, instsize=24, arch=16, callrets=8, entry=0x1000)"\n'
                '  echo "[BOX64] 0x401000: Dynarec stopped because of x64 Opcode C4 E2 7D 90 04 2F => vpgatherdd ymm0, dword ptr [rdi], ymm0"\n'
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake_b.write_text(
                "#!/bin/sh\n"
                'if [ "${BOX64_DYNAREC_DUMP:-0}" = "1" ]; then\n'
                '  echo "[BOX64] 0001|Emitting 300 bytes for 80 x64 bytes (native=240, table64=16, instsize=24, arch=12, callrets=8, entry=0x1000)"\n'
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake_a.chmod(fake_a.stat().st_mode | stat.S_IXUSR)
            fake_b.chmod(fake_b.stat().st_mode | stat.S_IXUSR)

            rep = run_macro_bench(
                fake_a,
                ["/bin/true"],
                box64_b=fake_b,
                arch="x86_64",
                no_qemu=True,
                runs=2,
                warmup=0,
            )
            self.assertEqual(rep["mode"], "bench_macro")
            self.assertEqual(rep["status"], "pass")
            comp = rep["comparison"]
            assert isinstance(comp, dict)
            self.assertEqual(comp["missing_opcode_delta"], -1)
            self.assertEqual(comp["native_bytes_delta"], -80)
            self.assertEqual(comp["table64_bytes_delta"], -16)

            md = render_bench_markdown(rep)
            self.assertIn("Box64 Macro Workload Profile", md)
            self.assertIn("vpgatherdd", md)
            self.assertIn("-80", md)

    def test_cli_parses_bench_flags(self) -> None:
        parser = build_parser()
        args = parser.parse_args(
            [
                "bench",
                "--arch",
                "rv64",
                "--box64",
                "/tmp/a",
                "--box64-b",
                "/tmp/b",
                "--kernels",
                "alu_flags_loop,sse_fma_vec",
                "--rv64-profile",
                "vlen256_zfa",
                "--nativeflags",
                "0",
                "-j",
                "4",
                "--format",
                "json",
            ]
        )
        self.assertEqual(args.command, "bench")
        self.assertEqual(args.kernels, "alu_flags_loop,sse_fma_vec")
        self.assertEqual(args.jobs, 4)
        self.assertEqual(args.format, "json")

    def test_parallel_micro_bench_preserves_order(self) -> None:
        from unittest import mock
        from box64_triage.bench import run_micro_bench

        def _fake_ab(**kwargs):
            asm = kwargs["asm"]
            inst_cnt = 10 if "add rax" in asm else 20
            return 0, {
                "status": "pass",
                "entries": [
                    {
                        "status": "pass",
                        "host_inst_count": inst_cnt,
                        "codegen_metrics": {
                            "host_inst_count": inst_cnt,
                            "vsetvli_count": 1,
                            "rvv_inst_count": 2,
                            "branch_count": 0,
                            "fence_count": 0,
                            "snippet_native_bytes": inst_cnt * 4,
                        },
                    }
                ],
            }

        with mock.patch("box64_triage.bench.run_ab_pipeline", side_effect=_fake_ab):
            rep = run_micro_bench(
                arch="rv64",
                box64_bin="/tmp/box64",
                kernels_spec="alu_flags_loop,sse_fma_vec,avx2_shuffle_perm",
                jobs=3,
            )
        self.assertEqual(rep["status"], "pass")
        self.assertEqual(
            [r["kernel"] for r in rep["kernels"]],
            ["alu_flags_loop", "sse_fma_vec", "avx2_shuffle_perm"],
        )
        self.assertEqual(rep["summary"]["passed"], 3)

    def test_compare_bench_reports_micro_and_macro_cli(self) -> None:
        from box64_triage.bench import compare_bench_reports
        from box64_triage.cli import main as cli_main

        base_micro = {
            "mode": "bench_micro",
            "status": "pass",
            "arch": "rv64",
            "box64_a": "/tmp/a",
            "kernels": [
                {
                    "kernel": "sse_fma_vec",
                    "category": "sse",
                    "status": "pass",
                    "a_host_inst_count": 20,
                    "a_codegen_metrics": {
                        "host_inst_count": 20,
                        "vsetvli_count": 4,
                        "rvv_inst_count": 6,
                        "branch_count": 1,
                        "fence_count": 0,
                        "snippet_native_bytes": 80,
                    },
                }
            ],
        }
        cand_micro = {
            "mode": "bench_micro",
            "status": "pass",
            "arch": "rv64",
            "box64_a": "/tmp/b",
            "kernels": [
                {
                    "kernel": "sse_fma_vec",
                    "category": "sse",
                    "status": "pass",
                    "a_host_inst_count": 15,
                    "a_codegen_metrics": {
                        "host_inst_count": 15,
                        "vsetvli_count": 2,
                        "rvv_inst_count": 6,
                        "branch_count": 0,
                        "fence_count": 0,
                        "snippet_native_bytes": 60,
                    },
                }
            ],
        }
        comp = compare_bench_reports(base_micro, cand_micro)
        self.assertEqual(comp["status"], "pass")
        self.assertEqual(comp["summary"]["delta_totals"]["host_inst_count"], -5)
        self.assertEqual(comp["summary"]["delta_totals"]["vsetvli_count"], -2)
        self.assertEqual(comp["kernels"][0]["emitted_inst_delta"], -5)
        md = render_bench_markdown(comp)
        self.assertIn("-5", md)

        with tempfile.TemporaryDirectory() as td:
            p_base = Path(td) / "base.json"
            p_cand = Path(td) / "cand.json"
            p_out = Path(td) / "diff.json"
            p_base.write_text(json.dumps(base_micro), encoding="utf-8")
            p_cand.write_text(json.dumps(cand_micro), encoding="utf-8")
            rc = cli_main(
                [
                    "bench",
                    "--compare-json",
                    str(p_base),
                    str(p_cand),
                    "--format",
                    "json",
                    "-o",
                    str(p_out),
                ]
            )
            self.assertEqual(rc, 0)
            saved = json.loads(p_out.read_text(encoding="utf-8"))
            self.assertTrue(saved["compared_from_json"])
            self.assertEqual(saved["summary"]["delta_totals"]["snippet_native_bytes"], -20)


@unittest.skipUnless(
    bool(RV64_BOX64) and Path(RV64_BOX64 or "").is_file() and _has_qemu_riscv64(),
    "Set BOX64_RV64_BIN and install qemu-riscv64 to run live RV64 bench E2E tests",
)
class TestLiveRv64Bench(unittest.TestCase):
    def test_live_rv64_micro_and_macro_bench(self) -> None:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent / "src")

        # 1. Live micro-kernel A/B bench (including Box32 kernel)
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "box64_triage.cli",
                "bench",
                "--arch",
                "rv64",
                "--box64",
                RV64_BOX64,
                "--box64-b",
                RV64_BOX64,
                "--rv64-profile",
                "vlen256_zfa",
                "--nativeflags",
                "0",
                "--kernels",
                "alu_flags_loop,sse_fma_vec,box32_x87_stack",
                "--format",
                "json",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["mode"], "bench_micro")
        self.assertEqual(data["status"], "pass")
        self.assertEqual(data["summary"]["passed"], 3)
        self.assertEqual(data["summary"]["delta_totals"]["host_inst_count"], 0)
        for row in data["kernels"]:
            self.assertEqual(row["status"], "pass")
            self.assertEqual(row["emitted_inst_delta"], 0)
            self.assertGreater(row["a_host_inst_count"], 0)

        # 2. Live macro workload profile on /bin/true under RV64 QEMU
        mproc = subprocess.run(
            [
                sys.executable,
                "-m",
                "box64_triage.cli",
                "bench",
                "--arch",
                "rv64",
                "--box64",
                RV64_BOX64,
                "--rv64-profile",
                "vlen256_zfa",
                "--runs",
                "2",
                "--warmup",
                "0",
                "--format",
                "json",
                "--",
                "/bin/true",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(mproc.returncode, 0, mproc.stdout + mproc.stderr)
        mdata = json.loads(mproc.stdout)
        self.assertEqual(mdata["mode"], "bench_macro")
        self.assertEqual(mdata["status"], "pass")
        self.assertGreater(mdata["box64_a"]["block_stats"]["block_count"], 0)
        self.assertGreater(mdata["box64_a"]["block_stats"]["native_bytes"], 0)
        self.assertGreater(mdata["box64_a"]["wall_seconds"]["median"], 0.0)


if __name__ == "__main__":
    unittest.main()
