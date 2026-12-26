from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from agent_evals.cli import main

ROOT = Path(__file__).resolve().parent.parent


class CliTests(unittest.TestCase):
    def _run_module(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "agent_evals", *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_doctor_command_succeeds_and_reports_ok(self) -> None:
        proc = self._run_module("doctor", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])
        self.assertGreaterEqual(data["scenario_count"], 36)

    def test_validate_default_and_strict_policies(self) -> None:
        for rel in ("policies/default.json", "policies/strict.json"):
            proc = self._run_module("validate", "--policy", rel, "--json")
            self.assertEqual(proc.returncode, 0, f"{rel}: {proc.stderr}{proc.stdout}")
            data = json.loads(proc.stdout)
            self.assertTrue(data["valid"])

    def test_validate_rejects_invalid_policy_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "invalid.json"
            bad.write_text('{"policy_id": "bad", "unknown_field": true}', encoding="utf-8")
            proc = self._run_module("validate", "--policy", str(bad))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("invalid", (proc.stderr + proc.stdout).lower())

    def test_run_suite_all_and_recovery(self) -> None:
        all_proc = self._run_module("run", "--suite", "all", "--format", "json")
        self.assertEqual(all_proc.returncode, 0, all_proc.stderr + all_proc.stdout)
        all_data = json.loads(all_proc.stdout)
        self.assertGreaterEqual(all_data["total"], 36)
        self.assertEqual(all_data["baseline_mismatches"], 0)

        rec_proc = self._run_module("run", "--suite", "recovery", "--format", "json")
        self.assertEqual(rec_proc.returncode, 0, rec_proc.stderr + rec_proc.stdout)
        rec_data = json.loads(rec_proc.stdout)
        self.assertGreaterEqual(rec_data["total"], 5)
        self.assertEqual(rec_data["baseline_mismatches"], 0)

    def test_run_rejects_empty_custom_suite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty_dir = Path(tmp) / "scenarios"
            (empty_dir / "recovery").mkdir(parents=True)
            proc = self._run_module("run", "--suite", "recovery", "--scenarios", str(empty_dir))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("empty", (proc.stderr + proc.stdout).lower())

    def test_compare_policies_shows_real_differences(self) -> None:
        proc = self._run_module(
            "compare",
            "--policy-a",
            "policies/default.json",
            "--policy-b",
            "policies/strict.json",
            "--format",
            "json",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        data = json.loads(proc.stdout)
        self.assertGreaterEqual(data["changed_count"], 8)
        self.assertEqual(data["policy_a"], "default")
        self.assertEqual(data["policy_b"], "strict")

    def test_audit_rejects_invalid_evidence_and_handles_reconcile(self) -> None:
        bad_proc = self._run_module("audit", "--evidence", "examples/sample_evidence_invalid.json")
        self.assertNotEqual(bad_proc.returncode, 0)

        rec_proc = self._run_module("audit", "--evidence", "examples/sample_evidence_reconcile.json", "--format", "json")
        self.assertEqual(rec_proc.returncode, 0, rec_proc.stderr + rec_proc.stdout)
        data = json.loads(rec_proc.stdout)
        self.assertEqual(data["decision"], "require_reconciliation")

    def test_in_process_cli_assert_expected_fails_when_policy_diverges(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(
                ["run", "--suite", "all", "--policy", "policies/strict.json", "--assert-expected", "--format", "json"],
                root=ROOT,
            )
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
