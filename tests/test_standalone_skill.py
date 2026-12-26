from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILL_DIR = ROOT / "skills" / "agent-workflow-audit"


class StandaloneSkillTests(unittest.TestCase):
    def test_skill_directory_contains_required_layout(self) -> None:
        self.assertTrue((SKILL_DIR / "SKILL.md").is_file())
        self.assertTrue((SKILL_DIR / "agents" / "openai.yaml").is_file())
        self.assertTrue((SKILL_DIR / "scripts").is_dir())
        self.assertTrue(any((SKILL_DIR / "scripts").glob("*.py")))
        self.assertTrue((SKILL_DIR / "references").is_dir())
        self.assertTrue(any((SKILL_DIR / "references").glob("*.md")))

    def test_copied_skill_runs_standalone_without_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            copied = Path(tmp) / "agent-workflow-audit"
            shutil.copytree(SKILL_DIR, copied)
            ev_path = Path(tmp) / "evidence.json"
            shutil.copy2(ROOT / "examples" / "sample_evidence_reconcile.json", ev_path)

            proc = subprocess.run(
                [sys.executable, str(copied / "scripts" / "audit_bundle.py"), "--evidence", str(ev_path), "--format", "json"],
                cwd=tmp,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            data = json.loads(proc.stdout)
            self.assertEqual(data["decision"], "require_reconciliation")

            strict_policy = Path(tmp) / "strict.json"
            shutil.copy2(ROOT / "policies" / "strict.json", strict_policy)
            ev_fresh = json.loads((ROOT / "examples" / "sample_evidence_allow.json").read_text(encoding="utf-8"))
            ev_fresh["captured_at"] = "2026-06-01T11:30:00Z"
            ev_fresh["evaluated_at"] = "2026-06-01T12:00:00Z"
            ev_fresh["provenance"]["freshness_seconds"] = 1800
            ev_border = Path(tmp) / "border.json"
            ev_border.write_text(json.dumps(ev_fresh), encoding="utf-8")

            proc_strict = subprocess.run(
                [
                    sys.executable,
                    str(copied / "scripts" / "audit_bundle.py"),
                    "--evidence",
                    str(ev_border),
                    "--policy",
                    str(strict_policy),
                    "--format",
                    "json",
                ],
                cwd=tmp,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_strict.returncode, 0, proc_strict.stderr + proc_strict.stdout)
            self.assertEqual(json.loads(proc_strict.stdout)["decision"], "block")


if __name__ == "__main__":
    unittest.main()
