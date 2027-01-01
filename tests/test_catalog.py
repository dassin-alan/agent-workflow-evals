import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from agent_evals import DataLoadError, load_scenarios
from agent_evals.cli import main
from agent_evals.doctor import run_doctor

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "schemas/scenario.schema.json"


class CatalogTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.suite = shutil.copytree(ROOT / "scenarios", self.root / "scenarios")
        self.case = next((self.suite / "routing").glob("*.json"))

    def test_rejects_unknown_directories_even_when_filtering(self):
        (self.suite / "routnig").mkdir()
        with self.assertRaisesRegex(DataLoadError, "routnig"):
            load_scenarios(self.suite, SCHEMA, suite="engineering")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["run", "--scenarios", str(self.suite)]), 2)

    def test_rejects_loose_or_nested_files(self):
        for name in ["loose.json", "routing/more/nested.JSON"]:
            with self.subTest(name=name):
                target = self.suite / name
                target.parent.mkdir(exist_ok=True)
                shutil.copy(self.case, target)
                with self.assertRaisesRegex(DataLoadError, target.name):
                    load_scenarios(self.suite, SCHEMA)
                target.unlink()

    def test_rejects_substitution_at_constant_count(self):
        data = json.loads(self.case.read_text(encoding="utf8"))
        previous = data["id"]
        data["id"] = "routing-unexpected-case"
        self.case.write_text(json.dumps(data), encoding="utf8")
        with self.assertRaises(DataLoadError) as caught:
            load_scenarios(self.suite, SCHEMA, suite="creative")
        for sid in [previous, data["id"]]:
            self.assertIn(sid, str(caught.exception))

    def test_doctor_checks_both_suites_and_requires_manifests(self):
        for folder in ("schemas", "policies", "skills", "regression"):
            shutil.copytree(ROOT / folder, self.root / folder)
        report = run_doctor(self.root)
        self.assertTrue(report["ok"])
        self.assertEqual((report["scenario_count"], report["regression_count"]), (45, 15))
        self.case.unlink()
        (self.root / "regression/manifest.txt").unlink()
        failed = {check["name"] for check in run_doctor(self.root)["checks"] if not check["ok"]}
        self.assertEqual(failed, {"scenarios:all", "regression:all"})

    def test_rejects_missing_extra_and_duplicate_cases(self):
        duplicate = self.case.with_name("extra.json")
        shutil.copy(self.case, duplicate)
        with self.assertRaisesRegex(DataLoadError, "duplicate scenario id"):
            load_scenarios(self.suite, SCHEMA)
        data = json.loads(duplicate.read_text(encoding="utf8"))
        data["id"] = "routing-unlisted-case"
        duplicate.write_text(json.dumps(data), encoding="utf8")
        with self.assertRaisesRegex(DataLoadError, "unexpected=.*routing-unlisted-case"):
            load_scenarios(self.suite, SCHEMA)
        duplicate.unlink()
        self.case.unlink()
        with self.assertRaisesRegex(DataLoadError, "missing=.*routing-"):
            load_scenarios(self.suite, SCHEMA)

    def test_custom_catalog_can_have_one_case(self):
        custom = self.root / "custom"
        (custom / "routing").mkdir(parents=True)
        shutil.copy(self.case, custom / "routing" / self.case.name)
        sid = json.loads(self.case.read_text(encoding="utf8"))["id"]
        manifest = custom / "manifest.txt"
        manifest.write_text(sid + "\n", encoding="utf8")
        self.assertEqual([s.id for s in load_scenarios(custom, SCHEMA)], [sid])
        manifest.write_text(f"{sid}\n{sid}\n", encoding="utf8")
        with self.assertRaisesRegex(DataLoadError, "duplicate"):
            load_scenarios(custom, SCHEMA)
        manifest.write_text("routing-unknown\n", encoding="utf8")
        with self.assertRaisesRegex(DataLoadError, "routing-unknown"):
            load_scenarios(custom, SCHEMA)
