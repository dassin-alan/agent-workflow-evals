import json
from pathlib import Path
import subprocess
import sys
import unittest

from agent_evals.delivery import compare, evaluate, load

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples/delivery"
COPY = ROOT / "skills/delivery-evidence-audit/scripts/delivery.py"


class Delivery(unittest.TestCase):
    def test_cases(self):
        cases = load(EX / "cases.json")
        self.assertEqual(len(cases), 30)
        for c in cases:
            with self.subTest(case=c):
                d = load(EX / "passed.json")
                d["requirements"][0]["priority"] = c["priority"]
                row = d["results"][0]
                proof = row["proof"]
                match c["variant"]:
                    case "missing": d["results"] = []
                    case "wrong": proof["viewport"] = "mobile"
                    case "drift": proof["sha256"] = "old"
                    case "failed": row["outcome"] = "fail"
                    case "no_start": d["started"] = False
                    case "no_proof": del row["proof"]
                    case "wrong_run": proof["run"] = "prior"
                    case "unknown_file": proof["file"] = "absent"
                    case "wrong_id": proof["id"] = "R2"
                    case "pass": pass
                    case _: self.fail("unexpected scenario")
                self.assertEqual(evaluate(d, EX)["status"], c["expected"])

    def test_unsupported_claims_do_not_win(self):
        doc = load(EX / "one-of-ten.json")
        b = evaluate(doc, EX)
        doc["results"] = [dict(id=c["id"], viewport=c["viewport"], run=doc["run"], outcome="pass")
                          for c in doc["requirements"]]
        a = evaluate(doc, EX)
        self.assertIsNone(compare(a, b)["winner"])
        self.assertEqual((a["verified_score"], b["verified_score"]), (0, 10))
        self.assertFalse(compare(b, b)["comparable"])
        passed = evaluate(load(EX / "passed.json"), EX)
        self.assertTrue(compare(passed, passed)["comparable"])
        self.assertFalse(compare(passed, dict(passed, scoring_version=1))["comparable"])

    def test_coverage(self):
        s = evaluate(load(EX / "one-of-ten.json"), EX)
        self.assertEqual((s["coverage"], s["tested_pass_rate"], s["score"]), (.1, 1, 10))

    def test_no_winner_without_equivalent_contract_and_launch(self):
        d = load(EX / "passed.json")
        a = evaluate(d, EX)
        d["suite"] = "another"
        self.assertFalse(compare(a, evaluate(d, EX))["comparable"])
        d["started"] = False
        b = evaluate(d, EX)
        self.assertIsNone(b["score"])
        self.assertIsNone(compare(b, b)["winner"])

    def test_no_double_credit_or_unbound_run(self):
        for key in ("requirements", "results"):
            d = load(EX / "passed.json")
            d[key] *= 2
            with self.assertRaises(ValueError):
                evaluate(d, EX)
        d = load(EX / "passed.json")
        d["results"][0]["run"] = "other"
        with self.assertRaises(ValueError):
            evaluate(d, EX)

    def test_critical_omission_and_cap(self):
        d = load(EX / "wrong-viewport.json")
        d["weak_cap"] = 53
        x = evaluate(d, EX)
        self.assertEqual(x["score"], 53)
        self.assertEqual(x["blockers"], ["R1"])
        d = load(EX / "one-of-ten.json")
        d["requirements"][1]["priority"] = "must"
        self.assertEqual(evaluate(d, EX)["blockers"], ["R2"])

    def test_entrypoints(self):
        self.assertEqual(COPY.read_bytes(), (ROOT / "agent_evals/delivery.py").read_bytes())
        for command in ("score", "validate", "compare", "explain"):
            args = [command, EX / "passed.json"]
            if command == "compare":
                args.append(EX / "wrong-viewport.json")
            cli = subprocess.check_output([sys.executable, "-m", "agent_evals", "delivery", *args], cwd=ROOT)
            skill = subprocess.check_output([sys.executable, "-S", COPY, *args], cwd=EX)
            self.assertEqual(json.loads(cli), json.loads(skill))
