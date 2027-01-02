"""Score a declared delivery contract against execution-bound local evidence."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat

DEFAULT = {"must": 3, "should": 2, "could": 1}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def label(value):
    return isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,96}", value)


def unique(pairs):
    obj = {}
    for k, v in pairs:
        require(k not in obj, "duplicate field")
        obj[k] = v
    return obj


def proof(root, row, case, run):
    item = row.get("proof")
    if item is None:
        return "missing_proof"
    require(isinstance(item, dict), "invalid proof")
    if any(item.get(k) != v for k, v in (("run", run), ("id", case["id"]),
                                          ("viewport", case["viewport"]))):
        return "binding_mismatch"
    name = item.get("file")
    require(label(name) and name not in (".", "..") and not name.endswith("."), "invalid filename")
    file = root / name
    try:
        info = file.lstat()
        if (not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024
                or not 0 < info.st_size <= 8_000_000):
            return "invalid_artifact"
        data = file.read_bytes()
    except OSError:
        return "artifact_unavailable"
    if hashlib.sha256(data).hexdigest() != item.get("sha256"):
        return "artifact_changed"
    return "bound"


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique)


def evaluate(doc, root):
    require(isinstance(doc, dict) and label(doc.get("suite")) and label(doc.get("run"))
            and type(doc.get("started")) is bool, "invalid run")
    weights = doc.get("weights", DEFAULT)
    require(isinstance(weights, dict) and weights.keys() == DEFAULT.keys()
            and all(type(w) is int and 1 <= w <= 100 for w in weights.values()), "invalid weights")
    cap = doc.get("weak_cap", 80)
    require(type(cap) is int and 0 <= cap <= 100, "invalid cap")
    cases = {}
    require(isinstance(doc.get("requirements"), list) and doc["requirements"], "empty requirements")
    for case in doc["requirements"]:
        require(isinstance(case, dict) and set(case) == {"id", "priority", "viewport"}
                and label(case["id"]) and case["id"] not in cases and label(case["viewport"])
                and case["priority"] in tuple(DEFAULT), "invalid requirement")
        cases[case["id"]] = case
    runs = {}
    require(isinstance(doc.get("results"), list), "invalid results")
    for row in doc["results"]:
        require(isinstance(row, dict) and label(row.get("id")) and row["id"] in cases
                and row["id"] not in runs and row.get("outcome") in ("pass", "fail", "untested")
                and row.get("run") == doc["run"] and row.get("viewport") == cases[row["id"]]["viewport"],
                "invalid or repeated result")
        runs[row["id"]] = row
    total = tested = passed = strong = verified = 0
    details, blockers = [], []
    for key, case in sorted(cases.items()):
        weight = weights[case["priority"]]
        total += weight
        row = runs.get(key, {})
        state = row.get("outcome", "untested") if doc["started"] else "untested"
        reason = "not_run"
        if state != "untested":
            tested += weight
            reason = proof(root, row, case, doc["run"])
            if reason == "bound":
                strong += weight
                if state == "pass":
                    verified += weight
            if state == "pass":
                passed += weight
        if case["priority"] == "must" and (state != "pass" or reason != "bound"):
            blockers.append(key)
        details.append(dict(id=key, weight=weight, outcome=state, evidence=reason))
    contract = [doc["suite"], sorted(cases.values(), key=lambda r: r["id"]), weights, cap]
    signature = hashlib.sha256(json.dumps(contract, sort_keys=True).encode()).hexdigest()
    raw = 100 * passed / total if tested else None
    score = min(raw, cap) if tested and strong < tested else raw
    if not doc["started"]:
        state = "BLOCKED"
    elif not tested:
        state = "UNKNOWN"
    elif blockers:
        state = "BLOCKED"
    elif strong != total or passed != total:
        state = "REVIEW"
    else:
        state = "PASS"
    return dict(status=state, started=doc["started"], contract=signature,
                scoring_version=2, verified_score=100 * verified / total if tested else None,
                verified_pass_rate=verified / strong if strong else None,
                comparison_eligible=strong == total and not blockers,
                legacy_score=score, coverage=tested / total, tested_pass_rate=passed / tested if tested else None,
                strong_coverage=strong / total, effective_score=raw, score=score,
                blockers=blockers, requirements=details)


def compare(a, b):
    if any(row.get("scoring_version") != 2 for row in (a, b)):
        return dict(comparable=False, winner=None, reason="scoring_version")
    if a["contract"] != b["contract"]:
        return dict(comparable=False, winner=None, reason="different_contract")
    if not all(x["comparison_eligible"] for x in (a, b)):
        return dict(comparable=False, winner=None, reason="insufficient_evidence")
    delta = a["verified_score"] - b["verified_score"]
    return dict(comparable=True, winner="left" if delta > 0 else "right" if delta < 0 else None,
                score_delta=delta, scoring_version=2)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("validate", "score", "compare", "explain"))
    parser.add_argument("file", type=Path)
    parser.add_argument("other", type=Path, nargs="?")
    args = parser.parse_args(argv)
    if bool(args.other) != (args.action == "compare"):
        parser.error("Only compare takes two files")
    try:
        result = evaluate(load(args.file), args.file.parent)
        if args.action == "validate":
            result = {"valid": True, "contract": result["contract"]}
        elif args.action == "compare":
            result = compare(result, evaluate(load(args.other), args.other.parent))
        elif args.action == "score":
            result.pop("requirements")
    except (OSError, ValueError, RecursionError) as exc:
        print(json.dumps({"valid": False, "error": str(exc) if type(exc) is ValueError else type(exc).__name__}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
