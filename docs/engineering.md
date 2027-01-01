# A policy decision can be compared even when the same rules fire in a different order.

The legacy comparison counted 18 differences between default and strict. Only 16 change a verdict. Two blocked cases keep the same rule IDs in a different order because rule severities change. Compare the ordered IDs, sets and verdicts in that order of increasing importance.

## Reproduce the case

From the repository root after installing the dependencies listed in the README, run

```sh
python -m agent_evals compare --policy-a policies/default.json --policy-b policies/strict.json --format html > comparison.html
```

## Decision 1 · Keep the 45-case baseline immutable

Appending cases would change the denominator in past reports. A separate regression directory gives the new 15 cases an independent expected verdict and leaves historical comparisons reproducible.

## Decision 2 · Keep the original changed_count

The old JSON count remains the union of verdict, rule-set and order changes. Each entry belongs to one category. Severity data explains order changes. HTML includes the input, so share synthetic reports only.

## Decision 3 · Show changes hidden by a stronger rule

In `engineering-simulated-as-live-block`, both policies block the action and return the same ordered rule IDs. EVD-007 moves from `require_approval` to `block`. Looking only at the final decision and order loses this change.

| JSON field | Default vs strict on the 45-case suite |
|---|---|
| `changed_count`, `differences` | 18 rows, comprising 16 verdict changes, 0 rule-set changes without a verdict change and 2 order changes |
| `unchanged_count` | 27 rows with identical decisions and ordered rule IDs |
| `severity_changed_count` | 14 rows with a different decision for at least one shared rule, including 13 already counted above |
| `severity_only_count` | 1 additional row |
| `full_changed_count`, `full_differences` | 19 unique rows |
| `fully_unchanged_count` | 26 rows identical on all four dimensions |

Each full row contains `severity_changes`, keyed by shared rule ID with a two-element array in policy A, policy B order. Additions and removals are rule-set changes. Rows use the first matching category in the order decision, rules, order, severity. The HTML ledger and text details cover the full union. JSON omits raw evidence.

## Catalog integrity

The bundled `scenarios/manifest.txt` and `regression/manifest.txt` contain one case ID per line. Both are distributed with the package. Doctor verifies both inventories and their 45/15 counts. A filtered run still verifies the complete manifest before selecting the requested category. The manifests check identity, while schema and expected-outcome checks cover content.

Custom suites can supply their own `manifest.txt` and use any nonempty subset of the seven categories. Without a manifest, `--suite all` retains the seven-category requirement and a named suite checks its category. Place JSON files directly under their category. Unknown directories, root JSON and nested JSON are errors. Run `agent-evals run --scenarios /path/to/catalog --assert-expected` to check a custom baseline.

## Limits

No model is queried. A report checks supplied claims and cannot prove a real-world event.
