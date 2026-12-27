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

## Limits

No model is queried. A report checks supplied claims and cannot prove a real-world event.
