# Contract

Provide JSON with string suite and run, boolean started, nonempty requirements and results (possibly empty). Each requirement has id, priority (must, should, could) and viewport. Each result has id, run, viewport and outcome (pass, fail, untested). Optional proof repeats id, run and viewport and adds file (a sibling filename) and sha256 (lowercase digest). Use simple alphanumeric identifiers with dots, underscores or dashes. Evidence is limited to 8 MB per file.

~~~json
{"suite":"web","run":"trial","started":true,"requirements":[{"id":"A","priority":"must","viewport":"desktop"}],"results":[]}
~~~

Weights default to 3/2/1. Override with weights mapping all priorities to positive integers up to 100. Coverage is tested weight divided by total weight. Tested pass rate uses tested weight as denominator. Effective score is 100 times both factors. Strong coverage counts tests with matching proof, including documented failures. The optional weak_cap (default 80) limits scores with missing or mismatched proof. Binding checks labels and file bytes. It cannot establish that the artifact depicts the claimed behavior.

A failed start or zero tested weight yields no score. A missing, failed or weak must blocks release. Comparison requires matching suites, requirements, weights and cap. No winner is selected when blocked or unscored. Keep the evaluation contract under independent review to detect omitted requirements.

Version 2 ranks by verified_score (100 × weight of bound passes / total weight). verified_pass_rate uses bound tests as denominator. score and legacy_score preserve v1 reporting, including the weak cap. Comparison eligibility requires full strong coverage and no must blockers. Unavailable comparisons have a null winner. A complete run with noncritical failures may be compared but is still REVIEW.
