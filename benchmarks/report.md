# SpecSentinel Fixed-Fixture Benchmark

Fixture set: `specsentinel-fixed-v2` · 34 cases (17 vulnerable, 17 safe).

## Aggregate metrics

| Measurement | Result |
|---|---:|
| Category precision | 100.00% |
| Category recall | 100.00% |
| Category F1 | 100.00% |
| Fixture precision | 100.00% |
| Fixture recall | 100.00% |
| Fixture F1 | 100.00% |
| Category TP / FP / FN | 19 / 0 / 0 |
| AST analysis gaps | 0 |

Category-level micro scoring on a fixed hand-labeled corpus. analysis_gap is reported separately and excluded from security precision/recall.

## Per-fixture results

| Fixture | Expected categories | Actual categories | TP | FP | FN | Gaps |
|---|---|---|---:|---:|---:|---:|
| `py_eval_vulnerable.py` | dangerous_api | dangerous_api | 1 | 0 | 0 | 0 |
| `py_eval_safe.py` | safe | none | 0 | 0 | 0 | 0 |
| `py_shell_vulnerable.py` | dangerous_api | dangerous_api | 1 | 0 | 0 | 0 |
| `py_shell_safe.py` | safe | none | 0 | 0 | 0 | 0 |
| `py_validation_vulnerable.py` | input_validation | input_validation | 1 | 0 | 0 | 0 |
| `py_validation_safe.py` | safe | none | 0 | 0 | 0 | 0 |
| `py_async_vulnerable.py` | async_permission | async_permission | 1 | 0 | 0 | 0 |
| `py_async_safe.py` | safe | none | 0 | 0 | 0 | 0 |
| `py_yaml_vulnerable.py` | dangerous_api | dangerous_api | 1 | 0 | 0 | 0 |
| `py_yaml_safe.py` | safe | none | 0 | 0 | 0 | 0 |
| `js_eval_vulnerable.js` | dangerous_api | dangerous_api | 1 | 0 | 0 | 0 |
| `js_eval_safe.js` | safe | none | 0 | 0 | 0 | 0 |
| `js_dom_vulnerable.js` | dangerous_api | dangerous_api | 1 | 0 | 0 | 0 |
| `js_dom_safe.js` | safe | none | 0 | 0 | 0 | 0 |
| `js_sql_vulnerable.js` | input_validation | input_validation | 1 | 0 | 0 | 0 |
| `js_sql_safe.js` | safe | none | 0 | 0 | 0 | 0 |
| `js_async_vulnerable.js` | async_permission | async_permission | 1 | 0 | 0 | 0 |
| `js_async_safe.js` | safe | none | 0 | 0 | 0 | 0 |
| `requirements-vulnerable.txt` | dependency | dependency | 1 | 0 | 0 | 0 |
| `requirements-safe.txt` | safe | none | 0 | 0 | 0 | 0 |
| `package-vulnerable.json` | dependency | dependency | 1 | 0 | 0 | 0 |
| `package-safe.json` | safe | none | 0 | 0 | 0 | 0 |
| `vulnerable.diff` | dangerous_api, input_validation | dangerous_api, input_validation | 2 | 0 | 0 | 0 |
| `safe.diff` | safe | none | 0 | 0 | 0 | 0 |
| `py_request_data_vulnerable.py` | input_validation | input_validation | 1 | 0 | 0 | 0 |
| `py_request_data_safe.py` | safe | none | 0 | 0 | 0 | 0 |
| `py_str_validator_vulnerable.py` | input_validation | input_validation | 1 | 0 | 0 | 0 |
| `py_str_validator_safe.py` | safe | none | 0 | 0 | 0 | 0 |
| `js_template_vulnerable.js` | dangerous_api, input_validation | dangerous_api, input_validation | 2 | 0 | 0 | 0 |
| `js_template_safe.js` | safe | none | 0 | 0 | 0 | 0 |
| `js_child_process_vulnerable.js` | dangerous_api | dangerous_api | 1 | 0 | 0 | 0 |
| `js_child_process_commented_safe.js` | safe | none | 0 | 0 | 0 | 0 |
| `js_long_route_vulnerable.js` | async_permission | async_permission | 1 | 0 | 0 | 0 |
| `js_long_route_safe.js` | safe | none | 0 | 0 | 0 | 0 |

## Limitations

- Small illustrative corpus, not an independent security evaluation or generalization claim.
- JavaScript/TypeScript labels measure lexical pattern recall only.
- Dependency labels cover only the bundled offline signatures.

Corpus SHA-256: `21031f6d302eca0178b28c6919693afcd3bbd60e6c2dbca9a0c9d3e9d4a905df`
