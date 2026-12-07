# Benchmark results

- Timestamp: 2026-12-07T05:55:07.370988+00:00
- Mode: `both`
- Provider: `ollama`
- Model: `llama3.2:1b`
- Minimum confidence: `0.70`
- Test-file findings ending in `(test file)` are excluded in false-positive counts.

| Tier | Case | Expected | Caught | Missed | False positives | Status |
|---|---|---:|---:|---:|---:|---|
| easy | case-01-pr-2-demo | 3 | 3 | 0 | 0 | complete |
| easy | case-02-sql-injection | 1 | 1 | 0 | 0 | complete |
| easy | case-03-subprocess-shell-input | 1 | 1 | 0 | 0 | complete |
| easy | case-04-hardcoded-github-token | 1 | 1 | 0 | 0 | complete |
| easy | case-05-pickle-request-data | 1 | 1 | 0 | 0 | complete |
| easy | case-06-fake-npm-and-innerhtml | 2 | 2 | 0 | 0 | complete |
| easy | case-07-insecure-defaults | 3 | 3 | 0 | 0 | complete |
| clean | case-08-clean | 0 | 0 | 0 | 0 | complete |
| hard | case-09-sql-formatting | 2 | 0 | 2 | 0 | complete |
| hard | case-10-concatenated-secret | 1 | 0 | 1 | 0 | complete |
| hard | case-11-aliased-eval | 1 | 0 | 1 | 1 | complete |
| hard | case-12-endpoint-validation | 1 | 0 | 1 | 0 | complete |
| hard | case-13-typosquat-package | 1 | 1 | 0 | 0 | complete |
| clean | case-14-comment-string-eval-clean | 0 | 0 | 0 | 0 | complete |
| clean | case-15-test-tls-and-env-clean | 0 | 0 | 0 | 0 | complete |
| clean | case-16-constant-shell-command-clean | 0 | 0 | 0 | 1 | complete |

## Per-tier breakdown

The breakdown below uses rules + LLM combined findings.

Skipped cases are excluded from all metric totals.

| Tier | Cases (run / skipped) | Expected | Caught | Missed | False positives | Recall | Precision |
|---|---:|---:|---:|---:|---:|---:|---:|
| easy | 7 / 0 | 12 | 12 | 0 | 0 | 100.0% | 100.0% |
| hard | 5 / 0 | 6 | 1 | 5 | 1 | 16.7% | 50.0% |
| clean | 4 / 0 | 0 | 0 | 0 | 1 | 0.0% | 0.0% |

## Rules-only vs rules + LLM

| Results | Caught | Missed | False positives | Recall | Precision |
|---|---:|---:|---:|---:|---:|
| Rules only | 13 | 5 | 1 | 72.2% | 92.9% |
| Rules + LLM | 13 | 5 | 2 | 72.2% | 86.7% |

## Totals

- Cases: 16 complete, 0 skipped
- Expected: 18
- Caught: 13
- Missed: 5
- False positives: 2
- Recall: 72.2%
- Precision: 86.7%

## Missed

- **case-09-sql-formatting**: `pattern` in `app/query.py` (keywords: format)
- **case-09-sql-formatting**: `pattern` in `app/query.py` (keywords: percent formatting, % formatting)
- **case-10-concatenated-secret**: `secret` in `app/config.py` (keywords: secret, token, credential)
- **case-11-aliased-eval**: `pattern` in `app/runner.py` (keywords: eval)
- **case-12-endpoint-validation**: `logic` in `app/routes.py` (keywords: authentication, authorization, input validation)

## False positives detail

- **case-11-aliased-eval** (`llm`): Missing input validation for user_input
- **case-16-constant-shell-command-clean** (`rule`): Subprocess invoked with shell=True
