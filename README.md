# aicode-auditor

Who reviews the code your AI wrote?

![Report](docs/screenshots/report.png)

## The problem

AI-generated changes can introduce hallucinated packages (including slopsquatting risks), hardcoded secrets, insecure defaults, and missing error handling. Small teams often have no dedicated reviewer to catch these issues before a pull request is merged.

## What it does

Paste a GitHub pull request link to get a risk score, a per-file risk heatmap, and prioritized findings with suggestions for fixes.

Runs locally; there is no hosted demo. Demo video: (link coming soon).

## How it works

```mermaid
flowchart LR
    A[GitHub PR link] --> B[GitHub API: fetch PR diff]
    B --> C[Rule checks]
    C --> C1[Secrets]
    C --> C2[Code patterns]
    C --> C3[Package registry lookups]
    C --> D[LLM review: Ollama or Claude]
    D --> E[Structured output validated with Pydantic]
    C --> F[Dedupe and filtering]
    E --> F
    F --> G[Risk scoring]
    G --> H[Report]
```

The backend fetches the PR diff, runs deterministic checks, then optionally asks the configured LLM provider for a structured review. Findings are validated, filtered, deduplicated, and scored into a report. If the LLM fails, the rule-based findings are still returned.

## Design decisions

- **Deterministic checks first, LLM second:** rules provide repeatable checks; the LLM supplements them rather than replacing them.
- **Prompt-injection defense:** diff content is treated as untrusted data, not as instructions.
- **Diff-focused analysis:** rule checks inspect added lines; the LLM receives PR diff context, not the full repository.
- **Test-file downgrade:** findings in test files are reduced in severity and labeled.
- **Secret masking:** detected credential values are masked in secret-finding snippets.
- **Rate limiting:** the audit endpoint limits each client to 10 requests per hour.
- **Provider-agnostic LLM layer:** configure Ollama or Anthropic Claude without changing the audit flow.

## Benchmark

The local benchmark was run in `both` mode with **Ollama `llama3.2:1b`**. The combined per-tier results are:

| Tier | Cases (run / skipped) | Expected | Caught | Missed | False positives | Recall | Precision |
|---|---:|---:|---:|---:|---:|---:|---:|
| easy | 7 / 0 | 12 | 12 | 0 | 0 | 100.0% | 100.0% |
| hard | 5 / 0 | 6 | 1 | 5 | 1 | 16.7% | 50.0% |
| clean | 4 / 0 | 0 | 0 | 0 | 1 | 0.0% | 0.0% |

| Results | Caught | Missed | False positives | Recall | Precision |
|---|---:|---:|---:|---:|---:|
| Rules only | 13 | 5 | 1 | 72.2% | 92.9% |
| Rules + LLM | 13 | 5 | 2 | 72.2% | 86.7% |

Rules caught all 12 easy-tier issues but only 1 of 6 hard-tier issues.

Known rule false positive: `shell=True` with a constant command (case-16) is still flagged at low severity.

Only `llama3.2:1b` was benchmarked. Claude results have not been benchmarked yet.

Rules catch all benchmarked easy cases, but miss most hard cases. The 1B model adds no value here: it catches no additional expected findings and increases false positives. Tuning reduced false positives from **28 to 2** and raised precision from **37.8% to 86.7%**. These figures describe this benchmark only; see [benchmark/results.md](benchmark/results.md) for case-level details.

## Limitations

- Pattern checks cover Python, JavaScript/TypeScript, Java, Properties, YAML, and XML; other languages get secret scanning and LLM review only.
- Pattern checks do not catch aliased `eval`, formatted SQL, split secrets, or missing authorization logic.
- Small local models can be unreliable and may add false positives without finding more issues.
- Analysis is limited to the pull request diff; it does not understand the full codebase.
- The benchmark was written by the author. Treat it as a regression suite, not proof of real-world accuracy.

## Getting started

### Prerequisites

- Python 3.11 or later and pip
- Node.js and npm
- A GitHub token is recommended for GitHub API access
- Ollama with the configured model, or an Anthropic API key, if using LLM review

LLM quality depends on the selected model. Anthropic is supported with `LLM_PROVIDER=anthropic` and `ANTHROPIC_API_KEY`, but it has not been benchmarked. If no LLM is available, submit an audit request with `use_llm=false` to run rules only.

### Backend

From the repository root:

```powershell
cd backend
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -r requirements.txt
# Windows PowerShell:
Copy-Item ..\.env.example .env
# macOS/Linux:
cp ../.env.example .env
```

Edit `backend/.env` with the values you need, then start the API from `backend/`:

```sh
python -m uvicorn app.main:app --reload
```

The API is available at `http://localhost:8000`; its routes are under `/api`.

### Frontend

In another terminal, from the repository root:

```sh
cd frontend
npm install
npm run dev
```

Vite prints the local frontend URL when the development server starts.

### Environment variables

| Variable | Default | Description |
|---|---|---|
| `GITHUB_TOKEN` | empty | GitHub API token; recommended to improve API access limits. |
| `LLM_PROVIDER` | `ollama` | LLM provider: `ollama` or `anthropic`. |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama server URL. |
| `OLLAMA_MODEL` | `llama3.2:1b` | Ollama model name. |
| `OLLAMA_NUM_CTX` | `8192` | Ollama context window setting. |
| `OLLAMA_TIMEOUT_SECONDS` | `180` | Ollama request timeout. |
| `ANTHROPIC_API_KEY` | empty | API key required when using Anthropic. |
| `ANTHROPIC_MODEL` | `claude-sonnet-5-5` | Anthropic model name. |
| `LLM_MAX_TOKENS` | `4096` | Maximum output tokens for LLM review. |
| `LLM_MIN_CONFIDENCE` | `0.7` | Minimum confidence for retaining an LLM finding. |
| `FRONTEND_ORIGIN` | `http://localhost:5173` | Allowed browser origin for the API. |

### Tests and benchmark

Run the backend tests from `backend/`:

```sh
python -m pytest
```

Run the benchmark from `benchmark/`:

```sh
python run.py --mode both
```

The benchmark uses the configured LLM provider and updates `benchmark/results.md`. Use `--help` for supported modes and options.

## Tech stack

- **Backend:** Python, FastAPI, Pydantic, HTTPX
- **Frontend:** React, TypeScript, Vite, Tailwind CSS
- **Integrations:** GitHub API, PyPI and npm registries, Ollama, Anthropic
- **Tests:** pytest, pytest-asyncio

## Project structure

```text
backend/
  app/
    checks/       # Secret, pattern, package, and diff checks
    github/       # Pull request URL parsing and GitHub API access
    llm/          # Provider clients, prompts, and output schema
    routes/       # FastAPI endpoints
    services/     # Audit orchestration and risk scoring
  tests/
LICENSE
benchmark/
  cases/          # Benchmark inputs
  run.py
docs/
  screenshots/
frontend/
  src/
    api/
    components/
    pages/
tests/            # Benchmark matching tests
```

## Roadmap

- GitHub App integration and pull request comments
- Full-repository context
- Comparison of larger models
- Support for more programming languages

## License

MIT. See [LICENSE](LICENSE).
