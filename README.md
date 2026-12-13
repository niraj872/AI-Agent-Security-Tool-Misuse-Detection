# AI Agent Security & Tool Misuse Detection — AI Agent Security & Tool Misuse Detection

Local-first reference implementation of a policy-enforced gateway for AI-agent tool calls.

## Implemented
- Deny-by-default tool registry and deterministic policy decisions.
- Strict required/optional argument validation and unknown-field rejection.
- Heuristic prompt-injection signal detection.
- Risk scores, API-key protected endpoints and audit events.
- Human approval recording for side-effect actions.
- Two synthetic read-only demo tools, browser dashboard, Docker and pytest suite.

## Safety boundary
Only `search_docs` and `read_profile` execute, using synthetic in-memory data. `send_email` requires approval but intentionally has no executor; approval records never execute it. `export_records` and unknown tools are blocked. There is no shell execution, arbitrary file access, real email delivery or unrestricted network tool.

This is a portfolio/demo implementation, not a production security product. The injection scanner is heuristic and may have false positives/negatives; deterministic permissions are the security boundary. Production use needs OIDC/RBAC, secrets management, rate limiting, per-agent identity, immutable audit storage, migrations, isolation and independent security review.

## Run on Windows PowerShell
```powershell
cd backend
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
$env:API_KEY = "dev-only-change-me"
uvicorn app.main:app --reload
```
Open `http://127.0.0.1:8000/docs`. In another terminal, run `cd frontend; py -m http.server 5173` and open `http://127.0.0.1:5173`.

## Tests
From `backend`: `pip install -r requirements.txt` then `pytest -q`.

## Docker
From root: `docker compose up --build`. API docs: `http://localhost:8000/docs`; dashboard: `http://localhost:5173`.

All endpoints except `/api/v1/health` require `X-API-Key`. The dashboard uses the demo key `dev-only-change-me`; do not expose it publicly. Set a strong secret for any shared environment.
