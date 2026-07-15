# PhishLens backend

A small FastAPI service for privacy-conscious phishing triage and explicit report storage.

## Privacy boundary

`POST /api/v1/analyze` and `POST /api/v1/analyze/domain` do **not** browse the target, resolve DNS, query WHOIS, inspect a remote certificate, or receive raw HTML. They analyze URL/domain structure plus optional structured observations already collected by the browser extension. URL query strings, fragments, and embedded user information are discarded from the response and from subsequently saved reports.

`POST /api/v1/network/tls` is a separate, explicit opt-in helper for Brave/Chromium. It accepts only a bare public hostname and TCP port 443, rejects private/special-use DNS answers, pins the validated address to prevent DNS rebinding, and returns certificate metadata. It is never invoked by the passive analysis endpoints.

An analysis is ephemeral. It is written to SQLite only when a client explicitly sends it to `POST /api/v1/reports`.

## Run locally

Requires Python 3.11+.

```powershell
cd backend
python -m venv .venv
.venv\Scripts\pip install -r requirements-dev.txt
.venv\Scripts\uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Interactive API documentation is available at `http://127.0.0.1:8000/docs`.

Configuration:

- `PHISHLENS_DB_PATH`: SQLite path; defaults to `backend/data/phishlens.db`.
- `PHISHLENS_CORS_ORIGINS`: comma-separated allowed origins. CORS is disabled when unset. A WebExtension background request with appropriate host permission does not normally need CORS.

Run tests with `python -m pytest` from this directory.

## API

- `GET /health` (also `/api/v1/health`)
- `POST /api/v1/analyze` with `{ "url": "https://example.com", "signals": { ... } }`
- `POST /api/v1/analyze/domain` with `{ "domain": "example.com", "signals": { ... } }`
- `POST /api/v1/network/tls` with `{ "hostname": "example.com", "port": 443, "timeout": 4 }` (explicit network action)
- `POST /api/v1/reports` to explicitly persist an analysis
- `GET /api/v1/reports?limit=25&offset=0`
- `GET /api/v1/reports/{id}`
- `GET /api/v1/reports/{id}/export` for a downloadable JSON report

The optional `signals` object accepts domain age, a redirect chain, certificate observations, compact page counts, form-action URLs, named suspicious JavaScript behaviors, and a local visual-match result. These values are treated as client observations rather than independently verified facts.

## Known limitation

Registrable-domain parsing uses a deliberately small bundled set of common multi-label suffixes so the service never downloads the public suffix list. Production deployments should bundle a pinned public suffix snapshot and update it as part of the application release process.
