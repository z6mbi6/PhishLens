# Contributing to PhishLens

Thanks for helping improve a local-first phishing investigation tool.

## Before you start

1. Read the root [README.md](README.md) and [docs/privacy-model.md](docs/privacy-model.md).
2. Prefer small, reviewable pull requests.
3. Open an issue first for large heuristic changes, new permissions, or anything that crosses the privacy boundary.

## Development setup

Requires Node.js 20+.

```powershell
npm install
npm run check
```

Load `extension/dist` as an unpacked extension (Chrome/Edge/Brave) or temporary add-on (Firefox). See the README for details.

Optional backend (Python 3.11+):

```powershell
cd backend
python -m venv .venv
.venv\Scripts\pip install -r requirements-dev.txt
.venv\Scripts\uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

## Project norms

- **Local-first:** core scanning must work without the optional API.
- **Minimal permissions:** justify any manifest permission or host-permission change in the PR.
- **Sanitized evidence:** do not persist or export query values, credentials, cookies, field values, raw HTML, script source, or screenshots.
- **Explainability:** new findings should surface plain-language titles and next steps in the popup/report.
- **Tests:** add unit coverage for scoring/heuristic changes; run e2e when UI surfaces change.

Useful commands:

```powershell
npm run typecheck
npm test
npm run build
npm run test:e2e
```

## Pull requests

Use the pull request template. Include:

- Why the change is needed
- Privacy/permission impact
- How you tested it
- Any false-positive or calibration risk for detection changes

## Reporting bugs and detection issues

- Bugs → Bug report issue template
- False positives/negatives → Detection quality template
- Security vulnerabilities → [SECURITY.md](SECURITY.md) (private disclosure)

Do not paste live credential-bearing phishing URLs or secrets into public issues.
