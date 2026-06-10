# Contributing to ThreatLens

Thanks for your interest! Issues and pull requests are welcome.

## Getting started

```bash
git clone https://github.com/MetaMaaz/threatlens.git
cd threatlens

# Backend
cd backend
pip install -r requirements.txt
pytest -q                       # all tests must pass
uvicorn app.main:app --reload

# Frontend
cd ../frontend
npm install
npm run dev
```

## Pull request guidelines

- Keep PRs focused — one feature or fix per PR.
- Backend changes need tests (`backend/tests/`); run `pytest -q` before pushing.
- Frontend changes must pass `npm run build` (TypeScript strict mode).
- Follow the existing code style: type hints + docstrings in Python, functional components in React.
- Security-relevant changes (auth, validation, RBAC) should explain their threat model in the PR description.

## Reporting bugs

Open an issue with reproduction steps, expected vs. actual behaviour, and your environment. For security vulnerabilities, see [SECURITY.md](SECURITY.md) — please report privately.

## Good first contributions

The [README roadmap](README.md#roadmap) lists planned extensions: MITRE ATT&CK technique mapping, AI threat summaries, and Sigma/YARA rule generation. Smaller ideas: more IOC types (CVE IDs, registry keys), dark-mode toggle, pagination on the indicators table, additional enrichment providers.
