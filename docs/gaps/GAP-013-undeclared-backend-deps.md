# GAP-013: `cryptography` and `numpy` are imported but not declared

- **Status:** Open
- **Severity:** Blocker (clean installs fail)
- **Owner:** Dev 2
- **Found:** 2026-12-17, while merging `dev3/sprint1-console` into `main`

## Context
These modules on `main` import packages missing from `backend/pyproject.toml` `dependencies`:

| Import | File |
|---|---|
| `cryptography` (Ed25519, PEM loading) | `backend/app/policies/key_directory.py` |
| `numpy` | `backend/app/knowledge/embeddings.py` |

(`sentence_transformers` is imported lazily inside `embeddings.py`, so it only matters when the embedding model is used. Declare it too if live embeddings are required.)

## Impact
`pip install -e ".[dev]"` on a clean machine leaves the app unimportable: `app.main` → `identities.py` → `key_directory.py` → `ModuleNotFoundError: cryptography`. This breaks the backend Docker image and the CI backend job (`.github/workflows/ci.yml`), plus anyone setting up from `setup.md`. It works only on machines where these packages happen to be installed already.

## Proposed fix
Pin both in `backend/pyproject.toml`, e.g. `"cryptography==<version you test with>"` and `"numpy==<version>"`, rebuild the backend image, and rerun pytest.

## Acceptance
A fresh venv with `pip install -e ".[dev]"` gives `python -c "import app.main"` without errors, and the CI backend job is green.
