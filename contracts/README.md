# API and Event Contracts

This directory holds frozen service contracts exported from the backend:

- `openapi.json`: Generated from `backend/app/main.py` via `python infrastructure/scripts/export_openapi.py`.
- Frontend TypeScript types are generated into `frontend/src/types/api.generated.ts` via `npm run generate:api` inside `frontend/`.

Do not hand-edit `openapi.json`; regenerate it whenever backend schemas or routes change.
