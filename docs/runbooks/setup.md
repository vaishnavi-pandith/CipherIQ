# Local development setup

Status: planned runbook; commands below are target interfaces, not verified executable commands. The ZIP contains documentation only. Implement scripts/compose and test them in G0/G1 before treating this as a working quickstart.

Prerequisites: Git, Docker Engine/Desktop with Compose, supported Python and Node versions (pin in compatibility matrix), sufficient RAM/disk for Neo4j/Postgres/object store, local test CA, TShark/native crypto build dependencies. Prefer Docker for reproducible native libraries. Use synthetic data, loopback bindings and isolated range network. Create `.env.example` with variable names only: DATABASE_URL, NEO4J_URI/USER/PASSWORD, REDIS_URL, OBJECT_ENDPOINT/BUCKET/ACCESS_KEY/SECRET_KEY, AUTH_ISSUER/AUDIENCE, LLM_PROVIDER/MODEL/API_KEY, EMBEDDING_MODEL, LAB_MODE, ALLOWED_SCAN_SCOPE, CAPTURE_MAX_BYTES. Actual secrets in ignored local env/secret injection. Endpoint private keys not env values or central volumes.

Target bootstrap sequence (once implemented):

```sh
cp .env.example .env
# Fill local test secrets and scope before starting.
docker compose config --quiet
docker compose up -d postgres neo4j redis objectstore
# Service names and script commands are target contracts, verify against repository.
docker compose run --rm backend alembic upgrade head
docker compose up -d backend worker graph-projector frontend
docker compose --profile lab up -d
```

Initialize graph constraints/indexes and curated source manifest through reviewed migration/seed task, create two synthetic local identities and a test admin, verify health/readiness and run core scenario S01/S07. Confirm endpoints and DB ports are not externally exposed; check queue and graph sync; run `pytest` and frontend test command once implemented. Record exact versions, run output and known OS issues. Clean up with `docker compose down` (do not add `-v` unless you intentionally want to remove local data). No production credentials or real mail.
