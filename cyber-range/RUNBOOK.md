# CipherIQ — Sprint 1 End-to-End Pipeline Runbook (Ordered)

Run every command below in **PowerShell** from `d:\CypherIQ\CipherIQ` unless noted otherwise.

---

## Where to See Everything

| Component | URL / Location | What You See |
|---|---|---|
| **FastAPI Swagger UI** | http://127.0.0.1:8000/docs | Interactive API explorer to mint JWTs, upload `S01`–`S05` `.pcap` files, and inspect sessions, findings, 5-dimension risk posture, and HNDL readiness |
| **React Security Console** | http://127.0.0.1:5173 | Console UI (`/overview`, `/forensics`, `/findings`, `/quantum`, `/graph`, `/keys`, `/policies`) — note: live Sprint 1 charts/pages appear once Dev 3's Sprint 1 UI branch is merged into `main` |
| **Neo4j Browser** | http://127.0.0.1:7474 | Graph database (`neo4j` / `cipheriqneo4j`) for `Asset -> NetworkSession -> CryptoAlgorithm -> Standard` paths |
| **PostgreSQL 16** | `127.0.0.1:5432` | Authoritative 20-table DB (`cipheriq` / `cipheriq` / DB `cipheriq`) |
| **Cyber Range Postfix** | `127.0.0.1:2525` (SMTP), `127.0.0.1:5870` (Submission) | Isolated lab MTA (`mail.cipheriq.test`, no public relaying) |
| **Cyber Range Dovecot** | `127.0.0.1:1143` (IMAP), `127.0.0.1:1993` (IMAPS) | Isolated lab mailbox (`alice` / `bob` on `imap.cipheriq.test`) |
| **`liboqs` Hybrid PQC Proof** | Docker CLI output | Live `ML-KEM-768` + `X25519` + `HKDF-SHA256` + `AES-256-GCM` + `ML-DSA-65` KAT & negative tamper verification |

---

## Step 1 — Start Infrastructure Containers (Terminal 1)

```powershell
cd d:\CypherIQ\CipherIQ

# Validate combined Compose configuration
docker compose -f docker-compose.yml -f cyber-range/docker-compose.lab.yml config --quiet

# Start PostgreSQL 16 and Neo4j 5
docker compose up -d postgres neo4j

# (Optional) Also start isolated Postfix + Dovecot lab containers
docker compose -f docker-compose.yml -f cyber-range/docker-compose.lab.yml up -d postfix dovecot

# Verify containers are running and healthy
docker compose ps
```

---

## Step 2 — Run PostgreSQL Database Migrations

```powershell
cd d:\CypherIQ\CipherIQ\backend
$env:DATABASE_URL="postgresql+psycopg://cipheriq:cipheriq@127.0.0.1:5432/cipheriq"

# Creates all 20 CipherIQ domain tables
.\.venv\Scripts\alembic.exe upgrade head
```

---

## Step 3 — Generate Lab CA Certificates & `S01`–`S05` PCAP Fixtures

```powershell
cd d:\CypherIQ\CipherIQ

# Generate synthetic lab Root CA, valid mail cert, and untrusted S05 cert (into cyber-range/certs/)
.\backend\.venv\Scripts\python.exe .\cyber-range\scripts\gen_lab_ca.py

# Generate deterministic S01-S05 .pcap files (into cyber-range/captures/) and SHA-256 manifest
.\backend\.venv\Scripts\python.exe .\cyber-range\scenarios\generate_fixtures.py
```

---

## Step 4 — Start the FastAPI Backend Server (Keep Terminal 1 Open)

```powershell
cd d:\CypherIQ\CipherIQ\backend
$env:DATABASE_URL="postgresql+psycopg://cipheriq:cipheriq@127.0.0.1:5432/cipheriq"
$env:LAB_MODE="true"

.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload
```

Verify in browser or **Terminal 2**:
- **Swagger UI:** http://127.0.0.1:8000/docs
- **Health probes:**
  ```powershell
  Invoke-RestMethod http://127.0.0.1:8000/health/live
  Invoke-RestMethod http://127.0.0.1:8000/health/ready
  ```

---

## Step 5 — Start the React Frontend Console (Optional, Terminal 3)

```powershell
cd d:\CypherIQ\CipherIQ\frontend
npm install
$env:VITE_USE_MOCKS="false"
$env:VITE_API_BASE_URL="http://127.0.0.1:8000"
npm run dev
```

Open **http://127.0.0.1:5173** in your browser.
*(If Dev 3's Sprint 1 UI branch is not yet merged on your current branch, you will see the Sprint 0 navigation shell and `LIVE MODE` badge; use Swagger UI at http://127.0.0.1:8000/docs or Step 6 below to inspect live parsed data.)*

---

## Step 6 — Run the Live Forensics → TLS Audit → Risk & HNDL Pipeline (Terminal 2)

### 6.1 Mint a Lab JWT (`tenant-a` / `analyst`)
```powershell
cd d:\CypherIQ\CipherIQ

$token = (Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/v1/auth/dev-token `
  -ContentType "application/json" `
  -Body '{"tenant_slug":"tenant-a","role":"analyst"}').access_token

$scopeId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
```

### 6.2 Upload `S01` (`TLS 1.3` + `x25519` classical key share)
```powershell
$upS01 = curl.exe -s -X POST http://127.0.0.1:8000/api/v1/captures `
  -H "Authorization: Bearer $token" `
  -F "scope_id=$scopeId" `
  -F "file=@cyber-range/captures/s01_tls13_classical.pcap" | ConvertFrom-Json

$upS01
```

### 6.3 Check Job, Sessions, Findings, 5-Dimension Posture & HNDL Readiness
```powershell
# 1. Verify background parse job completed (status = completed, progress = 100)
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/jobs/$($upS01.job_id)" `
  -Headers @{ Authorization = "Bearer $token" }

# 2. Inspect capture list & parsed session (SMTP+STARTTLS, TLSv1.3, x25519, visibility=partial)
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/v1/captures `
  -Headers @{ Authorization = "Bearer $token" } | ConvertTo-Json -Depth 5

$sessions = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/sessions?capture_id=$($upS01.capture_id)" `
  -Headers @{ Authorization = "Bearer $token" }
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/sessions/$($sessions.items[0].id)" `
  -Headers @{ Authorization = "Bearer $token" } | ConvertTo-Json -Depth 5

# 3. Inspect triggered rules (KEX_CLASSICAL + OBSERVABILITY_GAP)
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/v1/findings `
  -Headers @{ Authorization = "Bearer $token" } | ConvertTo-Json -Depth 5

# 4. Inspect 5-dimension risk posture (transport_security=100.0, identity_assurance=null/unknown, overall=partial)
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/v1/risk/posture `
  -Headers @{ Authorization = "Bearer $token" } | ConvertTo-Json -Depth 5

# 5. Inspect HNDL exposure & 3-phase migration roadmap (hndl_exposure_status=high)
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/v1/quantum/readiness `
  -Headers @{ Authorization = "Bearer $token" } | ConvertTo-Json -Depth 5
```

### 6.4 Upload `S02`–`S05` to Trigger Critical Overrides (`MAIL_PLAINTEXT`, `TLS_DEPRECATED`, `UPGRADE_MISSING`, `CERT_INVALID`)
```powershell
foreach ($file in @(
  "cyber-range/captures/s02_plaintext_smtp.pcap",
  "cyber-range/captures/s03_deprecated_tls10.pcap",
  "cyber-range/captures/s04_missing_starttls.pcap",
  "cyber-range/captures/s05_untrusted_cert.pcap"
)) {
  curl.exe -s -X POST http://127.0.0.1:8000/api/v1/captures `
    -H "Authorization: Bearer $token" `
    -F "scope_id=$scopeId" `
    -F "file=@$file"
}

# Re-check posture: overall_status flips to "failed" with critical_overrides populated
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/v1/risk/posture `
  -Headers @{ Authorization = "Bearer $token" } | ConvertTo-Json -Depth 5
```

### 6.5 Verify Cross-Tenant Isolation (`tenant-b` gets `404` on `tenant-a` capture)
```powershell
$tokenB = (Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/v1/auth/dev-token `
  -ContentType "application/json" `
  -Body '{"tenant_slug":"tenant-b","role":"analyst"}').access_token

# Expected: 404 CAPTURE_NOT_FOUND
curl.exe -i -s "http://127.0.0.1:8000/api/v1/captures/$($upS01.capture_id)" `
  -H "Authorization: Bearer $tokenB"
```

---

## Step 7 — Run `liboqs` Hybrid PQC KAT Proof (Docker)

```powershell
cd d:\CypherIQ\CipherIQ

# Build endpoint image with liboqs 0.12.0 + liboqs-python 0.12.0
docker build -t cipheriq-endpoint-selftest ./endpoint

# Run RFC 5869 + ML-KEM-768 + X25519 + AES-256-GCM + ML-DSA-65 KATs & negative checks
docker run --rm cipheriq-endpoint-selftest pytest -v
docker run --rm cipheriq-endpoint-selftest python crypto_engine/hybrid_kat.py
```

---

## Step 8 — Run Automated Tests & Linter

```powershell
cd d:\CypherIQ\CipherIQ\backend

# Run Dev 1 forensics/risk + Sprint 0 bootstrap + Sprint 1 contract-gap tests (22 tests)
.\.venv\Scripts\python.exe -m pytest tests\test_dev1_forensics_risk.py tests\test_sprint0_bootstrap.py tests\test_sprint1_contract_gaps.py -v

# Lint all Dev 1 paths
.\.venv\Scripts\ruff.exe check app\forensics app\tls_audit app\risk_engine app\jobs\forensics_jobs.py app\api\routes\captures.py app\api\routes\sessions.py app\api\routes\findings.py app\api\routes\risk.py tests\test_dev1_forensics_risk.py ..\cyber-range ..\endpoint
```

---

## Step 9 — Clean Up Containers When Done

```powershell
cd d:\CypherIQ\CipherIQ
docker compose -f docker-compose.yml -f cyber-range/docker-compose.lab.yml down
```
