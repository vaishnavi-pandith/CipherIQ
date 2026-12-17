# CipherIQ — Evaluation 1 Presentation Flow (Dev 1)

**Goal:** Show judges in **under 3 minutes** that CipherIQ ingests real mail-server packet captures (`S01`–`S05`), dissects TLS/STARTTLS deterministically without fabricating hidden TLS 1.3 data, scores 5 independent quantum-readiness dimensions with HNDL exposure, enforces strict tenant isolation, and runs real `liboqs 0.12.0` post-quantum hybrid cryptography.

---

## 1. End-to-End Architecture Flow

```mermaid
flowchart LR
  A["Cyber Range Lab S01-S05 PCAPs"] -->|"POST /api/v1/captures"| B["DefaultForensicsService"]
  B -->|"SHA-256 + Tenant Prefix"| C["LocalObjectStore"]
  B -->|"Background Job"| D["PCAP & TLS Parser"]
  D -->|"9 Deterministic Rules"| E["TLS Audit & Findings"]
  E -->|"5 Independent Dimensions"| F["Risk & HNDL Scorer"]
  E -->|"Transactional Outbox"| G["Dev 2 Neo4j GraphRAG"]
  F -->|"GET /risk/posture & /quantum/readiness"| H["Swagger UI / React Console"]
  I["Isolated Endpoint Container"] -->|"liboqs 0.12.0 KATs"| J["ML-KEM-768 + X25519 + ML-DSA-65"]
```

---

## 2. Pre-Demo Setup (Run 2 Minutes Before Judging)

Run from `d:\CypherIQ\CipherIQ`:

```powershell
# 1. Start Postgres & Neo4j, apply schema
docker compose up -d postgres neo4j
cd d:\CypherIQ\CipherIQ\backend
$env:DATABASE_URL="postgresql+psycopg://cipheriq:cipheriq@127.0.0.1:5432/cipheriq"
.\.venv\Scripts\alembic.exe upgrade head

# 2. Generate clean S01-S05 PCAP fixtures
cd d:\CypherIQ\CipherIQ
.\backend\.venv\Scripts\python.exe .\cyber-range\scenarios\generate_fixtures.py

# 3. Terminal 1: Start FastAPI
cd d:\CypherIQ\CipherIQ\backend
$env:DATABASE_URL="postgresql+psycopg://cipheriq:cipheriq@127.0.0.1:5432/cipheriq"
$env:LAB_MODE="true"
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```

In **Terminal 2** (mint JWTs ready for the live demo):
```powershell
cd d:\CypherIQ\CipherIQ
$token = (Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/v1/auth/dev-token `
  -ContentType "application/json" `
  -Body '{"tenant_slug":"tenant-a","role":"analyst"}').access_token
$tokenB = (Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/v1/auth/dev-token `
  -ContentType "application/json" `
  -Body '{"tenant_slug":"tenant-b","role":"analyst"}').access_token
$scopeId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
```
Keep **Swagger UI** open in a browser tab at `http://127.0.0.1:8000/docs` alongside **Terminal 2**.

---

## 3. Timed 3-Minute Live Demo Script

### Opening Hook (0:00 – 0:30)
> *"Most security scanners look at TLS 1.3 and print a green checkmark. For email that needs 10-year confidentiality, that green checkmark is dangerous — attackers can Harvest Now and Decrypt Later once quantum computers arrive. CipherIQ audits mail traffic deterministically, separates transport security from quantum readiness, never fabricates unseen TLS 1.3 data, and prepares real hybrid PQC protection."*

---

### Act 1: `S01` — TLS 1.3 Passes Transport, Flags HNDL & Keeps Unknown Honest (0:30 – 1:15)

**Run in Terminal 2:**
```powershell
$upS01 = curl.exe -s -X POST http://127.0.0.1:8000/api/v1/captures `
  -H "Authorization: Bearer $token" `
  -F "scope_id=$scopeId" `
  -F "file=@cyber-range/captures/s01_tls13_classical.pcap" | ConvertFrom-Json

Start-Sleep -Seconds 1
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/v1/findings -Headers @{ Authorization = "Bearer $token" } | ConvertTo-Json -Depth 4
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/v1/risk/posture -Headers @{ Authorization = "Bearer $token" } | ConvertTo-Json -Depth 4
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/v1/quantum/readiness -Headers @{ Authorization = "Bearer $token" } | ConvertTo-Json -Depth 4
```

**Point to 3 things on screen:**
1. **Findings:** `KEX_CLASSICAL` (detected `x25519` inside TLS 1.3 `ServerHello`) + `OBSERVABILITY_GAP` (*"Passive capture cannot inspect encrypted TLS 1.3 server certificate or payload"*).
2. **Risk Posture:** `transport_security = 100.0 (verified)`, `message_quantum_resistance = 0.0 (failed)`, and `identity_assurance = null (unknown)` — *"Notice we never fake a 100% score when passive capture can't see the certificate."*
3. **Quantum Readiness:** `hndl_exposure_status = "high"`, `dependencies: ["x25519", "TLS_AES_256_GCM_SHA384", "TLSv1.3"]`, and a 3-phase migration roadmap.

---

### Act 2: `S02`–`S05` — Critical Overrides & Zero Plaintext Leakage (1:15 – 1:55)

**Run in Terminal 2:**
```powershell
foreach ($f in @(
  "cyber-range/captures/s02_plaintext_smtp.pcap",
  "cyber-range/captures/s03_deprecated_tls10.pcap",
  "cyber-range/captures/s04_missing_starttls.pcap",
  "cyber-range/captures/s05_untrusted_cert.pcap"
)) {
  curl.exe -s -X POST http://127.0.0.1:8000/api/v1/captures `
    -H "Authorization: Bearer $token" `
    -F "scope_id=$scopeId" `
    -F "file=@$f" | Out-Null
}
Start-Sleep -Seconds 1
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/v1/risk/posture -Headers @{ Authorization = "Bearer $token" } | ConvertTo-Json -Depth 4
```

**Talk track:**
> *"Now we ingest four real misconfigurations from our isolated cyber range: plaintext SMTP (`S02`), deprecated TLS 1.0 with 3DES and no forward secrecy (`S03`), a server that advertises STARTTLS but never upgrades (`S04`), and an expired self-signed TLS 1.2 cert (`S05`). Look at the posture: `overall_status` flips to `failed`, `identity_assurance` drops to `0.0`, and all 5 `critical_overrides` appear — while zero email body plaintext is ever stored or exposed."*

---

### Act 3: Tenant Isolation & Outbox Handoff (1:55 – 2:20)

**Run in Terminal 2:**
```powershell
# Tenant B trying to read Tenant A's capture receives 404
curl.exe -i -s "http://127.0.0.1:8000/api/v1/captures/$($upS01.capture_id)" `
  -H "Authorization: Bearer $tokenB"
```

**Talk track:**
> *"Every capture, session, finding, and risk snapshot is tenant-isolated (`tenant-b` gets `404`), hash-verified with SHA-256, and emitted to our transactional outbox (`session.observed`, `finding.created`, `risk.assessed`) so Dev 2's Neo4j GraphRAG projector builds attack/standards paths automatically."*

---

### Act 4: Live `liboqs 0.12.0` Hybrid PQC Proof (2:20 – 3:00)

**Run in Terminal 2:**
```powershell
docker run --rm cipheriq-endpoint-selftest pytest -v
docker run --rm cipheriq-endpoint-selftest python crypto_engine/hybrid_kat.py
```

**Talk track:**
> *"Finally, this isn't slideware crypto. Inside our isolated endpoint container, `liboqs 0.12.0` executes a real `ML-KEM-768` + `X25519` hybrid key exchange combined via domain-separated `HKDF-SHA256`, encrypted with `AES-256-GCM`, and signed with `ML-DSA-65` — plus automated negative tests proving tampered ciphertexts, mismatched AAD, and wrong keys fail closed."*

---

## 4. Likely Judge Questions & Short Answers

1. **Why flag `KEX_CLASSICAL` if TLS 1.3 is already encrypted?**
   - *"TLS 1.3 with X25519 stops classical eavesdroppers today, not Harvest-Now-Decrypt-Later adversaries who store traffic until quantum decryption matures — so we pass `transport_security` (`100.0`) while flagging `message_quantum_resistance` and HNDL separately."*
2. **Why is `identity_assurance` `null` (`unknown`) on `S01` instead of `100`?**
   - *"In TLS 1.3, the server certificate is encrypted in the handshake; a passive network sensor cannot see it, so CipherIQ reports `unknown` (`OBSERVABILITY_GAP`) rather than fabricating a fake green score."*
3. **Does the central server ever see raw email bodies or private keys?**
   - *"No — private keys and decryption stay strictly inside the isolated `endpoint/` service; our forensics parser redacts mail bodies and only stores protocol/TLS metadata."*
4. **Why combine `ML-KEM-768` and `X25519` instead of `ML-KEM` alone?**
   - *"Using `ML-KEM-768 + X25519` through domain-separated `HKDF-SHA256` guarantees security holds as long as either classical ECDH or post-quantum ML-KEM remains unbroken."*
5. **What comes next in Sprint 2 (Midnight Eval)?**
   - *"Wiring the live Postfix/Dovecot mail flow with `HYBRID_PQC_V1` envelopes from Alice to Bob, connecting all 6 LangGraph agents with human `plan_hash` approval, and rendering the full React console charts."*
