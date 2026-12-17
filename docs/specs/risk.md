# M03 — Risk intelligence and quantum readiness

Score five dimensions independently: transport, message quantum resistance, identity assurance, message integrity and key management. Each assessment records evidence IDs, evaluated policy/rule version, observed time, confidence and `verified / failed / unknown / not_applicable`. Track transport hybrid readiness separately from message protection and do not equate modern TLS with PQC. A PQC envelope can improve content protection while transport findings remain open.

HNDL exposure depends on classical key establishment, absence or uncertainty of message-level protection, asset sensitivity, confidentiality lifetime, and external exposure. Classical X25519 alone is an exposure indicator, not evidence that interception occurred. Use user/admin-defined lifetime and asset criticality; do not infer confidential content from email or send body to LLM. Migration urgency may use the conceptual inequality confidentiality lifetime + migration time > time until quantum threat; the latter is uncertain and must be scenario-based, not a predicted date.

## Initial transparent model

For each dimension calculate passed applicable weighted checks / total observed applicable weighted checks × 100. Separately calculate coverage = observed weight / total applicable weight; unknown checks never receive pass credit. If no observed checks, return null, not zero or 100. Aggregate optional illustrative weights: transport 25%, quantum 35%, identity 15%, integrity 15%, key management 10%. Do not publish a definitive aggregate if any required dimension is unknown; expose partial coverage. Critical policy violations override a high aggregate and remain prominent. Weights and thresholds configurable/versioned; validate on labelled range before claiming calibration.

Risk severity is distinct from posture score. Use deterministic severity matrix (policy impact × exposure × asset criticality) plus ML flag as investigation cue, not sole severity escalator. Store score inputs and explanation, no LLM-generated numeric score authority.

## Migration planning

Use graph paths to identify assets/algorithm dependencies and prerequisites (trusted recipient capability, approved profile, server/client versions, change window, rollback). Rank by confidentiality lifetime, criticality and compatibility; present estimated effort as labelled assumptions. Actions: enforce endpoint wrapping, fix TLS config in authorized lab, enroll keys, update profile, hold incompatible messages, request additional evidence. Produce phased roadmap and reassess after verified actions. Do not automatically downgrade for delivery.
