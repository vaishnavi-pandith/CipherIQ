"""Pytest suite for Eval 1 HYBRID_PQC_V1 KATs and negative checks."""

from crypto_engine.hybrid_kat import run_hybrid_kat_proof, verify_hkdf_rfc5869_kat


def test_rfc5869_hkdf_kat() -> None:
    verify_hkdf_rfc5869_kat()


def test_liboqs_hybrid_kat_and_negative_controls() -> None:
    result = run_hybrid_kat_proof()
    assert result["status"] == "PASS"
    assert result["kem"] == "ML-KEM-768"
    assert result["signature"] == "ML-DSA-65"
