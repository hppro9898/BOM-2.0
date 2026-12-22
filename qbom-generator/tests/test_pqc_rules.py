"""PQC Rules Engine — the spec's acceptance scenarios and the corrections.

Spec: "BOM Management — QBOM & PQC Readiness: End-to-End Design" (Dec 14, 2026),
Business rules §1–§4 and Acceptance test scenarios 1–5. Corrections C-4 / C-5 are in
QBOM-SPEC-CORRECTIONS.md.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from qbom.core.pqc_rules import PACK_PATH, classify_crypto as c, is_ready, readiness_pct

PORTAL_PACK = (Path(__file__).resolve().parents[2] / "serviceops-module-workspace" / "05-Source-Portal"
               / "serviceops-portal-main" / "src" / "app" / "components" / "pqcRulesPack.json")


@pytest.mark.skipif(not PORTAL_PACK.exists(), reason="portal checkout not alongside")
def test_rules_pack_is_identical_to_the_portal_copy():
    """One pack, two consumers. If this fails, copy the portal's pqcRulesPack.json over
    rules/pqc-rules-pack.json — the portal copy is the source."""
    assert PACK_PATH.read_bytes() == PORTAL_PACK.read_bytes()


# --- acceptance scenarios 1–5 -------------------------------------------------

def test_s1_rsa_certificate_is_signing_vulnerable_ml_dsa():
    v = c("certificate", "RSA SHA256-RSA", key_size=2048)
    assert (v.status, v.used_for, v.replace_with) == ("Vulnerable", "Signing", "ML-DSA-65")


def test_s2_rsa_pke_is_key_exchange_ml_kem():
    v = c("algorithm", "RSA", primitive="pke", key_size=2048)
    assert (v.status, v.used_for, v.replace_with) == ("Vulnerable", "Key exchange", "ML-KEM-768")


def test_s3_rsa_with_no_primitive_needs_review_and_shows_both():
    v = c("related-crypto-material", "RSA", key_size=2048)
    assert v.status == "Needs review" and v.used_for == "Needs review"
    assert "ML-KEM" in v.replace_with and "ML-DSA" in v.replace_with
    assert v.shor_family


@pytest.mark.parametrize("evidence,primitive", [("AES-256", "block-cipher"), ("SHA256", "hash")])
def test_s4_aes256_and_sha256_are_safe_and_ready(evidence, primitive):
    v = c("algorithm", evidence, primitive=primitive)
    assert v.status == "Safe" and is_ready(v)


def test_s5_md5_is_classically_weak_with_sha256_replacement():
    v = c("algorithm", "MD5", primitive="hash")
    assert v.classically_weak and v.replace_with.startswith("SHA-256")


# --- the rest of the seed table -------------------------------------------------

@pytest.mark.parametrize("evidence,primitive,status,level", [
    ("AES-128-GCM", "block-cipher", "Weakened", 1),
    ("ML-KEM-768", "kem", "Safe", 3),
    ("ML-DSA-65", "signature", "Safe", 3),
    ("SLH-DSA-SHA2-128s", "signature", "Safe", 1),
    ("X25519MLKEM768", None, "Hybrid", 3),
    ("ECDH", None, "Vulnerable", 0),
])
def test_seed_table(evidence, primitive, status, level):
    v = c("algorithm", evidence, primitive=primitive)
    assert (v.status, v.nist_quantum_level) == (status, level)


def test_short_rsa_is_vulnerable_and_weak():
    v = c("algorithm", "RSA-1024", primitive="signature")
    assert v.status == "Vulnerable" and v.classically_weak


def test_scanner_nist_level_wins_over_the_rule():
    assert c("algorithm", "AES-128", primitive="block-cipher", nist_quantum_level=2).nist_quantum_level == 2


# --- corrections ----------------------------------------------------------------

def test_c4_classically_weak_never_counts_as_ready():
    """An app of SHA-1 must not read 100% ready."""
    vs = [c("algorithm", "SHA1", primitive="hash"), c("algorithm", "MD5", primitive="hash")]
    assert readiness_pct(vs) == 0


def test_c4_hmac_sha1_keeps_a_replacement():
    v = c("algorithm", "HMAC-SHA1", primitive="mac")
    assert v.classically_weak and v.replace_with


def test_c5_pke_that_also_signs_is_needs_review():
    v = c("algorithm", "RSA", primitive="pke", crypto_functions=["encapsulate", "decapsulate", "sign"])
    assert v.used_for == "Needs review" and v.status == "Needs review"


def test_one_family_named_twice_is_one_finding():
    """A certificate names RSA as its key AND in its signature algorithm."""
    v = c("certificate", "RSA SHA256-RSA", key_size=2048)
    assert [f.rule_id for f in v.findings].count("PK-SIGN-001") == 1
    assert "PK-REVIEW-001" not in v.rule_ids


def test_readiness_excludes_not_applicable():
    vs = [c("algorithm", "AES-256", primitive="block-cipher"), c("algorithm", "PBKDF2", primitive="kdf"),
          c("algorithm", "RSA", primitive="signature", key_size=2048)]
    assert readiness_pct(vs) == 50


# --- certificates are judged by what they reference ----------------------------

def test_certificate_refs_are_resolved_not_read_as_uuids():
    """theia writes signatureAlgorithmRef / subjectPublicKeyRef as bom-ref UUIDs. Unresolved,
    a certificate was only classified when its subject CN happened to contain 'RSA'."""
    from qbom.core.classifier import classify_all
    from qbom.models.common import Provenance, Tracked
    from qbom.models.crypto_asset import CryptoAsset

    def asset(ref, name, at, **kw):
        a = CryptoAsset(bom_ref=ref)
        a.name = Tracked.found(name, Provenance())
        a.asset_type = Tracked.found(at, Provenance())
        for k, v in kw.items():
            setattr(a, k, Tracked.found(v, Provenance()))
        return a

    sig = asset("u-sig", "SHA1-RSA", "algorithm", primitive="signature")
    key = asset("u-key", "RSA-2048", "related-crypto-material")
    cert = asset("u-cert", "harshpatil.local", "certificate",
                 signature_algorithm_ref="u-sig", subject_public_key_ref="u-key")
    named_rsa = asset("u-cert2", "HARICA TLS RSA Root CA 2021", "certificate")
    _, _, cert, named_rsa = classify_all([sig, key, cert, named_rsa])
    assert cert.quantum_status == "Vulnerable" and cert.classically_weak
    assert "PK-SIGN-001" in cert.rule_ids
    # a subject CN is not algorithm evidence
    assert named_rsa.quantum_status == "Needs review"
