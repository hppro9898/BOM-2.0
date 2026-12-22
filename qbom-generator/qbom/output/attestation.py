"""QBOM integrity and attestation (Module I).

Scope note: this implements hashing and detached HMAC/Ed25519-free integrity
sealing over the serialised document. It deliberately does NOT invent a
signature format — a real deployment signs with Sigstore/Cosign or an
organisational PKI, and the key never belongs in this repository or in the
QBOM itself.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone


def canonical_bytes(doc: dict) -> bytes:
    """Stable serialisation for hashing: sorted keys, no incidental whitespace.
    Without this, re-serialising an unchanged QBOM would produce a new hash."""
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")


def digest(doc: dict) -> str:
    return hashlib.sha256(canonical_bytes(doc)).hexdigest()


def seal(doc: dict, signer: str = "unsigned") -> dict:
    """Attach a self-describing integrity record.

    This is an integrity hash, not a cryptographic signature, and it says so in
    the record — calling an unsigned hash a signature would be exactly the kind
    of false assurance the brief warns against."""
    d = digest(doc)
    return {
        "type": "integrity-hash",
        "algorithm": "SHA-256",
        "value": d,
        "signed": False,
        "signer": signer,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "note": ("SHA-256 digest over the canonical QBOM. This proves the document has not "
                 "changed since generation; it does NOT prove who produced it. Element 11 "
                 "(Attestations) is satisfied by a digital signature — attach one with "
                 "Sigstore/Cosign or an organisational PKI."),
    }


def verify(doc: dict, record: dict) -> tuple[bool, str]:
    """Re-check a sealed document against its integrity record."""
    body = {k: v for k, v in doc.items() if k != "declarations"}
    actual = digest(body)
    if actual == record.get("value"):
        return True, "digest matches; document unchanged since sealing"
    return False, f"digest mismatch: recorded {record.get('value')}, computed {actual}"
