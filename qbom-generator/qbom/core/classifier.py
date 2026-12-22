"""Quantum classification of cryptographic assets (Module B).

The decision is made by the PQC Rules Engine (``pqc_rules.py`` over
``rules/pqc-rules-pack.json``) — one rules file for
every algorithm. It is not the rules pack inside the BOM-2.0 web build; the README
lists where the two differ. This module only
adapts a ``CryptoAsset`` into the engine's input and writes the verdict back.

The spec's statuses (Vulnerable / Weakened / Hybrid / Safe / Not applicable /
Needs review, plus a Classically weak flag) are stored on the asset as-is. The
older ``quantum_class`` is DERIVED from them, so the report, the web app and the
existing tests keep working:

* classically weak            → CLASSICALLY_WEAK (Shor-vulnerable kept in ``also``)
* Hybrid                      → POST_QUANTUM, also QUANTUM_VULNERABLE (both halves)
* Vulnerable, or Needs review
  on a Shor-breakable family  → QUANTUM_VULNERABLE
* Weakened                    → REDUCED_QUANTUM_MARGIN
* Safe                        → POST_QUANTUM for a PQC rule, else QUANTUM_RESISTANT_SYMMETRIC
* Not applicable              → NOT_QUANTUM_RELEVANT
* Needs review otherwise      → UNKNOWN

A library is not an algorithm: ``openssl`` in a CBOM says cryptography is
available, not which primitive is used, so it stays Needs review / UNKNOWN.
"""
from __future__ import annotations

from typing import Optional

from ..models.crypto_asset import CryptoAsset, QuantumClass
from .pqc_rules import PACK, PqcVerdict, classify_crypto

_CDX_PRIMITIVES = set(PACK["usedFor"]["byPrimitive"]) | {"combiner", "other", "unknown"}


def _value(t) -> Optional[object]:
    return t.value if t.present else None


def _evidence(asset: CryptoAsset, index: dict[str, CryptoAsset]) -> str:
    """The text the rules read.

    * A certificate is judged by the algorithms it REFERENCES — CBOMkit-theia writes
      ``signatureAlgorithmRef`` / ``subjectPublicKeyRef`` as bom-refs (UUIDs), so they
      are resolved to the referenced components' names (``SHA256-RSA``, ``RSA-4096``).
      Its own name is a subject CN and says nothing about the cryptography ("HARICA TLS
      RSA Root CA" is not evidence of RSA), so it is left out.
    * Anything else is read by its name, mode and any producer-supplied algorithm.
    * A CycloneDX primitive word ("signature", "pke") is not an algorithm and is left
      out; a producer that put an algorithm name in that field keeps it."""
    is_cert = asset.asset_type.value == "certificate"
    parts = [] if is_cert else [str(asset.name.value or "")]
    prim = _value(asset.primitive)
    if prim and str(prim).lower() not in _CDX_PRIMITIVES:
        parts.append(str(prim))
    if asset.mode.present:
        parts.append(str(asset.mode.value))
    for t in (asset.signature_algorithm_ref, asset.subject_public_key_ref):
        if not t.present:
            continue
        ref = index.get(str(t.value))
        parts.append(str(ref.name.value) if ref is not None and ref.name.present else str(t.value))
    seen: list[str] = []
    for p in parts:
        if p and p not in seen:
            seen.append(p)
    return " ".join(seen)


def _key_size(asset: CryptoAsset) -> Optional[int]:
    v = _value(asset.key_size)
    try:
        return int(str(v).split()[0]) if v is not None else None
    except ValueError:
        return None


def _legacy_class(v: PqcVerdict) -> tuple[QuantumClass, list[QuantumClass]]:
    is_pqc = any(f.rule_id.startswith("PQC-") for f in v.findings)
    if v.classically_weak:
        also = [QuantumClass.QUANTUM_VULNERABLE] if (v.status == "Vulnerable" or v.shor_family) else []
        return QuantumClass.CLASSICALLY_WEAK, also
    if v.status == "Hybrid":
        return QuantumClass.POST_QUANTUM, [QuantumClass.QUANTUM_VULNERABLE]
    if v.status == "Vulnerable" or (v.status == "Needs review" and v.shor_family):
        return QuantumClass.QUANTUM_VULNERABLE, []
    if v.status == "Weakened":
        return QuantumClass.REDUCED_QUANTUM_MARGIN, []
    if v.status == "Safe":
        return (QuantumClass.POST_QUANTUM if is_pqc else QuantumClass.QUANTUM_RESISTANT_SYMMETRIC), []
    if v.status == "Not applicable":
        return QuantumClass.NOT_QUANTUM_RELEVANT, []
    return QuantumClass.UNKNOWN, []


def classify(asset: CryptoAsset, index: Optional[dict[str, CryptoAsset]] = None) -> CryptoAsset:
    """Run the PQC Rules Engine on one asset and record the verdict. Mutates and returns it.
    ``index`` (bom-ref → asset) lets a certificate's references be followed."""
    fns = _value(asset.crypto_functions)
    prim = _value(asset.primitive)
    v = classify_crypto(
        asset_type=str(asset.asset_type.value or "algorithm"),
        evidence=_evidence(asset, index or {}),
        primitive=str(prim) if prim and str(prim).lower() in _CDX_PRIMITIVES else None,
        crypto_functions=[str(f) for f in fns] if isinstance(fns, (list, tuple)) else None,
        key_size=_key_size(asset),
    )
    asset.quantum_status = v.status
    asset.classically_weak = v.classically_weak
    asset.shor_family = v.shor_family
    asset.used_for = v.used_for
    asset.used_for_source = v.used_for_source
    asset.replace_with = v.replace_with
    asset.replace_with_alt = v.replace_with_alt
    asset.pqc_reference = v.reference
    asset.replacements = list(v.replacements)
    asset.nist_quantum_level = v.nist_quantum_level
    asset.rule_ids = v.rule_ids
    asset.rules_version = v.rules_version

    primary, also = _legacy_class(v)
    asset.quantum_class = primary
    asset.classification_reason = v.why
    asset.also_classes = also
    asset.also_reasons = [f.note for f in v.findings if f.shor_family][:len(also)] or (
        ["post-quantum and classical halves of a hybrid group"] * len(also))
    return asset


def classify_all(assets: list[CryptoAsset]) -> list[CryptoAsset]:
    index = {a.bom_ref: a for a in assets}
    return [classify(a, index) for a in assets]
