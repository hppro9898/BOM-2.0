"""CERT-In Table 9 — "Minimum Elements pertaining to Cryptographic Asset".

Field names and groupings are taken verbatim from the guidelines
(Version 2.0, 09.07.2025, Section 8.3, Table 9), which defines four asset types:
Algorithms, Keys, Protocols and Certificates.

Table 9 maps almost exactly onto CycloneDX 1.6 `cryptoProperties`; the mapping
each field uses is recorded in `CERTIN_TABLE9` below and is what the compliance
report cites. Nothing here is invented: a field with no CycloneDX counterpart is
marked as such rather than given a synthetic home.
"""
from __future__ import annotations

from typing import Optional

from enum import Enum

from pydantic import BaseModel, Field

from .common import Provenance, Tracked


class AssetType(str, Enum):
    """CycloneDX 1.6 `cryptoProperties.assetType` enum — identical to the four
    rows of Table 9."""

    ALGORITHM = "algorithm"
    CERTIFICATE = "certificate"
    PROTOCOL = "protocol"
    RELATED_CRYPTO_MATERIAL = "related-crypto-material"   # Table 9 "Keys"


class QuantumClass(str, Enum):
    """What a cryptographic asset means for quantum risk.

    Deliberately *not* a boolean. The guidelines separate quantum-vulnerable
    cryptography from post-quantum cryptography from quantum technology, and a
    hash function is none of the three — collapsing these would make every
    asset look quantum-relevant, which the brief explicitly forbids."""

    QUANTUM_VULNERABLE = "quantum-vulnerable"        # broken by Shor's algorithm
    POST_QUANTUM = "post-quantum"                    # FIPS 203/204/205 family
    REDUCED_QUANTUM_MARGIN = "reduced-quantum-margin"  # symmetric, halved by Grover
    QUANTUM_RESISTANT_SYMMETRIC = "quantum-resistant-symmetric"
    CLASSICALLY_WEAK = "classically-weak"            # already broken, e.g. MD5
    NOT_QUANTUM_RELEVANT = "not-quantum-relevant"
    UNKNOWN = "unknown"                              # insufficient evidence


class CryptoAsset(BaseModel):
    """One cryptographic asset, carrying every Table 9 field for its type.

    All Table 9 fields are present for every asset regardless of type; the ones
    that do not apply to this asset's type are marked NOT_APPLICABLE, which is a
    distinct reporting state from MISSING."""

    # identity / provenance
    bom_ref: str
    name: Tracked = Field(default_factory=Tracked)
    asset_type: Tracked = Field(default_factory=Tracked)
    oid: Tracked = Field(default_factory=Tracked)
    provenance: Provenance = Field(default_factory=Provenance)

    # Table 9 — Algorithms
    primitive: Tracked = Field(default_factory=Tracked)
    mode: Tracked = Field(default_factory=Tracked)
    crypto_functions: Tracked = Field(default_factory=Tracked)
    classical_security_level: Tracked = Field(default_factory=Tracked)

    # Table 9 — Keys
    key_id: Tracked = Field(default_factory=Tracked)
    key_state: Tracked = Field(default_factory=Tracked)
    key_size: Tracked = Field(default_factory=Tracked)
    creation_date: Tracked = Field(default_factory=Tracked)
    activation_date: Tracked = Field(default_factory=Tracked)

    # Table 9 — Protocols
    protocol_version: Tracked = Field(default_factory=Tracked)
    cipher_suites: Tracked = Field(default_factory=Tracked)

    # Table 9 — Certificates
    subject_name: Tracked = Field(default_factory=Tracked)
    issuer_name: Tracked = Field(default_factory=Tracked)
    not_valid_before: Tracked = Field(default_factory=Tracked)
    not_valid_after: Tracked = Field(default_factory=Tracked)
    signature_algorithm_ref: Tracked = Field(default_factory=Tracked)
    subject_public_key_ref: Tracked = Field(default_factory=Tracked)
    certificate_format: Tracked = Field(default_factory=Tracked)
    certificate_extension: Tracked = Field(default_factory=Tracked)

    # derived, not from Table 9
    quantum_class: QuantumClass = QuantumClass.UNKNOWN
    classification_reason: str = ""
    # A composite algorithm can be two things at once: "SHA1withRSA" is both a
    # classically broken hash AND a Shor-vulnerable signature. The primary class
    # drives remediation urgency; these keep the PQC migration inventory honest,
    # because an RSA asset filed only under "classically-weak" would vanish from
    # the quantum-vulnerable count.
    also_classes: list[QuantumClass] = Field(default_factory=list)
    also_reasons: list[str] = Field(default_factory=list)

    # PQC Rules Engine verdict (rules/pqc-rules-pack.json), the spec's model.
    # quantum_class above is derived from these for the existing report and UI.
    quantum_status: str = "Needs review"
    classically_weak: bool = False
    shor_family: bool = False
    used_for: str = "Needs review"
    used_for_source: str = "none"
    replace_with: Optional[str] = None
    replace_with_alt: Optional[str] = None
    pqc_reference: Optional[str] = None
    replacements: list[str] = Field(default_factory=list)
    nist_quantum_level: Optional[int] = None
    rule_ids: list[str] = Field(default_factory=list)
    rules_version: str = ""

    def is_quantum_vulnerable(self) -> bool:
        return (self.quantum_class == QuantumClass.QUANTUM_VULNERABLE
                or QuantumClass.QUANTUM_VULNERABLE in self.also_classes)

    def is_post_quantum(self) -> bool:
        return (self.quantum_class == QuantumClass.POST_QUANTUM
                or QuantumClass.POST_QUANTUM in self.also_classes)

    def table9_fields(self) -> dict[str, Tracked]:
        """The Table 9 fields that apply to THIS asset's type."""
        common = {"Name": self.name, "Asset Type": self.asset_type}
        at = self.asset_type.value
        if at == AssetType.ALGORITHM.value:
            return {**common, "Primitive": self.primitive, "Mode": self.mode,
                    "Crypto Functions": self.crypto_functions,
                    "Classical security level": self.classical_security_level,
                    "OID": self.oid}
        if at == AssetType.RELATED_CRYPTO_MATERIAL.value:
            return {**common, "id": self.key_id, "state": self.key_state,
                    "size": self.key_size, "Creation Date": self.creation_date,
                    "Activation Date": self.activation_date}
        if at == AssetType.PROTOCOL.value:
            return {**common, "Version": self.protocol_version,
                    "Cipher Suites": self.cipher_suites, "OID": self.oid}
        if at == AssetType.CERTIFICATE.value:
            return {**common, "Subject Name": self.subject_name,
                    "Issuer Name": self.issuer_name,
                    "Not Valid Before": self.not_valid_before,
                    "Not Valid After": self.not_valid_after,
                    "Signature Algorithm Reference": self.signature_algorithm_ref,
                    "Subject Public Key Reference": self.subject_public_key_ref,
                    "Certificate Format": self.certificate_format,
                    "Certificate Extension": self.certificate_extension}
        return common


# CERT-In Table 9 field -> CycloneDX 1.6 source path. Verified against
# schema/bom-1.6.schema.json (definitions.cryptoProperties). Used by the
# compliance report so every mapping it prints is citable.
CERTIN_TABLE9: dict[str, dict[str, str]] = {
    "algorithm": {
        "Name": "component.name",
        "Asset Type": "cryptoProperties.assetType",
        "Primitive": "cryptoProperties.algorithmProperties.primitive",
        "Mode": "cryptoProperties.algorithmProperties.mode",
        "Crypto Functions": "cryptoProperties.algorithmProperties.cryptoFunctions",
        "Classical security level": "cryptoProperties.algorithmProperties.classicalSecurityLevel",
        "OID": "cryptoProperties.oid",
    },
    "related-crypto-material": {
        "Name": "component.name",
        "Asset Type": "cryptoProperties.assetType",
        "id": "cryptoProperties.relatedCryptoMaterialProperties.id",
        "state": "cryptoProperties.relatedCryptoMaterialProperties.state",
        "size": "cryptoProperties.relatedCryptoMaterialProperties.size",
        "Creation Date": "cryptoProperties.relatedCryptoMaterialProperties.creationDate",
        "Activation Date": "cryptoProperties.relatedCryptoMaterialProperties.activationDate",
    },
    "protocol": {
        "Name": "component.name",
        "Asset Type": "cryptoProperties.assetType",
        "Version": "cryptoProperties.protocolProperties.version",
        "Cipher Suites": "cryptoProperties.protocolProperties.cipherSuites",
        "OID": "cryptoProperties.oid",
    },
    "certificate": {
        "Name": "component.name",
        "Asset Type": "cryptoProperties.assetType",
        "Subject Name": "cryptoProperties.certificateProperties.subjectName",
        "Issuer Name": "cryptoProperties.certificateProperties.issuerName",
        "Not Valid Before": "cryptoProperties.certificateProperties.notValidBefore",
        "Not Valid After": "cryptoProperties.certificateProperties.notValidAfter",
        "Signature Algorithm Reference": "cryptoProperties.certificateProperties.signatureAlgorithmRef",
        "Subject Public Key Reference": "cryptoProperties.certificateProperties.subjectPublicKeyRef",
        "Certificate Format": "cryptoProperties.certificateProperties.certificateFormat",
        "Certificate Extension": "cryptoProperties.certificateProperties.certificateExtension",
    },
}


# Table 9 "List" — "the cryptographic algorithms employed by the quantum device or
# system". One value for the whole system, not a per-asset field, so it is emitted
# once in the document metadata and is not counted in per-type field coverage.
CERTIN_TABLE9_SYSTEM: dict[str, str] = {
    "List": "metadata.properties[certin:qbom:table9.algorithmList]",
}

# Fields CBOMkit-theia never emits — measured on the 2,704-asset scan in
# 08-Sample-BOMs (14 Dec 2026). An empty field listed here is a SCANNER gap, not an
# operator omission, and the report says so instead of blaming the operator.
THEIA_NEVER = "CBOMkit-theia does not emit this field"
TABLE9_SCANNER_GAPS: dict[tuple[str, str], str] = {
    ("algorithm", "Mode"): THEIA_NEVER,
    ("algorithm", "Classical security level"): THEIA_NEVER,
    ("related-crypto-material", "id"): THEIA_NEVER,
    ("related-crypto-material", "state"): THEIA_NEVER,
    ("related-crypto-material", "Creation Date"): THEIA_NEVER,
    ("related-crypto-material", "Activation Date"): THEIA_NEVER,
    ("protocol", "Cipher Suites"): "Needs the TLS probe — a folder scan reads files, not handshakes",
}
