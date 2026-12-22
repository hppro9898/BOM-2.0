"""Serialise the QBOM as a CycloneDX 1.6 document (Module G).

Two rules shape this file:

* **Use native fields where they exist.** Cryptographic assets go back out as
  `components[].cryptoProperties`, which is where CycloneDX 1.6 puts them and
  where any other CycloneDX tool will look for them.
* **Never invent schema.** Table 8 asks for things CycloneDX has no field for
  (environmental impact, quantum classification). Those go into `properties[]`
  under a declared namespace — a supported extension point — rather than as
  made-up top-level keys that would fail validation elsewhere.
"""
from __future__ import annotations

from typing import Any

from ..core.compliance_validator import algorithm_list
from ..models.common import Tracked
from ..models.crypto_asset import CryptoAsset
from ..models.qbom import Qbom

# Declared extension namespace. Documented in README.md §"QBOM profile".
NS = "certin:qbom:"
SPEC_VERSION = "1.6"


def _prop(name: str, value: Any) -> dict:
    return {"name": f"{NS}{name}", "value": str(value)}


def _tracked_props(prefix: str, t: Tracked) -> list[dict]:
    """Emit a Table 8 value together with its reporting state, so a consumer can
    tell 'not collected' from 'collected and empty' without the report."""
    out = [_prop(f"{prefix}.availability", t.availability.value),
           _prop(f"{prefix}.discovery", t.discovery.value)]
    if t.present:
        out.append(_prop(prefix, t.value))
    if t.provenance and t.provenance.note:
        out.append(_prop(f"{prefix}.note", t.provenance.note))
    return out


def _crypto_component(a: CryptoAsset) -> dict:
    """One cryptographic asset as a CycloneDX cryptographic-asset component.

    Only fields the source actually supplied are written: an absent Table 9
    field is simply not emitted, never emitted empty."""
    cp: dict[str, Any] = {}
    if a.asset_type.present:
        cp["assetType"] = a.asset_type.value
    if a.oid.present:
        cp["oid"] = a.oid.value

    # Each sub-object is emitted ONLY for its own assetType. CycloneDX would
    # accept relatedCryptoMaterialProperties on a certificate, but a certificate
    # is not key material — its key is reached through subjectPublicKeyRef — and
    # misfiling a vendor-reported key size there would assert the wrong thing.
    at = a.asset_type.value
    algo = {k: v.value for k, v in (
        ("primitive", a.primitive), ("mode", a.mode),
        ("cryptoFunctions", a.crypto_functions),
        ("classicalSecurityLevel", a.classical_security_level)) if v.present}
    if algo and at == "algorithm":
        cp["algorithmProperties"] = algo

    cert = {k: v.value for k, v in (
        ("subjectName", a.subject_name), ("issuerName", a.issuer_name),
        ("notValidBefore", a.not_valid_before), ("notValidAfter", a.not_valid_after),
        ("signatureAlgorithmRef", a.signature_algorithm_ref),
        ("subjectPublicKeyRef", a.subject_public_key_ref),
        ("certificateFormat", a.certificate_format),
        ("certificateExtension", a.certificate_extension)) if v.present}
    if cert and at == "certificate":
        cp["certificateProperties"] = cert

    mat = {k: v.value for k, v in (
        ("id", a.key_id), ("state", a.key_state), ("size", a.key_size),
        ("creationDate", a.creation_date), ("activationDate", a.activation_date)) if v.present}
    if mat and at == "related-crypto-material":
        # Key material itself is never carried: the adapter drops it at ingest.
        cp["relatedCryptoMaterialProperties"] = mat

    proto = {k: v.value for k, v in (
        ("version", a.protocol_version), ("cipherSuites", a.cipher_suites)) if v.present}
    if proto and at == "protocol":
        cp["protocolProperties"] = proto

    comp: dict[str, Any] = {
        "type": "cryptographic-asset",
        "bom-ref": a.bom_ref,
        "name": a.name.value if a.name.present else a.bom_ref,
    }
    if cp:
        comp["cryptoProperties"] = cp

    props = [_prop("quantumStatus", a.quantum_status),
             _prop("classicallyWeak", str(a.classically_weak).lower()),
             _prop("usedFor", a.used_for),
             _prop("usedForSource", a.used_for_source)]
    if a.replace_with:
        props.append(_prop("replaceWith", a.replace_with))
    if a.replace_with_alt:
        props.append(_prop("replaceWithAlt", a.replace_with_alt))
    if a.nist_quantum_level is not None:
        props.append(_prop("nistQuantumLevel", str(a.nist_quantum_level)))
    if a.rule_ids:
        props.append(_prop("pqcRuleIds", ",".join(a.rule_ids)))
    if a.rules_version:
        props.append(_prop("pqcRulesVersion", a.rules_version))
    props += [_prop("quantumClass", a.quantum_class.value),
              _prop("classificationReason", a.classification_reason)]
    # Values the producer reported that do not belong to this asset's own
    # CycloneDX sub-object are preserved as observations, with their note, so
    # evidence is never silently discarded.
    for label, tracked, owner in (("observed.keySize", a.key_size, "related-crypto-material"),
                                  ("observed.primitive", a.primitive, "algorithm"),
                                  ("observed.mode", a.mode, "algorithm")):
        if tracked.present and at != owner:
            props.append(_prop(label, tracked.value))
            if tracked.provenance and tracked.provenance.note:
                props.append(_prop(f"{label}.note", tracked.provenance.note))
    for k, r in zip(a.also_classes, a.also_reasons):
        props.append(_prop("alsoClass", f"{k.value}: {r}"))
    # provenance back to the originating BOM (Module F / traceability)
    if a.provenance.source_bom_serial:
        props.append(_prop("source.bomSerial", a.provenance.source_bom_serial))
    if a.provenance.source_bom_ref:
        props.append(_prop("source.bomRef", a.provenance.source_bom_ref))
    if a.provenance.source_file:
        props.append(_prop("source.file", a.provenance.source_file))
    comp["properties"] = props
    return comp


def serialise(q: Qbom) -> dict:
    """Produce the CycloneDX 1.6 QBOM document."""
    s = q.subject
    metadata_props: list[dict] = [
        _prop("profile", "CERT-In QBOM v2.0 (Table 8)"),
        _prop("guideline", q.certin_guideline),
        _prop("generator", f"{q.generator} {q.generator_version}"),
    ]
    for prefix, tracked in (("element.modelName", s.model_name),
                            ("element.version", s.version),
                            ("element.vendor", s.vendor),
                            ("element.origin", s.origin),
                            ("element.licenseInformation", s.license_information),
                            ("element.environmentalImpact", s.environmental_impact)):
        metadata_props.extend(_tracked_props(prefix, tracked))

    # Table 9 "List" — one value for the whole system (see CERTIN_TABLE9_SYSTEM).
    algos = algorithm_list(q)
    if algos:
        metadata_props.append(_prop("table9.algorithmList", ", ".join(algos)))

    for b in q.source_boms:
        metadata_props.append(_prop(
            f"source.{b.kind.lower()}",
            f"{b.path} sha256={b.sha256} serial={b.serial_number} spec={b.spec_version}"))

    for r in q.element_reports:
        metadata_props.append(_prop(
            f"compliance.{r.element.value.replace(' ', '')}",
            f"{r.availability.value} ({r.populated}/{r.total})"))

    doc: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": q.serial_number,
        "version": 1,
        "metadata": {
            "timestamp": q.generated_at.isoformat(),
            "tools": {"components": [{
                "type": "application", "name": q.generator, "version": q.generator_version,
            }]},
            "component": {
                "type": "device",   # the subject of a QBOM is a device or system
                "bom-ref": "qbom-subject",
                "name": s.model_name.value if s.model_name.present else "unnamed-system",
                **({"version": s.version.value} if s.version.present else {}),
                **({"publisher": s.vendor.value} if s.vendor.present else {}),
            },
            "properties": metadata_props,
        },
        "components": [_crypto_component(a) for a in q.crypto_assets + q.protocols],
    }

    if s.software_dependencies:
        doc["components"].extend({
            "type": "library", "bom-ref": d.get("source_bom_ref") or d.get("name"),
            "name": d.get("name"),
            **({"version": d["version"]} if d.get("version") else {}),
            **({"purl": d["purl"]} if d.get("purl") else {}),
            "properties": [_prop("element", "Software Dependencies"),
                           _prop("source", d.get("source", "SBOM"))],
        } for d in s.software_dependencies)

    if q.vulnerabilities:
        doc["vulnerabilities"] = [
            {k: v for k, v in ({"id": x.get("id"), "ratings": x.get("ratings"),
                                "affects": x.get("affects")}).items() if v is not None}
            for x in q.vulnerabilities]

    if q.attestations:
        doc["declarations"] = {"attestations": q.attestations}
    return doc
