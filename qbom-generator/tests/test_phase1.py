"""Phase 1 test cases, named after the scenarios the brief asks for."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from qbom.core.classifier import classify, classify_all
from qbom.core.compliance_validator import table9_coverage, validate
from qbom.core.qbom_mapper import map_to_qbom
from qbom.ingestion.cbom_adapter import extract_crypto_assets
from qbom.ingestion.cyclonedx_parser import load_bom
from qbom.models.common import Availability, Provenance, Tracked
from qbom.models.crypto_asset import CryptoAsset, QuantumClass
from qbom.models.qbom import Element
from qbom.output import attestation
from qbom.output.cyclonedx_serializer import serialise

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "input" / "sample-cbom.cdx.json"


def build(path: Path, sbom=None, aibom=None):
    cbom = load_bom(path)
    assets = classify_all(extract_crypto_assets(cbom)[0])
    return validate(map_to_qbom(cbom, assets, sbom=sbom, aibom=aibom))


# --- CBOM-only generation --------------------------------------------------

def test_cbom_only_generation_produces_all_11_elements():
    q = build(SAMPLE)
    assert len(q.element_reports) == 11
    assert [r.element for r in q.element_reports] == list(Element)


def test_cbom_only_output_is_valid_cyclonedx_16():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((ROOT / "schemas" / "bom-1.6.schema.json").read_text())
    doc = serialise(build(SAMPLE))
    errors = list(jsonschema.Draft7Validator(schema).iter_errors(doc))
    assert errors == [], [e.message for e in errors[:3]]


# --- invalid input ---------------------------------------------------------

def test_invalid_json_is_reported_not_raised(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{not json")
    bom = load_bom(p)
    assert not bom.ok and bom.issues[0].code == "invalid-json"


def test_non_cyclonedx_document_is_rejected(tmp_path):
    p = tmp_path / "spdx.json"
    p.write_text(json.dumps({"spdxVersion": "SPDX-2.3", "name": "x"}))
    bom = load_bom(p)
    assert {i.code for i in bom.issues} >= {"not-cyclonedx", "missing-spec-version"}


def test_pre_16_spec_version_rejected_because_crypto_properties_did_not_exist(tmp_path):
    p = tmp_path / "old.json"
    p.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.4", "components": []}))
    bom = load_bom(p)
    assert not bom.ok
    assert any(i.code == "unsupported-spec-version" for i in bom.issues)


def test_missing_file_is_reported():
    assert load_bom("/nonexistent/x.json").issues[0].code == "file-not-found"


# --- classification --------------------------------------------------------

def _algo(name: str) -> CryptoAsset:
    a = CryptoAsset(bom_ref=name)
    a.name = Tracked.found(name, Provenance())
    a.asset_type = Tracked.found("algorithm", Provenance())
    return classify(a)


@pytest.mark.parametrize("name,expected", [
    ("ML-KEM-768", QuantumClass.POST_QUANTUM),
    ("ML-DSA-65", QuantumClass.POST_QUANTUM),
    ("SLH-DSA-SHA2-128s", QuantumClass.POST_QUANTUM),
    ("RSA-2048", QuantumClass.QUANTUM_VULNERABLE),
    ("ECDSA-P256", QuantumClass.QUANTUM_VULNERABLE),
    ("SHA256withRSA", QuantumClass.QUANTUM_VULNERABLE),
    ("AES-128-GCM", QuantumClass.REDUCED_QUANTUM_MARGIN),
    ("AES-256-GCM", QuantumClass.QUANTUM_RESISTANT_SYMMETRIC),
    ("MD5", QuantumClass.CLASSICALLY_WEAK),
])
def test_quantum_classification(name, expected):
    assert _algo(name).quantum_class is expected


def test_composite_signature_reports_both_findings():
    """SHA1withRSA is classically broken AND Shor-vulnerable; losing either
    would misstate the PQC migration inventory."""
    a = _algo("SHA1withRSA")
    assert a.quantum_class is QuantumClass.CLASSICALLY_WEAK
    assert a.is_quantum_vulnerable()


def test_library_is_not_classified_as_an_algorithm():
    a = _algo("openssl")
    assert a.quantum_class is QuantumClass.UNKNOWN
    assert "library" in a.classification_reason


def test_not_every_asset_is_called_quantum():
    """The brief's explicit warning: a CBOM full of certificates with no
    algorithm evidence must not come back as a wall of quantum findings."""
    q = build(SAMPLE)
    classes = {a.quantum_class for a in q.crypto_assets + q.protocols}
    assert QuantumClass.UNKNOWN in classes or len(classes) > 2


# --- secret material -------------------------------------------------------

def test_private_key_material_never_reaches_the_qbom():
    doc = json.dumps(serialise(build(SAMPLE)))
    assert "SYNTHETIC-NOT-A-REAL-KEY" not in doc


# --- missing information ---------------------------------------------------

def test_missing_hardware_is_not_applicable_for_a_cbom_only_run():
    r = {x.element: x for x in build(SAMPLE).element_reports}[Element.HARDWARE]
    assert r.availability is Availability.NOT_APPLICABLE
    assert "Module C" in r.detail


def test_missing_vendor_is_reported_as_partial_not_invented(tmp_path):
    doc = json.loads(SAMPLE.read_text())
    del doc["metadata"]["component"]["publisher"]
    p = tmp_path / "novendor.json"
    p.write_text(json.dumps(doc))
    r = {x.element: x for x in build(p).element_reports}[Element.VENDOR_ORIGIN]
    assert r.availability is Availability.MISSING
    assert r.populated == 0


def test_absent_fields_are_missing_not_empty_strings():
    q = build(SAMPLE)
    doc = serialise(q)
    for comp in doc["components"]:
        for sub in (comp.get("cryptoProperties") or {}).values():
            if isinstance(sub, dict):
                assert "" not in sub.values()


def test_producer_empty_string_is_treated_as_absent():
    """Real cbomkit-theia emits crypto:primitive="" meaning 'not determined'."""
    assert Tracked.found("", Provenance()).availability is Availability.MISSING


# --- Table 9 ---------------------------------------------------------------

def test_table9_coverage_is_counted_per_asset_type():
    cov = table9_coverage(build(SAMPLE))
    assert set(cov) >= {"algorithm", "certificate", "related-crypto-material", "protocol"}
    assert cov["certificate"]["fields"]["Subject Name"]["present"] == 1


def test_certificate_does_not_receive_key_material_properties():
    """A vendor-reported key size must not be filed under a certificate's
    relatedCryptoMaterialProperties — a certificate is not key material."""
    doc = serialise(build(SAMPLE))
    for comp in doc["components"]:
        cp = comp.get("cryptoProperties") or {}
        if cp.get("assetType") == "certificate":
            assert "relatedCryptoMaterialProperties" not in cp


# --- attestation -----------------------------------------------------------

def test_seal_and_verify_roundtrip():
    doc = serialise(build(SAMPLE))
    rec = attestation.seal(doc, signer="tester")
    ok, msg = attestation.verify(doc, rec)
    assert ok, msg


def test_tampering_is_detected():
    doc = serialise(build(SAMPLE))
    rec = attestation.seal(doc, signer="tester")
    doc["components"][0]["name"] = "tampered"
    ok, _ = attestation.verify(doc, rec)
    assert not ok


def test_integrity_record_does_not_claim_to_be_a_signature():
    rec = attestation.seal(serialise(build(SAMPLE)))
    assert rec["signed"] is False and rec["type"] == "integrity-hash"


# --- enrichment ------------------------------------------------------------

def test_sbom_enrichment_populates_software_dependencies(tmp_path):
    sbom_doc = {"bomFormat": "CycloneDX", "specVersion": "1.6",
                "serialNumber": "urn:uuid:0000", "version": 1,
                "components": [{"type": "library", "bom-ref": "pkg-1",
                                "name": "qiskit", "version": "1.2.0",
                                "purl": "pkg:pypi/qiskit@1.2.0"}]}
    p = tmp_path / "sbom.json"
    p.write_text(json.dumps(sbom_doc))
    q = build(SAMPLE, sbom=load_bom(p))
    r = {x.element: x for x in q.element_reports}[Element.SOFTWARE_DEPENDENCIES]
    assert r.availability is Availability.AVAILABLE and r.populated == 1
    assert len(q.source_boms) == 2


# --- duplicates ------------------------------------------------------------

def test_same_named_assets_from_different_refs_are_kept_separate(tmp_path):
    """Module F: do not merge assets solely because they share a name."""
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "components": [
               {"type": "cryptographic-asset", "bom-ref": "a1", "name": "RSA-2048",
                "cryptoProperties": {"assetType": "algorithm"}},
               {"type": "cryptographic-asset", "bom-ref": "a2", "name": "RSA-2048",
                "cryptoProperties": {"assetType": "algorithm"}}]}
    p = tmp_path / "dup.json"
    p.write_text(json.dumps(doc))
    assets, _ = extract_crypto_assets(load_bom(p))
    assert len(assets) == 2 and {a.bom_ref for a in assets} == {"a1", "a2"}


# --- real scanner output ---------------------------------------------------

REAL = Path(os.environ.get("QBOM_PROPERTY_CBOM", "no-real-cbom-set"))


@pytest.mark.skipif(not REAL.exists(), reason="real scan output not present")
def test_real_property_encoded_cbom_is_read_and_its_shape_reported():
    cbom = load_bom(REAL)
    assets, notes = extract_crypto_assets(cbom)
    assert len(assets) > 100
    assert any("source shape" in n for n in notes)


def test_pqc_name_containing_a_classical_substring_is_not_a_classical_finding():
    """"ML-DSA" contains "DSA" and "SLH-DSA-SHA2-128s" contains "SHA2";
    neither is a DSA or a SHA-2 finding."""
    for name in ("ML-DSA-65", "SLH-DSA-SHA2-128s", "ML-KEM-768"):
        a = _algo(name)
        assert a.quantum_class is QuantumClass.POST_QUANTUM, name
        assert not a.is_quantum_vulnerable(), name


def test_genuine_hybrid_reports_both_halves():
    """X25519MLKEM768 is the real TLS hybrid: the classical half is a separate
    token and a genuine finding, so it must survive."""
    a = _algo("X25519MLKEM768")
    assert a.quantum_class is QuantumClass.POST_QUANTUM
    assert QuantumClass.QUANTUM_VULNERABLE in a.also_classes


def test_serial_number_is_stable_across_serialisations():
    """Sealing serialises twice — to hash, then to embed the record. A fresh
    serial on the second pass would invalidate the hash just taken."""
    q = build(SAMPLE)
    assert serialise(q)["serialNumber"] == serialise(q)["serialNumber"]


def test_sealed_document_verifies_after_the_record_is_embedded():
    q = build(SAMPLE)
    doc = serialise(q)
    rec = attestation.seal(doc, signer="tester")
    q.attestations = [rec]
    embedded = serialise(q)          # the document actually written to disk
    ok, msg = attestation.verify(embedded, rec)
    assert ok, msg


def test_signing_intent_is_declared_before_hashing(tmp_path):
    """Regression: validating AFTER sealing flips Element 11 to available, and
    that state is written into metadata.properties — changing the very bytes
    the digest was taken over. The CLI path must verify end to end."""
    import subprocess, sys as _sys
    out = tmp_path / "o"
    r = subprocess.run([_sys.executable, "main.py", "generate", "--cbom", str(SAMPLE),
                        "--out", str(out), "--sign", "tester"],
                       cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    v = subprocess.run([_sys.executable, "main.py", "verify", "--qbom", str(out / "qbom.json"),
                        "--attestation", str(out / "qbom.attestation.json")],
                       cwd=ROOT, capture_output=True, text=True)
    assert v.returncode == 0, v.stdout + v.stderr
