"""Table 9 mapping — CERT-In v2.0 Table 9 (pp. 46–48) against the real theia scan.

* Certificate Format is the certificate format ("X.509"), Certificate Extension the
  FILE extension ("commonly .crt") — both taken from the scanner as written.
* Fields the scanner never emits are reported as scanner gaps, not operator omissions.
* "List" is a system-level element: emitted once, not counted per asset.
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from qbom.core.classifier import classify_all
from qbom.core.compliance_validator import algorithm_list, table9_coverage
from qbom.core.qbom_mapper import map_to_qbom
from qbom.ingestion.cbom_adapter import extract_crypto_assets
from qbom.ingestion.cyclonedx_parser import load_bom
from qbom.output.cyclonedx_serializer import serialise

REAL = Path(os.environ.get("QBOM_REAL_CBOM", "no-real-cbom-set"))

pytestmark = pytest.mark.skipif(not REAL.exists(), reason="set QBOM_REAL_CBOM to a CBOMkit-theia CBOM to run these")


@pytest.fixture(scope="module")
def q():
    bom = load_bom(REAL)
    assets, _ = extract_crypto_assets(bom)
    return map_to_qbom(bom, classify_all(assets))


def test_certificate_format_and_extension_are_the_scanners_values(q):
    certs = [a for a in q.crypto_assets if a.asset_type.value == "certificate"]
    assert certs
    assert {a.certificate_format.value for a in certs} == {"X.509"}
    assert {a.certificate_extension.value for a in certs} <= {"pem", "crt", "cer", "der"}


def test_fields_theia_never_emits_are_flagged_as_scanner_gaps(q):
    cov = table9_coverage(q)
    keys = cov["related-crypto-material"]["fields"]
    for f in ("id", "state", "Creation Date", "Activation Date"):
        assert keys[f]["present"] == 0 and "CBOMkit-theia" in keys[f]["gap"]
    assert "gap" not in keys["size"]                       # partly filled: no excuse needed
    assert "gap" not in cov["certificate"]["fields"]["Certificate Extension"]


def test_list_is_system_level_and_reaches_the_document(q):
    algos = algorithm_list(q)
    assert "SHA1-RSA" in algos and "ECDSA" in algos
    assert len(algos) == len(set(algos))
    assert not any(len(x) == 36 and x.count("-") == 4 for x in algos)   # no unresolved UUIDs
    doc = serialise(q)
    prop = [p for p in doc["metadata"]["properties"] if p["name"].endswith("table9.algorithmList")]
    assert prop and "SHA1-RSA" in prop[0]["value"]
