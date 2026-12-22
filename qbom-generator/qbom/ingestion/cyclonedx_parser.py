"""CycloneDX ingestion (Module A).

Validates that a file really is a CycloneDX BOM of a supported version before
anything downstream trusts its shape, and reports what is wrong when it is not
rather than raising on the first problem.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from pydantic import BaseModel

from ..models.common import IngestionIssue

# cryptoProperties were introduced in CycloneDX 1.6, so a CBOM cannot be older.
# 1.7 is accepted because it is additive over 1.6 for the fields used here.
SUPPORTED_SPEC_VERSIONS = {"1.6", "1.7"}
CRYPTO_CAPABLE_VERSIONS = {"1.6", "1.7"}


class ParsedBom(BaseModel):
    """A loaded BOM plus everything needed to cite it later."""

    path: str
    document: dict
    bom_format: str | None = None
    spec_version: str | None = None
    serial_number: str | None = None
    version: int | None = None
    sha256: str | None = None
    producer: str | None = None
    issues: list[IngestionIssue] = []

    @property
    def ok(self) -> bool:
        return not any(i.severity == "error" for i in self.issues)

    @property
    def components(self) -> list[dict]:
        c = self.document.get("components")
        return c if isinstance(c, list) else []

    @property
    def dependencies(self) -> list[dict]:
        d = self.document.get("dependencies")
        return d if isinstance(d, list) else []

    @property
    def vulnerabilities(self) -> list[dict]:
        v = self.document.get("vulnerabilities")
        return v if isinstance(v, list) else []

    def supports_crypto_properties(self) -> bool:
        return self.spec_version in CRYPTO_CAPABLE_VERSIONS


def _producer(doc: dict) -> str | None:
    """Name the tool that wrote the BOM, across the two shapes CycloneDX allows
    for metadata.tools (an array pre-1.5, an object with `components` after)."""
    tools = (doc.get("metadata") or {}).get("tools")
    if isinstance(tools, dict):
        entries = (tools.get("components") or []) + (tools.get("services") or [])
    elif isinstance(tools, list):
        entries = tools
    else:
        return None
    names = [f"{t.get('vendor','').strip()} {t.get('name','')}".strip()
             + (f" {t['version']}" if t.get("version") else "")
             for t in entries if isinstance(t, dict) and t.get("name")]
    return " · ".join(n for n in names if n) or None


def load_bom(path: str | Path) -> ParsedBom:
    """Load and structurally validate one CycloneDX file.

    Never raises for bad content: a caller feeding three files wants three
    verdicts, not an abort on the first."""
    p = Path(path)
    issues: list[IngestionIssue] = []

    if not p.is_file():
        return ParsedBom(path=str(p), document={},
                         issues=[IngestionIssue(severity="error", code="file-not-found",
                                                message=f"No such file: {p}")])

    raw = p.read_bytes()
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as e:
        return ParsedBom(path=str(p), document={},
                         issues=[IngestionIssue(severity="error", code="invalid-json",
                                                message=f"Not valid JSON: {e}",
                                                location=f"line {e.lineno}")])
    if not isinstance(doc, dict):
        return ParsedBom(path=str(p), document={},
                         issues=[IngestionIssue(severity="error", code="not-an-object",
                                                message="Top level of a CycloneDX BOM must be a JSON object")])

    fmt = doc.get("bomFormat")
    spec = doc.get("specVersion")
    if fmt != "CycloneDX":
        issues.append(IngestionIssue(severity="error", code="not-cyclonedx",
                                     message=f"bomFormat is {fmt!r}, expected 'CycloneDX'",
                                     location="$.bomFormat"))
    if spec is None:
        issues.append(IngestionIssue(severity="error", code="missing-spec-version",
                                     message="specVersion is absent", location="$.specVersion"))
    elif spec not in SUPPORTED_SPEC_VERSIONS:
        issues.append(IngestionIssue(
            severity="error", code="unsupported-spec-version",
            message=(f"specVersion {spec!r} is not supported. Cryptographic asset "
                     f"properties require CycloneDX 1.6 or later; supported: "
                     f"{', '.join(sorted(SUPPORTED_SPEC_VERSIONS))}"),
            location="$.specVersion"))

    if not isinstance(doc.get("components"), list):
        issues.append(IngestionIssue(severity="warning", code="no-components",
                                     message="BOM carries no components array",
                                     location="$.components"))

    return ParsedBom(
        path=str(p), document=doc, bom_format=fmt, spec_version=spec,
        serial_number=doc.get("serialNumber"), version=doc.get("version"),
        sha256=hashlib.sha256(raw).hexdigest(), producer=_producer(doc), issues=issues,
    )
