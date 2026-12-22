"""CERT-In Table 8 — the 11 minimum QBOM elements, and the QBOM document.

Element names are verbatim from the guidelines (Version 2.0, 09.07.2025,
Section 8.3, Table 8).
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field

from .common import Availability, IngestionIssue, Tracked
from .crypto_asset import CryptoAsset


class Element(str, Enum):
    """The 11 minimum QBOM elements, in the order Table 8 lists them."""

    MODEL_NAME = "Model Name"
    VERSION = "Version"
    VENDOR_ORIGIN = "Vendor & Origin Information"
    LICENSE = "License Information"
    CRYPTOGRAPHIC_ASSET = "Cryptographic Asset"
    COMMUNICATION_PROTOCOL = "Communication Protocol"
    HARDWARE = "Hardware"
    SOFTWARE_DEPENDENCIES = "Software Dependencies"
    ENVIRONMENTAL_IMPACT = "Environmental Impact"
    VULNERABILITIES = "Vulnerabilities"
    ATTESTATIONS = "Attestations"


# What each element means, quoted from Table 8, so the compliance report can
# explain *why* something is required without the reader opening the PDF.
ELEMENT_DESCRIPTION: dict[Element, str] = {
    Element.MODEL_NAME: "Provides a unique identifier for the quantum device or system.",
    Element.VERSION: "Tracks version numbers and updates, including new features, security patches and system enhancements.",
    Element.VENDOR_ORIGIN: "Records the manufacturer and origin of the quantum device.",
    Element.LICENSE: "Documents the licensing terms and conditions for the quantum device.",
    Element.CRYPTOGRAPHIC_ASSET: "Minimum elements per Table 9, depending on the cryptographic asset type.",
    Element.COMMUNICATION_PROTOCOL: "Specifies the communication protocols used by the quantum device.",
    Element.HARDWARE: "Describes the hardware components: processor, simulators, networking components and sensors.",
    Element.SOFTWARE_DEPENDENCIES: "Describes software interacting with the quantum hardware: libraries, APIs, SDKs, firmware.",
    Element.ENVIRONMENTAL_IMPACT: "Tracks energy consumption and other sustainability factors.",
    Element.VULNERABILITIES: "Known vulnerabilities, including severity ratings and CVE identifiers.",
    Element.ATTESTATIONS: "Digital signature for the QBOM to ensure authenticity and integrity.",
}

# Which elements a CBOM alone can possibly satisfy. A CBOM describes
# cryptography, not quantum hardware, so a CBOM-only run cannot discover a QPU's
# vendor or its energy draw — those need Module C or manual input. Recording
# this here keeps the validator from blaming the operator for an input the
# guidelines never expected a CBOM to carry.
CBOM_SATISFIABLE: set[Element] = {
    Element.MODEL_NAME,            # metadata.component.name
    Element.VERSION,               # metadata.component.version
    Element.VENDOR_ORIGIN,         # metadata.component.publisher/supplier (origin still manual)
    Element.LICENSE,               # metadata.component.licenses[]
    Element.CRYPTOGRAPHIC_ASSET,   # components[].cryptoProperties
    Element.COMMUNICATION_PROTOCOL,  # assetType == protocol
    Element.VULNERABILITIES,       # vulnerabilities[] is part of the CycloneDX schema
    Element.ATTESTATIONS,          # produced by the signing step
}


class SourceBom(BaseModel):
    """A BOM that fed this QBOM, kept for traceability (Module G)."""

    kind: str                      # CBOM | SBOM | AIBOM
    path: str
    bom_format: str | None = None
    spec_version: str | None = None
    serial_number: str | None = None
    component_count: int = 0
    sha256: str | None = None
    producer: str | None = None


class SubjectSystem(BaseModel):
    """The device or system the QBOM is about — Table 8 elements 1-4, 7, 9.

    In a CBOM-only run almost all of this is unknown, and says so."""

    model_name: Tracked = Field(default_factory=Tracked)
    version: Tracked = Field(default_factory=Tracked)
    vendor: Tracked = Field(default_factory=Tracked)
    origin: Tracked = Field(default_factory=Tracked)
    license_information: Tracked = Field(default_factory=Tracked)
    hardware: list[dict] = Field(default_factory=list)
    software_dependencies: list[dict] = Field(default_factory=list)
    environmental_impact: Tracked = Field(default_factory=Tracked)


class ElementReport(BaseModel):
    """Per-element compliance finding (Module H)."""

    element: Element
    description: str
    availability: Availability
    discovery: str
    populated: int = 0
    total: int = 0
    detail: str = ""
    sources: list[str] = Field(default_factory=list)


class Qbom(BaseModel):
    """The internal QBOM model. Serialised to CycloneDX separately so the
    document shape and the data model can evolve independently (Module G)."""

    # Minted once per generation run, not per serialisation. Sealing requires
    # serialising twice (once to hash, once with the attestation attached); a
    # fresh uuid on the second pass would invalidate the hash it just took.
    serial_number: str = Field(default_factory=lambda: f"urn:uuid:{uuid.uuid4()}")
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    generator: str = "qbom-generator"
    generator_version: str = "0.1.0"
    certin_guideline: str = "CERT-In Technical Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM, Version 2.0, dated 09.07.2025"

    subject: SubjectSystem = Field(default_factory=SubjectSystem)
    crypto_assets: list[CryptoAsset] = Field(default_factory=list)
    protocols: list[CryptoAsset] = Field(default_factory=list)
    quantum_assets: list[dict] = Field(default_factory=list)      # Phase 3
    vulnerabilities: list[dict] = Field(default_factory=list)
    attestations: list[dict] = Field(default_factory=list)

    source_boms: list[SourceBom] = Field(default_factory=list)
    issues: list[IngestionIssue] = Field(default_factory=list)
    element_reports: list[ElementReport] = Field(default_factory=list)
