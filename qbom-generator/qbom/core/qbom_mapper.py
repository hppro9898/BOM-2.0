"""Map ingested data onto CERT-In Table 8 (Module D).

The mapper's job is to fill what the inputs actually support and leave the rest
explicitly empty. A CBOM describes cryptography; it does not know a QPU's vendor
or its energy draw, so a CBOM-only run legitimately leaves several Table 8
elements MISSING. That is a true statement about the estate, and the compliance
report says so rather than hiding it.
"""
from __future__ import annotations

from ..ingestion.cyclonedx_parser import ParsedBom
from ..models.common import Discovery, Provenance, Tracked
from ..models.crypto_asset import AssetType, CryptoAsset
from ..models.qbom import Qbom, SourceBom


def _meta_component(bom: ParsedBom) -> dict:
    return (bom.document.get("metadata") or {}).get("component") or {}


def _licenses(comp: dict) -> list[str]:
    """CycloneDX allows licenses[] entries as {license:{id|name}} or
    {expression:...}; flatten whichever the producer used."""
    out: list[str] = []
    for entry in comp.get("licenses") or []:
        if not isinstance(entry, dict):
            continue
        if "expression" in entry:
            out.append(str(entry["expression"]))
        lic = entry.get("license") or {}
        if isinstance(lic, dict):
            val = lic.get("id") or lic.get("name")
            if val:
                out.append(str(val))
    return out


def map_to_qbom(cbom: ParsedBom, assets: list[CryptoAsset],
                sbom: ParsedBom | None = None,
                aibom: ParsedBom | None = None,
                manual: dict | None = None) -> Qbom:
    """Build the internal QBOM. CBOM is required; the others are enrichment.

    `manual` carries operator-supplied facts a BOM cannot contain — quantum
    hardware, origin of manufacture, environmental figures. These are recorded
    with discovery=MANUALLY_SUPPLIED so the report never presents an operator's
    assertion as a scanner's finding."""
    q = Qbom()
    prov = Provenance(source_tool=cbom.producer or "unknown", source_file=cbom.path,
                      source_bom_serial=cbom.serial_number, source_path="metadata.component")

    q.source_boms.append(SourceBom(
        kind="CBOM", path=cbom.path, bom_format=cbom.bom_format,
        spec_version=cbom.spec_version, serial_number=cbom.serial_number,
        component_count=len(cbom.components), sha256=cbom.sha256, producer=cbom.producer))
    q.issues.extend(cbom.issues)

    # --- Elements 1-4: the subject system, from metadata.component ----------
    mc = _meta_component(cbom)
    q.subject.model_name = Tracked.found(mc.get("name"), prov) if mc.get("name") else Tracked.absent(
        prov, note="CBOM carries no metadata.component.name; the subject system is unnamed in the source")
    q.subject.version = Tracked.found(mc.get("version"), prov) if mc.get("version") else Tracked.absent(
        prov, note="CBOM carries no metadata.component.version")

    supplier = (mc.get("supplier") or {}).get("name") if isinstance(mc.get("supplier"), dict) else None
    vendor = mc.get("publisher") or mc.get("author") or supplier
    q.subject.vendor = Tracked.found(vendor, prov) if vendor else Tracked.absent(
        prov, note="no publisher, author or supplier in CBOM metadata")
    q.subject.origin = Tracked.absent(
        prov, note="country/origin of manufacture is not a CycloneDX field; requires manual input")

    lic = _licenses(mc)
    q.subject.license_information = Tracked.found(lic, prov) if lic else Tracked.absent(
        prov, note="no licences declared on the CBOM metadata component")

    # --- Element 5: cryptographic assets, and 6: protocols ------------------
    q.crypto_assets = [a for a in assets if a.asset_type.value != AssetType.PROTOCOL.value]
    q.protocols = [a for a in assets if a.asset_type.value == AssetType.PROTOCOL.value]

    # --- Element 7 Hardware / 8 Software dependencies / 9 Environmental -----
    # Nothing in a CBOM speaks to these. Phase 3 (discovery modules) and Phase 6
    # (SBOM enrichment) fill them; until then they stay empty, not fabricated.
    if sbom is not None and sbom.ok:
        q.source_boms.append(SourceBom(
            kind="SBOM", path=sbom.path, bom_format=sbom.bom_format,
            spec_version=sbom.spec_version, serial_number=sbom.serial_number,
            component_count=len(sbom.components), sha256=sbom.sha256, producer=sbom.producer))
        q.subject.software_dependencies = [
            {"name": c.get("name"), "version": c.get("version"), "purl": c.get("purl"),
             "source_bom_ref": c.get("bom-ref"), "source": "SBOM"}
            for c in sbom.components if isinstance(c, dict) and c.get("name")]
    if aibom is not None and aibom.ok:
        q.source_boms.append(SourceBom(
            kind="AIBOM", path=aibom.path, bom_format=aibom.bom_format,
            spec_version=aibom.spec_version, serial_number=aibom.serial_number,
            component_count=len(aibom.components), sha256=aibom.sha256, producer=aibom.producer))

    # --- operator-supplied facts (Module C manual input) --------------------
    manual = manual or {}
    man_prov = Provenance(source_tool="manual input", source_file="operator",
                          note="supplied by the operator, not discovered by a scanner")
    if manual.get("hardware"):
        q.subject.hardware = [{**h, "source": "manual"} for h in manual["hardware"]]
    for key, attr in (("model_name", "model_name"), ("version", "version"),
                      ("vendor", "vendor"), ("origin", "origin")):
        val = (manual.get(key) or "").strip() if isinstance(manual.get(key), str) else manual.get(key)
        if val and not getattr(q.subject, attr).present:
            setattr(q.subject, attr,
                    Tracked.found(val, man_prov, discovery=Discovery.MANUALLY_SUPPLIED))
    env = (manual.get("environmental_impact") or "").strip() if isinstance(
        manual.get("environmental_impact"), str) else None
    if env:
        q.subject.environmental_impact = Tracked.found(
            env, man_prov, discovery=Discovery.MANUALLY_SUPPLIED)
    else:
        q.subject.environmental_impact = Tracked.absent(
        note="energy and sustainability telemetry is not carried in any BOM format; "
             "requires the environmental telemetry adapter (Module E) or manual input")

    # --- Element 10: vulnerabilities ----------------------------------------
    for src in (cbom, sbom, aibom):
        if src is None or not src.ok:
            continue
        for v in src.vulnerabilities:
            if isinstance(v, dict):
                q.vulnerabilities.append({
                    "id": v.get("id"),
                    "ratings": v.get("ratings"),
                    "affects": v.get("affects"),
                    "source_bom": src.path,
                })

    # Element 11 (attestations) is filled by the attestation step after the
    # document is serialised — a signature over a document that does not exist
    # yet would be meaningless.
    return q
