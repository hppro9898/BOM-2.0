"""CERT-In completeness validation (Module H).

The brief's hardest rule: "Do not claim CERT-In compliance merely because a
JSON file was generated." So this module never emits a pass/fail verdict. It
reports, element by element, what was found, what was not, and why — which is
what an assessor needs in order to form their own verdict.
"""
from __future__ import annotations

from ..models.common import Availability, Discovery
from ..models.crypto_asset import CERTIN_TABLE9, TABLE9_SCANNER_GAPS
from ..models.qbom import (CBOM_SATISFIABLE, ELEMENT_DESCRIPTION, Element,
                           ElementReport, Qbom)


def _ratio(populated: int, total: int) -> Availability:
    if total == 0:
        return Availability.MISSING
    if populated == total:
        return Availability.AVAILABLE
    if populated == 0:
        return Availability.MISSING
    return Availability.PARTIALLY_AVAILABLE


def table9_coverage(q: Qbom) -> dict:
    """Per-asset-type Table 9 field coverage: of the fields the guidelines
    require for this asset type, how many did the source actually carry?"""
    out: dict[str, dict] = {}
    for asset in q.crypto_assets + q.protocols:
        at = asset.asset_type.value or "unknown"
        bucket = out.setdefault(at, {"assets": 0, "fields": {}})
        bucket["assets"] += 1
        for field_name, tracked in asset.table9_fields().items():
            f = bucket["fields"].setdefault(field_name, {"present": 0, "absent": 0})
            if tracked.present:
                f["present"] += 1
            else:
                f["absent"] += 1
    for at, bucket in out.items():
        bucket["certin_mapping"] = CERTIN_TABLE9.get(at, {})
        # The gap note only explains an EMPTY field; one the scanner filled needs no excuse.
        for field_name, f in bucket["fields"].items():
            gap = TABLE9_SCANNER_GAPS.get((at, field_name))
            if gap and f["present"] == 0:
                f["gap"] = gap
    return out


def algorithm_list(q: Qbom) -> list[str]:
    """Table 9 "List": the algorithms this system employs, distinct, first-seen order.
    Algorithms by name; certificates by the algorithms they reference (bom-refs
    resolved to names, as the classifier does); protocols by name."""
    assets = q.crypto_assets + q.protocols
    index = {a.bom_ref: a for a in assets}
    out: list[str] = []

    def add(v) -> None:
        if v and str(v) not in out:
            out.append(str(v))

    for a in assets:
        at = a.asset_type.value
        if at in ("algorithm", "protocol"):
            add(a.name.value)
        elif at == "certificate":
            for t in (a.signature_algorithm_ref, a.subject_public_key_ref):
                if t.present:
                    ref = index.get(str(t.value))
                    if ref is not None and ref.name.present:
                        add(ref.name.value)
    return out


def validate(q: Qbom, signing_planned: bool = False) -> Qbom:
    """Attach an ElementReport for each of the 11 Table 8 elements.

    `signing_planned` exists because Element 11's state is itself written into
    the document, and the attestation hashes the document. Validating after
    sealing would change the very bytes just hashed, so the caller declares its
    intent up front and the document is final before the digest is taken."""
    reports: list[ElementReport] = []
    cbom_only = {b.kind for b in q.source_boms} <= {"CBOM"}

    def add(el: Element, avail: Availability, populated: int = 0, total: int = 0,
            detail: str = "", sources: list[str] | None = None,
            discovery: Discovery = Discovery.AUTOMATICALLY_DISCOVERED):
        # An element no supplied input could ever carry is NOT the operator's
        # omission; mark it not-applicable-for-these-inputs and say what would fill it.
        if (avail == Availability.MISSING and cbom_only
                and el not in CBOM_SATISFIABLE):
            avail = Availability.NOT_APPLICABLE
            detail = (detail + " " if detail else "") + \
                "No CBOM can carry this element; it needs quantum discovery (Module C), " \
                "SBOM enrichment (Module E) or manual input."
            discovery = Discovery.NOT_OBTAINED
        reports.append(ElementReport(
            element=el, description=ELEMENT_DESCRIPTION[el], availability=avail,
            discovery=discovery.value, populated=populated, total=total,
            detail=detail, sources=sources or []))

    s = q.subject
    srcs = [b.path for b in q.source_boms]

    add(Element.MODEL_NAME,
        Availability.AVAILABLE if s.model_name.present else Availability.MISSING,
        int(s.model_name.present), 1,
        (s.model_name.provenance.note or "") if s.model_name.provenance else "",
        srcs, s.model_name.discovery)
    add(Element.VERSION,
        Availability.AVAILABLE if s.version.present else Availability.MISSING,
        int(s.version.present), 1,
        s.version.provenance.note if (not s.version.present and s.version.provenance) else "", srcs)

    vendor_fields = [s.vendor, s.origin]
    add(Element.VENDOR_ORIGIN, _ratio(sum(f.present for f in vendor_fields), len(vendor_fields)),
        sum(f.present for f in vendor_fields), len(vendor_fields),
        "Vendor and origin are separate obligations; origin of manufacture has no "
        "CycloneDX field and must be supplied manually.", srcs)

    add(Element.LICENSE,
        Availability.AVAILABLE if s.license_information.present else Availability.MISSING,
        int(s.license_information.present), 1,
        s.license_information.provenance.note
        if (not s.license_information.present and s.license_information.provenance) else "", srcs)

    # Element 5 — scored on Table 9 field coverage, not on asset count. A
    # thousand assets each missing every required field is not coverage.
    cov = table9_coverage(q)
    total_f = sum(f["present"] + f["absent"] for b in cov.values() for f in b["fields"].values())
    present_f = sum(f["present"] for b in cov.values() for f in b["fields"].values())
    n_assets = len(q.crypto_assets) + len(q.protocols)
    add(Element.CRYPTOGRAPHIC_ASSET, _ratio(present_f, total_f), present_f, total_f,
        f"{n_assets} cryptographic assets; {present_f} of {total_f} required Table 9 "
        f"fields populated across them.", srcs)

    add(Element.COMMUNICATION_PROTOCOL,
        Availability.AVAILABLE if q.protocols else Availability.MISSING,
        len(q.protocols), len(q.protocols),
        f"{len(q.protocols)} protocol assets discovered."
        if q.protocols else "No components with assetType 'protocol' in the supplied BOMs.", srcs)

    manual_hw = any(h.get("source") == "manual" for h in s.hardware)
    add(Element.HARDWARE,
        Availability.AVAILABLE if s.hardware else Availability.MISSING,
        len(s.hardware), len(s.hardware) or 1,
        (f"{len(s.hardware)} hardware items, operator-supplied — an assertion to be "
         f"audited, not a scanner finding." if manual_hw else "")
        if s.hardware else "No quantum hardware inventory supplied.", srcs,
        Discovery.MANUALLY_SUPPLIED if manual_hw else Discovery.AUTOMATICALLY_DISCOVERED)

    add(Element.SOFTWARE_DEPENDENCIES,
        Availability.AVAILABLE if s.software_dependencies else Availability.MISSING,
        len(s.software_dependencies), len(s.software_dependencies) or 1,
        f"{len(s.software_dependencies)} dependencies from SBOM enrichment."
        if s.software_dependencies else "No SBOM supplied.", srcs)

    add(Element.ENVIRONMENTAL_IMPACT,
        Availability.AVAILABLE if s.environmental_impact.present else Availability.MISSING,
        int(s.environmental_impact.present), 1,
        s.environmental_impact.provenance.note
        if (not s.environmental_impact.present and s.environmental_impact.provenance) else "", srcs)

    add(Element.VULNERABILITIES,
        Availability.AVAILABLE if q.vulnerabilities else Availability.MISSING,
        len(q.vulnerabilities), len(q.vulnerabilities) or 1,
        f"{len(q.vulnerabilities)} vulnerability records carried through from source BOMs."
        if q.vulnerabilities else
        "No vulnerabilities[] in the supplied BOMs. Absence of records is not evidence "
        "of absence of vulnerabilities — no vulnerability database was consulted.", srcs)

    sealed = bool(q.attestations) or signing_planned
    add(Element.ATTESTATIONS,
        Availability.AVAILABLE if sealed else Availability.MISSING,
        1 if sealed else 0, 1,
        "Integrity record attached. A SHA-256 digest proves integrity, not authorship; "
        "Element 11 is fully met only by a digital signature."
        if sealed else "QBOM not signed. Run with --sign to attach an integrity record.", srcs)

    q.element_reports = reports
    return q
