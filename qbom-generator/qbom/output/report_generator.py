"""CERT-In completeness report (Module H output).

Written for an assessor, so every line answers "how do you know?". The report
never says "compliant" — it says what was found, from which file, and what is
still required.
"""
from __future__ import annotations

import collections
import json

from ..core.compliance_validator import algorithm_list, table9_coverage
from ..models.common import Availability
from ..models.qbom import Qbom

_MARK = {Availability.AVAILABLE: "Available",
         Availability.PARTIALLY_AVAILABLE: "Partially available",
         Availability.MISSING: "Missing",
         Availability.NOT_APPLICABLE: "Not applicable"}


def to_json(q: Qbom) -> dict:
    cov = table9_coverage(q)
    return {
        "guideline": q.certin_guideline,
        "generated_at": q.generated_at.isoformat(),
        "generator": f"{q.generator} {q.generator_version}",
        "source_boms": [b.model_dump() for b in q.source_boms],
        "table8": [
            {"element": r.element.value, "description": r.description,
             "availability": r.availability.value, "discovery": r.discovery,
             "populated": r.populated, "total": r.total, "detail": r.detail}
            for r in q.element_reports],
        "table9_coverage": cov,
        "table9_algorithm_list": algorithm_list(q),
        "quantum_classification": dict(collections.Counter(
            a.quantum_class.value for a in q.crypto_assets + q.protocols)),
        "issues": [i.model_dump() for i in q.issues],
    }


def to_markdown(q: Qbom) -> str:
    L: list[str] = []
    A = L.append
    A("# QBOM completeness report")
    A("")
    A(f"Assessed against **{q.certin_guideline}**, Section 8.3, Tables 8 and 9.")
    A("")
    A(f"Generated {q.generated_at.isoformat()} by {q.generator} {q.generator_version}.")
    A("")
    A("> This report states what the supplied inputs contained. It is **not** a "
      "declaration of CERT-In compliance: a QBOM is complete when an assessor "
      "accepts the evidence behind each element, not when a file is produced.")
    A("")

    A("## Source BOMs")
    A("")
    A("| Kind | File | Spec | Serial | Components | SHA-256 | Producer |")
    A("|---|---|---|---|---:|---|---|")
    for b in q.source_boms:
        A(f"| {b.kind} | `{b.path}` | {b.spec_version or '—'} | "
          f"`{(b.serial_number or '—')}` | {b.component_count} | "
          f"`{(b.sha256 or '')[:16]}…` | {b.producer or 'not declared'} |")
    A("")

    A("## Table 8 — minimum QBOM elements")
    A("")
    A("| # | Element | State | Populated | Notes |")
    A("|---:|---|---|---:|---|")
    for i, r in enumerate(q.element_reports, 1):
        A(f"| {i} | {r.element.value} | **{_MARK[r.availability]}** | "
          f"{r.populated}/{r.total} | {r.detail or '—'} |")
    A("")

    A("## Table 9 — cryptographic asset field coverage")
    A("")
    A("Per asset type, how many of the fields CERT-In requires were actually "
      "present in the source BOM. A low number here is a statement about the "
      "scanner output, not about this generator.")
    A("")
    cov = table9_coverage(q)
    for at, bucket in sorted(cov.items()):
        A(f"### `{at}` — {bucket['assets']} assets")
        A("")
        A("| Table 9 field | CycloneDX source | Present | Absent | Note |")
        A("|---|---|---:|---:|---|")
        for field, counts in bucket["fields"].items():
            src = bucket["certin_mapping"].get(field, "— no CycloneDX field —")
            A(f"| {field} | `{src}` | {counts['present']} | {counts['absent']} | {counts.get('gap', '')} |")
        A("")
    algos = algorithm_list(q)
    A(f"### System level — List ({len(algos)} algorithms)")
    A("")
    A("Table 9 \"List\": the cryptographic algorithms this system employs. One value for "
      "the whole system, so it is not counted in the per-type coverage above.")
    A("")
    A(", ".join(f"`{x}`" for x in algos) if algos else "_None found._")
    A("")

    A("## Quantum classification")
    A("")
    A("Counted from algorithm evidence only. `unknown` means the source BOM did "
      "not name a primitive — it does not mean the asset is safe.")
    A("")
    counts = collections.Counter(a.quantum_class.value for a in q.crypto_assets + q.protocols)
    A("| Class | Assets |")
    A("|---|---:|")
    for k, v in counts.most_common():
        A(f"| {k} | {v} |")
    A("")
    qv = [a for a in q.crypto_assets + q.protocols if a.is_quantum_vulnerable()]
    pq = [a for a in q.crypto_assets + q.protocols if a.is_post_quantum()]
    A(f"Quantum-vulnerable (including composite signatures): **{len(qv)}**. "
      f"Post-quantum: **{len(pq)}**.")
    A("")

    if q.issues:
        A("## Ingestion issues")
        A("")
        for i in q.issues:
            A(f"- **{i.severity}** `{i.code}` {i.message}"
              + (f" ({i.location})" if i.location else ""))
        A("")

    A("## What is still required")
    A("")
    todo = [r for r in q.element_reports
            if r.availability in (Availability.MISSING, Availability.PARTIALLY_AVAILABLE)]
    if not todo:
        A("Every Table 8 element is populated from the supplied inputs.")
    for r in todo:
        A(f"- **{r.element.value}** — {_MARK[r.availability].lower()}. {r.detail}")
    A("")
    return "\n".join(L)
