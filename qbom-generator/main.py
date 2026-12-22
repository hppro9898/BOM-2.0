#!/usr/bin/env python3
"""QBOM generator CLI.

Phase 1 scope: CBOM-only generation, with optional SBOM/AIBOM enrichment
already wired through the same path.

    python main.py generate --cbom input/cbom.json --out out/
    python main.py verify   --qbom out/qbom.json --attestation out/qbom.attestation.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from qbom.core.classifier import classify_all
from qbom.core.compliance_validator import validate
from qbom.core.qbom_mapper import map_to_qbom
from qbom.ingestion.cbom_adapter import extract_crypto_assets
from qbom.ingestion.cyclonedx_parser import load_bom
from qbom.models.common import Availability, IngestionIssue
from qbom.output import attestation, report_generator
from qbom.output.cyclonedx_serializer import serialise


def _load_optional(path: str | None, kind: str):
    if not path:
        return None
    bom = load_bom(path)
    if not bom.ok:
        print(f"  ! {kind} rejected: "
              + "; ".join(i.message for i in bom.issues if i.severity == "error"),
              file=sys.stderr)
        return None
    return bom


def cmd_generate(args: argparse.Namespace) -> int:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    print(f"Reading CBOM  {args.cbom}")
    cbom = load_bom(args.cbom)
    for i in cbom.issues:
        print(f"  {i.severity}: {i.message}")
    if not cbom.ok:
        print("CBOM is unusable; nothing generated.", file=sys.stderr)
        return 2
    print(f"  CycloneDX {cbom.spec_version} · {len(cbom.components)} components "
          f"· producer {cbom.producer or 'not declared'}")

    assets, notes = extract_crypto_assets(cbom)
    for n in notes:
        print(f"  note: {n}")
    assets = classify_all(assets)
    print(f"  {len(assets)} cryptographic assets extracted")

    sbom = _load_optional(args.sbom, "SBOM")
    aibom = _load_optional(args.aibom, "AIBOM")

    q = map_to_qbom(cbom, assets, sbom=sbom, aibom=aibom)
    for n in notes:
        q.issues.append(IngestionIssue(severity="warning", code="source-shape", message=n))
    # Declare the signing intent BEFORE validating: Element 11's state is written
    # into the document, and the digest must be taken over the final bytes.
    q = validate(q, signing_planned=bool(args.sign))

    doc = serialise(q)
    if args.sign:
        record = attestation.seal(doc, signer=args.sign)
        q.attestations = [record]
        doc = serialise(q)              # identical, plus the declarations block
        (out / "qbom.attestation.json").write_text(json.dumps(record, indent=2))
        print(f"  sealed: sha256 {record['value'][:16]}…")

    (out / "qbom.json").write_text(json.dumps(doc, indent=2))
    (out / "compliance-report.md").write_text(report_generator.to_markdown(q))
    (out / "compliance-report.json").write_text(
        json.dumps(report_generator.to_json(q), indent=2))

    print(f"\nWrote {out/'qbom.json'}")
    print(f"      {out/'compliance-report.md'}")
    print(f"      {out/'compliance-report.json'}")

    print("\nCERT-In Table 8:")
    for i, r in enumerate(q.element_reports, 1):
        print(f"  {i:2}. {r.element.value:30} {r.availability.value:20} {r.populated}/{r.total}")

    # Exit code reflects completeness so CI can gate on it. Partial coverage is
    # not failure — an unusable input is.
    missing = sum(1 for r in q.element_reports if r.availability == Availability.MISSING)
    print(f"\n{missing} of 11 elements missing from the supplied inputs.")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    doc = json.loads(Path(args.qbom).read_text())
    rec = json.loads(Path(args.attestation).read_text())
    ok, msg = attestation.verify(doc, rec)
    print(("OK   " if ok else "FAIL ") + msg)
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="qbom-generator", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    g = sub.add_parser("generate", help="generate a QBOM from a CBOM (+ optional SBOM/AIBOM)")
    g.add_argument("--cbom", required=True, help="CycloneDX CBOM (required primary input)")
    g.add_argument("--sbom", help="CycloneDX SBOM (optional enrichment)")
    g.add_argument("--aibom", help="CycloneDX AIBOM (optional enrichment)")
    g.add_argument("--out", default="out", help="output directory (default: out)")
    g.add_argument("--sign", metavar="SIGNER",
                   help="attach a SHA-256 integrity record naming this signer")
    g.set_defaults(func=cmd_generate)

    v = sub.add_parser("verify", help="verify a QBOM against its attestation record")
    v.add_argument("--qbom", required=True)
    v.add_argument("--attestation", required=True)
    v.set_defaults(func=cmd_verify)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
