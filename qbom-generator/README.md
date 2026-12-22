# QBOM Generator

Generates a **Quantum Bill of Materials** from a CycloneDX **CBOM**, mapped to the
*CERT-In Technical Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM, Version 2.0,
dated 09.07.2025* — Section 8.3, **Table 8** (11 minimum QBOM elements) and
**Table 9** (cryptographic asset elements).

**Phase 1 is implemented**: CycloneDX ingestion, CBOM extraction, quantum
classification, Table 8/9 mapping, completeness reporting, CycloneDX output and
integrity sealing. SBOM/AIBOM enrichment is wired through the same path.

---

## Relation to the BOM-2.0 web build

This is a standalone command-line tool, added as a **reference for the backend
team**. The web build does not call it. Both turn a CBOM into a CycloneDX 1.6 QBOM,
but they were written separately. Differences to settle before either becomes the
product behaviour:

| | This generator | BOM-2.0 web build |
|---|---|---|
| MD5, SHA-1, RC4, 3DES | Not applicable + classically weak | Weakened + classically weak |
| RSA / EC with unclear use | Needs review | Vulnerable, both replacements shown |
| Priority P1–P4 and migration status | Not calculated | Calculated per application |
| Property namespace in the export | `certin:qbom:` | `motadata:qbom:` |

The rules are in `rules/pqc-rules-pack.json`.

---

## Quick start

```bash
python3 -m venv .venv && ./.venv/bin/pip install -r requirements.txt

# CBOM-only generation (the Phase 1 workflow)
./.venv/bin/python main.py generate --cbom input/sample-cbom.cdx.json --out out/sample --sign "you@org"

# verify the sealed document later
./.venv/bin/python main.py verify --qbom out/sample/qbom.json --attestation out/sample/qbom.attestation.json

./.venv/bin/python -m pytest tests/ -q
```

Tests that need a real CBOMkit-theia scan are skipped unless you set
`QBOM_REAL_CBOM` (a CBOM with native CycloneDX fields) or `QBOM_PROPERTY_CBOM`
(an older one that only carries `crypto:*` properties). `app.py` is an optional web page: install `streamlit` and
`pandas`, then run `streamlit run app.py`.

Optional enrichment uses the same command: `--sbom trivy.cdx.json --aibom airom.cdx.json`.

Outputs: `qbom.json` (CycloneDX 1.6), `compliance-report.md`, `compliance-report.json`,
and `qbom.attestation.json` when `--sign` is given.

---

## What was verified before any code was written

The brief required checking the primary sources rather than trusting a summary.

| Claim | Status |
|---|---|
| CERT-In guidelines v2.0 dated 09.07.2025 exist | **Verified** — cover page reads "Version 2.0 Dated 09.07.2025" |
| Table 8 lists 11 QBOM elements | **Verified** — extracted from the PDF, pages 45–46 |
| Element names | **Corrected** — element 3 is "Vendor **&** Origin Information" |
| Table 9 covers Algorithms, Keys, Protocols, Certificates | **Verified** — pages 46–49 |
| CycloneDX 1.6 `cryptoProperties` field names | **Verified** against `schemas/bom-1.6.schema.json` (official) |

Source: `https://www.cert-in.org.in/PDF/TechnicalGuidelines-on-SBOM,QBOM&CBOM,AIBOM_and_HBOM_ver2.0.pdf`

**Table 9 maps almost one-for-one onto CycloneDX 1.6 `cryptoProperties`** — the
certificate row is an exact field-name match. That mapping is declared in
`qbom/models/crypto_asset.py::CERTIN_TABLE9` and every compliance report prints it,
so an assessor can check the mapping without reading the code.

---

## Design rules

**1. A field that was not found is not a field with an empty value.**
Every mapped value is a `Tracked`: value, availability state, discovery method and
provenance. Producers emit `""` for "not determined" — observed in real
cbomkit-theia output — and that is recorded as MISSING, never as a populated field.

**2. Nothing is invented.** The generator fills what the inputs support and reports
the rest. A CBOM-only run legitimately leaves Hardware, Software Dependencies and
Environmental Impact empty; the report marks them *not applicable for these inputs*
and names the module that would fill them.

**3. The report never says "compliant".** It says what was found, from which file,
with which SHA-256. Compliance is an assessor's judgement.

**4. Not everything is a quantum asset.** Classification separates
quantum-vulnerable (Shor), post-quantum (FIPS 203/204/205), reduced-margin
symmetric (Grover), classically weak, and not-quantum-relevant. A crypto *library*
(`openssl`) is classified UNKNOWN with the reason recorded — it proves crypto is
present, not which primitive is used.

**5. Secret material never enters the QBOM.** Private keys, secret keys and
passwords carried inline in `relatedCryptoMaterialProperties.value` are dropped at
ingest, before anything downstream sees them, and the drop is noted.

---

## Two real-world findings worth knowing

**Real CBOMs are often not natively encoded.** Against the two real cbomkit-theia
scans in this estate, 10 of 187 assets carried native CycloneDX property objects;
the other 177 carried only `assetType` plus vendor `crypto:*` properties. The
adapter reads both shapes, prefers the schema field, and marks anything taken from
a vendor property as weaker evidence. Every run reports the split.

The practical consequence: on a real scan, **384 of 1,765 required Table 9 fields
were present**. That is a finding about scanner output, not a defect here, and it
is exactly what a CERT-In assessment needs to surface.

**Composite algorithm names carry two findings.** `SHA1withRSA` is both
classically broken *and* Shor-vulnerable. Filing it under one label would
undercount the PQC migration inventory, so assets carry a primary class plus
secondary findings. Conversely `ML-DSA-65` contains the substring `DSA` and
`SLH-DSA-SHA2-128s` contains `SHA2` — those are naming artifacts, suppressed by
match-span overlap. A genuine hybrid (`X25519MLKEM768`) has disjoint spans and
correctly reports both halves.

---

## QBOM extension profile

Table 8 asks for things CycloneDX has no native field for. Those are emitted as
`properties[]` under the declared namespace **`certin:qbom:`** — a supported
extension point — never as invented top-level keys. Generated documents validate
clean against the official CycloneDX 1.6 schema (enforced by a test).

| Property | Meaning |
|---|---|
| `certin:qbom:element.<name>` | A Table 8 element value |
| `certin:qbom:element.<name>.availability` | `available` / `partially-available` / `missing` / `not-applicable` |
| `certin:qbom:element.<name>.discovery` | `automatically-discovered` / `manually-supplied` / `not-obtained` |
| `certin:qbom:element.<name>.note` | Why a value is absent |
| `certin:qbom:quantumClass` | Classification of a cryptographic asset |
| `certin:qbom:classificationReason` | Why that class was assigned |
| `certin:qbom:alsoClass` | Secondary finding on a composite algorithm |
| `certin:qbom:observed.*` | A producer-reported value that does not belong to this asset type's CycloneDX sub-object, kept with its provenance |
| `certin:qbom:source.*` | Originating BOM serial, bom-ref and file |
| `certin:qbom:compliance.*` | Per-element state, mirrored into the document |

Cryptographic assets themselves go out as native `components[].cryptoProperties`,
and each sub-object is emitted **only for its own `assetType`** — a certificate
never receives `relatedCryptoMaterialProperties`, because a certificate is not key
material; its key is reached through `subjectPublicKeyRef`.

---

## Layout

```
qbom/
  models/      common.py (Tracked/Provenance)  crypto_asset.py (Table 9)  qbom.py (Table 8)
  ingestion/   cyclonedx_parser.py             cbom_adapter.py
  core/        classifier.py  qbom_mapper.py   compliance_validator.py
  output/      cyclonedx_serializer.py  report_generator.py  attestation.py
  discovery/   (Phase 3 — quantum hardware / software / communication)
schemas/       bom-1.6.schema.json (official CycloneDX)
input/         sample-cbom.cdx.json (synthetic)
tests/         test_phase1.py
main.py
```

Two deviations from the suggested structure, both deliberate:
- The brief lists `output/` twice — once as a data directory, once as a code
  package. Code lives in `qbom/output/`; generated artifacts go to `out/`.
- Code sits under a `qbom/` package so imports are unambiguous.

---

## Phase status

| Phase | Scope | Status |
|---|---|---|
| 1 | CycloneDX ingestion and CBOM extraction | **Done** |
| 2 | PQC / quantum-vulnerable classification | **Done** |
| 3 | Quantum hardware, software, communication discovery | Not started — `qbom/discovery/` |
| 4 | CERT-In QBOM mapping | **Done** (Table 8 + Table 9) |
| 5 | QBOM generation and validation | **Done** |
| 6 | SBOM / AIBOM enrichment | Partial — ingestion and Software Dependencies wired; AIBOM is traced but not yet mapped |
| 7 | Dashboard, API, real digital signatures | Not started |

**Known limitations, stated plainly**

- Element 11 is satisfied by a SHA-256 **integrity record**, not a digital
  signature. The record says `"signed": false`. Real signing (Sigstore/Cosign or
  organisational PKI) is Phase 7.
- No vulnerability database is consulted. Element 10 carries through whatever
  `vulnerabilities[]` the source BOMs contained; absence of records is not
  evidence of absence of vulnerabilities, and the report says so.
- Asset correlation (Module F) currently preserves every asset by `bom-ref`
  without cross-BOM merging — deliberately, since the brief forbids merging on
  name alone. PURL/CPE correlation arrives with Phase 6.
- No quantum hardware is claimed. Installing Qiskit does not mean a QPU exists,
  and nothing in this code infers one.
