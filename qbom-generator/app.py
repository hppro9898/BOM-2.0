"""QBOM generator dashboard (spec section 7).

Deliberately a thin shell over the same library the CLI uses: generation,
classification and validation all happen in `qbom/`, so the UI cannot drift
from the CLI or report a number the CLI would not.
"""
from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone

import pandas as pd
import streamlit as st

from qbom.core.classifier import classify_all
from qbom.core.compliance_validator import table9_coverage, validate
from qbom.core.qbom_mapper import map_to_qbom
from qbom.ingestion.cbom_adapter import extract_crypto_assets
from qbom.ingestion.cyclonedx_parser import load_bom
from qbom.models.common import Availability
from qbom.output import attestation, report_generator
from qbom.output.cyclonedx_serializer import serialise

st.set_page_config(page_title="QBOM Generator", page_icon="⚛", layout="wide")

SCRATCH = os.path.join(tempfile.gettempdir(), "qbom-uploads")
STATE_COLOUR = {
    Availability.AVAILABLE: "#22A06B",
    Availability.PARTIALLY_AVAILABLE: "#D97706",
    Availability.MISSING: "#DC2626",
    Availability.NOT_APPLICABLE: "#7B8FA5",
}


def _save(upload, name: str) -> str | None:
    """Streamlit hands us bytes; the parser works on paths so it can hash and
    cite the file the same way the CLI does."""
    if upload is None:
        return None
    import os
    os.makedirs(SCRATCH, exist_ok=True)
    path = os.path.join(SCRATCH, f"{name}-{upload.name}")
    with open(path, "wb") as f:
        f.write(upload.getbuffer())
    return path


st.title("Quantum Bill of Materials generator")
st.caption("CERT-In Technical Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM — "
           "Version 2.0, dated 09.07.2025 · Section 8.3, Tables 8 and 9")

# ---------------------------------------------------------------- sidebar --
with st.sidebar:
    st.header("Inputs")
    cbom_f = st.file_uploader("CBOM — required", type=["json"],
                              help="CycloneDX 1.6+ cryptographic BOM, e.g. from cbomkit-theia")
    sbom_f = st.file_uploader("SBOM — optional", type=["json"], help="e.g. Trivy CycloneDX output")
    aibom_f = st.file_uploader("AIBOM — optional", type=["json"], help="e.g. AIROM CycloneDX output")

    st.divider()
    st.subheader("Manual input")
    st.caption("Facts no BOM can carry. Recorded as *manually supplied*, never "
               "presented as a scanner finding.")
    m_model = st.text_input("Model name", placeholder="e.g. QKD-NODE-01")
    m_version = st.text_input("Version")
    m_vendor = st.text_input("Vendor")
    m_origin = st.text_input("Origin of manufacture", placeholder="e.g. India")
    m_env = st.text_input("Environmental impact", placeholder="e.g. 4.2 kW average draw")

    st.markdown("**Quantum hardware**")
    hw_df = st.data_editor(
        pd.DataFrame([{"name": "", "type": "QPU", "vendor": "", "identifier": ""}]),
        num_rows="dynamic", use_container_width=True, key="hw",
        column_config={"type": st.column_config.SelectboxColumn(
            options=["QPU", "Quantum processor", "Quantum simulator", "Quantum sensor",
                     "Quantum networking device", "QKD device", "QRNG"])})
    st.caption("Listing an SDK does not mean a QPU is deployed — add hardware only "
               "if the device physically exists.")

    st.divider()
    signer = st.text_input("Seal as", value="", placeholder="you@org — leave blank to skip")
    go = st.button("Generate QBOM", type="primary", use_container_width=True,
                   disabled=cbom_f is None)

if cbom_f is None:
    st.info("Upload a CBOM to begin. A CBOM alone is enough — SBOM and AIBOM only add "
            "enrichment, and the report will say which elements they would have filled.")
    st.stop()

if not go and "qbom" not in st.session_state:
    st.info("Inputs ready. Press **Generate QBOM**.")
    st.stop()

# -------------------------------------------------------------- generate --
if go:
    cbom = load_bom(_save(cbom_f, "cbom"))
    errs = [i for i in cbom.issues if i.severity == "error"]
    if errs:
        st.error("CBOM rejected:\n" + "\n".join(f"- `{i.code}` {i.message}" for i in errs))
        st.stop()

    assets, notes = extract_crypto_assets(cbom)
    assets = classify_all(assets)

    sbom = aibom = None
    for f, name, setter in ((sbom_f, "sbom", "sbom"), (aibom_f, "aibom", "aibom")):
        if f is None:
            continue
        b = load_bom(_save(f, name))
        if not b.ok:
            st.warning(f"{name.upper()} ignored: "
                       + "; ".join(i.message for i in b.issues if i.severity == "error"))
        elif name == "sbom":
            sbom = b
        else:
            aibom = b

    hardware = [r for r in hw_df.to_dict("records") if (r.get("name") or "").strip()]
    manual = {"model_name": m_model, "version": m_version, "vendor": m_vendor,
              "origin": m_origin, "environmental_impact": m_env, "hardware": hardware}

    q = map_to_qbom(cbom, assets, sbom=sbom, aibom=aibom, manual=manual)
    q = validate(q, signing_planned=bool(signer.strip()))
    doc = serialise(q)
    record = None
    if signer.strip():
        record = attestation.seal(doc, signer=signer.strip())
        q.attestations = [record]
        doc = serialise(q)

    st.session_state.update(qbom=q, doc=doc, record=record, notes=notes)

q = st.session_state["qbom"]
doc = st.session_state["doc"]
record = st.session_state.get("record")
notes = st.session_state.get("notes", [])
all_assets = q.crypto_assets + q.protocols

for n in notes:
    st.warning(n, icon="⚠")

# ------------------------------------------------------------------ KPIs --
c1, c2, c3, c4 = st.columns(4)
cov = table9_coverage(q)
t9_tot = sum(f["present"] + f["absent"] for b in cov.values() for f in b["fields"].values())
t9_pre = sum(f["present"] for b in cov.values() for f in b["fields"].values())
missing = sum(1 for r in q.element_reports if r.availability == Availability.MISSING)
qv = sum(1 for a in all_assets if a.is_quantum_vulnerable())
pq = sum(1 for a in all_assets if a.is_post_quantum())

c1.metric("Cryptographic assets", len(all_assets))
c2.metric("Table 9 field coverage", f"{round(100*t9_pre/t9_tot) if t9_tot else 0}%",
          f"{t9_pre} of {t9_tot} fields")
c3.metric("Quantum-vulnerable", qv, f"{pq} post-quantum",
          delta_color="inverse" if qv else "off")
c4.metric("Table 8 elements missing", f"{missing} / 11",
          delta_color="inverse" if missing else "off")

tabs = st.tabs(["CERT-In Table 8", "Cryptographic assets", "Quantum classification",
                "Table 9 coverage", "Downloads"])

# --------------------------------------------------- Table 8 completeness --
with tabs[0]:
    st.subheader("Minimum QBOM elements")
    st.caption("This states what the inputs contained. It is not a declaration of "
               "compliance — an assessor decides that.")
    st.dataframe(pd.DataFrame([{
        "#": i, "Element": r.element.value, "State": r.availability.value,
        "Discovery": r.discovery, "Populated": f"{r.populated}/{r.total}",
        "Notes": r.detail or "—"} for i, r in enumerate(q.element_reports, 1)]),
        use_container_width=True, hide_index=True)

    todo = [r for r in q.element_reports
            if r.availability in (Availability.MISSING, Availability.PARTIALLY_AVAILABLE)]
    if todo:
        st.subheader("What is still required")
        for r in todo:
            st.markdown(f"- **{r.element.value}** — {r.availability.value}. {r.detail}")

# ------------------------------------------------------ cryptographic assets --
with tabs[1]:
    rows = [{"Name": a.name.value, "Asset type": a.asset_type.value,
             "Quantum class": a.quantum_class.value,
             "Primitive": a.primitive.value or "—", "Key size": a.key_size.value or "—",
             "OID": a.oid.value or "—", "bom-ref": a.bom_ref} for a in all_assets]
    df = pd.DataFrame(rows)
    pick = st.multiselect("Filter by quantum class",
                          sorted(df["Quantum class"].unique()) if not df.empty else [])
    st.dataframe(df[df["Quantum class"].isin(pick)] if pick else df,
                 use_container_width=True, hide_index=True, height=420)

# -------------------------------------------------------- classification --
with tabs[2]:
    import collections
    counts = collections.Counter(a.quantum_class.value for a in all_assets)
    left, right = st.columns([1, 2])
    with left:
        st.bar_chart(pd.DataFrame({"assets": counts}).sort_values("assets", ascending=False))
    with right:
        st.caption("`unknown` means the source BOM named no primitive — it does **not** "
                   "mean the asset is safe.")
        st.dataframe(pd.DataFrame(
            [{"Name": a.name.value, "Class": a.quantum_class.value,
              "Why": a.classification_reason,
              "Also": ", ".join(c.value for c in a.also_classes) or "—"}
             for a in all_assets], ), use_container_width=True, hide_index=True, height=380)
    if pq == 0 and all_assets:
        st.warning("No post-quantum algorithms were found in this inventory.", icon="⚠")

# ------------------------------------------------------- Table 9 coverage --
with tabs[3]:
    st.caption("Of the fields CERT-In requires per asset type, how many the source "
               "BOM actually carried. A low number describes the scanner output.")
    for at, bucket in sorted(cov.items()):
        with st.expander(f"`{at}` — {bucket['assets']} assets", expanded=True):
            st.dataframe(pd.DataFrame([
                {"Table 9 field": k,
                 "CycloneDX source": bucket["certin_mapping"].get(k, "— no native field —"),
                 "Present": v["present"], "Absent": v["absent"]}
                for k, v in bucket["fields"].items()]),
                use_container_width=True, hide_index=True)

# ---------------------------------------------------------------- downloads --
with tabs[4]:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    a, b, c = st.columns(3)
    a.download_button("QBOM (CycloneDX 1.6)", json.dumps(doc, indent=2),
                      f"qbom-{stamp}.json", "application/json", use_container_width=True)
    b.download_button("Compliance report (Markdown)", report_generator.to_markdown(q),
                      f"compliance-report-{stamp}.md", "text/markdown", use_container_width=True)
    c.download_button("Compliance report (JSON)",
                      json.dumps(report_generator.to_json(q), indent=2),
                      f"compliance-report-{stamp}.json", "application/json",
                      use_container_width=True)
    if record:
        st.download_button("Attestation record", json.dumps(record, indent=2),
                           f"qbom-attestation-{stamp}.json", "application/json")
        st.success(f"Sealed · SHA-256 `{record['value']}`")
        st.caption(record["note"])
    else:
        st.info("Not sealed. Enter a signer in the sidebar to attach an integrity record.")

    with st.expander("Preview the QBOM"):
        st.json(doc, expanded=False)
