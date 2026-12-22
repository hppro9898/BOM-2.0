"""CBOM -> Table 9 cryptographic assets (Module B).

Real scanner output comes in two shapes and this adapter reads both:

1. **Native** — `cryptoProperties` carrying `algorithmProperties`,
   `certificateProperties`, `relatedCryptoMaterialProperties` or
   `protocolProperties`. This is what CycloneDX 1.6 defines and what Table 9
   maps onto one-for-one.
2. **Property-encoded** — `cryptoProperties` carrying only `assetType`, with the
   detail in `properties[]` under a vendor prefix. Verified against the real
   cbomkit-theia output in this estate, which emits `crypto:primitive`,
   `crypto:mode`, `crypto:keysize`, `crypto:description` and `crypto:locations`.

Shape 2 is read on a best-effort basis and every value taken from it is marked
with the property it came from, because a vendor property is weaker evidence
than a schema field and an auditor is entitled to know which they are looking at.
"""
from __future__ import annotations

import re

from ..models.common import Provenance, Tracked
from ..models.crypto_asset import AssetType, CryptoAsset
from .cyclonedx_parser import ParsedBom

# Vendor property names observed in real cbomkit-theia output in this estate.
VENDOR_PROPERTY_PREFIXES = ("crypto:",)

# Key material that must never be copied into the QBOM, whatever the input says.
# CycloneDX can carry the key itself in relatedCryptoMaterialProperties.value;
# the brief forbids storing it, so it is dropped at the boundary rather than
# filtered later — nothing downstream ever sees it.
SECRET_MATERIAL_TYPES = {"private-key", "secret-key", "password", "shared-secret", "seed"}


def _props(component: dict) -> dict[str, str]:
    out: dict[str, str] = {}
    for p in component.get("properties") or []:
        if isinstance(p, dict) and isinstance(p.get("name"), str):
            out[p["name"]] = p.get("value")
    return out


def _prov(bom: ParsedBom, component: dict, path: str) -> Provenance:
    return Provenance(
        source_tool=bom.producer or "unknown", source_file=bom.path,
        source_bom_serial=bom.serial_number, source_bom_ref=component.get("bom-ref"),
        source_path=path,
    )


def _take(bom: ParsedBom, component: dict, container: dict | None,
          key: str, path: str) -> Tracked:
    """Read one native CycloneDX field."""
    if not isinstance(container, dict) or key not in container:
        return Tracked.absent(_prov(bom, component, path),
                              note="field not present in source BOM")
    return Tracked.found(container.get(key), _prov(bom, component, path))


def _take_prop(bom: ParsedBom, component: dict, props: dict[str, str],
               name: str) -> Tracked:
    """Read one vendor property (shape 2), flagged as such."""
    if name not in props:
        return Tracked.absent(_prov(bom, component, f"properties[{name}]"),
                              note="vendor property not present")
    t = Tracked.found(props.get(name), _prov(bom, component, f"properties[{name}]"))
    if t.present and t.provenance:
        t.provenance.note = "vendor property, not a CycloneDX schema field"
    return t


_KEYSIZE_RE = re.compile(r"(\d{3,5})[- ]?bit", re.I)


def extract_crypto_assets(bom: ParsedBom) -> tuple[list[CryptoAsset], list[str]]:
    """Return every cryptographic asset in the BOM, plus notes about what the
    producer did not give us."""
    assets: list[CryptoAsset] = []
    notes: list[str] = []
    native_count = 0
    property_count = 0

    for comp in bom.components:
        cp = comp.get("cryptoProperties")
        if not isinstance(cp, dict):
            continue    # not a cryptographic asset; SBOM components land here

        raw_type = cp.get("assetType")
        try:
            at = AssetType(raw_type)
        except ValueError:
            notes.append(f"component {comp.get('bom-ref')!r}: unrecognised assetType "
                         f"{raw_type!r}; kept with its type recorded verbatim")
            at = None

        props = _props(comp)
        asset = CryptoAsset(
            bom_ref=comp.get("bom-ref") or comp.get("name") or f"anon-{len(assets)}",
            provenance=_prov(bom, comp, "component"),
        )
        asset.name = Tracked.found(comp.get("name"), _prov(bom, comp, "component.name"))
        asset.asset_type = (Tracked.found(at.value if at else raw_type,
                                          _prov(bom, comp, "cryptoProperties.assetType"))
                            if raw_type is not None
                            else Tracked.absent(_prov(bom, comp, "cryptoProperties.assetType")))
        asset.oid = _take(bom, comp, cp, "oid", "cryptoProperties.oid")

        algo = cp.get("algorithmProperties")
        cert = cp.get("certificateProperties")
        mat = cp.get("relatedCryptoMaterialProperties")
        proto = cp.get("protocolProperties")
        if any(isinstance(x, dict) for x in (algo, cert, mat, proto)):
            native_count += 1
        elif props:
            property_count += 1

        # --- Table 9: Algorithms -------------------------------------------
        asset.primitive = _take(bom, comp, algo, "primitive",
                                "cryptoProperties.algorithmProperties.primitive")
        asset.mode = _take(bom, comp, algo, "mode",
                           "cryptoProperties.algorithmProperties.mode")
        asset.crypto_functions = _take(bom, comp, algo, "cryptoFunctions",
                                       "cryptoProperties.algorithmProperties.cryptoFunctions")
        asset.classical_security_level = _take(
            bom, comp, algo, "classicalSecurityLevel",
            "cryptoProperties.algorithmProperties.classicalSecurityLevel")

        # --- Table 9: Keys --------------------------------------------------
        asset.key_id = _take(bom, comp, mat, "id",
                             "cryptoProperties.relatedCryptoMaterialProperties.id")
        asset.key_state = _take(bom, comp, mat, "state",
                                "cryptoProperties.relatedCryptoMaterialProperties.state")
        asset.key_size = _take(bom, comp, mat, "size",
                               "cryptoProperties.relatedCryptoMaterialProperties.size")
        asset.creation_date = _take(bom, comp, mat, "creationDate",
                                    "cryptoProperties.relatedCryptoMaterialProperties.creationDate")
        asset.activation_date = _take(bom, comp, mat, "activationDate",
                                      "cryptoProperties.relatedCryptoMaterialProperties.activationDate")
        if isinstance(mat, dict) and mat.get("type") in SECRET_MATERIAL_TYPES and mat.get("value"):
            notes.append(f"component {asset.bom_ref!r}: source BOM carried secret key "
                         f"material inline; it was discarded and never written to the QBOM")

        # --- Table 9: Protocols ---------------------------------------------
        asset.protocol_version = _take(bom, comp, proto, "version",
                                       "cryptoProperties.protocolProperties.version")
        asset.cipher_suites = _take(bom, comp, proto, "cipherSuites",
                                    "cryptoProperties.protocolProperties.cipherSuites")

        # --- Table 9: Certificates -------------------------------------------
        for attr, key in (("subject_name", "subjectName"), ("issuer_name", "issuerName"),
                          ("not_valid_before", "notValidBefore"),
                          ("not_valid_after", "notValidAfter"),
                          ("signature_algorithm_ref", "signatureAlgorithmRef"),
                          ("subject_public_key_ref", "subjectPublicKeyRef"),
                          ("certificate_format", "certificateFormat"),
                          ("certificate_extension", "certificateExtension")):
            setattr(asset, attr, _take(bom, comp, cert, key,
                                       f"cryptoProperties.certificateProperties.{key}"))

        # --- shape 2 fallback -------------------------------------------------
        # Only fills fields the schema path left MISSING, so a native value is
        # never overwritten by a weaker vendor property.
        if props:
            if not asset.primitive.present:
                asset.primitive = _take_prop(bom, comp, props, "crypto:primitive")
            if not asset.mode.present:
                asset.mode = _take_prop(bom, comp, props, "crypto:mode")
            if not asset.key_size.present:
                asset.key_size = _take_prop(bom, comp, props, "crypto:keysize")
            # A free-text description is evidence, not a Table 9 field: mine it
            # for key size only, and only when nothing better exists.
            if not asset.key_size.present:
                desc = props.get("crypto:description") or ""
                m = _KEYSIZE_RE.search(desc)
                if m:
                    t = Tracked.found(m.group(1),
                                      _prov(bom, comp, "properties[crypto:description]"))
                    if t.provenance:
                        t.provenance.note = "parsed from free-text description, not a schema field"
                    asset.key_size = t

        assets.append(asset)

    # Report the shape split whenever any asset was property-encoded. A BOM is
    # often MIXED (observed: 10 of 187 assets native, the rest property-only),
    # so an all-or-nothing test would stay silent on exactly the file whose
    # evidence quality varies asset by asset.
    if property_count:
        notes.append(
            f"source shape: {native_count} of {len(assets)} cryptographic assets carry "
            f"native CycloneDX property objects; {property_count} carry only `assetType` "
            f"plus vendor `crypto:*` properties. Table 9 fields absent from the latter are "
            f"missing in the source, not dropped here")
    return assets, notes
