"""PQC Rules Engine — the Python twin of the portal's ``pqcRules.ts``.

Both read the same rules pack (``rules/pqc-rules-pack.json`` here, a byte-identical
copy of the portal's ``pqcRulesPack.json`` — ``tests/test_pqc_rules.py`` fails if the
two drift). The algorithm below must stay step-for-step identical to the TypeScript:

1. Derive Used For: primitive → cryptoFunctions → asset type → algorithm name.
   A primitive that says Key exchange while the functions say sign (or the reverse)
   is a conflict and becomes Needs review (correction C-5).
2. Try every rule in order. A rule takes the first occurrence of its pattern that
   does not overlap text an earlier rule already took, and only when its usedFor and
   key-size conditions hold. Rules sharing an ``exclusiveGroup`` are alternatives for
   one family: after one matches, the rest of the group is skipped.
3. Status = the worst status found. classicallyWeak = any finding is weak. The
   replacement comes from the finding that set the status; ``@byUsedFor`` resolves
   through ``replacementsByUsedFor``.

No algorithm is named in this file — change the pack, not the code.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

PACK_PATH = Path(__file__).resolve().parents[2] / "rules" / "pqc-rules-pack.json"
PACK: dict = json.loads(PACK_PATH.read_text(encoding="utf-8"))

BY_USED_FOR = "@byUsedFor"
RULES_VERSION: str = PACK["version"]
ORDER: list[str] = PACK["evaluation"]["statusOrderWorstFirst"]
READY: set[str] = set(PACK["evaluation"]["readyStatuses"])
_RULES = [(r, re.compile(r["pattern"], re.I)) for r in PACK["rules"]]
_NAME_RULES = [(re.compile(r["pattern"], re.I), r["usedFor"]) for r in PACK["usedFor"]["byName"]["rules"]]
_LIBRARY = re.compile(PACK["libraryHints"]["pattern"], re.I)
_REPLACE: dict = PACK["replacementsByUsedFor"]


@dataclass
class PqcFinding:
    rule_id: str
    origin: str
    matched: str
    status: str
    classically_weak: bool
    shor_family: bool
    note: str


@dataclass
class PqcVerdict:
    status: str
    classically_weak: bool
    shor_family: bool
    used_for: str
    used_for_source: str
    nist_quantum_level: Optional[int]
    replace_with: Optional[str]
    replace_with_alt: Optional[str]
    reference: Optional[str]
    replacements: list[str] = field(default_factory=list)
    findings: list[PqcFinding] = field(default_factory=list)
    why: str = ""
    evidence: str = "—"
    rules_version: str = RULES_VERSION

    @property
    def rule_ids(self) -> list[str]:
        return [f.rule_id for f in self.findings]


def derive_used_for(asset_type: str, primitive: Optional[str], crypto_functions: Optional[list[str]],
                    evidence: str) -> tuple[str, str]:
    fns = [f.lower() for f in (crypto_functions or [])]
    from_primitive = PACK["usedFor"]["byPrimitive"].get(primitive.lower()) if primitive else None
    if from_primitive:
        c = PACK["usedFor"]["conflict"]
        clash = ((from_primitive == "Key exchange" and any(f in c["keyExchangeWith"] for f in fns))
                 or (from_primitive == "Signing" and any(f in c["signingWith"] for f in fns)))
        return ("Needs review", "conflict") if clash else (from_primitive, "primitive")
    if fns:
        hits = []
        for r in PACK["usedFor"]["byCryptoFunctions"]:
            if any(f in fns for f in r["any"]) and r["usedFor"] not in hits:
                hits.append(r["usedFor"])
        if len(hits) == 1:
            return hits[0], "cryptoFunctions"
        if len(hits) > 1:
            return "Needs review", "conflict"
    by_type = PACK["usedFor"]["byAssetType"].get(asset_type)
    if by_type:
        return by_type, "asset type"
    for rx, used_for in _NAME_RULES:
        if rx.search(evidence):
            return used_for, "algorithm name"
    return "Needs review", "none"


def _worse(a: str, b: str) -> str:
    return a if ORDER.index(a) <= ORDER.index(b) else b


def _replacement_for(rule: dict, used_for: str) -> tuple[Optional[str], Optional[str], Optional[str]]:
    if rule.get("replaceWith") != BY_USED_FOR:
        return rule.get("replaceWith"), rule.get("replaceWithAlt"), rule.get("reference")
    x = _REPLACE.get(used_for) or _REPLACE["Needs review"]
    return x["replaceWith"], x["replaceWithAlt"], x["reference"]


def classify_crypto(asset_type: str, evidence: str, primitive: Optional[str] = None,
                    crypto_functions: Optional[list[str]] = None, key_size: Optional[int] = None,
                    nist_quantum_level: Optional[int] = None) -> PqcVerdict:
    evidence = (evidence or "").strip()
    used_for, source = derive_used_for(asset_type, primitive, crypto_functions, evidence)
    base = dict(used_for=used_for, used_for_source=source, evidence=evidence or "—")

    if not evidence:
        return PqcVerdict(status="Needs review", classically_weak=False, shor_family=False,
                          nist_quantum_level=nist_quantum_level, replace_with=None, replace_with_alt=None,
                          reference=None, why="The CBOM named no algorithm for this asset", **base)

    taken: list[tuple[int, int]] = []
    groups_done: set[str] = set()
    found: list[tuple[dict, PqcFinding, Optional[str]]] = []

    for rule, rx in _RULES:
        group = rule.get("exclusiveGroup")
        if group and group in groups_done:
            continue
        for m in rx.finditer(evidence):
            lo, hi = m.span()
            if lo == hi or any(lo < h and l < hi for l, h in taken):
                continue
            param = next((g for g in m.groups() if g is not None), None)
            size = int(param) if (rule.get("paramIsKeySize") and param) else key_size
            if rule.get("usedFor") and used_for not in rule["usedFor"]:
                break
            if rule.get("minKeySize") is not None and (size is None or size < rule["minKeySize"]):
                break
            if rule.get("maxKeySize") is not None and (size is None or size > rule["maxKeySize"]):
                break
            taken.append((lo, hi))
            if group:
                groups_done.add(group)
            found.append((rule, PqcFinding(
                rule_id=rule["id"], origin=rule["origin"], matched=m.group(0), status=rule["status"],
                classically_weak=rule["classicallyWeak"], shor_family=rule["shorFamily"], note=rule["note"]),
                param if param is not None else (str(size) if size is not None else None)))
            break

    if not found:
        lib = bool(_LIBRARY.search(evidence))
        return PqcVerdict(status="Needs review", classically_weak=False, shor_family=False,
                          nist_quantum_level=nist_quantum_level, replace_with=None, replace_with_alt=None,
                          reference=None,
                          why=PACK["libraryHints"]["note"] if lib else f'No rule recognised "{evidence}"', **base)

    status = found[0][1].status
    for _, f, _ in found[1:]:
        status = _worse(status, f.status)
    lead_rule, lead, lead_param = next(x for x in found if x[1].status == status)
    rep, alt, ref = _replacement_for(lead_rule, used_for)
    replacements: list[str] = []
    for rule, f, _ in found:
        if f.status not in ("Safe", "Hybrid") or f.classically_weak:
            r = _replacement_for(rule, used_for)[0]
            if r and r not in replacements:
                replacements.append(r)

    by_param = lead_rule.get("nistQuantumLevelByParam")
    rule_level = by_param.get(lead_param) if (by_param and lead_param is not None) else lead_rule.get("nistQuantumLevel")

    return PqcVerdict(
        status=status,
        classically_weak=any(f.classically_weak for _, f, _ in found),
        shor_family=any(f.shor_family for _, f, _ in found),
        nist_quantum_level=nist_quantum_level if nist_quantum_level is not None else rule_level,
        replace_with=rep or (replacements[0] if replacements else None),
        replace_with_alt=alt,
        reference=ref,
        replacements=replacements,
        findings=[f for _, f, _ in found],
        why=lead.note,
        **base,
    )


def is_ready(v: PqcVerdict) -> bool:
    """Correction C-4: classically weak never counts as ready, whatever its status."""
    return v.status in READY and not v.classically_weak


def readiness_pct(vs: list[PqcVerdict]) -> Optional[int]:
    counted = [v for v in vs if v.status != "Not applicable" or v.classically_weak]
    if not counted:
        return None
    # half-up, as JavaScript Math.round does — Python round() is banker's rounding
    return int(100 * sum(1 for v in counted if is_ready(v)) / len(counted) + 0.5)
