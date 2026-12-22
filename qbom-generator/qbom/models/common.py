"""Shared value types.

The single most important rule in this codebase: **a field that was not found is
not a field with an empty value.** CERT-In's Table 8 asks an organisation to
declare what it knows; a generator that silently writes "" or "unknown" into a
required element turns an absence of evidence into a false claim of coverage.

Every mapped value is therefore carried as a `Tracked` value: the value itself
(possibly None), *why* it has that value, and where it came from.
"""
from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Availability(str, Enum):
    """How completely an element could be populated (CERT-In reporting states)."""

    AVAILABLE = "available"
    PARTIALLY_AVAILABLE = "partially-available"
    MISSING = "missing"
    NOT_APPLICABLE = "not-applicable"


class Discovery(str, Enum):
    """How a value was obtained. Orthogonal to availability: a value is both
    *available* and *automatically discovered*, so the two are not one enum."""

    AUTOMATICALLY_DISCOVERED = "automatically-discovered"
    MANUALLY_SUPPLIED = "manually-supplied"
    NOT_OBTAINED = "not-obtained"


class Provenance(BaseModel):
    """Where a value came from, so every claim in the QBOM is traceable back to
    the file that produced it (Module E: 'all enrichment must be traceable')."""

    source_tool: str | None = None          # e.g. "cbomkit-theia"
    source_file: str | None = None
    source_bom_serial: str | None = None    # serialNumber of the originating BOM
    source_bom_ref: str | None = None       # bom-ref of the originating component
    source_path: str | None = None          # JSON path within that component
    note: str | None = None


class Tracked(BaseModel):
    """A single mapped value plus its evidence trail."""

    value: Any = None
    availability: Availability = Availability.MISSING
    discovery: Discovery = Discovery.NOT_OBTAINED
    provenance: Provenance | None = None

    @classmethod
    def found(cls, value: Any, provenance: Provenance,
              discovery: Discovery = Discovery.AUTOMATICALLY_DISCOVERED) -> "Tracked":
        """A real value. Empty strings and empty lists are *not* real values —
        producers emit `""` for 'I did not determine this' (observed in real
        cbomkit-theia output), and treating that as present would overstate
        coverage."""
        if value is None or value == "" or value == [] or value == {}:
            return cls.absent(provenance, note="producer emitted an empty value")
        return cls(value=value, availability=Availability.AVAILABLE,
                   discovery=discovery, provenance=provenance)

    @classmethod
    def absent(cls, provenance: Provenance | None = None, note: str | None = None) -> "Tracked":
        p = provenance.model_copy(update={"note": note}) if provenance and note else provenance
        return cls(value=None, availability=Availability.MISSING,
                   discovery=Discovery.NOT_OBTAINED, provenance=p)

    @classmethod
    def not_applicable(cls, note: str | None = None) -> "Tracked":
        return cls(value=None, availability=Availability.NOT_APPLICABLE,
                   discovery=Discovery.NOT_OBTAINED,
                   provenance=Provenance(note=note) if note else None)

    @property
    def present(self) -> bool:
        return self.availability == Availability.AVAILABLE


class IngestionIssue(BaseModel):
    """A problem with an input file. Collected rather than raised so one bad
    component does not abort a whole run (Module A: 'report invalid input')."""

    severity: str = Field(description="error | warning")
    code: str
    message: str
    location: str | None = None
