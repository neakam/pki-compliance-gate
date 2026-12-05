"""Resolve CA/B Forum BR 6.3.2 maximum validity from a dated schedule.

Ballot SC-081v3 ties the Subscriber Certificate maximum Validity Period to the
certificate's issuance date (notBefore). A policy may either keep a plain
``certificate.max_validity_days`` integer (legacy) or supply
``certificate.max_validity_schedule`` with dated phases.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any


@dataclass(frozen=True)
class AppliedValidityLimit:
    """The limit chosen for one evaluation of CAB-BR-6.3.2."""

    max_validity_days: int
    effective: date | None
    source: str

    def explanation_suffix(self) -> str:
        if self.effective is None:
            return f"(max {self.max_validity_days})"
        return (
            f"(max {self.max_validity_days}, effective {self.effective.isoformat()})"
        )


def parse_max_validity_schedule(raw: Any) -> list[tuple[date, int]]:
    """Return ``(effective, max_validity_days)`` phases sorted by effective date."""
    if not isinstance(raw, list):
        return []
    phases: list[tuple[date, int]] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        effective = _as_date(entry.get("effective"))
        max_days = entry.get("max_validity_days")
        if effective is None or not isinstance(max_days, int) or isinstance(max_days, bool):
            continue
        if max_days <= 0:
            continue
        phases.append((effective, max_days))
    return sorted(phases, key=lambda item: item[0])


def resolve_applied_validity_limit(
    certificate_policy: dict[str, Any],
    *,
    not_before: datetime | date | str | None,
    evaluated_at: datetime | date | str | None = None,
    as_of_override: bool = False,
) -> AppliedValidityLimit:
    """Choose the maximum validity days for one certificate.

    When ``max_validity_schedule`` is present, the applicable phase is the last
    entry whose ``effective`` date is on or before the selection date. The
    selection date is the certificate ``notBefore`` (issuance) unless
    ``as_of_override`` is true, in which case ``evaluated_at`` (CLI ``--as-of``)
    is used instead. Policies without a schedule keep using the plain
    ``max_validity_days`` integer.
    """
    legacy_max = int(certificate_policy["max_validity_days"])
    schedule = parse_max_validity_schedule(
        certificate_policy.get("max_validity_schedule")
    )
    if not schedule:
        return AppliedValidityLimit(
            max_validity_days=legacy_max,
            effective=None,
            source="certificate.max_validity_days",
        )

    selection = _selection_date(
        not_before=not_before,
        evaluated_at=evaluated_at,
        as_of_override=as_of_override,
    )
    if selection is None:
        return AppliedValidityLimit(
            max_validity_days=legacy_max,
            effective=None,
            source="certificate.max_validity_days",
        )

    applied: tuple[date, int] | None = None
    for effective, max_days in schedule:
        if effective <= selection:
            applied = (effective, max_days)
        else:
            break
    if applied is None:
        return AppliedValidityLimit(
            max_validity_days=legacy_max,
            effective=None,
            source="certificate.max_validity_days",
        )
    return AppliedValidityLimit(
        max_validity_days=applied[1],
        effective=applied[0],
        source="certificate.max_validity_schedule",
    )


def _selection_date(
    *,
    not_before: datetime | date | str | None,
    evaluated_at: datetime | date | str | None,
    as_of_override: bool,
) -> date | None:
    if as_of_override:
        override = _as_date(evaluated_at)
        if override is not None:
            return override
    before = _as_date(not_before)
    if before is not None:
        return before
    return _as_date(evaluated_at)


def _as_date(value: datetime | date | str | None) -> date | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC).date()
        return value.astimezone(UTC).date()
    if isinstance(value, date):
        return value
    text = str(value).strip()
    if not text:
        return None
    try:
        if len(text) == 10:
            return date.fromisoformat(text)
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC).date()
    return parsed.astimezone(UTC).date()
