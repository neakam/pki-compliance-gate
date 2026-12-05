"""SC-081v3 dated maximum-validity schedule for CAB-BR-6.3.2.

The policy used to hard-code ``max_validity_days: 200``, so a 150-day
certificate issued after 15 March 2027 still passed. The schedule in
``certificate.max_validity_schedule`` selects the limit from notBefore
(issuance), with an optional CLI ``--as-of`` override.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path

import pytest
import yaml

from certguard.engine import ComplianceGateEngine
from certguard.policy import PolicyValidationError, load_policy
from certguard.validity_schedule import resolve_applied_validity_limit

POLICY_PATH = Path("policies/cabf_policy.yaml")

# Ballot SC-081v3 BR 6.3.2 phase boundaries (inclusive start).
PHASES = (
    ("2020-09-01", 398),
    ("2026-03-15", 200),
    ("2027-03-15", 100),
    ("2029-03-15", 47),
)


def _at(day: str) -> datetime:
    return datetime.fromisoformat(f"{day}T12:00:00+00:00")


def _day_before(day: str) -> datetime:
    return _at(day) - timedelta(days=1)


def _policy_legacy_only(tmp_path: Path, max_days: int = 200) -> Path:
    policy = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))
    policy["certificate"].pop("max_validity_schedule", None)
    policy["certificate"]["max_validity_days"] = max_days
    path = tmp_path / "legacy_policy.yaml"
    path.write_text(yaml.safe_dump(policy), encoding="utf-8")
    return path


def _validity_check(report):
    return next(c for c in report.checks if c.name == "validity_days")


@pytest.mark.parametrize(
    ("not_before", "expected_max", "expected_effective"),
    [
        (_day_before("2026-03-15"), 398, "2020-09-01"),
        (_at("2026-03-15"), 200, "2026-03-15"),
        (_day_before("2027-03-15"), 200, "2026-03-15"),
        (_at("2027-03-15"), 100, "2027-03-15"),
        (_day_before("2029-03-15"), 100, "2027-03-15"),
        (_at("2029-03-15"), 47, "2029-03-15"),
    ],
)
def test_schedule_boundaries_select_phase_from_not_before(
    make_cert: Callable[..., Path],
    tmp_path: Path,
    not_before: datetime,
    expected_max: int,
    expected_effective: str,
) -> None:
    cert = make_cert(
        validity_days=expected_max,
        not_before=not_before,
    )
    engine = ComplianceGateEngine(policy_path=POLICY_PATH)
    _, report = engine.evaluate(
        cert_path=cert,
        report_path=tmp_path / "boundary.json",
        evidence_dir=tmp_path / "evidence",
        evaluated_at=not_before,
    )

    check = _validity_check(report)
    assert check.status == "pass"
    assert check.policy_value == expected_max
    assert expected_effective in check.details
    assert f"max {expected_max}" in check.details


@pytest.mark.parametrize(
    ("not_before", "limit"),
    [
        (_day_before("2026-03-15"), 398),
        (_at("2026-03-15"), 200),
        (_at("2027-03-15"), 100),
        (_at("2029-03-15"), 47),
    ],
)
def test_one_day_over_phase_limit_fails(
    make_cert: Callable[..., Path],
    tmp_path: Path,
    not_before: datetime,
    limit: int,
) -> None:
    cert = make_cert(validity_days=limit + 1, not_before=not_before)
    engine = ComplianceGateEngine(policy_path=POLICY_PATH)
    _, report = engine.evaluate(
        cert_path=cert,
        report_path=tmp_path / "over.json",
        evidence_dir=tmp_path / "evidence",
        evaluated_at=not_before,
    )

    check = _validity_check(report)
    assert check.status == "fail"
    assert check.policy_value == limit


def test_150_day_cert_issued_after_2027_03_15_fails(
    make_cert: Callable[..., Path], tmp_path: Path
) -> None:
    not_before = _at("2027-03-16")
    cert = make_cert(validity_days=150, not_before=not_before)
    engine = ComplianceGateEngine(policy_path=POLICY_PATH)
    _, report = engine.evaluate(
        cert_path=cert,
        report_path=tmp_path / "150.json",
        evidence_dir=tmp_path / "evidence",
        evaluated_at=not_before,
    )

    check = _validity_check(report)
    assert check.status == "fail"
    assert check.policy_value == 100
    assert "effective 2027-03-15" in check.details


def test_90_day_cert_passes_until_2029_03_15(
    make_cert: Callable[..., Path], tmp_path: Path
) -> None:
    before = _day_before("2029-03-15")
    cert = make_cert(validity_days=90, not_before=before)
    engine = ComplianceGateEngine(policy_path=POLICY_PATH)
    _, report = engine.evaluate(
        cert_path=cert,
        report_path=tmp_path / "90_ok.json",
        evidence_dir=tmp_path / "evidence",
        evaluated_at=before,
    )
    assert _validity_check(report).status == "pass"

    after = _at("2029-03-15")
    cert_after = make_cert(name="after.pem", validity_days=90, not_before=after)
    _, report_after = engine.evaluate(
        cert_path=cert_after,
        report_path=tmp_path / "90_fail.json",
        evidence_dir=tmp_path / "evidence_after",
        evaluated_at=after,
    )
    check = _validity_check(report_after)
    assert check.status == "fail"
    assert check.policy_value == 47


@pytest.mark.parametrize(
    "not_before",
    [_day_before("2026-03-15"), _at("2026-03-15"), _at("2027-03-15"), _at("2029-03-15")],
)
def test_47_day_cert_always_passes(
    make_cert: Callable[..., Path], tmp_path: Path, not_before: datetime
) -> None:
    cert = make_cert(validity_days=47, not_before=not_before)
    engine = ComplianceGateEngine(policy_path=POLICY_PATH)
    _, report = engine.evaluate(
        cert_path=cert,
        report_path=tmp_path / "47.json",
        evidence_dir=tmp_path / "evidence",
        evaluated_at=not_before,
    )
    assert _validity_check(report).status == "pass"


def test_legacy_policy_without_schedule_still_loads_and_enforces(
    make_cert: Callable[..., Path], tmp_path: Path
) -> None:
    policy = _policy_legacy_only(tmp_path, max_days=200)
    loaded = load_policy(policy)
    assert "max_validity_schedule" not in loaded["certificate"]
    assert loaded["certificate"]["max_validity_days"] == 200

    # Issued in the 100-day BR phase, but legacy policy has no schedule.
    not_before = _at("2027-06-01")
    cert = make_cert(validity_days=150, not_before=not_before)
    engine = ComplianceGateEngine(policy_path=policy)
    _, report = engine.evaluate(
        cert_path=cert,
        report_path=tmp_path / "legacy.json",
        evidence_dir=tmp_path / "evidence",
        evaluated_at=not_before,
    )
    check = _validity_check(report)
    assert check.status == "pass"
    assert check.policy_value == 200
    assert "effective" not in check.details


def test_as_of_overrides_not_before_for_schedule_selection(
    make_cert: Callable[..., Path], tmp_path: Path
) -> None:
    # Issued under the 200-day phase; --as-of pins the 100-day phase instead.
    not_before = _at("2026-06-01")
    cert = make_cert(validity_days=150, not_before=not_before)
    engine = ComplianceGateEngine(policy_path=POLICY_PATH)

    _, without = engine.evaluate(
        cert_path=cert,
        report_path=tmp_path / "no_override.json",
        evidence_dir=tmp_path / "evidence_no",
        evaluated_at=not_before,
    )
    assert _validity_check(without).status == "pass"
    assert _validity_check(without).policy_value == 200

    _, with_override = engine.evaluate(
        cert_path=cert,
        report_path=tmp_path / "override.json",
        evidence_dir=tmp_path / "evidence_yes",
        evaluated_at="2027-03-15",
    )
    check = _validity_check(with_override)
    assert check.status == "fail"
    assert check.policy_value == 100
    assert "effective 2027-03-15" in check.details


def test_resolver_matches_ballot_table() -> None:
    policy = {
        "max_validity_days": 200,
        "max_validity_schedule": [
            {"effective": effective, "max_validity_days": days}
            for effective, days in PHASES
        ],
    }
    for effective, days in PHASES:
        applied = resolve_applied_validity_limit(
            policy, not_before=_at(effective), as_of_override=False
        )
        assert applied.max_validity_days == days
        assert applied.effective == datetime.fromisoformat(effective).date()


def test_invalid_schedule_is_rejected(tmp_path: Path) -> None:
    policy = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))
    policy["certificate"]["max_validity_schedule"] = [
        {"effective": "not-a-date", "max_validity_days": 100}
    ]
    path = tmp_path / "bad_schedule.yaml"
    path.write_text(yaml.safe_dump(policy), encoding="utf-8")

    with pytest.raises(PolicyValidationError, match="max_validity_schedule"):
        load_policy(path)
