"""Pinned CI scanners: gitleaks hook, OSV-Scanner, Semgrep CLI, zizmor."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
SCANNERS = WORKFLOWS / "security-scanners.yml"
_OSV_SCANNER_SHA_PIN = re.compile(
    r"google/osv-scanner-action/osv-scanner-action@[0-9a-f]{40}\b",
)


def test_gitleaks_pre_commit_hook_is_pinned_to_a_release() -> None:
    text = (ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    assert "repo: https://github.com/gitleaks/gitleaks" in text
    assert "rev: v8.30.1" in text
    assert "id: gitleaks" in text


def test_gitleaks_allowlist_keeps_the_default_rules() -> None:
    text = (ROOT / ".gitleaks.toml").read_text(encoding="utf-8")
    assert "useDefault = true" in text
    assert "CERTGUARD_SIGNING_PRIVATE_KEY" in text
    assert "generic-api-key" in text


def test_osv_scanner_is_sha_pinned_to_the_requirements_lockfiles() -> None:
    text = SCANNERS.read_text(encoding="utf-8")
    assert _OSV_SCANNER_SHA_PIN.search(text)
    assert "--lockfile=requirements.txt:requirements.txt" in text
    assert "--lockfile=requirements.txt:requirements-dev.txt" in text
    assert "secrets." not in text


def test_semgrep_cli_has_metrics_off_and_no_app_token() -> None:
    text = SCANNERS.read_text(encoding="utf-8")
    assert "--metrics=off" in text
    assert "SEMGREP_SEND_METRICS" in text
    assert "--error" in text
    assert "--severity ERROR" in text
    assert "--config .semgrep" in text
    assert "src scripts tests" in text
    digest = "sha256:fd7955367751400a1c38cda93a251b855bdf76fd11f6e14c3463b3b76f5ba2cc"
    assert f"semgrep/semgrep@{digest}" in text
    assert "SEMGREP_APP_TOKEN" not in text
    rules = (ROOT / ".semgrep" / "python-security.yaml").read_text(encoding="utf-8")
    assert "severity: ERROR" in rules
    assert "paths:" not in rules


def test_zizmor_fails_closed_without_advanced_security() -> None:
    text = SCANNERS.read_text(encoding="utf-8")
    assert (
        "zizmorcore/zizmor-action@1b4550e929643b8b26a62303c6bd64814271a4f1" in text
    )
    assert 'version: "1.33.1"' in text
    assert "persona: regular" in text
    assert 'advanced-security: "false"' in text
    assert 'online-audits: "false"' in text
    assert "inputs: .github/workflows" in text
    assert "security-events:" not in text


def test_checkouts_do_not_persist_credentials() -> None:
    for path in sorted(WORKFLOWS.glob("*.yml")):
        lines = path.read_text(encoding="utf-8").splitlines()
        for index, line in enumerate(lines):
            if "actions/checkout@" not in line:
                continue
            window = "\n".join(lines[index : index + 6])
            assert "persist-credentials: false" in window, f"{path.name}:{index + 1}"
