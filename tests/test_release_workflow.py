"""Lightweight structural check of the release-signing workflow (issue #483, part of #400).

GitHub Actions workflows can't easily be unit-tested, so this stays deliberately shallow: it
parses the YAML and checks the handful of properties that matter for keyless signing --- a tag
trigger, no stored secret anywhere, `id-token: write` scoped to jobs rather than the whole
workflow, and that the actual release job only runs on a tag ref. It does not execute the
workflow; the `dry-run` job inside release.yml (run via `workflow_dispatch` or a same-repo PR
that touches the file) covers the signing mechanics themselves.
"""

from __future__ import annotations

from pathlib import Path

import yaml

WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "release.yml"


def _load() -> dict:
    with WORKFLOW.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _triggers(doc: dict) -> dict:
    # PyYAML 1.1 parses the bare `on:` key as the boolean True, not the string "on".
    return doc.get("on", doc.get(True, {}))


def test_workflow_file_exists_and_parses():
    assert WORKFLOW.is_file(), f"missing {WORKFLOW}"
    doc = _load()
    assert isinstance(doc, dict)


def test_triggers_on_a_version_tag_and_supports_a_dry_run():
    doc = _load()
    triggers = _triggers(doc)

    tags = triggers.get("push", {}).get("tags", [])
    assert tags, "release workflow must trigger on a tag push"
    assert any("v" in pattern for pattern in tags), f"no version-like tag pattern in {tags}"

    assert "workflow_dispatch" in triggers, "need a manual dry-run entry point"


def test_no_stored_secret_is_referenced():
    text = WORKFLOW.read_text(encoding="utf-8")
    # Keyless signing needs no secret/key material. `github.token` is the ephemeral,
    # auto-rotated Actions token, not a stored secret, so it's fine to use for the Release API.
    assert "secrets." not in text, "release signing must stay keyless -- no secrets.* reference"
    assert "cosign sign-blob" in text or "cosign.sign-blob" in text, "expected a cosign sign-blob step"


def test_id_token_write_is_job_scoped_not_workflow_wide():
    doc = _load()
    top_permissions = doc.get("permissions", {})
    assert top_permissions.get("id-token") != "write", (
        "id-token: write must be scoped to the signing job(s), not the whole workflow"
    )

    jobs = doc.get("jobs", {})
    assert jobs, "workflow defines no jobs"
    jobs_with_oidc = [
        name for name, job in jobs.items()
        if isinstance(job, dict) and job.get("permissions", {}).get("id-token") == "write"
    ]
    assert jobs_with_oidc, "no job requests id-token: write for OIDC signing"


def test_release_job_only_runs_on_a_tag_ref():
    doc = _load()
    jobs = doc.get("jobs", {})
    assert "release" in jobs, "expected a 'release' job that builds and signs"
    condition = jobs["release"].get("if", "")
    assert "refs/tags/" in condition, f"release job is not gated on a tag ref: {condition!r}"
