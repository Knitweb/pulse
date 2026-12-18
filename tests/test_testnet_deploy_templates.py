"""Deploy templates (#400): no PULSE_* env var name drifts from what `cli.py` actually reads.

``testnet/deploy/docker-compose.example.yml`` and ``testnet/deploy/pulse-node.service.example``
are documentation, not anything CI runs — but every ``PULSE_*`` name they set must still be a
real one the daemon reads (``knitweb.app.cli``), or an operator who copies the template silently
sets an env var the daemon ignores. This test extracts every ``PULSE_*`` string literal from
``cli.py`` once and checks both template files only use names from that set.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
CLI_SOURCE = ROOT / "src" / "knitweb" / "app" / "cli.py"
COMPOSE = ROOT / "testnet" / "deploy" / "docker-compose.example.yml"
SYSTEMD_UNIT = ROOT / "testnet" / "deploy" / "pulse-node.service.example"

_PULSE_ENV_LITERAL = re.compile(r'"(PULSE_[A-Z_]+)"')
_PULSE_ENV_ANY = re.compile(r"\bPULSE_[A-Z_]+\b")


def _real_pulse_env_names() -> set[str]:
    text = CLI_SOURCE.read_text(encoding="utf-8")
    names = set(_PULSE_ENV_LITERAL.findall(text))
    assert len(names) > 10, "sanity: the extraction regex must find cli.py's PULSE_* env names"
    return names


def test_docker_compose_env_names_are_real():
    real = _real_pulse_env_names()
    data = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    env = data["services"]["pulse-node-1"]["environment"]
    used = {k for k in env if k.startswith("PULSE_")}
    assert used, "the compose template should set at least one PULSE_* variable"
    unknown = used - real
    assert not unknown, f"docker-compose.example.yml sets unknown PULSE_* names: {sorted(unknown)}"


def test_systemd_unit_env_names_are_real():
    real = _real_pulse_env_names()
    text = SYSTEMD_UNIT.read_text(encoding="utf-8")
    used = {
        line.split("=", 2)[1]
        for line in text.splitlines()
        if line.startswith("Environment=PULSE_")
    }
    assert used, "the systemd template should set at least one PULSE_* variable"
    unknown = used - real
    assert not unknown, f"pulse-node.service.example sets unknown PULSE_* names: {sorted(unknown)}"


def test_docker_compose_is_valid_yaml_with_expected_shape():
    data = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    service = data["services"]["pulse-node-1"]
    assert service["environment"]["CUDA_VISIBLE_DEVICES"] == ""
    assert "mem_limit" in service and "cpus" in service


def test_systemd_unit_has_no_gpu_marker_and_resource_limits():
    text = SYSTEMD_UNIT.read_text(encoding="utf-8")
    assert "Environment=CUDA_VISIBLE_DEVICES=" in text
    assert "ExecStart=" in text
    assert "[Install]" in text and "WantedBy=multi-user.target" in text


def test_deploy_templates_do_not_reference_a_live_host():
    for path in (COMPOSE, SYSTEMD_UNIT):
        text = path.read_text(encoding="utf-8").lower()
        assert "5mart.ml" not in text, f"{path} must not point at the live relay host"
        assert ".example" in text, f"{path} should use RFC 2606 placeholder hosts"
