import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from arpvpn.common.properties import global_properties  # noqa: E402
from arpvpn.core.config.web import WebConfig  # noqa: E402
from arpvpn.core.managers import config as config_module  # noqa: E402
from arpvpn.core.managers.tls import TLSManager  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]

FRESH_UWSGI = {"uwsgi": {"master": True, "http": "0.0.0.0:8085", "vacuum": True}}


@pytest.fixture()
def fresh(tmp_path, monkeypatch):
    monkeypatch.setattr(global_properties, "workdir", str(tmp_path))
    (tmp_path / "uwsgi.yaml").write_text(yaml.safe_dump(FRESH_UWSGI), encoding="utf-8")
    monkeypatch.delenv(TLSManager.FIRST_RUN_HTTPS_ENV, raising=False)
    generated = []

    def fake_generate(cls, server_name):
        certs = tmp_path / "certs"
        certs.mkdir(exist_ok=True)
        (certs / "selfsigned.crt").write_text("cert")
        (certs / "selfsigned.key").write_text("key")
        generated.append(server_name)
        return str(certs / "selfsigned.crt"), str(certs / "selfsigned.key")

    monkeypatch.setattr(TLSManager, "generate_self_signed", classmethod(fake_generate))
    saves = []
    monkeypatch.setattr(config_module.config_manager, "save", lambda apply=True: saves.append(apply))
    config = WebConfig()
    config.http_port = 8085
    config.https_port = 8086
    return tmp_path, config, generated, saves


def read_uwsgi(path):
    return yaml.safe_load((path / "uwsgi.yaml").read_text(encoding="utf-8"))["uwsgi"]


def test_fresh_install_gets_https_and_a_redirect(fresh):
    path, config, generated, saves = fresh
    reason = TLSManager.enable_first_run_https(config, has_users=False, setup_done=False, server_name="203.0.113.7")
    assert reason
    assert generated == ["203.0.113.7"]
    assert config.tls_mode == WebConfig.TLS_MODE_SELF_SIGNED
    assert config.redirect_http_to_https is True
    assert config.strict_https_mode is True
    settings = read_uwsgi(path)
    assert settings["http"] == "0.0.0.0:8085"
    assert settings["https"].startswith("0.0.0.0:8086,")
    assert saves == [False]


@pytest.mark.parametrize("has_users,setup_done", [(True, False), (False, True)])
def test_install_with_accounts_or_finished_setup_is_left_alone(fresh, has_users, setup_done):
    path, config, generated, saves = fresh
    assert TLSManager.enable_first_run_https(config, has_users=has_users, setup_done=setup_done) is None
    assert config.tls_mode == WebConfig.TLS_MODE_HTTP
    assert "https" not in read_uwsgi(path)
    assert not generated and not saves


def test_existing_https_listener_or_tls_mode_is_left_alone(fresh):
    path, config, generated, _ = fresh
    config.tls_mode = WebConfig.TLS_MODE_REVERSE_PROXY
    assert TLSManager.enable_first_run_https(config, has_users=False, setup_done=False) is None
    config.tls_mode = WebConfig.TLS_MODE_HTTP
    data = {"uwsgi": dict(FRESH_UWSGI["uwsgi"], https="0.0.0.0:8086,/c.crt,/c.key")}
    (path / "uwsgi.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    assert TLSManager.enable_first_run_https(config, has_users=False, setup_done=False) is None
    assert not generated


@pytest.mark.parametrize("value", ["0", "false", "no", "off"])
def test_env_switch_turns_it_off(fresh, monkeypatch, value):
    _, config, generated, _ = fresh
    monkeypatch.setenv(TLSManager.FIRST_RUN_HTTPS_ENV, value)
    assert TLSManager.enable_first_run_https(config, has_users=False, setup_done=False) is None
    assert not generated


def test_failure_keeps_plain_http(fresh, monkeypatch):
    path, config, _, saves = fresh

    def broken(cls, server_name):
        raise RuntimeError("no openssl")

    monkeypatch.setattr(TLSManager, "generate_self_signed", classmethod(broken))
    assert TLSManager.enable_first_run_https(config, has_users=False, setup_done=False, server_name="x.example") is None
    assert config.tls_mode == WebConfig.TLS_MODE_HTTP
    assert config.redirect_http_to_https is False
    assert "https" not in read_uwsgi(path)
    assert not saves


@pytest.mark.parametrize("name,expected", [
    ("203.0.113.7", "IP:203.0.113.7"),
    ("vpn.example.com", "DNS:vpn.example.com"),
    ("localhost", "DNS:localhost"),
])
def test_self_signed_san_matches_the_kind_of_name(name, expected):
    assert TLSManager._subject_alt_name(name) == expected


def test_compose_passes_the_switch_through():
    compose = yaml.safe_load((ROOT / "docker/docker-compose.yaml").read_text(encoding="utf-8"))
    env = compose["services"]["arpvpn"]["environment"]
    assert env["ARPVPN_FIRST_RUN_HTTPS"] == "${ARPVPN_FIRST_RUN_HTTPS:-1}"
