"""User-Agent resolution: default, config file, env override."""

from __future__ import annotations

from osinthound import config as cfg


def test_default_user_agent(ws_root):
    cfg.init_config()
    assert cfg.user_agent() == "osinthound/0.1 (+osint-collector)"


def test_user_agent_from_config(ws_root):
    cfg.init_config()
    path = cfg.config_path()
    text = path.read_text(encoding="utf-8").replace(
        "user_agent =\n", "user_agent = Mozilla/5.0 (X11; Linux x86_64)\n")
    path.write_text(text, encoding="utf-8")
    assert cfg.user_agent() == "Mozilla/5.0 (X11; Linux x86_64)"


def test_env_beats_config(ws_root, monkeypatch):
    cfg.init_config()
    path = cfg.config_path()
    path.write_text(
        path.read_text(encoding="utf-8").replace(
            "user_agent =\n", "user_agent = config-agent\n"),
        encoding="utf-8")
    monkeypatch.setenv("OSINTHOUND_USER_AGENT", "env-agent")
    assert cfg.user_agent() == "env-agent"


def test_collector_uses_configured_agent(ws, monkeypatch):
    from osinthound.collect import base

    cfg.init_config()
    path = cfg.config_path()
    path.write_text(
        path.read_text(encoding="utf-8").replace(
            "user_agent =\n", "user_agent = test-agent/9\n"),
        encoding="utf-8")

    captured = {}

    class FakeResponse:
        status = 200

        def read(self):
            return b"{}"

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(request, timeout, context=None):
        captured["ua"] = request.headers.get("User-agent") or \
            request.headers.get("User-agent".lower())
        captured["ua"] = request.get_header("User-agent")
        return FakeResponse()

    monkeypatch.setattr(base.urllib.request, "urlopen", fake_urlopen)

    class Simple(base.Collector):
        name = "simple"
        passive_level = 1

        def collect(self, target, **kwargs):
            return []

    with Simple(ws) as collector:
        collector.http_get("https://example.test/x")
    assert captured["ua"] == "test-agent/9"
