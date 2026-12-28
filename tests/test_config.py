"""Config resolution tests: env precedence, masking, limits."""

from __future__ import annotations

from osinthound import config as cfg


def test_env_beats_file(ws_root, monkeypatch):
    cfg.init_config()
    parser_path = cfg.config_path()
    text = parser_path.read_text(encoding="utf-8").replace(
        "[virustotal]\napi_key =\n", "[virustotal]\napi_key = filekey123456\n")
    parser_path.write_text(text, encoding="utf-8")

    assert cfg.api_key("virustotal") == "filekey123456"
    monkeypatch.setenv("OSINTHOUND_VIRUSTOTAL_API_KEY", "envkey98765")
    assert cfg.api_key("virustotal") == "envkey98765"


def test_masking_never_reveals_full_key():
    assert cfg.mask("vtkey123456789") == "vtke****"
    assert cfg.mask(None) == "(not configured)"
    assert cfg.mask("ab") == "****"


def test_limits_fallback(ws_root):
    cfg.init_config()
    assert cfg.limit_for("virustotal") == 500
    assert cfg.limit_for("unknown_source") == 200


def test_unknown_source_rejected():
    try:
        cfg.api_key("not_a_source")
        raise AssertionError("expected KeyError")
    except KeyError:
        pass
