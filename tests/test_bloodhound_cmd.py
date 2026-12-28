"""Tests for the bloodhound command group: export, bundle, push, clear.

All HTTP is mocked at the Client.request level, so the tests stay offline
while still asserting the request sequence BloodHound expects: extension
install, file-upload start, chunked upload with the X-File-Upload-Name
header, upload end, and datapipe polling.
"""

from __future__ import annotations

import json
import pathlib
import zipfile

import pytest
from click.testing import CliRunner

from osinthound import models
from osinthound.bloodhound import Client
from osinthound.bloodhound_cmd import bloodhound

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SCHEMA_DIR = REPO_ROOT / "schema"


@pytest.fixture()
def populated(ws):
    person = ws.upsert_entity(models.K_PERSON, "jane doe", "Jane Doe",
                              confidence="high")
    org = ws.upsert_entity(models.K_ORG, "acme corp", "Acme Corp")
    email = ws.upsert_entity(models.K_EMAIL, "jane.doe@acme.example",
                             "jane.doe@acme.example")
    ws.add_edge(person.id, org.id, models.E_WORKS_AT, "filing")
    ws.add_edge(email.id, org.id, models.E_USES_EMAIL_PATTERN,
                "addresses follow first.last@domain")
    return ws


class FakeHttp:
    """Records every request and replays canned datapipe states."""

    def __init__(self, datapipe_states):
        self.calls: list[dict] = []
        self.states = list(datapipe_states)

    def __call__(self, self_client, method, path, payload=None, raw_body=None,
                 headers=None, content_type=None):
        self.calls.append({
            "method": method, "path": path, "payload": payload,
            "raw_body": raw_body, "headers": dict(headers or {}),
            "content_type": content_type,
        })
        if path == "/api/v2/file-upload/start":
            return 200, {"data": {"id": "up-123"}}
        if path.startswith("/api/v2/file-upload/"):
            return 200, {}
        if path == "/api/v2/datapipe/status":
            data = self.states.pop(0) if self.states else {
                "status": "processing",
                "last_complete_analysis_at": "2026-01-01T00:00:00Z"}
            return 200, {"data": data}
        if path == "/api/v2/extensions":
            return 200, {}
        if path == "/api/v2/clear-database":
            return 204, None
        if path == "/api/v2/custom-nodes":
            return 409, {"error": "duplicate kind name"}
        if path.startswith("/api/v2/custom-nodes/"):
            return 200, {}
        return 404, None


@pytest.fixture()
def http(monkeypatch):
    states = [
        {"status": "idle", "last_complete_analysis_at": "2026-01-01T00:00:00Z"},
        {"status": "processing", "last_complete_analysis_at": "2026-01-01T00:00:00Z"},
        {"status": "idle", "last_complete_analysis_at": "2026-01-01T01:00:00Z"},
        {"status": "idle", "last_complete_analysis_at": "2026-01-01T01:00:00Z"},
        {"status": "idle", "last_complete_analysis_at": "2026-01-01T01:00:00Z"},
    ]
    fake = FakeHttp(states)
    # A plain wrapper function binds properly as a method; a __call__ instance
    # does not, and would silently drop self.
    monkeypatch.setattr(Client, "request",
                        lambda client, *args, **kwargs: fake(client, *args, **kwargs))
    return fake


def test_export_writes_payload(populated, tmp_path):
    out = tmp_path / "payload.json"
    result = CliRunner().invoke(bloodhound, ["export", "-o", str(out)])
    assert result.exit_code == 0, result.output
    payload = json.loads(out.read_text(encoding="utf-8"))
    ids = {n["id"] for n in payload["graph"]["nodes"]}
    assert "OS_Person:jane doe" in ids
    assert "OS_Email:jane.doe@acme.example" in ids
    kinds = {(e["kind"], e["start"]["value"], e["end"]["value"])
             for e in payload["graph"]["edges"]}
    assert ("OS_WorksAt", "OS_Person:jane doe", "OS_Org:acme corp") in kinds


def test_export_validates_before_writing(populated, tmp_path, monkeypatch):
    from osinthound import bloodhound_cmd
    monkeypatch.setattr(bloodhound_cmd, "validate_payload",
                        lambda payload, schema=None: ["injected problem"])
    result = CliRunner().invoke(
        bloodhound, ["export", "-o", str(tmp_path / "bad.json")])
    assert result.exit_code != 0
    assert "injected problem" in result.output


def test_bundle_builds_zip_from_schema(populated, tmp_path):
    out = tmp_path / "bundle.zip"
    result = CliRunner().invoke(bloodhound, [
        "bundle", "-o", str(out), "--schema-dir", str(SCHEMA_DIR)])
    assert result.exit_code == 0, result.output
    with zipfile.ZipFile(out) as bundle:
        names = set(bundle.namelist())
    assert names == {"schema.json", "pz_rules.json", "saved_queries.json"}


def test_bundle_default_name_uses_schema_version(populated, tmp_path):
    runner = CliRunner()
    with runner.isolated_filesystem(temp_dir=tmp_path):
        result = runner.invoke(bloodhound, [
            "bundle", "--schema-dir", str(SCHEMA_DIR)])
        assert result.exit_code == 0, result.output
        assert "OSINTHound-v0.1.0.zip" in result.output
        assert zipfile.ZipFile("OSINTHound-v0.1.0.zip").namelist() == [
            "schema.json", "pz_rules.json", "saved_queries.json"]


def test_push_request_sequence(populated, http, tmp_path):
    result = CliRunner().invoke(bloodhound, [
        "push", "--url", "http://127.0.0.1:8080",
        "--token-id", "1", "--token-key", "secret",
        "--schema-dir", str(SCHEMA_DIR),
        "--poll-interval", "0.01",
    ])
    assert result.exit_code == 0, result.output
    sequence = [(c["method"], c["path"]) for c in http.calls]
    # before-status poll, extension install, upload chain, ingest poll
    assert sequence[0] == ("GET", "/api/v2/datapipe/status")
    assert sequence[1] == ("PUT", "/api/v2/extensions")
    assert ("POST", "/api/v2/file-upload/start") in sequence
    uploads = [c for c in http.calls if c["path"] == "/api/v2/file-upload/up-123"]
    assert uploads, "chunked upload calls missing"
    for chunk_call in uploads:
        assert chunk_call["headers"]["X-File-Upload-Name"] == \
            "osinthound-test.json"
    assert ("POST", "/api/v2/file-upload/up-123/end") in sequence
    datapipe_calls = [c for c in http.calls
                      if c["path"] == "/api/v2/datapipe/status"]
    assert len(datapipe_calls) >= 2, "datapipe was not polled"
    assert sequence.index(("POST", "/api/v2/file-upload/up-123/end")) < \
        sequence.index(("GET", "/api/v2/datapipe/status"), 1)


def test_push_uploaded_body_is_the_payload(populated, http):
    CliRunner().invoke(bloodhound, [
        "push", "--url", "http://127.0.0.1:8080",
        "--token-id", "1", "--token-key", "secret",
        "--skip-schema", "--poll-interval", "0.01",
    ])
    start = next(c for c in http.calls
                 if c["path"] == "/api/v2/file-upload/start")
    chunk = next(c for c in http.calls
                 if c["path"] == "/api/v2/file-upload/up-123")
    payload = json.loads(chunk["raw_body"].decode())
    assert payload["graph"]["nodes"]
    assert start["payload"] is None


def test_push_sends_extension_zip(populated, http, tmp_path):
    CliRunner().invoke(bloodhound, [
        "push", "--url", "http://127.0.0.1:8080",
        "--token-id", "1", "--token-key", "secret",
        "--schema-dir", str(SCHEMA_DIR), "--poll-interval", "0.01",
    ])
    install = next(c for c in http.calls if c["path"] == "/api/v2/extensions")
    assert install["method"] == "PUT"
    assert install["path"] == "/api/v2/extensions"
    # this BloodHound build takes the raw zip, name in the header
    assert install["content_type"] == "application/zip"
    assert install["headers"]["X-File-Upload-Name"].startswith("OSINTHound-")
    assert b"PK" in install["raw_body"]  # zip magic
    assert b"schema.json" in install["raw_body"]


def test_clear_request_sequence(populated, http):
    result = CliRunner().invoke(bloodhound, [
        "clear", "--url", "http://127.0.0.1:8080",
        "--token-id", "1", "--token-key", "secret",
        "--poll-interval", "0.01",
    ])
    assert result.exit_code == 0, result.output
    clear_call = next(c for c in http.calls
                      if c["path"] == "/api/v2/clear-database")
    assert clear_call["method"] == "POST"
    kinds = set(clear_call["payload"]["deleteRelationships"])
    assert kinds == {
        models.E_HAS_ACCOUNT, models.E_REGISTERS_EMAIL, models.E_BREACHED_IN,
        models.E_OWNS_DOMAIN, models.E_RESOLVES_TO, models.E_ISSUED_CERT_FOR,
        models.E_HOSTS_SERVICE, models.E_USES_EMAIL_PATTERN,
        models.E_WORKS_AT, models.E_LOCATED_AT, models.E_CONTROLS_WALLET,
        models.E_CROSS_REFERENCE}
    statuses = [c for c in http.calls
                if c["path"] == "/api/v2/datapipe/status"]
    assert len(statuses) >= 2, "clear must wait for the analysis"


def test_push_times_out_when_datapipe_never_finishes(populated, monkeypatch):
    fake = FakeHttp([
        {"status": "processing", "last_complete_analysis_at": "2026-01-01T00:00:00Z"},
        {"status": "processing", "last_complete_analysis_at": "2026-01-01T00:00:00Z"},
        {"status": "processing", "last_complete_analysis_at": "2026-01-01T00:00:00Z"},
    ])
    monkeypatch.setattr(Client, "request",
                        lambda client, *args, **kwargs: fake(client, *args, **kwargs))
    result = CliRunner().invoke(bloodhound, [
        "push", "--url", "http://127.0.0.1:8080",
        "--token-id", "1", "--token-key", "secret",
        "--skip-schema", "--timeout", "1", "--poll-interval", "0.01",
    ])
    assert result.exit_code != 0
    assert "did not finish the analysis" in result.output


def test_push_without_auth_fails(populated):
    result = CliRunner().invoke(
        bloodhound, ["push", "--url", "http://127.0.0.1:8080"])
    assert result.exit_code != 0
    assert "no BloodHound credentials" in result.output


def test_icons_falls_back_to_per_kind_put_on_409(populated, http):
    from osinthound.icons import apply
    failed = apply("http://127.0.0.1:8080", token_id="1", token_key="secret")
    assert failed == 0
    bulk = http.calls[0]
    assert bulk["method"] == "POST"
    assert bulk["path"] == "/api/v2/custom-nodes"
    kinds = set(bulk["payload"]["custom_types"])
    assert kinds == {
        models.K_PERSON, models.K_ORG, models.K_EMAIL, models.K_PHONE,
        models.K_USERNAME, models.K_ACCOUNT, models.K_DOMAIN,
        models.K_SUBDOMAIN, models.K_IP, models.K_CERT, models.K_BREACH,
        models.K_LEAKED_FILE, models.K_CRYPTO_WALLET, models.K_LOCATION}
    puts = [c for c in http.calls
            if c["method"] == "PUT" and c["path"].startswith(
                "/api/v2/custom-nodes/")]
    assert len(puts) == 14
    for put in puts:
        icon = put["payload"]["config"]["icon"]
        assert icon["type"] == "font-awesome"
        assert icon["name"]
        if put["path"].endswith(models.K_BREACH):
            assert icon["color"] == "#d33115"  # default red


def test_client_bearer_auth_headers():
    client = Client("http://127.0.0.1:8080", jwt="jwt-token")
    headers = client._auth_headers("GET", "/api/v2/datapipe/status", b"")
    assert headers["Authorization"] == "Bearer jwt-token"


def test_client_token_auth_headers():
    client = Client("http://127.0.0.1:8080", token_id="1", token_key="secret")
    headers = client._auth_headers("GET", "/api/v2/datapipe/status", b"")
    assert headers["Authorization"].startswith("bhesignature 1")
    assert headers["Signature"]
