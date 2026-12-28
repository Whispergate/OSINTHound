"""BloodHound CE transport: API client, extension install, chunked upload.

The upload sequence is the one BloodHound CE expects for OpenGraph payloads:

1. POST /api/v2/file-upload/start                -> upload id
2. POST /api/v2/file-upload/{id}                 -> raw payload chunks,
   each chunk carries the X-File-Upload-Name header
3. POST /api/v2/file-upload/{id}/end             -> queue ingest
4. GET /api/v2/datapipe/status polled until idle -> analysis complete

Authentication uses a Bearer JWT when one is supplied (--jwt or BH_JWT);
otherwise the API token id and key are signed with the bhesignature HMAC
scheme BloodHound CE requires for token auth. All HTTP is stdlib urllib.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import ipaddress
import json
import pathlib
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile

from osinthound import models

CHUNK_SIZE = 1024 * 1024

# Edge kinds deleted by clear: every OSINTHound relationship kind.
EDGE_KINDS = (
    models.E_HAS_ACCOUNT, models.E_REGISTERS_EMAIL, models.E_BREACHED_IN,
    models.E_OWNS_DOMAIN, models.E_RESOLVES_TO, models.E_ISSUED_CERT_FOR,
    models.E_HOSTS_SERVICE, models.E_USES_EMAIL_PATTERN, models.E_WORKS_AT,
    models.E_LOCATED_AT, models.E_CONTROLS_WALLET, models.E_CROSS_REFERENCE,
)

BUNDLE_FILES = ("schema.json", "pz_rules.json", "saved_queries.json")


class BloodHoundError(RuntimeError):
    pass


def sign(method: str, path: str, body: bytes, token_id: str, token_key: str,
         now=None) -> dict:
    """Headers for BloodHound API token (HMAC) authentication."""
    stamp = (now or datetime.datetime.now().astimezone()).isoformat("T")
    digest = hmac.new(token_key.encode(), f"{method}{path}".encode(),
                      hashlib.sha256).digest()
    digest = hmac.new(digest, stamp[:13].encode(), hashlib.sha256).digest()
    digest = hmac.new(digest, body or b"", hashlib.sha256).digest()
    return {"Authorization": f"bhesignature {token_id}", "RequestDate": stamp,
            "Signature": base64.b64encode(digest).decode()}


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Client:
    """Minimal stdlib urllib client for the BloodHound CE API."""

    def __init__(self, url: str, token_id: str | None = None,
                 token_key: str | None = None, jwt: str | None = None,
                 verify: bool = False):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"the URL must start with http:// or https://: {url}")
        if jwt and parts.scheme == "http" and not _is_loopback(parts.hostname):
            print(f"[!] the JWT goes to {parts.hostname} over plain HTTP, where "
                  "anyone on the network path can read it. Use https or an API "
                  "token.", file=sys.stderr)
        self.url = url.rstrip("/")
        self.token_id, self.token_key, self.jwt = token_id, token_key, jwt
        self.verify = verify

    def _context(self):
        """SSL context for the request.

        verify=False by default because BloodHound CE is most often deployed
        on a self-signed certificate (same default as the PurdueHound
        reference); pass verify=True to enforce validation against the local
        trust store when the instance has a proper certificate.
        """
        if self.verify:
            return None
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context

    def _auth_headers(self, method: str, path: str, body: bytes) -> dict:
        """Bearer for a session JWT, bhesignature for token id + key."""
        if self.jwt:
            return {"Authorization": f"Bearer {self.jwt}"}
        if not (self.token_id and self.token_key):
            raise BloodHoundError(
                "authentication needs a JWT or --token-id and --token-key")
        return sign(method, path, body, self.token_id, self.token_key)

    def request(self, method: str, path: str, payload=None, raw_body: bytes | None = None,
                headers: dict | None = None, content_type: str | None = None):
        """Return (status, parsed JSON body or None)."""
        if raw_body is not None:
            body = raw_body
        elif payload is not None:
            body = json.dumps(payload).encode()
        else:
            body = b""
        base_headers = {"Content-Type": content_type or "application/json"}
        base_headers.update(self._auth_headers(method, path, body))
        if headers:
            base_headers.update(headers)
        req = urllib.request.Request(self.url + path, data=body or None,
                                     method=method, headers=base_headers)
        try:
            with urllib.request.urlopen(req, timeout=30,
                                        context=self._context()) as resp:
                status, raw = resp.status, resp.read()
        except urllib.error.HTTPError as err:
            status, raw = err.code, err.read()
        except urllib.error.URLError as err:
            raise BloodHoundError(f"cannot reach {self.url}: {err}") from err
        try:
            return status, json.loads(raw) if raw else None
        except ValueError:
            return status, None


# -- schema bundle ---------------------------------------------------------

def find_schema_dir(explicit: str | None = None) -> pathlib.Path | None:
    """Locate the schema/ directory: explicit path, OSINTHOUND_SCHEMA_DIR,
    ./schema, then the repo root next to the package. None if not found."""
    candidates = []
    if explicit:
        candidates.append(pathlib.Path(explicit))
    import os
    env = os.environ.get("OSINTHOUND_SCHEMA_DIR")
    if env:
        candidates.append(pathlib.Path(env))
    candidates.append(pathlib.Path.cwd() / "schema")
    candidates.append(pathlib.Path(__file__).resolve().parent.parent / "schema")
    for candidate in candidates:
        if (candidate / "schema.json").is_file():
            return candidate
    return None


def schema_version(schema_dir: pathlib.Path) -> str:
    """The version string from schema/schema.json, for the bundle name."""
    with open(schema_dir / "schema.json", encoding="utf-8") as fh:
        data = json.load(fh)
    return str(data.get("schema", {}).get("version", "v0.0.0"))


def build_bundle(schema_dir: str | pathlib.Path,
                 output: str | pathlib.Path | None = None) -> pathlib.Path:
    """Zip schema.json, pz_rules.json, saved_queries.json at the zip root.

    The default output name is OSINTHound-v<version>.zip, with the version
    from schema/schema.json. Returns the bundle path.
    """
    schema_dir = pathlib.Path(schema_dir)
    for name in BUNDLE_FILES:
        if not (schema_dir / name).is_file():
            raise BloodHoundError(f"schema bundle is missing {name} in {schema_dir}")
    if output is None:
        output = f"OSINTHound-{schema_version(schema_dir)}.zip"
    output = pathlib.Path(output)
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as bundle:
        for name in BUNDLE_FILES:
            bundle.write(schema_dir / name, arcname=name)
    return output


def install_extension(client: Client, zip_path: str | pathlib.Path) -> int:
    """PUT the extension bundle zip to /api/v2/extensions. Returns status.

    This BloodHound build takes the raw zip bytes with Content-Type
    application/zip and the name in X-File-Upload-Name (multipart gets 415).
    """
    zip_path = pathlib.Path(zip_path)
    data = zip_path.read_bytes()
    status, resp = client.request(
        "PUT", "/api/v2/extensions", raw_body=data,
        content_type="application/zip",
        headers={"X-File-Upload-Name": zip_path.name})
    return status


# -- chunked file upload ----------------------------------------------------

def upload_payload(client: Client, payload: dict, filename: str,
                   chunk_size: int = CHUNK_SIZE) -> str:
    """Upload the OpenGraph payload through the chunked file-upload flow.

    Returns the upload id. Raises BloodHoundError when any step fails.
    """
    body = json.dumps(payload, indent=2).encode()
    status, resp = client.request("POST", "/api/v2/file-upload/start")
    if status not in (200, 201) or not isinstance(resp, dict):
        raise BloodHoundError(f"file-upload/start: HTTP {status} {resp!r}")
    upload_id = (resp.get("data") or {}).get("id")
    if not upload_id:
        raise BloodHoundError(f"file-upload/start returned no upload id: {resp!r}")

    headers = {"X-File-Upload-Name": filename}
    for offset in range(0, len(body), chunk_size) or [0]:
        chunk = body[offset:offset + chunk_size]
        status, resp = client.request(
            "POST", f"/api/v2/file-upload/{upload_id}",
            raw_body=chunk, content_type="application/json",
            headers={"X-File-Upload-Name": filename} if offset == 0 else None)
        # 202 Accepted is the normal async ingest response on this build
        if status not in (200, 201, 202, 204):
            raise BloodHoundError(
                f"file-upload chunk at {offset}: HTTP {status} {resp!r}")

    status, resp = client.request("POST", f"/api/v2/file-upload/{upload_id}/end")
    if status not in (200, 201, 204):
        raise BloodHoundError(f"file-upload/end: HTTP {status} {resp!r}")
    return upload_id


def datapipe_status(client: Client) -> tuple[str | None, str | None]:
    """(status, time of the last complete analysis) of the datapipe."""
    _, body = client.request("GET", "/api/v2/datapipe/status")
    data = body.get("data") if isinstance(body, dict) else None
    data = data if isinstance(data, dict) else {}
    return data.get("status"), data.get("last_complete_analysis_at")


def wait_for_ingest(client: Client, timeout: int = 600,
                    poll_interval: float = 5.0,
                    before: str | None = None) -> bool:
    """Poll the datapipe until it is idle with a fresh analysis.

    Returns True when ingest finished inside the timeout, False otherwise.
    """
    deadline = time.monotonic() + timeout
    while True:
        state, done = datapipe_status(client)
        if state == "idle" and (done is None or before is None or done != before):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(poll_interval)


def push(client: Client, payload: dict, filename: str,
         schema_zip: str | pathlib.Path | None = None, timeout: int = 600,
         poll_interval: float = 5.0) -> bool:
    """Install the schema bundle (when given), upload the payload, wait.

    Returns True when the datapipe finished the analysis, False on timeout.
    """
    before_status, before = datapipe_status(client)
    if schema_zip is not None:
        status = install_extension(client, schema_zip)
        if status not in (200, 201, 204):
            raise BloodHoundError(f"extension install: HTTP {status}")
    upload_payload(client, payload, filename)
    return wait_for_ingest(client, timeout=timeout,
                           poll_interval=poll_interval, before=before)


def clear(client: Client, timeout: int = 600,
          poll_interval: float = 5.0) -> bool:
    """Delete every OSINTHound edge kind, then wait for the analysis.

    BloodHound deletes edges by kind with POST /api/v2/clear-database, so no
    node is removed, and it runs a full analysis afterwards. An upload still
    queued when the delete starts is cancelled, which is why the wait comes
    before the next push. Returns True on success.
    """
    _, before = datapipe_status(client)
    status, resp = client.request("POST", "/api/v2/clear-database",
                                  {"deleteRelationships": list(EDGE_KINDS)})
    if status != 204:
        raise BloodHoundError(f"clear-database: HTTP {status} {resp!r}")
    return wait_for_ingest(client, timeout=timeout,
                           poll_interval=poll_interval, before=before)
