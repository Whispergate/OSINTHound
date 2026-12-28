"""Collector base class: run recording, passive levels, artifact helpers.

Every collection module implements a Collector subclass and exposes a click
group. The base class owns the parts that must not vary between modules:

- the run row (reproducibility) with an initiator marker
- passive-level enforcement against the config ceiling
- the HTTP helper (stdlib urllib) with a User-Agent and timeout
- graceful degradation: unavailable sources record a collection-error
  artifact instead of raising, so reports can state coverage gaps
"""

from __future__ import annotations

import hashlib
import http.client
import json
import ssl
import urllib.error
import urllib.request
from abc import ABC, abstractmethod

from osinthound.config import DEFAULT_USER_AGENT
from osinthound.models import PASSIVE_LEVELS
from osinthound.workspace import Workspace, WorkspaceError

USER_AGENT = DEFAULT_USER_AGENT
HTTP_TIMEOUT = 20.0


class PassiveLevelError(PermissionError):
    pass


class Collector(ABC):
    """Subclasses set name, passive_level, and implement collect()."""

    name: str = "unset"
    passive_level: int = 1

    def __init__(self, workspace: Workspace, initiator: str = "human",
                 args: str = ""):
        from osinthound import config as cfg
        self.ws = workspace
        self.initiator = initiator
        ceiling = cfg.max_passive_level()
        if self.passive_level not in PASSIVE_LEVELS:
            raise ValueError(f"invalid passive level {self.passive_level}")
        if self.passive_level > ceiling:
            raise PassiveLevelError(
                f"{self.name} is a passive-level-{self.passive_level} collector;"
                f" config allows up to {ceiling}")
        self.run_id = workspace.record_run(
            self.name, args, initiator=initiator)
        self._run_open = True

    # -- lifecycle ---------------------------------------------------------
    def finish(self, ok: bool = True) -> None:
        if self._run_open:
            self.ws.finish_run(self.run_id, ok=ok)
            self._run_open = False

    def __enter__(self) -> "Collector":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.finish(ok=exc_type is None)
        return False  # never swallow exceptions

    @abstractmethod
    def collect(self, target: str, **kwargs) -> list[str]:
        """Run collection; return human-readable summary lines."""

    # -- HTTP --------------------------------------------------------------
    @staticmethod
    def _safe_url(url: str) -> str:
        """Strip credential query values before a URL reaches the console.

        Hunter.io carries its API key in the query string; a connection
        failure print must not echo it into shell transcripts or CI logs.
        """
        if "?" not in url:
            return url
        base, _, query = url.partition("?")
        safe = []
        for part in query.split("&"):
            name, sep, value = part.partition("=")
            if sep and any(word in name.lower() for word in
                           ("key", "token", "secret", "password")):
                safe.append(f"{name}=[redacted]")
            else:
                safe.append(part)
        return base + "?" + "&".join(safe)

    def http_get(self, url: str, headers: dict[str, str] | None = None,
                 timeout: float = HTTP_TIMEOUT) -> tuple[int, bytes]:
        # resolve the agent and TLS posture per request so config changes
        # apply mid-session
        from osinthound import config as cfg
        request = urllib.request.Request(url, headers={
            "User-Agent": cfg.user_agent(), **(headers or {})})
        context = None
        if not cfg.verify_tls():
            # config-gated opt-out, default is verified; see cfg.verify_tls().
            # Needed for corporate TLS interception where no CA trust store
            # is available; the operator opts in knowingly.
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        try:
            with urllib.request.urlopen(request, timeout=timeout,
                                        context=context) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read() if exc.fp else b""
        except (urllib.error.URLError, OSError) as exc:
            # connection-level failure (SSL, DNS, refused, reset mid-read):
            # degrade, don't die
            reason = getattr(exc, "reason", exc)
            print(f"[-] {self._safe_url(url)}: connection failed ({reason})")
            return 0, b""
        except http.client.HTTPException as exc:
            # malformed HTTP framing (IncompleteRead, RemoteDisconnected)
            print(f"[-] {self._safe_url(url)}: broken HTTP response ({exc})")
            return 0, b""
        except TimeoutError:
            print(f"[-] {self._safe_url(url)}: timed out after {timeout}s")
            return 0, b""

    def http_json(self, url: str, headers: dict[str, str] | None = None,
                  timeout: float = HTTP_TIMEOUT):
        status, body = self.http_get(url, headers=headers, timeout=timeout)
        if status != 200:
            return status, None
        try:
            return status, json.loads(body.decode("utf-8", "replace"))
        except json.JSONDecodeError:
            return status, None

    # -- provenance helpers ------------------------------------------------
    @staticmethod
    def content_hash(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def artifact(self, entity_id: int, source: str, url: str, query: str,
                 response_body: bytes | None = None, **kwargs):
        if response_body is not None and "content_hash" not in kwargs:
            kwargs["content_hash"] = self.content_hash(response_body)
        return self.ws.add_artifact(
            entity_id=entity_id, source=source, url=url, query=query,
            run_id=self.run_id, **kwargs)

    def source_unavailable(self, entity_id: int, source: str, reason: str) -> None:
        """Record why an API-backed source was skipped (Cookbook error types)."""
        self.ws.add_artifact(
            entity_id=entity_id, source=source,
            url=f"internal://unavailable/{source}",
            query=f"source unavailable: {reason}",
            likelihood="almost-no-chance", reliability="F6",
            raw={"error_type": "collection_error", "reason": reason},
            run_id=self.run_id)
