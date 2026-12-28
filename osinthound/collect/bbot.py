"""osinthound bbot: BBOT as a collection backend.

BBOT (https://github.com/blacklanternsecurity/bbot) runs battle-tested
modules for subdomain enumeration, email discovery, URL probing, cloud
buckets, code repositories, and secret detection, with wildcard handling and
rate limiting we would otherwise reimplement per source. This collector runs
a scan through tools_bridge and maps BBOT events onto the OSINTHound graph.

Event mapping (declarative, extend at the map, not in code):

    DNS_NAME          -> OS_Subdomain (or OS_Domain when it is the target)
                         + OS_CrossReference to the parent target entity
    EMAIL_ADDRESS     -> OS_Email + OS_CrossReference
    URL               -> artifact on the host's entity, host promoted
    OPEN_TCP_PORT     -> artifact (service exposure, level 3 when active)
    STORAGE_BUCKET    -> OS_Subdomain with bucket attrs + OS_CrossReference
    CODE_REPOSITORY   -> OS_Account (platform=repo host) + OS_CrossReference
    SECRET            -> confirm-only artifact: a redacted finding summary,
                         never the secret value (same discipline as the
                         breach module)

Run discipline:
- BBOT is invoked through tools_bridge with a hard timeout, and the tool
  version is recorded with the run
- output lands in a temp dir the collector cleans up
- the preset is recorded in the run row; presets that probe the target
  directly (web-screenshots, sitemap, brute-force) are active collection and
  require --active at the CLI

Passive level 2: subdomain-enum-family presets query third parties and DNS,
not the target itself. Anything that makes requests to target web servers
must go through an active preset and --active.
"""

from __future__ import annotations

import json
import pathlib
import tempfile
import urllib.parse

import click
from rich.console import Console
from rich.table import Table

from osinthound import models as m
from osinthound.collect.base import Collector
from osinthound.tools_bridge import available_tools, run_tool
from osinthound.workspace import Workspace

console = Console()

# BBOT event type -> how the collector maps it. Extend here when BBOT adds
# event types worth collecting.
EVENT_MAP = {
    "DNS_NAME", "EMAIL_ADDRESS", "URL", "OPEN_TCP_PORT",
    "STORAGE_BUCKET", "CODE_REPOSITORY", "SECRET", "IP_ADDRESS",
    "ASN",
}

SECRET_KEYS = ("apikey", "api_key", "secret", "token", "password",
               "private_key", "credential", "access_key")


def redact_finding(event_data: dict) -> dict:
    """Project a SECRET event to a finding summary without the secret.

    Values whose keys look like credentials are replaced with a sha256
    prefix, and so is the description: BBOT puts the matched secret text in
    data["description"], which would otherwise smuggle the credential value
    into the workspace under a non-credential key.
    """
    import hashlib
    out: dict = {}
    for key, value in event_data.items():
        if key.lower() in SECRET_KEYS or key.lower() == "description":
            digest = hashlib.sha256(str(value).encode()).hexdigest()[:12]
            out[key] = f"[redacted:{digest}]"
        elif isinstance(value, str) and len(value) > 128:
            out[key] = value[:125] + "..."
        else:
            out[key] = value
    return out


class BbotCollector(Collector):
    """Run BBOT and map its events onto the workspace graph."""

    name = "bbot.scan"
    passive_level = 2

    def collect(self, target: str, preset: str = "subdomain-enum",
                timeout: float = 1800.0, **kwargs) -> list[str]:
        lines: list[str] = []
        versions = available_tools(["bbot"], probe=False)
        version = versions.get("bbot", "")
        self.target = self.ws.upsert_entity(
            m.K_DOMAIN, target, target, confidence="medium",
            attrs={"bbot_target": True})

        with tempfile.TemporaryDirectory(prefix="osinthound-bbot-") as tmp:
            out_dir = pathlib.Path(tmp)
            # bbot 3.x has no `scan` subcommand; targets and presets are
            # top-level flags. -y skips the interactive confirmation, --force
            # reuses the output dir name, and --no-deps stops bbot trying to
            # sudo-apt module dependencies at scan start (the image
            # pre-installs them; a bare host install is on the operator).
            args = ["-t", target, "-p", preset, "-y", "--force", "--no-deps",
                    "--output-modules", "json", "-o", str(out_dir),
                    "--no-color"]
            code, stdout, stderr = run_tool("bbot", args, timeout=timeout)
            if code == 127:
                lines.append("[!] bbot is not installed; install with "
                             "`pipx install bbot` or use the Docker image")
                return lines
            if code not in (0, 1):  # bbot exits 1 on module errors it tolerates
                lines.append(f"[!] bbot exited {code}: {stderr.strip()[:200]}")
            events = self._read_events(out_dir)

        mapped = 0
        for event in events:
            if event.get("type") in EVENT_MAP and not event.get("omitted"):
                mapped += self._map_event(event, preset)
        lines.append(f"[+] bbot {preset}: {len(events)} events, "
                     f"{mapped} mapped to the graph")
        if version:
            lines.append(f"[i] bbot version: {version}")
        return lines

    def _read_events(self, out_dir: pathlib.Path) -> list[dict]:
        events: list[dict] = []
        # bbot writes output.json (one JSON object per line) in the scan dir
        for candidate in sorted(out_dir.rglob("*.json")):
            if "mods" in candidate.parts or "stats" in candidate.name:
                continue
            try:
                for line in candidate.read_text(
                        encoding="utf-8", errors="replace").splitlines():
                    line = line.strip()
                    if not line.startswith("{"):
                        continue
                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(event, dict) and "type" in event:
                        events.append(event)
            except OSError:
                continue
        return events

    def _host_entity(self, host: str, confidence: str = "low"):
        """Get or create the entity for a hostname, linking to the target.

        Only hosts inside the target's registrable domain become entities;
        foreign hosts (S3 buckets, repo hosts) get their artifacts attached
        to the target instead, because a bucket domain is infrastructure the
        target uses, not attack surface we discovered on their domain.
        """
        host = host.lower().strip(".")
        suffix = f".{self.target.key}"
        if host == self.target.key:
            return self.target
        if host.endswith(suffix):
            entity = self.ws.upsert_entity(
                m.K_SUBDOMAIN, host, host, confidence=confidence)
            self.ws.add_edge(
                entity.id, self.target.id, m.E_CROSS_REFERENCE,
                evidence=(f"discovered by bbot during a scan of "
                          f"{self.target.key}; same registrable domain"),
                confidence="medium", likelihood="likely")
            return entity
        return None

    def _attach(self, entity, host: str, source: str, url: str, query: str,
                tags: list[str], raw: dict, likelihood: str = "likely"):
        """Artifact on the host's entity, or on the target for foreign hosts."""
        if entity is None:
            raw = dict(raw, host=host, external=True)
            entity = self.target
        self.artifact(
            entity.id, source=source, url=url, query=query,
            likelihood=likelihood, reliability="B2", tags=tags[:4], raw=raw)

    def _map_event(self, event: dict, preset: str) -> int:
        event_type = event["type"]
        data = event.get("data")
        tags = [t for t in event.get("tags", []) if isinstance(t, str)]
        source = f"bbot/{event_type.lower()}"

        if event_type == "DNS_NAME":
            # foreign hosts (nameservers, CDNs) get no entity; their artifact
            # attaches to the target as external infrastructure
            host = str(data)
            self._attach(
                self._host_entity(host), host, source,
                f"internal://bbot-event/{event.get('id', '')}",
                f"bbot {preset} scan of {self.target.key}",
                tags, {"event_type": event_type, "data": host})
            return 1

        if event_type == "EMAIL_ADDRESS":
            email = self.ws.upsert_entity(
                m.K_EMAIL, str(data).lower(), str(data), confidence="low")
            self.ws.add_edge(
                email.id, self.target.id, m.E_CROSS_REFERENCE,
                evidence=(f"email discovered by bbot during a scan of "
                          f"{self.target.key}"),
                confidence="medium", likelihood="likely")
            self.artifact(
                email.id, source=source,
                url=f"internal://bbot-event/{event.get('id', '')}",
                query=f"bbot {preset} scan of {self.target.key}",
                likelihood="likely", reliability="B2",
                tags=["email"], raw={"event_type": event_type})
            return 1

        if event_type == "URL":
            parsed = data if isinstance(data, dict) else {"url": str(data)}
            url = parsed.get("url", "")
            host = urllib.parse.urlparse(url).netloc.split(":")[0]
            if not host:
                return 0
            self._attach(
                self._host_entity(host), host, source, url,
                f"bbot {preset} scan of {self.target.key}",
                ["url"], {"event_type": event_type, "url": url,
                          "status": parsed.get("status")})
            return 1

        if event_type == "OPEN_TCP_PORT":
            raw = data if isinstance(data, dict) else {"endpoint": str(data)}
            host = str(raw.get("host", "")).lower()
            if not host:
                return 0
            self._attach(
                self._host_entity(host), host, source,
                f"tcp://{host}:{raw.get('port', '?')}",
                f"bbot {preset} scan of {self.target.key}",
                ["service"], {"event_type": event_type, **raw})
            return 1

        if event_type == "STORAGE_BUCKET":
            raw = data if isinstance(data, dict) else {"name": str(data)}
            url = raw.get("url") or ""
            host = urllib.parse.urlparse(url).netloc.split(":")[0] or \
                f"{raw.get('name', 'bucket')}.bucket"
            self._attach(
                self._host_entity(host), host, source,
                url or f"s3://{raw.get('name')}",
                f"bbot {preset} scan of {self.target.key}",
                ["bucket"], {"event_type": event_type, **raw})
            return 1

        if event_type == "CODE_REPOSITORY":
            raw = data if isinstance(data, dict) else {"url": str(data)}
            url = raw.get("url", str(data))
            host = urllib.parse.urlparse(url).netloc.split(":")[0]
            self._attach(
                self._host_entity(host), host, source, url,
                f"bbot {preset} scan of {self.target.key}",
                ["repository"], {"event_type": event_type, **raw})
            return 1

        if event_type == "SECRET":
            # confirm-only: a redacted finding, never the credential itself
            raw = data if isinstance(data, dict) else {"summary": str(data)}
            self.artifact(
                self.target.id, source=source,
                url=f"internal://bbot-secret/{event.get('id', '')}",
                query=(f"bbot {preset} scan of {self.target.key}; "
                       "secret finding, value redacted"),
                likelihood="likely", reliability="B2",
                tags=["secret", "confirm-only"],
                raw={"event_type": event_type,
                     "finding": redact_finding(raw)})
            return 1

        if event_type in ("IP_ADDRESS", "ASN"):
            raw = data if isinstance(data, dict) else {"value": str(data)}
            self.artifact(
                self.target.id, source=source,
                url=f"internal://bbot-event/{event.get('id', '')}",
                query=f"bbot {preset} scan of {self.target.key}",
                likelihood="likely", reliability="B2",
                tags=["infrastructure"], raw={"event_type": event_type,
                                              **raw})
            return 1
        return 0


@click.group("bbot")
def bbot() -> None:
    """BBOT as a collection backend (requires bbot on PATH or in Docker)."""


# Presets whose modules make requests to the target's own web servers or
# brute-force it directly: active collection; they require --active.
ACTIVE_PRESETS = {
    "sitemap", "web-screenshots", "web-basic", "web-thorough",
    "aggressive", "dangerous", "brute-force",
}


@bbot.command("scan")
@click.argument("target")
@click.option("--preset", default="subdomain-enum", show_default=True,
              help="BBOT scan preset (subdomain-enum, email-enum, ...).")
@click.option("--timeout", default=1800.0, show_default=True,
              help="Hard timeout for the bbot process, in seconds.")
@click.option("--active", is_flag=True,
              help="Allow presets that probe the target's web servers.")
def scan(target: str, preset: str, timeout: float, active: bool) -> None:
    """Run a BBOT scan of TARGET and map events onto the graph.

    Passive presets (subdomain-enum, email-enum, cloud-enum) only query
    third parties. Presets that probe the target's web servers are active
    collection and need --active.
    """
    from osinthound.cli import ensure_workspace

    if preset in ACTIVE_PRESETS and not active:
        raise click.ClickException(
            f"preset {preset!r} probes the target directly; pass --active "
            "if this is authorized active collection")
    if preset in ACTIVE_PRESETS:
        from osinthound import config as cfg
        if cfg.max_passive_level() < 3:
            raise click.ClickException(
                "active presets are passive level 3; raise "
                "max_passive_level to 3 in the config as well")
    ws = ensure_workspace()
    with BbotCollector(ws, args=f"scan {target} --preset {preset}") as c:
        for line in c.collect(target, preset=preset, timeout=timeout):
            console.print(line)
