"""osinthound username: cross-platform username enumeration.

Sherlock/maigret-style presence checks across the platform registry in
osinthound/platforms.py, own implementation, stdlib HTTP through the
Collector base. Passive level 1: platform sites are third parties, the
target is never contacted.

Presence by HTTP status and body markers is a single signal, so every
finding stays unverified: accounts are recorded with likelihood
likely and verified=False. The --verify pass re-requests each found profile
and only then marks the account verified. Platforms answering with anti-bot
statuses (403/429) or unexpected responses are recorded as inconclusive,
never as present. Sites that answer 200 with a "not found" page are caught
by their registered markers.
"""

from __future__ import annotations

import time

import click
from rich.console import Console
from rich.table import Table

from osinthound import models, platforms
from osinthound.collect.base import Collector, PassiveLevelError, HTTP_TIMEOUT
from osinthound.workspace import Workspace

console = Console()

TAGS = ("profile", "account", "unverified", "verified", "inconclusive",
        "absent")

ABSENT_CODES = {404, 410}
BLOCKED_CODES = {403, 429}


class UsernameCollector(Collector):
    """Enumerate a username across third-party platforms."""

    name = "username.enum"
    passive_level = 1

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.counts = {"present": 0, "absent": 0, "blocked": 0,
                       "inconclusive": 0}

    def collect(self, target: str, platforms_filter: list[str] | None = None,
                verify: bool = False, delay: float = 0.0,
                **kwargs) -> list[str]:
        username = target.strip().lower()
        lines: list[str] = []
        user = self.ws.upsert_entity(
            models.K_USERNAME, username, username, confidence="low")

        wanted = {p.lower() for p in platforms_filter} \
            if platforms_filter else None
        found: list[tuple[str, str]] = []  # (platform, url)
        checked = 0
        for platform in platforms.PLATFORMS:
            if wanted is not None and platform["name"] not in wanted:
                continue
            if checked and delay > 0:
                time.sleep(delay)
            checked += 1
            url = platform["url"].format(u=username)
            status, body = self.http_get(url, timeout=HTTP_TIMEOUT)
            verdict = self._classify(user, username, platform, url,
                                     status, body)
            self.counts[verdict] += 1
            if verdict == "present":
                found.append((platform["name"], url))

        lines.append(f"[+] {len(found)} platform profiles found for "
                     f"{username} (unverified)")
        lines.append(f"[i] checked {checked} platforms: "
                     f"{self.counts['present']} present, "
                     f"{self.counts['absent']} absent, "
                     f"{self.counts['blocked']} blocked, "
                     f"{self.counts['inconclusive']} inconclusive")

        if verify:
            lines.extend(self._verify(user, username, found))

        rows = Table(title=f"Username: {username}")
        rows.add_column("Platform")
        rows.add_column("URL")
        rows.add_column("Verified")
        for account in self._accounts(user):
            rows.add_row(account.attrs.get("platform", "?"),
                         account.attrs.get("url", ""),
                         "yes" if account.attrs.get("verified") else "no")
        console.print(rows)
        return lines

    def _verdict(self, platform: dict, status: int, body: bytes) -> str:
        """Classify one response into present/absent/blocked/inconclusive."""
        if status in BLOCKED_CODES:
            return "blocked"
        if status in ABSENT_CODES:
            return "absent"
        if status != 200 or not body:
            return "inconclusive"
        # 200 with a registered "not found" marker is still absent: many
        # sites always answer 200 and put the miss in the page body.
        low = body.decode("utf-8", "replace").lower()
        for marker in platform.get("markers", []):
            if marker in low:
                return "absent"
        return "present"

    def _classify(self, user, username: str, platform: dict, url: str,
                  status: int, body: bytes) -> str:
        name = platform["name"]
        verdict = self._verdict(platform, status, body)
        if verdict == "absent":
            # Claim under test: an account with this username exists here.
            self.artifact(
                user.id, source=name, url=url,
                query=f"GET {url}", likelihood="very-unlikely",
                reliability="C3", tags=["profile", "absent"],
                raw={"status": status})
        elif verdict == "blocked":
            self.artifact(
                user.id, source=name, url=url,
                query=f"GET {url}", likelihood="roughly-even",
                reliability="F3", tags=["profile", "inconclusive"],
                raw={"status": status,
                     "note": "anti-bot or rate-limit status; inconclusive"})
        elif verdict == "inconclusive":
            self.artifact(
                user.id, source=name, url=url,
                query=f"GET {url}", likelihood="roughly-even",
                reliability="F3", tags=["profile", "inconclusive"],
                raw={"status": status, "note": "unexpected response"})
        else:  # present
            account = self.ws.upsert_entity(
                models.K_ACCOUNT, f"{name}:{username}",
                f"{username} on {name}", confidence="low",
                attrs={"platform": name, "url": url, "verified": False})
            self.ws.add_edge(
                user.id, account.id, models.E_HAS_ACCOUNT,
                evidence=(f"HTTP 200 profile page for {username} at {url}; "
                          "single signal, unverified"),
                confidence="low", likelihood="likely")
            self.artifact(
                account.id, source=name, url=url,
                query=f"GET {url}", likelihood="likely", reliability="D3",
                tags=["profile", "unverified"],
                raw={"status": status,
                     "edge": [user.id, account.id, models.E_HAS_ACCOUNT]})
        return verdict

    def _verify(self, user, username: str,
                found: list[tuple[str, str]]) -> list[str]:
        confirmed = 0
        by_name = {p["name"]: p for p in platforms.PLATFORMS}
        for platform_name, url in found:
            status, body = self.http_get(url, timeout=HTTP_TIMEOUT)
            verdict = self._verdict(by_name[platform_name], status, body)
            if verdict != "present":
                continue  # stays unverified; the first artifact stands
            account = self.ws.get_entity(
                models.K_ACCOUNT, f"{platform_name}:{username}")
            if account is None:
                continue
            attrs = dict(account.attrs)
            attrs["verified"] = True
            self.ws.upsert_entity(
                models.K_ACCOUNT, account.key, account.display,
                confidence="medium", attrs=attrs)
            self.ws.add_edge(
                user.id, account.id, models.E_HAS_ACCOUNT,
                evidence=(f"profile at {url} confirmed on a second request; "
                          "still status-based, treat as medium confidence"),
                confidence="medium", likelihood="very-likely")
            self.artifact(
                account.id, source=platform_name, url=url,
                query=f"GET {url} (verification pass)",
                likelihood="very-likely", reliability="C3",
                tags=["profile", "verified"],
                raw={"status": status,
                     "edge": [user.id, account.id, models.E_HAS_ACCOUNT]})
            confirmed += 1
        return [f"[+] verification pass: {confirmed} profiles confirmed"]

    def _accounts(self, user) -> list:
        out = []
        for edge in self.ws.edges():
            if edge.src_id == user.id and edge.kind == models.E_HAS_ACCOUNT:
                for entity in self.ws.entities():
                    if entity.id == edge.dst_id:
                        out.append(entity)
        return sorted(out, key=lambda e: e.key)


@click.group("username")
def username() -> None:
    """Cross-platform username enumeration and verification."""


@username.command("list")
def list_platforms() -> None:
    """List every platform in the registry."""
    table = Table(title=f"Platforms ({len(platforms.PLATFORMS)})")
    table.add_column("Name")
    table.add_column("URL template")
    table.add_column("Markers")
    for platform in platforms.PLATFORMS:
        table.add_row(platform["name"], platform["url"],
                      str(len(platform.get("markers", []))))
    console.print(table)


@username.command("enum")
@click.argument("name")
@click.option("--platform", "platforms_filter", multiple=True,
              help="Limit to these platform names (repeatable).")
@click.option("--verify", is_flag=True,
              help="Re-request found profiles and mark confirmed accounts.")
@click.option("--delay", default=0.25, show_default=True,
              help="Seconds between requests; keeps the run polite.")
def enum(name: str, platforms_filter: tuple[str, ...], verify: bool,
         delay: float) -> None:
    """Enumerate NAME across platforms; results stay unverified by default."""
    from osinthound.cli import ensure_workspace

    ws = ensure_workspace()
    try:
        with UsernameCollector(ws, args=f"enum {name}") as collector:
            lines = collector.collect(
                name, platforms_filter=list(platforms_filter) or None,
                verify=verify, delay=delay)
    except PassiveLevelError as exc:
        raise click.ClickException(str(exc)) from exc
    for line in lines:
        console.print(line)
