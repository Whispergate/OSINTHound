"""osinthound email: email discovery, posture, and breach exposure.

Sources: DNS (MX for the address's domain, SPF/DMARC posture), a
search-engine harvest for exposed addresses, HIBP breach confirmation, and
optional Hunter.io enrichment when a key is configured.

Breach data is confirm-only: breach name, date, and
affected address are recorded; credential material is never stored and no
login is ever attempted. Only allowlisted fields from the HIBP response
are kept.
"""

from __future__ import annotations

import json
import re

import click
from rich.console import Console

from osinthound import config as cfg
from osinthound import models, netdns
from osinthound.collect.base import Collector, HTTP_TIMEOUT, PassiveLevelError
from osinthound.workspace import Workspace

console = Console()

DNS_SERVER = "1.1.1.1"
HIBP_ACCOUNT_URL = ("https://haveibeenpwned.com/api/v3/breachedaccount/"
                    "{email}?truncateResponse=false")
HUNTER_DOMAIN_URL = "https://api.hunter.io/v2/domain-search"
DDG_SEARCH_URL = "https://html.duckduckgo.com/html/?q=%22%40{domain}%22"

TAGS = ("mx", "posture", "breach", "harvest", "pattern")

# Confirm-only allowlist: fields copied from a HIBP breach record. Anything
# not on this list (descriptions, password hash counts, and so on) is dropped.
HIBP_ALLOWED_FIELDS = ("Name", "Title", "Domain", "BreachDate", "PwnCount",
                       "IsVerified", "IsSensitive", "DataClasses")

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


class EmailCollector(Collector):
    """Email checks: DNS posture, search harvest, breach confirmation."""

    name = "email.check"
    passive_level = 2

    def collect(self, target: str, **kwargs) -> list[str]:
        return self.check(target, **kwargs)

    def check(self, address: str, **kwargs) -> list[str]:
        """Single-address check: MX posture plus HIBP breach confirmation."""
        address = address.strip().lower()
        if address.count("@") != 1:
            return [f"[!] not a valid email address: {address!r}"]
        local, domain = address.split("@")
        lines: list[str] = []
        email = self.ws.upsert_entity(models.K_EMAIL, address, address,
                                      confidence="low")
        dom = self.ws.upsert_entity(models.K_DOMAIN, domain, domain)

        mx = netdns.resolve(domain, netdns.TYPE_MX, server=DNS_SERVER)
        if mx:
            self.artifact(
                email.id, source="dns",
                url=f"dns://{DNS_SERVER}/{domain}/MX", query=f"MX {domain}",
                likelihood="almost-certain", reliability="B2", tags=["mx"],
                raw={"rtype": "MX", "records": mx, "server": DNS_SERVER})
        lines.append(f"[+] {len(mx)} MX records for {domain}")

        lines.extend(self._hibp(email, address))
        return lines

    def _hibp(self, email, address: str) -> list[str]:
        api_key = cfg.api_key("hibp")
        if not api_key:
            self.source_unavailable(email.id, "hibp", "no API key configured")
            return ["[-] HIBP skipped: no API key (breach exposure unknown)"]
        status, body = self.http_get(
            HIBP_ACCOUNT_URL.format(email=address),
            headers={"hibp-api-key": api_key}, timeout=HTTP_TIMEOUT)
        if status == 404:
            # Claim under test: this address appears in a known breach.
            self.artifact(
                email.id, source="hibp",
                url=HIBP_ACCOUNT_URL.format(email=address),
                query=f"breachedaccount {address}", likelihood="very-unlikely",
                reliability="A2", tags=["breach"],
                raw={"breaches": []})
            return ["[+] no known breaches for this address"]
        if status != 200:
            self.source_unavailable(email.id, "hibp", f"HTTP {status}")
            return [f"[-] HIBP unavailable (HTTP {status})"]
        try:
            breaches = json.loads(body.decode("utf-8", "replace"))
        except json.JSONDecodeError:
            self.source_unavailable(email.id, "hibp", "invalid JSON body")
            return ["[-] HIBP returned an unreadable body"]
        if not isinstance(breaches, list):
            self.source_unavailable(email.id, "hibp", "unexpected body shape")
            return ["[-] HIBP returned an unexpected body shape"]
        for entry in breaches:
            self._record_breach(email, address, entry)
        return [f"[+] {len(breaches)} confirmed breaches for this address"]

    def _record_breach(self, email, address: str, entry: dict) -> None:
        name = str(entry.get("Name", "")).strip()
        if not name:
            return
        # Confirm-only projection of the breach record.
        raw = {field: entry.get(field) for field in HIBP_ALLOWED_FIELDS
               if entry.get(field) not in (None, "")}
        breach_date = str(entry.get("BreachDate", "unknown"))
        breach = self.ws.upsert_entity(
            models.K_BREACH, name.lower(), entry.get("Title") or name,
            confidence="medium", attrs={
                "domain": entry.get("Domain", ""),
                "breach_date": breach_date,
            })
        self.ws.add_edge(
            email.id, breach.id, models.E_BREACHED_IN,
            evidence=(f"address {address} is listed in the {name} breach "
                      f"dated {breach_date}, per HIBP"),
            confidence="high", likelihood="almost-certain")
        self.artifact(
            breach.id, source="hibp",
            url=f"https://haveibeenpwned.com/breach/{name}",
            query=f"breachedaccount {address}", likelihood="almost-certain",
            reliability="A2", tags=["breach"], raw=raw)

    def harvest(self, domain: str, **kwargs) -> list[str]:
        """Find addresses for a domain: DNS posture, search harvest, Hunter."""
        domain = domain.strip().lower()
        lines: list[str] = []
        dom = self.ws.upsert_entity(models.K_DOMAIN, domain, domain)
        self._posture(dom, domain, lines)
        lines.extend(self._search_harvest(dom, domain))
        lines.extend(self._hunter(dom, domain))
        return lines

    def _posture(self, dom, domain: str, lines: list[str]) -> None:
        mx = netdns.resolve(domain, netdns.TYPE_MX, server=DNS_SERVER)
        if mx:
            self.artifact(
                dom.id, source="dns", url=f"dns://{DNS_SERVER}/{domain}/MX",
                query=f"MX {domain}", likelihood="almost-certain",
                reliability="B2", tags=["mx"],
                raw={"rtype": "MX", "records": mx, "server": DNS_SERVER})
        spf = [t for t in netdns.resolve(domain, netdns.TYPE_TXT,
                                         server=DNS_SERVER)
               if t.lower().startswith("v=spf1")]
        dmarc = [t for t in netdns.resolve(f"_dmarc.{domain}", netdns.TYPE_TXT,
                                           server=DNS_SERVER)
                 if t.lower().startswith("v=dmarc1")]
        posture: list[str] = []
        posture.extend(spf)
        posture.extend(dmarc)
        if posture:
            self.artifact(
                dom.id, source="dns", url=f"dns://{DNS_SERVER}/{domain}/TXT",
                query=f"TXT {domain} (SPF/DMARC)", likelihood="almost-certain",
                reliability="B2", tags=["posture"],
                raw={"spf": spf, "dmarc": dmarc})
        lines.append(f"[+] {domain}: {len(mx)} MX, SPF {'yes' if spf else 'no'},"
                     f" DMARC {'yes' if dmarc else 'no'}")

    def _search_harvest(self, dom, domain: str) -> list[str]:
        url = DDG_SEARCH_URL.format(domain=domain)
        status, body = self.http_get(url, timeout=HTTP_TIMEOUT)
        if status != 200:
            self.source_unavailable(dom.id, "web-search", f"HTTP {status}")
            return [f"[-] search harvest unavailable (HTTP {status})"]
        text = body.decode("utf-8", "replace")
        found = sorted({m.group(0).lower() for m in EMAIL_RE.finditer(text)
                        if m.group(0).lower().endswith("@" + domain)})
        for address in found:
            email = self.ws.upsert_entity(models.K_EMAIL, address, address)
            self.ws.add_edge(
                dom.id, email.id, models.E_CROSS_REFERENCE,
                evidence=(f"address {address} appeared in public search "
                          f"results for the domain {domain}"),
                confidence="low", likelihood="likely")
            self.artifact(
                email.id, source="web-search", url=url,
                query=f'"@{domain}"', likelihood="likely", reliability="D3",
                tags=["harvest"], raw={"address": address})
        return [f"[+] search harvest: {len(found)} addresses for {domain}"]

    def _hunter(self, dom, domain: str) -> list[str]:
        api_key = cfg.api_key("hunter_io")
        if not api_key:
            self.source_unavailable(dom.id, "hunter_io",
                                    "no API key configured")
            return ["[-] Hunter.io skipped: no API key"]
        status, data = self.http_json(
            f"{HUNTER_DOMAIN_URL}?domain={domain}&api_key={api_key}",
            timeout=HTTP_TIMEOUT)
        if status != 200 or not isinstance(data, dict):
            self.source_unavailable(dom.id, "hunter_io", f"HTTP {status}")
            return [f"[-] Hunter.io unavailable (HTTP {status})"]
        body = data.get("data", {}) or {}
        pattern = body.get("pattern", "")
        emails = [e.get("value", "").lower()
                  for e in body.get("emails", []) if e.get("value")]
        if pattern:
            self.artifact(
                dom.id, source="hunter_io", url=HUNTER_DOMAIN_URL,
                query=f"domain-search {domain}", likelihood="very-likely",
                reliability="B2", tags=["pattern"],
                raw={"pattern": pattern})
        for address in sorted(set(emails)):
            email = self.ws.upsert_entity(models.K_EMAIL, address, address,
                                          confidence="medium")
            self.ws.add_edge(
                dom.id, email.id, models.E_CROSS_REFERENCE,
                evidence=(f"address {address} returned by Hunter.io "
                          f"domain-search for {domain}"),
                confidence="medium", likelihood="very-likely")
            self.artifact(
                email.id, source="hunter_io", url=HUNTER_DOMAIN_URL,
                query=f"domain-search {domain}", likelihood="very-likely",
                reliability="B2", tags=["harvest"], raw={"address": address})
        return [f"[+] Hunter.io: {len(emails)} addresses, "
                f"pattern {pattern or 'unknown'}"]


@click.group("email")
def email() -> None:
    """Email discovery, registration checks, breach exposure."""


@email.command("check")
@click.argument("address")
def check(address: str) -> None:
    """Check ADDRESS: MX posture and HIBP breach confirmation (confirm-only)."""
    from osinthound.cli import ensure_workspace

    ws = ensure_workspace()
    try:
        with EmailCollector(ws, args=f"check {address}") as collector:
            lines = collector.check(address)
    except PassiveLevelError as exc:
        raise click.ClickException(str(exc)) from exc
    for line in lines:
        console.print(line)


@email.command("harvest")
@click.argument("domain")
def harvest(domain: str) -> None:
    """Find email addresses and posture for DOMAIN (DNS, search, Hunter)."""
    from osinthound.cli import ensure_workspace

    ws = ensure_workspace()
    try:
        with EmailCollector(ws, args=f"harvest {domain}") as collector:
            lines = collector.harvest(domain)
    except PassiveLevelError as exc:
        raise click.ClickException(str(exc)) from exc
    for line in lines:
        console.print(line)
