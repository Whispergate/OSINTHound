"""osinthound domain: DNS, subdomain, and certificate intelligence.

Sources: public resolvers (A/MX/TXT/NS via osinthound.netdns) and
crt.sh certificate transparency. Passive level 2: this code only talks to
public resolvers and to crt.sh; the target's servers are reached only by
ordinary DNS recursion, never probed.

robots.txt and security.txt fetching touch the target's web server
directly, so they live in ExposureCollector: passive level 3, CLI-only via
`osinthound domain exposures --active`, and gated by the config's
max_passive_level ceiling.
"""

from __future__ import annotations

import click
from rich.console import Console

from osinthound import config as cfg
from osinthound import models, netdns
from osinthound.collect.base import Collector, PassiveLevelError
from osinthound.workspace import Workspace

console = Console()

CRTSH_URL = "https://crt.sh/?q=%25.{domain}&output=json"
CRTSH_CERT_URL = "https://crt.sh/?id={id}"
DNS_SERVER = "1.1.1.1"  # public resolver, never the target's own nameserver

# Small controlled vocabulary for this module's artifact tags.
TAGS = ("dns", "subdomain", "certificate")


class DomainCollector(Collector):
    """Passive domain recon: DNS records plus crt.sh certificates."""

    name = "domain.recon"
    passive_level = 2

    def collect(self, target: str, **kwargs) -> list[str]:
        target = target.strip().lower()
        lines: list[str] = []
        dom = self.ws.upsert_entity(
            models.K_DOMAIN, target, target, confidence="low")
        lines.extend(self._dns(dom, target))
        lines.extend(self._certsh(dom, target))
        return lines

    # -- DNS ---------------------------------------------------------------
    def _dns(self, dom, target: str) -> list[str]:
        a_records = netdns.resolve(target, netdns.TYPE_A, server=DNS_SERVER)
        for ip in a_records:
            ip_ent = self.ws.upsert_entity(models.K_IP, ip, ip)
            self.ws.add_edge(
                dom.id, ip_ent.id, models.E_RESOLVES_TO,
                evidence=f"DNS A record for {target} via {DNS_SERVER}",
                confidence="high", likelihood="almost-certain")
            self.artifact(
                dom.id, source="dns",
                url=f"dns://{DNS_SERVER}/{target}/A", query=f"A {target}",
                likelihood="almost-certain", reliability="B2",
                tags=["dns"],
                raw={"rtype": "A", "records": [ip], "server": DNS_SERVER,
                     "edge": [dom.id, ip_ent.id, models.E_RESOLVES_TO]})

        counts = {"A": len(a_records)}
        for rtype, qtype in (("MX", netdns.TYPE_MX), ("NS", netdns.TYPE_NS),
                             ("TXT", netdns.TYPE_TXT)):
            records = netdns.resolve(target, qtype, server=DNS_SERVER)
            counts[rtype] = len(records)
            if records:
                self.artifact(
                    dom.id, source="dns",
                    url=f"dns://{DNS_SERVER}/{target}/{rtype}",
                    query=f"{rtype} {target}", likelihood="almost-certain",
                    reliability="B2", tags=["dns"],
                    raw={"rtype": rtype, "records": records,
                         "server": DNS_SERVER})

        return ["[+] DNS for {t}: {A} A, {MX} MX, {NS} NS, {TXT} TXT".format(
            t=target, **counts)]

    # -- crt.sh ------------------------------------------------------------
    def _certsh(self, dom, target: str) -> list[str]:
        url = CRTSH_URL.format(domain=target)
        status, data = self.http_json(url)
        if status != 200 or not isinstance(data, list):
            self.source_unavailable(dom.id, "crt.sh", f"HTTP {status}")
            return [f"[-] crt.sh unavailable (HTTP {status}); "
                    "subdomain and certificate coverage is missing"]
        budget = cfg.limit_for("crtsh")
        subdomains: set[str] = set()
        cert_ids: dict[int, dict] = {}
        for entry in data[:budget]:
            for name in str(entry.get("name_value", "")).splitlines():
                name = name.strip().lower().lstrip("*").lstrip(".")
                if name.endswith("." + target):
                    subdomains.add(name)
            cid = entry.get("id")
            if cid is not None and str(cid).isdigit() and int(cid) not in cert_ids:
                cert_ids[int(cid)] = entry

        for name in sorted(subdomains):
            sub = self.ws.upsert_entity(models.K_SUBDOMAIN, name, name)
            self.artifact(
                sub.id, source="crt.sh", url=url, query=f"q=%25.{target}",
                likelihood="almost-certain", reliability="B2",
                tags=["subdomain"], raw={"name": name})

        for cid, entry in sorted(cert_ids.items()):
            cert_url = CRTSH_CERT_URL.format(id=cid)
            raw = {
                "crtsh_id": cid,
                "common_name": entry.get("common_name", ""),
                "issuer": entry.get("issuer_name", ""),
                "not_before": entry.get("not_before", ""),
                "not_after": entry.get("not_after", ""),
            }
            cert = self.ws.upsert_entity(
                models.K_CERT, f"crtsh:{cid}", f"cert {cid}",
                confidence="low", attrs=raw)
            self.ws.add_edge(
                cert.id, dom.id, models.E_ISSUED_CERT_FOR,
                evidence=f"crt.sh entry {cid} lists {target} as CN or SAN",
                confidence="medium", likelihood="almost-certain")
            self.artifact(
                cert.id, source="crt.sh", url=cert_url, query=f"id={cid}",
                likelihood="almost-certain", reliability="B2",
                tags=["certificate"], raw=raw)

        return [f"[+] crt.sh: {len(subdomains)} subdomains, "
                f"{len(cert_ids)} certificates"]


# -- active exposures: robots.txt and security.txt ----------------------------

SECURITY_TXT_PATHS = ("/.well-known/security.txt", "/security.txt")


class ExposureCollector(Collector):
    """Active level-3: fetch robots.txt and security.txt from the target.

    Unlike the passive paths above, this talks to the target's web servers
    directly, so it is passive level 3: it only runs with --active on the CLI
    and with the config's max_passive_level raised to 3.
    """

    name = "domain.exposures"
    passive_level = 3

    def collect(self, target: str, **kwargs) -> list[str]:
        target = target.strip().lower()
        dom = self.ws.upsert_entity(
            models.K_DOMAIN, target, target, confidence="low")
        lines: list[str] = []
        lines.extend(self._robots(dom, target))
        lines.extend(self._security_txt(dom, target))
        return lines

    def _robots(self, dom, target: str) -> list[str]:
        url = f"https://{target}/robots.txt"
        status, body = self.http_get(url)
        if status != 200:
            self.source_unavailable(dom.id, "robots.txt",
                                    f"HTTP {status} from {url}")
            return [f"[-] robots.txt unavailable (HTTP {status})"]
        text = body.decode("utf-8", "replace")
        disallow = [line.split(":", 1)[1].strip()
                    for line in text.splitlines()
                    if line.lower().startswith("disallow:")
                    and line.split(":", 1)[1].strip()]
        self.artifact(
            dom.id, source="robots.txt", url=url, query=f"GET {url}",
            response_body=body, likelihood="almost-certain", reliability="A2",
            tags=["exposure"],
            raw={"status": status, "disallow_paths": disallow[:40],
                 "bytes": len(body)})
        return [f"[+] robots.txt: {len(disallow)} disallow paths recorded"]

    def _security_txt(self, dom, target: str) -> list[str]:
        for path in SECURITY_TXT_PATHS:
            url = f"https://{target}{path}"
            status, body = self.http_get(url)
            if status == 200:
                break
        else:
            self.source_unavailable(dom.id, "security.txt",
                                    f"HTTP {status} on all known paths")
            return [f"[-] security.txt not found (last HTTP {status})"]
        text = body.decode("utf-8", "replace")
        contacts: list[tuple[str, str]] = []  # (kind, value)
        for line in text.splitlines():
            field, _, value = line.partition(":")
            value = value.strip()
            if field.strip().lower() != "contact" or not value:
                continue
            if value.lower().startswith("mailto:"):
                contacts.append(("email", value[7:].strip()))
            elif value.lower().startswith("tel:"):
                contacts.append(("phone", value[4:].strip()))
            elif value.lower().startswith(("http://", "https://")):
                # disclosure-portal URLs stay artifact-only: no OS_ kind
                # models a third-party contact page
                contacts.append(("url", value))
        for kind, value in contacts:
            if kind == "email":
                contact = self.ws.upsert_entity(
                    models.K_EMAIL, value.lower(), value, confidence="medium")
            elif kind == "phone":
                contact = self.ws.upsert_entity(
                    models.K_PHONE, value, value, confidence="medium")
            else:
                continue
            self.ws.add_edge(
                contact.id, dom.id, models.E_CROSS_REFERENCE,
                evidence=f"security.txt Contact field on {url}; "
                         "self-published disclosure channel",
                confidence="high", likelihood="almost-certain")
        self.artifact(
            dom.id, source="security.txt", url=url, query=f"GET {url}",
            response_body=body, likelihood="almost-certain", reliability="A2",
            tags=["exposure", "contact"],
            raw={"status": status, "path": path, "contacts": contacts,
                 "bytes": len(body)})
        return [f"[+] security.txt at {path}: "
                f"{len(contacts)} contacts recorded"]


@click.group("domain")
def domain() -> None:
    """Domain, DNS, subdomain, and certificate intelligence."""


@domain.command("recon")
@click.argument("target")
def recon(target: str) -> None:
    """Passive recon of TARGET: DNS records, crt.sh subdomains and certs."""
    from osinthound.cli import ensure_workspace

    ws = ensure_workspace()
    try:
        with DomainCollector(ws, args=f"recon {target}") as collector:
            lines = collector.collect(target)
    except PassiveLevelError as exc:
        raise click.ClickException(str(exc)) from exc
    for line in lines:
        console.print(line)


@domain.command("dns")
@click.argument("target")
def dns(target: str) -> None:
    """DNS records for TARGET only (A, MX, NS, TXT)."""
    from osinthound.cli import ensure_workspace

    ws = ensure_workspace()
    dom = ws.upsert_entity(models.K_DOMAIN, target.lower(), target.lower())
    with DomainCollector(ws, args=f"dns {target}") as collector:
        for line in collector._dns(dom, target.lower()):
            console.print(line)


@domain.command("exposures")
@click.argument("target")
@click.option("--active", is_flag=True,
              help="Confirm this is authorized active collection.")
def exposures(target: str, active: bool) -> None:
    """Fetch robots.txt and security.txt from TARGET (active collection)."""
    from osinthound.cli import ensure_workspace

    if not active:
        raise click.ClickException(
            "exposures fetches files from the target's web servers; pass "
            "--active if this is authorized active collection (the config "
            "must also allow passive level 3)")
    ws = ensure_workspace()
    try:
        collector = ExposureCollector(ws, args=f"exposures {target}")
    except PassiveLevelError as exc:
        raise click.ClickException(str(exc)) from exc
    with collector:
        for line in collector.collect(target):
            console.print(line)
