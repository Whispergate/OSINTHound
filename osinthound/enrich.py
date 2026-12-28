"""API-backed entity enrichment, shared by the MCP server and future CLI use.

Two enrichers are wired:

- HIBP breach confirmation for OS_Email entities: the authenticated
  breachedaccount endpoint, confirm-only projection (breach name, date, data
  classes; never credentials), identical discipline to the email collector.
- VirusTotal passive DNS and subdomains for OS_Domain/OS_Subdomain entities:
  resolutions become OS_IPAddress nodes with OS_ResolvesTo edges, subdomains
  become OS_Subdomain nodes cross-referenced to the parent domain.

Both take a run_id so their artifacts land on the caller's audit row. Every
artifact carries full provenance; an unconfigured key is a graceful skip that
records a collection-error artifact, never an exception.
"""

from __future__ import annotations

import json
import ssl
import http.client
import urllib.error
import urllib.request

from osinthound import models as m

HTTP_TIMEOUT = 20.0

HIBP_ACCOUNT_URL = ("https://haveibeenpwned.com/api/v3/breachedaccount/"
                    "{email}?truncateResponse=false")
HIBP_ALLOWED_FIELDS = ("Title", "Name", "BreachDate", "DataClasses",
                       "DomainCount", "IsVerified")
VT_RESOLUTIONS_URL = ("https://www.virustotal.com/api/v3/domains/{domain}"
                      "/resolutions?limit=40")
VT_SUBDOMAINS_URL = ("https://www.virustotal.com/api/v3/domains/{domain}"
                     "/subdomains?limit=40")


def _http_json(url: str, headers: dict[str, str] | None = None):
    """stdlib HTTP; returns (status, parsed-or-None)."""
    from osinthound import config as cfg
    request = urllib.request.Request(
        url, headers={"User-Agent": cfg.user_agent(), **(headers or {})})
    context = None
    if not cfg.verify_tls():
        # config-gated opt-out, default is verified; see cfg.verify_tls().
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT,
                                    context=context) as resp:
            body = resp.read()
            status = resp.status
    except urllib.error.HTTPError as exc:
        return exc.code, None
    except (urllib.error.URLError, OSError, http.client.HTTPException):
        return 0, None
    try:
        return status, json.loads(body.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return status, None


def _collection_error(ws, entity, source: str, reason: str, run_id) -> None:
    ws.add_artifact(
        entity_id=entity.id, source=source,
        url=f"internal://unavailable/{source}",
        query=f"source unavailable: {reason}",
        likelihood="almost-no-chance", reliability="F6",
        raw={"error_type": "collection_error", "reason": reason},
        run_id=run_id)


def enrich_hibp(ws, entity, run_id) -> dict:
    """Confirm-only breach lookup for an OS_Email entity via HIBP."""
    from osinthound import config as cfg
    if entity.kind != m.K_EMAIL:
        return {"status": "error",
                "error": (f"HIBP enrichment needs an OS_Email entity, got "
                          f"{entity.kind} {entity.key}")}
    api_key = cfg.api_key("hibp")
    if not api_key:
        _collection_error(ws, entity, "hibp", "no API key configured", run_id)
        return {"status": "source_unavailable",
                "message": ("no HIBP API key configured; set it in the "
                            "[hibp] section or OSINTHOUND_HIBP_API_KEY"),
                "breaches_found": 0}
    url = HIBP_ACCOUNT_URL.format(email=entity.key)
    status, breaches = _http_json(url, headers={"hibp-api-key": api_key})
    if status == 404:
        ws.add_artifact(
            entity_id=entity.id, source="hibp", url=url,
            query=f"breachedaccount {entity.key}",
            likelihood="very-unlikely", reliability="A2", tags=["breach"],
            raw={"breaches": []}, run_id=run_id)
        return {"status": "ok", "breaches_found": 0,
                "message": "no known breaches for this address"}
    if status != 200 or not isinstance(breaches, list):
        _collection_error(ws, entity, "hibp", f"HTTP {status}", run_id)
        return {"status": "source_unavailable",
                "message": f"HIBP unavailable (HTTP {status})",
                "breaches_found": 0}
    for entry in breaches:
        _record_breach(ws, entity, entry, run_id)
    return {"status": "ok", "breaches_found": len(breaches),
            "message": (f"{len(breaches)} confirmed breaches recorded "
                        "confirm-only (no credentials stored)")}


def _record_breach(ws, email, entry: dict, run_id) -> None:
    """Confirm-only projection: breach name, date, classes; nothing else."""
    name = str(entry.get("Name", "")).strip()
    if not name:
        return
    raw = {field: entry.get(field) for field in HIBP_ALLOWED_FIELDS
           if entry.get(field) not in (None, "")}
    breach_date = str(entry.get("BreachDate", "unknown"))
    breach = ws.upsert_entity(
        m.K_BREACH, name.lower(), name, confidence="high",
        attrs={"breach_date": breach_date,
               "data_classes": ", ".join(
                   entry.get("DataClasses", []) or [])})
    ws.add_edge(
        email.id, breach.id, m.E_BREACHED_IN,
        evidence=(f"HIBP breach {name} dated {breach_date}; confirm-only, "
                  "no credentials stored"),
        confidence="high", likelihood="almost-certain")
    ws.add_artifact(
        entity_id=email.id, source="hibp",
        url=HIBP_ACCOUNT_URL.format(email=email.key),
        query=f"breachedaccount {email.key} ({name})",
        likelihood="almost-certain", reliability="A2", tags=["breach"],
        raw=raw, run_id=run_id)


def enrich_virustotal(ws, entity, run_id) -> dict:
    """VirusTotal passive DNS and subdomains for a domain entity."""
    from osinthound import config as cfg
    if entity.kind not in (m.K_DOMAIN, m.K_SUBDOMAIN):
        return {"status": "error",
                "error": (f"VirusTotal enrichment needs an OS_Domain or "
                          f"OS_Subdomain entity, got {entity.kind} "
                          f"{entity.key}")}
    api_key = cfg.api_key("virustotal")
    if not api_key:
        _collection_error(ws, entity, "virustotal",
                          "no API key configured", run_id)
        return {"status": "source_unavailable",
                "message": ("no VirusTotal API key configured; set it in the "
                            "[virustotal] section or "
                            "OSINTHOUND_VIRUSTOTAL_API_KEY"),
                "resolutions": 0, "subdomains": 0}
    headers = {"x-apikey": api_key}
    budget = cfg.limit_for("virustotal")

    status, data = _http_json(
        VT_RESOLUTIONS_URL.format(domain=entity.key), headers=headers)
    resolutions = 0
    if status == 200 and isinstance(data, dict):
        for entry in (data.get("data") or [])[:budget]:
            attributes = entry.get("attributes") or {}
            ip = str(attributes.get("ip_address", "")).strip()
            if not ip:
                continue
            ip_ent = ws.upsert_entity(m.K_IP, ip, ip, confidence="medium")
            ws.add_edge(
                entity.id, ip_ent.id, m.E_RESOLVES_TO,
                evidence=f"VirusTotal passive DNS resolution for {entity.key}",
                confidence="high", likelihood="almost-certain")
            ws.add_artifact(
                entity_id=entity.id, source="virustotal",
                url=VT_RESOLUTIONS_URL.format(domain=entity.key),
                query=f"resolutions {entity.key}", likelihood="likely",
                reliability="B2", tags=["dns"],
                raw={"ip_address": ip,
                     "date": attributes.get("date")}, run_id=run_id)
            resolutions += 1
    elif status != 200:
        _collection_error(ws, entity, "virustotal",
                          f"resolutions HTTP {status}", run_id)

    status, data = _http_json(
        VT_SUBDOMAINS_URL.format(domain=entity.key), headers=headers)
    subdomains = 0
    if status == 200 and isinstance(data, dict):
        for entry in (data.get("data") or [])[:budget]:
            sub = str(entry.get("id", "")).strip().lower()
            if not sub or not sub.endswith("." + entity.key.lower()):
                continue
            sub_ent = ws.upsert_entity(
                m.K_SUBDOMAIN, sub, sub, confidence="medium")
            ws.add_edge(
                sub_ent.id, entity.id, m.E_CROSS_REFERENCE,
                evidence=(f"VirusTotal lists {sub} under "
                          f"{entity.key}; same registrable domain"),
                confidence="medium", likelihood="likely")
            ws.add_artifact(
                entity_id=sub_ent.id, source="virustotal",
                url=VT_SUBDOMAINS_URL.format(domain=entity.key),
                query=f"subdomains {entity.key}", likelihood="likely",
                reliability="B2", tags=["subdomain"], raw={"name": sub},
                run_id=run_id)
            subdomains += 1
    elif status != 200:
        _collection_error(ws, entity, "virustotal",
                          f"subdomains HTTP {status}", run_id)

    return {"status": "ok", "resolutions": resolutions,
            "subdomains": subdomains,
            "message": (f"{resolutions} resolutions and {subdomains} "
                        "subdomains recorded with provenance")}
