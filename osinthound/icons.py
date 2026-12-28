"""Custom-node icons for the OSINTHound kinds in BloodHound CE.

BloodHound CE accepts only Font Awesome icon names for custom node kinds,
and it resolves them at render time with findIconDefinition, so a name it
cannot resolve silently yields no icon. Every name here is in the free solid
set and known to render. Colors are one distinct color per kind and match
schema/schema.json so the generic custom-nodes install and the extension
bundle render alike.
"""

from osinthound import models
from osinthound.bloodhound import Client

COLOR = "#d33115"  # default red when a kind has no entry in COLORS

# One distinct color per kind; keep in sync with schema/schema.json.
COLORS = {
    models.K_PERSON: "#c62828",        # red: the human target
    models.K_ORG: "#5c6bc0",           # indigo: corporate envelope
    models.K_EMAIL: "#f4b400",         # amber: addressable identity
    models.K_PHONE: "#00897b",         # teal: telephony
    models.K_USERNAME: "#7b1fa2",      # purple: handles
    models.K_ACCOUNT: "#3949ab",       # blue: platform accounts
    models.K_DOMAIN: "#1565c0",        # blue: registrable domain
    models.K_SUBDOMAIN: "#0288d1",     # light blue: below the domain
    models.K_IP: "#2980b9",            # blue-gray: network layer
    models.K_CERT: "#2e7d32",          # green: trust artifacts
    models.K_BREACH: "#d33115",        # red: confirmed exposure
    models.K_LEAKED_FILE: "#8d6e63",   # brown: dumped corpus files
    models.K_CRYPTO_WALLET: "#f57c00", # orange: on-chain value
    models.K_LOCATION: "#6d4c41",      # dark brown: physical world
}

ICONS = {
    models.K_PERSON: "user",
    models.K_ORG: "building",
    models.K_EMAIL: "envelope",
    models.K_PHONE: "phone",
    models.K_USERNAME: "id-badge",
    models.K_ACCOUNT: "address-card",
    models.K_DOMAIN: "globe",
    models.K_SUBDOMAIN: "sitemap",
    models.K_IP: "network-wired",
    models.K_CERT: "certificate",
    models.K_BREACH: "unlock",
    models.K_LEAKED_FILE: "file",
    models.K_CRYPTO_WALLET: "wallet",
    models.K_LOCATION: "map-marker-alt",
}

# Most BloodHound CE instances run on a self-signed certificate.
VERIFY_TLS = False


def icon_config(kind: str, color: str | None = None) -> dict:
    """One kind's icon payload; color defaults to the kind's entry in COLORS."""
    return {"icon": {"type": "font-awesome", "name": ICONS[kind],
                     "color": color or COLORS.get(kind, COLOR)}}


def apply(url: str, token_id: str | None = None, token_key: str | None = None,
          jwt: str | None = None, verify: bool = VERIFY_TLS,
          color: str | None = None) -> int:
    """Create or update every kind's icon. Returns the number of failed kinds.

    The POST to /api/v2/custom-nodes takes all kinds in one request and is
    atomic, but it fails with 409 "duplicate kind name" when any kind is
    already registered (BloodHound auto-registers kinds on payload ingest, so
    on every run after the first the POST alone cannot update). On 409 this
    falls back to one PUT per kind, which upserts. A 404 on the PUT means the
    kind has no nodes yet, so there is nothing to style; the schema bundle
    carries the icon for when nodes appear.
    """
    client = Client(url, token_id=token_id, token_key=token_key, jwt=jwt,
                    verify=verify)
    types = {kind: icon_config(kind, color) for kind in ICONS}
    status, _ = client.request("POST", "/api/v2/custom-nodes",
                               {"custom_types": types})
    if status in (200, 201):
        return 0
    if status != 409:
        return len(types)
    failed = 0
    for kind, config in types.items():
        status, body = client.request("PUT", f"/api/v2/custom-nodes/{kind}",
                                      {"config": config})
        if status in (200, 201, 404):
            continue
        if status == 409 and "schema extension" in str(body):
            # the kind is owned by an installed extension whose schema.json
            # already carries the icon and color; nothing to style here
            continue
        failed += 1
    return failed
