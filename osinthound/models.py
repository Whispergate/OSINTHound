"""Core dataclasses and vocabularies shared by every module.

Vocabularies are fixed here so collectors, the graph layer, and the
OpenGraph emitter cannot drift apart:

- LIKELIHOOD: ICD 203 likelihood terms, ordered from least to most probable.
- RELIABILITY: Admiralty-style source grading, "A1" (best) to "F6" (worst).
- Node and edge kinds use the OSINTHound namespace (OS_* prefix).
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any

# ICD 203 likelihood terms, low to high. Never mixed with confidence levels
# in a single sentence; that rule lives in report.py.
LIKELIHOOD = [
    "almost-no-chance",
    "very-unlikely",
    "unlikely",
    "roughly-even",
    "likely",
    "very-likely",
    "almost-certain",
]

# Admiralty source reliability x information credibility grades.
RELIABILITY_GRADES = [
    f"{r}{c}" for r in "ABCDEF" for c in "123456"
]

# Passive collection levels: 1 never contacts the target,
# 2 contacts target-provided public services, 3 probes the target.
PASSIVE_LEVELS = (1, 2, 3)

# Node kinds (OpenGraph namespace OSINTHound, kind prefix OS).
K_PERSON = "OS_Person"
K_ORG = "OS_Org"
K_EMAIL = "OS_Email"
K_PHONE = "OS_Phone"
K_USERNAME = "OS_Username"
K_ACCOUNT = "OS_Account"
K_DOMAIN = "OS_Domain"
K_SUBDOMAIN = "OS_Subdomain"
K_IP = "OS_IPAddress"
K_CERT = "OS_Certificate"
K_BREACH = "OS_Breach"
K_LEAKED_FILE = "OS_LeakedFile"
K_CRYPTO_WALLET = "OS_CryptoWallet"
K_LOCATION = "OS_Location"

# Edge kinds.
E_HAS_ACCOUNT = "OS_HasAccount"
E_REGISTERS_EMAIL = "OS_RegistersEmail"
E_BREACHED_IN = "OS_BreachedIn"
E_OWNS_DOMAIN = "OS_OwnsDomain"
E_RESOLVES_TO = "OS_ResolvesTo"
E_ISSUED_CERT_FOR = "OS_IssuedCertFor"
E_HOSTS_SERVICE = "OS_HostsService"
E_USES_EMAIL_PATTERN = "OS_UsesEmailPattern"
E_WORKS_AT = "OS_WorksAt"
E_LOCATED_AT = "OS_LocatedAt"
E_CONTROLS_WALLET = "OS_ControlsWallet"
E_CROSS_REFERENCE = "OS_CrossReference"


@dataclass(slots=True)
class Entity:
    id: int
    kind: str
    key: str          # canonical form: domain lowercase, email lowercase, etc.
    display: str
    confidence: str = "low"          # low | medium | high
    attrs: dict[str, Any] = field(default_factory=dict)

    def to_row(self) -> dict[str, Any]:
        d = asdict(self)
        d["attrs"] = _dump_json(self.attrs)
        return d

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "Entity":
        return cls(
            id=row["id"], kind=row["kind"], key=row["key"],
            display=row["display"], confidence=row["confidence"],
            attrs=_load_json(row.get("attrs")),
        )


@dataclass(slots=True)
class Edge:
    id: int
    src_id: int
    dst_id: int
    kind: str
    confidence: str = "low"
    evidence: str = ""
    likelihood: str = "roughly-even"

    def to_row(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "Edge":
        return cls(
            id=row["id"], src_id=row["src_id"], dst_id=row["dst_id"],
            kind=row["kind"], confidence=row["confidence"],
            evidence=row.get("evidence", ""),
            likelihood=row.get("likelihood", "roughly-even"),
        )


@dataclass(slots=True)
class Artifact:
    id: int
    entity_id: int
    source: str                     # source name, never key material
    url: str
    query: str                      # the query or navigation path
    retrieved_at: str               # ISO 8601 UTC
    content_hash: str = ""          # sha256 of the content or screenshot
    likelihood: str = "roughly-even"
    reliability: str = "C2"
    tags: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)
    screenshot_path: str = ""
    run_id: int | None = None

    def to_row(self) -> dict[str, Any]:
        d = asdict(self)
        d["tags"] = _dump_json(self.tags)
        d["raw"] = _dump_json(self.raw)
        return d

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "Artifact":
        return cls(
            id=row["id"], entity_id=row["entity_id"], source=row["source"],
            url=row.get("url", ""), query=row.get("query", ""),
            retrieved_at=row["retrieved_at"],
            content_hash=row.get("content_hash", ""),
            likelihood=row.get("likelihood", "roughly-even"),
            reliability=row.get("reliability", "C2"),
            tags=_load_json(row.get("tags")) or [],
            raw=_load_json(row.get("raw")) or {},
            screenshot_path=row.get("screenshot_path", ""),
            run_id=row.get("run_id"),
        )


@dataclass(slots=True)
class Run:
    id: int
    collector: str
    args: str
    initiator: str = "human"        # human | ai
    started_at: str = ""
    finished_at: str = ""
    ok: int = 1

    def to_row(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "Run":
        return cls(**{k: row[k] for k in (
            "id", "collector", "args", "initiator",
            "started_at", "finished_at", "ok")})


def _dump_json(value: Any) -> str:
    import json
    return json.dumps(value, sort_keys=True, default=str)


def _load_json(raw: Any) -> Any:
    import json
    if raw in (None, ""):
        return None
    return json.loads(raw)


def check_likelihood(term: str) -> str:
    if term not in LIKELIHOOD:
        raise ValueError(f"likelihood must be one of {LIKELIHOOD}, got {term!r}")
    return term


def check_reliability(term: str) -> str:
    if term not in RELIABILITY_GRADES:
        raise ValueError(f"reliability must be an Admiralty grade like 'C2', got {term!r}")
    return term


def normalize_key(kind: str, key: str) -> str:
    """Canonical entity keys so dedupe works across collectors."""
    key = key.strip()
    if kind in (K_DOMAIN, K_SUBDOMAIN, K_EMAIL, K_USERNAME):
        return key.lower()
    if kind == K_PHONE:
        return "".join(ch for ch in key if ch.isdigit() or ch == "+")
    return key
