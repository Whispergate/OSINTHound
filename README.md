# OSINTHound

<p align="center">
  <img src="assets/OSINTHound.png" alt="OSINTHound Logo" width="400">
</p>

OSINT collection with BloodHound output. It collects from public sources into
a local workspace where every finding keeps its provenance, then turns the
result into a BloodHound OpenGraph payload: people, accounts, domains, and
breaches become nodes, and the relationships between them become edges you
can pathfind across.

## Why

Most OSINT tools give you lists. A list of 400 subdomains, a list of 60
emails, a list of breach hits. The interesting question is how those connect:
which person controls which account, which account appeared in which breach,
which domain belongs to which org, and which of those emails is a corporate
one. OSINTHound stores findings as a graph as it collects, so those questions
are queries instead of manual correlation.

## Install

```
pipx install git+https://github.com/Whispergate/OSINTHound
```

Or from a checkout:

```
uv sync
uv run osinthound --help
```

## Quickstart

```
osinthound workspace init mycase --i-am-authorized --authorized-note "engagement X"
osinthound workspace use mycase
osinthound domain recon example.com
osinthound email check someone@example.com
osinthound username enum somename --verify
osinthound graph build
osinthound bloodhound export -o payload.json
```

The first command refuses to run without `--i-am-authorized`, and the note
you give it is stored with the case. Collection is passive by default:
`--active` is required for anything that touches the target's infrastructure.
`osinthound domain exposures --active` fetches robots.txt and security.txt
from the target and turns the security.txt contacts into graph entities; it
also needs `max_passive_level = 3` in the config, so two deliberate actions
stand between you and probing the target. The report flags every active
finding.

## Commands

| Group | What it does |
|---|---|
| `workspace` | Create, switch, and inspect collection workspaces |
| `domain` | DNS, subdomains via crt.sh, certificates, RDAP |
| `email` | MX/SPF/DMARC posture, address harvesting, breach confirmation |
| `username` | Cross-platform username enumeration with a verification pass |
| `graph` | Build and query the local graph, list neighbors |
| `bloodhound` | Export, bundle, push, and clear OpenGraph data |
| `report` | Markdown report with ICD 203 likelihood language |
| `config` | Manage the config file and API sources |
| `bbot` | Run BBOT scans and map events onto the graph |
| `mcp` | Run the MCP server for AI-assisted investigation |
| `console` | Interactive REPL (objection-style explore session) |

The console is the same commands without the `osinthound` prefix:

```
$ osinthound console mycase
osinthound(mycase)> domain recon example.com
osinthound(mycase)> graph build
```

## How collection works

Everything lands in one SQLite database per case, and the store enforces the
rules so you don't have to remember them:

- No artifact without a source URL, a retrieval timestamp, and the query that
  produced it. No edge without evidence text.
- Enumeration and verification are separate steps. `username enum` finds
  candidate profiles; only ones that pass a second check get promoted to
  verified graph entities. Unverified candidates stay in the workspace with
  their likelihood marked accordingly.
- Every artifact carries a source reliability grade and an ICD 203 likelihood
  term. Cross-source corroboration raises edge confidence automatically.
- Breach data is confirm-only. The workspace records that an address appeared
  in a named breach on a date; it never stores working credentials.

## Config and API keys

```
osinthound config init
osinthound config check
```

Keys live in `~/.osinthound/osinthound.cfg`, never in the workspace or the
graph. `config check` probes each configured source with one cheap request
and shows a status table; `config show` prints keys masked. Environment
variables (`OSINTHOUND_VIRUSTOTAL_API_KEY` and friends) beat the file, which
keeps keys out of containers and CI.

| Source | Used by | Adds |
|---|---|---|
| VirusTotal | domain, infra | resolution history, passive DNS |
| SecurityTrails | domain | historical WHOIS and DNS |
| Shodan, Censys | infra | banners, services, cert SANs |
| HIBP | email | breach confirmation |
| DeHashed | email, person | exposure confirmation, confirm-only |
| Hunter.io | email, business | org email patterns |
| OpenCorporates | business | corporate trees and filings |
| GitHub | username, leak | org membership, commit email pivots |

A missing key means the enricher is skipped and the gap is recorded, so the
report can say what it could not check. Per-source rate budgets live in the
`[limits]` section and are tracked per run.

## BloodHound output

```
osinthound bloodhound bundle -o OSINTHound-v0.1.0.zip
osinthound bloodhound push --url http://127.0.0.1:8080 --token-id ... --token-key ...
```

```
osinthound bloodhound push
```

The BloodHound connection lives in the config's `[bloodhound]` section (url,
token_id/token_key, or a session jwt), so the push command needs no flags on
a configured machine. CLI flags still work and win over the config, and the
env names `OSINTHOUND_BLOODHOUND_URL` / `_TOKEN_ID` / `_TOKEN_KEY` / `_JWT`
beat the file for containers.

The bundle installs an extension (namespace `OS`) with 14 node kinds
(`OS_Person`, `OS_Account`, `OS_Domain`, `OS_Breach`, and others) and 12 edge
kinds (`OS_HasAccount`, `OS_BreachedIn`, `OS_OwnsDomain`, `OS_WorksAt`, and
others), a Tier Zero rule that promotes breached corporate emails, icons per
kind, and six saved queries including "Breached Corporate Emails" and "Path
from Breach Exposure to Organization".

Edge confidence and likelihood ride as edge properties, so you can Cypher
your way to the findings a lazy report would have buried.

## MCP server

```
osinthound mcp --workspace mycase
```

Connect Claude or any MCP client and it can run passive collectors, search
artifacts, query the graph, and draft reports. Two enrichers are wired into
the `enrich` tool: HIBP breach confirmation for collected email addresses
(confirm-only, never credentials) and VirusTotal passive DNS plus subdomains
for domains, both budget-checked per source. The guardrails are on the
server side: every AI action is logged with `initiator = ai`, active
collection is impossible over MCP, identity merges and BloodHound exports
come back as `requires_confirmation` with the exact CLI command to approve,
and tool results never contain key material.

Client config:

```json
{ "command": "osinthound", "args": ["mcp", "--workspace", "mycase"] }
```

## BBOT backend

```
osinthound bbot scan example.com --preset subdomain-enum
```

BBOT (Black Lantern Security) is the heavy engine behind broad collection:
wildcard-proof subdomain enumeration, email discovery, URL probing, cloud
bucket finding, code repository discovery, and secret detection, with its own
rate limiting. OSINTHound runs a scan, reads its event stream, and maps every
finding onto the graph with provenance. Secrets found by BBOT are recorded as
redacted findings (a hash prefix, never the value), the same confirm-only
discipline as breaches.

Presets that probe the target's web servers (sitemap, web-screenshots,
aggressive and friends) are active collection and require `--active`.

## Docker

```
docker compose -f docker/compose.yaml build
docker compose -f docker/compose.yaml run --rm osinthound domain recon example.com
```

The image ships the usual toolchain (theHarvester, amass, subfinder, sherlock,
maigret, holehe, exiftool) and OSINTHound bridges to them when they are on
PATH. The `offline` profile runs with `network_mode: none` for parsing leaked
datasets: no network means no phone-home while you work through hostile
files.

## Reports

```
osinthound report build --out report.md --redact
```

The report follows the IC analytic standards: likelihood terms from the
standard table, sources cited with retrieval dates, assumptions stated, gaps
named. `--redact` replaces third-party personal names with role labels and
writes a sanitization log of what it changed.

## Development

```
uv sync --extra dev
uv run pytest -q
```

The test suite is fully offline: HTTP and DNS are monkeypatched with fixture
files, and the BloodHound push flow is asserted request-by-request against a
mocked client. Pushes to `main` run the suite and publish the extension
bundle as a GitHub release (see `.github/workflows/release.yml`).

## Notes on ethics

OSINTHound exists for investigations you are authorized to run: your own
attack surface, your clients, or public-figure research with a legitimate
purpose. It does not crack credentials, attempt logins, or help with
harassment; the breach module deliberately cannot output anything beyond
"this address was in this breach". The authorization gate on workspace
creation is there to make you think for a second before you start.

## Credits

The methodology comes from the analyst library this project was built
against: Michael Bazzell's *OSINT Techniques*, Rae Baker's *Deep Dive*, Micah
Lee's *Hacks, Leaks, and Revelations*, the Open Source Research Society's
*Cyber Intelligence Analyst's Cookbook*, the ODNI's *ICD 203 Analytic
Standards*, Maltego's *Social Media Investigations* handbook, and Joe Gray's
*Practical Social Engineering*. The BloodHound output model follows
SpecterOps' OpenGraph, with PurdueHound as the working reference.

## License

See [LICENSE](LICENSE).
