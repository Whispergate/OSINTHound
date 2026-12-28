"""Global configuration: ~/.osinthound/osinthound.cfg.

Precedence: environment variables beat the file
(`OSINTHOUND_<SOURCE>_API_KEY`), the file beats defaults. Key material never
leaves this module except through api_key()/credentials(), which the CLI
masks in any output.
"""

from __future__ import annotations

import configparser
import os
import pathlib
import stat
import textwrap

from osinthound import __version__

DEFAULT_HOME = pathlib.Path.home() / ".osinthound"
CONFIG_NAME = "osinthound.cfg"
DEFAULT_USER_AGENT = "osinthound/0.1 (+osint-collector)"

# source name -> (env suffix, config section, key field names)
API_SOURCES: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "virustotal": ("VIRUSTOTAL", "virustotal", ("api_key",)),
    "dehashed": ("DEHASHED", "dehashed", ("username", "api_key")),
    "shodan": ("SHODAN", "shodan", ("api_key",)),
    "censys": ("CENSYS", "censys", ("api_id", "api_secret")),
    "hibp": ("HIBP", "hibp", ("api_key",)),
    "securitytrails": ("SECURITYTRAILS", "securitytrails", ("api_key",)),
    "hunter_io": ("HUNTER_IO", "hunter_io", ("api_key",)),
    "opencorporates": ("OPENCORPORATES", "opencorporates", ("api_token",)),
    "pipl": ("PIPL", "pipl", ("api_key",)),
    "whoisxml": ("WHOISXML", "whoisxml", ("api_key",)),
    "numverify": ("NUMVERIFY", "numverify", ("access_key",)),
    "github": ("GITHUB", "github", ("token",)),
}

DEFAULT_LIMITS = {"default": 200, "virustotal": 500, "shodan": 1000}

CONFIG_TEMPLATE = textwrap.dedent("""\
    # OSINTHound configuration. Keys in this file are secrets: keep the
    # file at 0600 (osinthound config init warns otherwise) and never commit it.
    [core]
    # directory that holds workspace databases
    workspace_root = {home}/workspaces
    # highest passive level allowed without --active (1 or 2)
    max_passive_level = 2
    # User-Agent for collection requests; default brands them as osinthound
    user_agent =
    # TLS verification for collection requests (0 disables it knowingly,
    # e.g. behind corporate TLS interception with no CA trust store)
    verify_tls = 1
    editor = vim

    [bloodhound]
    # connection for 'osinthound bloodhound push/clear/icons'; the CLI flags
    # still work and take precedence when passed
    url =
    token_id =
    token_key =
    # a session JWT instead of the API token pair
    jwt =

    [virustotal]
    api_key =

    [dehashed]
    username =
    api_key =

    [shodan]
    api_key =

    [censys]
    api_id =
    api_secret =

    [hibp]
    # k-anonymity queries work without a key; a key adds paste data
    api_key =

    [securitytrails]
    api_key =

    [hunter_io]
    api_key =

    [opencorporates]
    api_token =

    [pipl]
    api_key =

    [whoisxml]
    api_key =

    [numverify]
    access_key =

    [github]
    # read-only PAT is enough
    token =

    [limits]
    # per-source request budgets per run before backoff
    virustotal = 500
    shodan = 1000
    default = 200
""")


def home_dir() -> pathlib.Path:
    home = os.environ.get("OSINTHOUND_HOME")
    return pathlib.Path(home).expanduser() if home else DEFAULT_HOME


def config_path() -> pathlib.Path:
    return home_dir() / CONFIG_NAME


def load_config() -> configparser.ConfigParser:
    parser = configparser.ConfigParser()
    path = config_path()
    if path.is_file():
        parser.read(path, encoding="utf-8")
    return parser


def init_config(force: bool = False) -> tuple[pathlib.Path, bool]:
    """Write the template. Returns (path, created). Never overwrites."""
    path = config_path()
    if path.exists() and not force:
        return path, False
    path.parent.mkdir(parents=True, exist_ok=True)
    home = home_dir()
    path.write_text(CONFIG_TEMPLATE.format(home=home), encoding="utf-8")
    _harden(path)
    return path, True


def _harden(path: pathlib.Path) -> None:
    if os.name == "posix":
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)


def is_group_readable(path: pathlib.Path) -> bool:
    # Windows mode bits are meaningless for ACLs: 0o666 always trips the
    # group check and the chmod advice does not apply, so only judge on POSIX
    if os.name != "posix":
        return False
    try:
        mode = path.stat().st_mode
    except OSError:
        return False
    return bool(mode & (stat.S_IWGRP | stat.S_IRGRP | stat.S_IXGRP))


def get_core(key: str, fallback: str = "") -> str:
    parser = load_config()
    return parser.get("core", key, fallback=fallback)


def workspace_root() -> pathlib.Path:
    # env override first: containers mount a shared home but need a root
    # path that exists inside the container filesystem
    env = os.environ.get("OSINTHOUND_WORKSPACE_ROOT")
    if env:
        return pathlib.Path(env)
    raw = get_core("workspace_root", str(home_dir() / "workspaces"))
    return pathlib.Path(raw).expanduser()


def max_passive_level() -> int:
    raw = get_core("max_passive_level", "2")
    try:
        return max(1, min(3, int(raw)))
    except ValueError:
        return 2


def verify_tls() -> bool:
    """TLS verification for collection requests, on unless disabled.

    Corporate TLS interception and stripped-down Python installs break
    verification; operators can set verify_tls = 0 knowingly, which the
    report and the run rows still record as a method note.
    """
    return get_core("verify_tls", "1").strip().lower() not in ("0", "false", "no")


def user_agent() -> str:
    """Collection User-Agent: env beats config, config beats the default.

    Bazzell Ch3: the default agent string brands every request as an
    osinthound collector; operators who need a browser-like agent set it
    once in the config instead of patching code.
    """
    env = os.environ.get("OSINTHOUND_USER_AGENT")
    if env:
        return env
    # an explicitly empty config value counts as unset
    return get_core("user_agent") or DEFAULT_USER_AGENT


def bloodhound_config() -> dict[str, str | None]:
    """Resolve the BloodHound connection: env beats config, nothing is None.

    Environment names: OSINTHOUND_BLOODHOUND_URL / _TOKEN_ID / _TOKEN_KEY /
    _JWT, with the legacy BH_URL / BH_TOKEN_ID / BH_TOKEN_KEY / BH_JWT still
    honored. Returns {"url", "token_id", "token_key", "jwt"}; missing values
    come back as None and the caller decides whether that is fatal.
    """
    parser = load_config()

    def pick(env_names: tuple[str, ...], section_key: str) -> str | None:
        for env_name in env_names:
            value = os.environ.get(env_name)
            if value:
                return value
        return parser.get("bloodhound", section_key, fallback="") or None

    return {
        "url": pick(("OSINTHOUND_BLOODHOUND_URL", "BH_URL"), "url"),
        "token_id": pick(("OSINTHOUND_BLOODHOUND_TOKEN_ID", "BH_TOKEN_ID"),
                         "token_id"),
        "token_key": pick(("OSINTHOUND_BLOODHOUND_TOKEN_KEY", "BH_TOKEN_KEY"),
                          "token_key"),
        "jwt": pick(("OSINTHOUND_BLOODHOUND_JWT", "BH_JWT"), "jwt"),
    }


def api_key(source: str) -> str | None:
    """Resolve a source's primary key: env var first, then config file.

    Returns None when the source is unconfigured; callers must treat that as
    a graceful skip and record a collection-error artifact. Environment names
    follow both shapes: OSINTHOUND_<SUFFIX>_API_KEY (or _TOKEN) and the
    per-field form OSINTHOUND_<SUFFIX>_<FIELD> (NUMVERIFY_ACCESS_KEY,
    CENSYS_API_ID, ...), so every source's env setup matches credentials().
    """
    if source not in API_SOURCES:
        raise KeyError(f"unknown source {source!r}")
    env_suffix, section, fields = API_SOURCES[source]
    env = os.environ.get(f"OSINTHOUND_{env_suffix}_API_KEY") or \
        os.environ.get(f"OSINTHOUND_{env_suffix}_TOKEN")
    for field in fields:
        env = env or os.environ.get(f"OSINTHOUND_{env_suffix}_{field.upper()}")
    if env:
        return env
    parser = load_config()
    value = parser.get(section, fields[0], fallback="")
    return value or None


def credentials(source: str) -> dict[str, str]:
    """All configured fields for a source (e.g. censys api_id + api_secret)."""
    if source not in API_SOURCES:
        raise KeyError(f"unknown source {source!r}")
    env_suffix, section, fields = API_SOURCES[source]
    parser = load_config()
    out: dict[str, str] = {}
    for name in fields:
        env = os.environ.get(f"OSINTHOUND_{env_suffix}_{name.upper()}")
        if env:
            out[name] = env
        else:
            value = parser.get(section, name, fallback="")
            if value:
                out[name] = value
    return out


def limit_for(source: str) -> int:
    parser = load_config()
    try:
        return int(parser.get("limits", source, fallback=""))
    except (ValueError, configparser.NoSectionError):
        return DEFAULT_LIMITS.get(source, DEFAULT_LIMITS["default"])


def mask(secret: str | None) -> str:
    if not secret:
        return "(not configured)"
    return secret[:4] + "****" if len(secret) > 4 else "****"
