"""Pure session-mode policy: sites, hosts, sensitive fields, payment/commit controls, decisions.

Nothing here performs I/O at import time or talks to a network. The only file read is the vendored
Public Suffix List (``load_psl``), and the only state is ``DecisionStore``. Everything else is a pure
function over *node facts* (plain dicts produced by the snapshot) and returns a frozen dataclass.

Node facts (one dict per interactive node; ``None`` and a missing key mean "not applicable" unless
noted). Required keys, otherwise the node is classified ``unverified_control`` (fail closed):
    tag            lowercase tag name (str)
    role           ARIA/implicit role (str); generic clickables use ``clickable``
    name           accessible name (str, may be empty: empty means "unlabeled")
    input_type     str; required when tag == "input". For ``button`` it is the button type.
    form           frame-local form id or None; required when tag is button or input
Optional keys:
    ref, label (str) or labels (list[str]), autocomplete, form_action (path or URL), form_action_host (the host the
    node's form posts to, as the container resolved it), maxlength (int), href, name_matches_payment, name_matches_otp, frame_origin, clickable, consent_banner,
    icons ([{name, hint[]}]), sensitive (ignored: the host re-derives it).

Page facts: ``{"url", "nodes", "frame_hosts", "site", "authenticated", "login_state"}``. ``nodes`` is every
node of the snapshot the decision is based on (all visible nodes, so the page-wide rules can be evaluated).
``login_state`` is the session's login state machine (``anon`` | ``pending`` | ``complete``, see ``login_state``);
a page that only carries ``authenticated: True`` counts as ``pending``. ``secret_forms`` is the set of form groups
``(frame_origin, form)`` of the current document that a secret was typed into since the last login window;
``window_forms`` the groups a login window already ran for on the current document.

The label of a control is page-controlled. It is only ever used to make a decision MORE dangerous.
"""

from __future__ import annotations

import functools
import hashlib
import ipaddress
import json
import re
import secrets
import threading
import time
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit

from . import config
from .network import CHALLENGE_TITLE, Blocked, validate_url
from .runtime import ROOT

PSL_DATA_FILE = "public_suffix_list.dat"
PSL_META_FILE = "public_suffix_list.meta.json"
PSL_HASH_FILE = "public_suffix_list.sha256"

DECISION_TTL_S = 300
MAX_LIVE_DECISIONS = 64
LOGIN_USES = 2
OTP_USES = 1


class PslUnavailable(Exception):
    """The Public Suffix List is missing, unreadable, or does not match its pinned hash."""


class FactError(ValueError):
    """A node or page fact is missing or malformed. Never swallowed into a safe result."""


# ---------------------------------------------------------------------------------------------------
# Public Suffix List matcher
# ---------------------------------------------------------------------------------------------------

_LABEL = re.compile(r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?")


def _ascii_label(label: str) -> str:
    label = label.lower()
    if label.isascii():
        return label
    try:
        return label.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise PslUnavailable("Public Suffix List contains an unencodable rule") from exc


def normalize_host(host: object) -> str | None:
    """Lowercase ASCII (punycode) host without the trailing dot, or None for anything unusable."""
    if not isinstance(host, str) or not host or len(host) > 253 or "\x00" in host:
        return None
    host = host.strip().rstrip(".").lower()
    if not host or ":" in host or "%" in host or "/" in host or "@" in host:
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return None
    try:
        labels = [_ascii_label(p) for p in host.split(".")]
    except (PslUnavailable, UnicodeError):
        return None
    if any(not _LABEL.fullmatch(p) for p in labels) or len(".".join(labels)) > 253:
        return None
    return ".".join(labels)


class PublicSuffixList:
    """Wildcard/exception aware matcher. The private section is honoured (``a.github.io`` is a site)."""

    def __init__(self, normal, wildcard, exception, rule_count):
        self._normal = normal          # suffix -> "icann" | "private"
        self._wildcard = wildcard      # parent of a "*.parent" rule -> section
        self._exception = exception    # full name of a "!name" rule -> section
        self.rule_count = rule_count

    @classmethod
    def parse(cls, text: str) -> PublicSuffixList:
        if not isinstance(text, str) or "===BEGIN ICANN DOMAINS===" not in text:
            raise PslUnavailable("Not a Public Suffix List")
        normal, wildcard, exception = {}, {}, {}
        section = None
        count = 0
        for raw in text.splitlines():
            line = raw.strip()
            if line.startswith("//"):
                if "===BEGIN ICANN DOMAINS===" in line:
                    section = "icann"
                elif "===BEGIN PRIVATE DOMAINS===" in line:
                    section = "private"
                elif "===END" in line:
                    section = None
                continue
            if not line or section is None:
                continue
            rule = line.split()[0]
            target = normal
            if rule.startswith("!"):
                target, rule = exception, rule[1:]
            elif rule.startswith("*."):
                target, rule = wildcard, rule[2:]
            labels = [_ascii_label(p) for p in rule.split(".")]
            if not labels or any(not _LABEL.fullmatch(p) for p in labels):
                raise PslUnavailable("Public Suffix List contains an invalid rule")
            target[".".join(labels)] = section
            count += 1
        if "com" not in normal or "uk" not in normal or count < 10:
            raise PslUnavailable("Public Suffix List is incomplete")
        return cls(normal, wildcard, exception, count)

    def _usable(self, section: str, include_private: bool) -> bool:
        return include_private or section == "icann"

    def public_suffix(self, host: object, *, include_private: bool = True) -> str | None:
        host = normalize_host(host)
        if host is None:
            return None
        labels = host.split(".")
        n = len(labels)
        suffix_len = 1  # the implicit "*" rule
        for i in range(n):
            name = ".".join(labels[i:])
            section = self._exception.get(name)
            if section and self._usable(section, include_private):
                return ".".join(labels[i + 1:]) or None  # exception rules win outright
        for i in range(n):
            name = ".".join(labels[i:])
            section = self._normal.get(name)
            if section and self._usable(section, include_private):
                suffix_len = max(suffix_len, n - i)
            if i + 1 < n:
                section = self._wildcard.get(".".join(labels[i + 1:]))
                if section and self._usable(section, include_private):
                    suffix_len = max(suffix_len, n - i)
        return ".".join(labels[n - suffix_len:])

    def registrable_domain(self, host: object, *, include_private: bool = True) -> str | None:
        """eTLD+1, or None when the host is a public suffix, an IP, or invalid (callers fail closed)."""
        normalized = normalize_host(host)
        if normalized is None:
            return None
        suffix = self.public_suffix(normalized, include_private=include_private)
        if suffix is None:
            return None
        labels = normalized.split(".")
        suffix_len = len(suffix.split("."))
        if len(labels) <= suffix_len:
            return None
        return ".".join(labels[-(suffix_len + 1):])

    def rules_below(self, site: object) -> tuple[str, ...]:
        """Every rule strictly below ``site``: ``x.site`` (that name and everything under it is another site) and ``*.p`` (every
        host under ``p`` is). Exception rules are left out, which can only make more hosts count as another site."""
        s = normalize_host(site)
        if s is None:
            return ()
        tail = "." + s
        below = {rule for rule in self._normal if rule.endswith(tail)}
        below |= {"*." + parent for parent in self._wildcard if parent == s or parent.endswith(tail)}
        return tuple(sorted(below))


def load_psl(directory: Path | str | None = None) -> PublicSuffixList:
    """Load the vendored list, verifying the pinned hash. Anything wrong raises PslUnavailable.

    In the committed ``data/`` directory BOTH pins must exist and agree with each other and with the data:
    ``public_suffix_list.sha256`` (``<hex>  <file>``) and ``sha256`` in the metadata JSON. The server always loads
    that directory: no setting moves it. An explicit ``directory`` argument (tests, the update script) needs at least
    one pin, and the pins it has must agree."""
    # data/ is committed: the list and its hash change only through a reviewable diff.
    default = (ROOT / "data").resolve()
    base = Path(directory) if directory is not None else ROOT / "data"
    committed = base.resolve() == default
    try:
        data = (base / PSL_DATA_FILE).read_bytes()
        pins = []
        if (base / PSL_HASH_FILE).exists():
            pins.append((base / PSL_HASH_FILE).read_text(encoding="utf-8").split()[0])
        if (base / PSL_META_FILE).exists() or not pins:
            pins.append(json.loads((base / PSL_META_FILE).read_text(encoding="utf-8"))["sha256"])
        if committed and len(pins) != 2:
            raise PslUnavailable("Both Public Suffix List pins are required")
        if any(not isinstance(p, str) or not re.fullmatch(r"[0-9a-f]{64}", p) for p in pins) or len(set(pins)) != 1:
            raise PslUnavailable("Malformed or inconsistent pinned hash")
        digest = hashlib.sha256(data).hexdigest()
        if digest != pins[0]:
            raise PslUnavailable("Public Suffix List does not match its pinned hash")
        return PublicSuffixList.parse(data.decode("utf-8"))
    except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:
        raise PslUnavailable("Public Suffix List is missing or unreadable") from exc


_psl_cache: PublicSuffixList | None = None
_psl_lock = threading.Lock()


def get_psl() -> PublicSuffixList:
    """Process-wide cached list; raises PslUnavailable (browse_open then returns ``unavailable``)."""
    global _psl_cache
    with _psl_lock:
        if _psl_cache is None:
            _psl_cache = load_psl()
        return _psl_cache


def reset_psl_cache() -> None:
    global _psl_cache
    with _psl_lock:
        _psl_cache = None
    _site_suffixes.cache_clear()


# A site with more rules below it than this is not browsed (fails closed): the rules travel to the container in session_start.
SITE_SUFFIXES_MAX = 1_000


def site_suffixes(site: object) -> tuple[str, ...]:
    """The Public Suffix List rules below ``site`` (cached). Raises PslUnavailable."""
    return _site_suffixes(normalize_host(site) or "")


@functools.lru_cache(maxsize=256)
def _site_suffixes(site: str) -> tuple[str, ...]:
    return get_psl().rules_below(site) if site else ()


def below_suffix(host: str, suffixes) -> bool:
    """Is ``host`` at or under one of ``suffixes`` (``x.site``, or ``*.p``: strictly under ``p``)? The container's belowSuffix."""
    for rule in suffixes:
        if rule.startswith("*."):
            if host.endswith("." + rule[2:]):
                return True
        elif host == rule or host.endswith("." + rule):
            return True
    return False


def host_in_site(host: object, site: object) -> bool:
    """Is ``host`` in the session's site, its registrable domain (eTLD+1)? The site itself or a name under it, and not at or under
    a Public Suffix List rule below the site (``bucket.s3.amazonaws.com`` is not in ``amazonaws.com``). The container applies the
    same rule with the list the host sends it (``site_suffixes``). Fails closed: without the list, only the site itself."""
    h = normalize_host(host)
    s = normalize_host(site)
    if not (h and s and (h == s or h.endswith("." + s))):
        return False
    if h == s:
        return True
    try:
        return not below_suffix(h, site_suffixes(s))
    except PslUnavailable:
        return False


def origin_of(url: object) -> str | None:
    """``https://host`` for an https URL on the default port, else None."""
    try:
        parts = urlsplit(url) if isinstance(url, str) else None
        if parts is None or parts.scheme != "https" or parts.port not in (None, 443):
            return None
        host = normalize_host(parts.hostname)
    except ValueError:
        return None
    return f"https://{host}" if host else None


def origin_host(origin: object) -> str | None:
    if not isinstance(origin, str) or not origin.startswith("https://"):
        return None
    return normalize_host(origin[len("https://"):])


# ---------------------------------------------------------------------------------------------------
# Host categories
# ---------------------------------------------------------------------------------------------------

PAYMENT_HOSTS = (
    "stripe.com", "stripe.network", "paypal.com", "paypalobjects.com", "braintreegateway.com",
    "braintree-api.com", "adyen.com", "adyenpayments.com", "checkout.com", "worldpay.com",
    "cybersource.com", "authorize.net", "klarna.com", "affirm.com", "afterpay.com", "squareup.com",
    "mollie.com", "payu.com", "pay.google.com", "applepay.cdn-apple.com", "tranzila.com",
    "cardcom.solutions", "payplus.co.il",
    # Israeli payment providers (security re-review of 26ef48e). Each entry matches the domain and its subdomains. HIGH confidence:
    "pelecard.biz", "cardcom.co.il", "yaad.net", "creditguard.co.il",
    # MEDIUM confidence (same exact-match machinery): hyp.co.il, meshulam.co.il, paymeservice.com, payme.io. Owner follow-up, NOT guessed:
    # Grow's newer domains, Bit, and card-issuer 3-D Secure hosts.
    "hyp.co.il", "meshulam.co.il", "paymeservice.com", "payme.io",
)
SSO_HOSTS = (
    "accounts.google.com", "login.microsoftonline.com", "login.live.com", "appleid.apple.com",
    "idmsa.apple.com", "www.facebook.com", "auth0.com", "okta.com", "oktapreview.com", "onelogin.com",
)
CONSENT_HOSTS = ("consent.google.com", "consent.youtube.com", "consent.yahoo.com", "guce.yahoo.com")

# Order matters: a payment host is never reported as anything else.
HOST_CATEGORIES = (("payment", PAYMENT_HOSTS), ("sso", SSO_HOSTS), ("consent", CONSENT_HOSTS))


def deny_hosts_payload() -> dict[str, list[str]]:
    """The ``deny_hosts`` object of the ``session_start`` frame."""
    return {name: list(hosts) for name, hosts in HOST_CATEGORIES}


def host_category(host: object) -> str | None:
    """``payment``, ``sso``, ``consent`` or None. An entry matches the exact host or a subdomain."""
    normalized = normalize_host(host)
    if normalized is None:
        return None
    for name, hosts in HOST_CATEGORIES:
        if any(normalized == h or normalized.endswith("." + h) for h in hosts):
            return name
    return None


# ---------------------------------------------------------------------------------------------------
# Identity-provider sign-in through a human handoff (addendum section 3). CODE CONSTANTS, mirrored in the container
# (`sandbox/session_handoff.cjs IDP_PROFILES`): never taken from a page, a tool argument or the environment. A test pins
# the two copies together.
# ---------------------------------------------------------------------------------------------------

IDP_PROFILES = {
    "google": {
        # Load-time PSL check (`verify_idp_profiles`): registrable_domain(each main host) must equal this.
        "registrable": "google.com",
        # The ONLY host that gets main-frame and popup navigation rights, and only after the user approved it in the
        # viewer for ONE handoff. Evidence (addendum 3.1, 2026-11-20): the identifier page's static HTML referenced
        # accounts.google.com (page, XHR), www.gstatic.com, ssl.gstatic.com, fonts.gstatic.com, www.google.com (the
        # BotGuard script), accounts.youtube.com (a CheckConnection iframe) and www.googleapis.com. Session mode only
        # site-restricts MAIN-frame navigation (spec 5.1 rule 2), so every one of those subresources and iframes
        # already loads without an entry; adding them would only widen where the page could be navigated. No wildcard.
        "main_hosts": ("accounts.google.com",),
        # Non-GET exemption under an armed commit guard (Google polls this host during device prompts, no gesture).
        "post_hosts": ("accounts.google.com",),
        # Cleared when the handoff ends (cookies by registrable domain, storage by origin).
        "clear_origins": ("https://accounts.google.com",),
        "clear_cookie_domains": ("google.com", "youtube.com"),
        # Brand labels whose COUNTRY domains are cleared too (google.de, google.co.uk, google.com.au): Google's sign-in can
        # set `SID_DE@.google.de` through accounts.google.com's own redirects. The same labels make a SESSION site on such a
        # domain an `idp_site` (refused for sso: clearing would wipe its own cookies).
        "clear_cookie_labels": ("google",),
        "label": "Google",
    },
}

# Request endpoints that complete a CAPTCHA (a "captcha" handoff, armed guard only). From the providers' documentation,
# NOT from a recorded request log: the owner's manual run M2 verifies each entry (addendum 2.4, 8.8). `@site` is the
# session's own host (Cloudflare's managed challenge posts to the site itself).
CAPTCHA_POST = (
    {"host": "www.google.com", "path_prefix": "/recaptcha/"},
    {"host": "www.recaptcha.net", "path_prefix": "/recaptcha/"},
    {"host": "hcaptcha.com", "path_prefix": "/"},
    {"host": "api.hcaptcha.com", "path_prefix": "/"},
    {"host": "challenges.cloudflare.com", "path_prefix": "/"},
    {"host": "@site", "path_prefix": "/cdn-cgi/challenge-platform/"},
)


def verify_idp_profiles(psl: PublicSuffixList | None = None) -> None:
    """Fail closed (``PslUnavailable``) unless every profile host sits under the profile's registrable domain."""
    psl = psl or get_psl()
    for name, profile in IDP_PROFILES.items():
        for host in (*profile["main_hosts"], *profile["post_hosts"]):
            if psl.registrable_domain(host) != profile["registrable"]:
                raise PslUnavailable(f"IdP profile {name} does not match the Public Suffix List")


def idp_main_host(url: object) -> str | None:
    """The profile name when ``url`` is EXACTLY an IdP main host, else None. Lookalike defences (addendum 3.3): https
    only, port absent or 443, NO userinfo, and the raw hostname must equal the profile host: no suffix or prefix
    match, no trailing dot (Chromium treats ``accounts.google.com.`` as another origin with its own cookies), no IDN
    or punycode lookalike. ``ACCOUNTS.GOOGLE.COM`` equals after the URL parser lowercases it, which is correct."""
    try:
        parts = urlsplit(url) if isinstance(url, str) else None
        if parts is None or parts.scheme != "https" or parts.username or parts.password or parts.port not in (None, 443):
            return None
        host = parts.hostname
    except ValueError:
        return None
    if not host:
        return None
    for name, profile in IDP_PROFILES.items():
        if host in profile["main_hosts"]:
            return name
    return None


def idp_site(site: object, psl: PublicSuffixList | None = None) -> str | None:
    """The profile name when the SESSION site is one the IdP owns (signing in to Google Flights would put the user's
    account pages in the agent's same-site reach, and clearing Google's cookies would wipe a YouTube session)."""
    host = normalize_host(site)
    if host is None:
        return None
    psl = psl or get_psl()
    registrable = psl.registrable_domain(host) or host
    for name, profile in IDP_PROFILES.items():
        if (registrable == profile["registrable"] or registrable in profile["clear_cookie_domains"]
                or registrable.split(".", 1)[0] in profile["clear_cookie_labels"]):
            return name
    return None


_IDP_REJECTION = re.compile(
    r"this browser or app may not be secure|couldn.t sign you in|try using a different browser|"
    r"to help keep your account secure, google blocked", re.IGNORECASE)


def detect_idp_rejection(title: object, text: object) -> bool:
    """A fixed regex list for the IdP's "this browser may not be secure" page. Reported as ``idp_rejected_browser`` and
    nothing else: there is NO retry, user-agent change or fingerprint patch (addendum 3.7)."""
    return bool(_IDP_REJECTION.search(title if isinstance(title, str) else "")
                or _IDP_REJECTION.search((text if isinstance(text, str) else "")[:5000]))


# ---------------------------------------------------------------------------------------------------
# Open / navigation decisions
# ---------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class OpenDecision:
    status: str                      # ok | blocked | unavailable
    reason: str | None = None        # payment_host | sso_host | consent_host | invalid_url | ...
    site: str | None = None
    host: str | None = None


def evaluate_open(url: object, psl: PublicSuffixList | None = None) -> OpenDecision:
    """``browse_open``: https, not a deny host, registrable domain known. Fails closed."""
    try:
        validate_url(url)
        parts = urlsplit(url)
    except (Blocked, ValueError):
        return OpenDecision("blocked", "invalid_url")
    if parts.scheme != "https":
        return OpenDecision("blocked", "invalid_url")
    host = normalize_host(parts.hostname)
    if host is None:
        return OpenDecision("blocked", "invalid_url")
    category = host_category(host)
    if category:
        return OpenDecision("blocked", f"{category}_host", host=host)
    try:
        site = (psl or get_psl()).registrable_domain(host)
    except Exception:  # noqa: BLE001 - any matcher failure fails closed
        return OpenDecision("unavailable", "psl_unavailable", host=host)
    if site is None:
        return OpenDecision("blocked", "invalid_url", host=host)
    return OpenDecision("ok", None, site=site, host=host)


@dataclass(frozen=True)
class NavDecision:
    allowed: bool
    status: str = "ok"               # ok | needs_user_decision
    reason: str | None = None        # payment | consent | external_navigation
    host_category: str | None = None
    blocked_host: str | None = None


def evaluate_navigation(url: object, site: object) -> NavDecision:
    """Main-frame navigation. Categories are checked before same-site (spec 5.1)."""
    if url == "about:blank":  # the container's own backstop target; inert
        return NavDecision(True)
    try:
        parts = urlsplit(url) if isinstance(url, str) else None
        host = normalize_host(parts.hostname) if parts is not None else None
        scheme_ok = parts is not None and parts.scheme == "https" and parts.port in (None, 443)
    except ValueError:
        host, scheme_ok = None, False
    if host is None:
        return NavDecision(False, "needs_user_decision", "external_navigation")
    category = host_category(host)
    if category == "payment":
        return NavDecision(False, "needs_user_decision", "payment", "payment", host)
    if category in {"sso", "consent"}:
        # Consent hosts get their own reason; SSO is an external login, so external_navigation.
        reason = "consent" if category == "consent" else "external_navigation"
        return NavDecision(False, "needs_user_decision", reason, category, host)
    if not scheme_ok or not host_in_site(host, site):
        return NavDecision(False, "needs_user_decision", "external_navigation", None, host)
    return NavDecision(True)


# ---------------------------------------------------------------------------------------------------
# Same-site navigate (BELLJAR_SITE_NAVIGATE; docs/design/session-navigate-and-lifetime.md)
# ---------------------------------------------------------------------------------------------------

NAVIGATE_URL_CHARS = 2_048
NAVIGATE_REF = "navigate"   # the ref of the synthetic link a navigate is judged as (never issued to the agent: refs are e<number>)


def navigate_url_problem(url: object) -> str | None:
    """The shape check of a navigate address, on the host before anything else (the same function as browse_open): a string of at
    most 2,048 characters, https on port 443, no user or password, no local or ambiguous name, an IP literal only if public. The
    reason is fixed text (never the address), or None."""
    if not isinstance(url, str) or not 1 <= len(url) <= NAVIGATE_URL_CHARS:
        return f"url: an absolute https address of at most {NAVIGATE_URL_CHARS} characters"
    try:
        validate_url(url)
        parts = urlsplit(url)
    except (Blocked, ValueError):
        return "url: only a public https address without credentials is allowed"
    if parts.scheme != "https" or parts.port not in (None, 443):
        return "url: only https on the default port"
    if canonical_navigate_url(url) is None:
        return "url: a plain path is needed (no empty segment, no ';', only URL characters)"
    return None


def evaluate_site_navigate(url: object, site: object, psl: PublicSuffixList | None = None) -> NavDecision:
    """Where a navigate may go: the host category first (payment, sign-in and consent hosts get the stop a link there gets), then
    the session's site EXACTLY: the target's registrable domain from the Public Suffix List must equal it. Raises PslUnavailable
    (the caller fails closed)."""
    nav = evaluate_navigation(url, site)
    if not nav.allowed:
        return nav
    host = normalize_host(urlsplit(url).hostname)
    if (psl or get_psl()).registrable_domain(host) != normalize_host(site):
        return NavDecision(False, "needs_user_decision", "external_navigation", None, host)
    return NavDecision(True)


def navigate_link_facts(url: str) -> dict:
    """The navigate judged as a click on a link to ``url`` on the current page: every link rule applies (risky account and payment
    paths after a sign-in, a payment page, a checkout page's fail-closed rule for unlabelled controls). It has NO name: a label the
    agent chose could launder a dangerous target."""
    return {"ref": NAVIGATE_REF, "tag": "a", "role": "link", "name": "", "href": url, "href_nav": "navigation",
            "clickable": False, "consent_banner": False, "icons": [], "form": None, "frame_origin": None,
            "name_matches_payment": False, "name_matches_otp": False, "submit": False}


# A navigate path in plain URL characters only (no ';' matrix parameters, no spaces or quotes): what Chromium loads is then exactly
# what the host judged. Unreserved characters are never escaped in the canonical form.
_NAVIGATE_PATH_CHARS = re.compile(r"[A-Za-z0-9\-._~!$&'()*+,=:@/%]*")
_PERCENT = re.compile(r"%([0-9A-Fa-f]{2})")
_UNRESERVED = re.compile(r"[A-Za-z0-9\-._~]")


def canonical_path(path: str) -> str | None:
    """RFC 3986 path normalization, as Chromium and servers read it: escapes of unreserved characters decoded (``%65`` -> ``e``, ``%2e``
    -> ``.``), other escapes upper-cased, dot segments removed. None for a path a server may read differently from the guards: an empty
    segment (``//``, merged by some servers), a ``;``, an escaped slash or backslash (``%2F``, ``%5C``: some servers decode them, and the
    path rules would see one segment where the server serves two), a stray ``%`` or a character outside the plain set."""
    path = path or "/"
    if (not path.startswith("/") or _NAVIGATE_PATH_CHARS.fullmatch(path) is None or re.search(r"%(?![0-9A-Fa-f]{2})", path)
            or re.search(r"%(2[Ff]|5[Cc])", path)):
        return None

    def decode(match):
        char = chr(int(match.group(1), 16))
        return char if _UNRESERVED.fullmatch(char) else "%" + match.group(1).upper()

    segments = _PERCENT.sub(decode, path).split("/")[1:]
    out: list[str] = []
    for index, segment in enumerate(segments):
        last = index == len(segments) - 1
        if segment in {".", ".."}:
            if segment == ".." and out:
                out.pop()
            if last:
                out.append("")
            continue
        if segment == "" and not last:
            return None
        out.append(segment)
    return "/" + "/".join(out)


def canonical_navigate_url(url: str) -> str | None:
    """The one address a navigate is judged as AND sent as: https, the normalized host, the canonical path, the query and fragment as
    given. None when the path is unusual (``canonical_path``)."""
    try:
        parts = urlsplit(url)
        host = normalize_host(parts.hostname)
    except ValueError:
        return None
    path = canonical_path(parts.path)
    if not host or path is None:
        return None
    return urlunsplit(("https", host, path, parts.query, parts.fragment))


def _navigate_key(path: str) -> str:
    """A path compared case-insensitively, canonical, without a trailing slash (query and fragment are not part of it). Lenient on a
    page's own href (evidence): ``;params`` dropped from each segment, empty segments merged, escapes decoded, so
    ``/order/place;jsessionid=1`` and ``/order//place`` match ``/order/place``. Matching more page links only adds refusals."""
    canonical = canonical_path(path)
    if canonical is None:
        segments = [segment.split(";", 1)[0] for segment in unquote(path or "/").replace("\\", "/").split("/")]
        canonical = canonical_path("/" + "/".join(s for s in segments if s) + ("/" if (path or "").endswith("/") else "")) or "/".join(segments)
    return unquote(canonical).lower().rstrip("/") or "/"


def background_post_eligible(action: object, node: object) -> bool:
    """May a frame's background post to another site be dropped without a decision during this act (security model R-S51)? Only a
    click on an element that sends no form (not a submit, not in a form, nor the control a label clicks): typing, a key, a select or a
    submit can send a form of the page's own, and that stays a ``commit`` decision even when it targets an embedded frame."""
    if not isinstance(action, Mapping) or action.get("type") != "click" or not isinstance(node, Mapping):
        return False   # scroll and wait never run under the POST-only guard; typing, keys and selects can send a form
    try:
        node = _check_node(node)
        control = node.get("label_control")
        # The same target the POST-only guard judges (``_needs_post_guard``): a label clicks its control.
        targets = [node, _check_node({**control, "ref": node.get("ref")})] if isinstance(control, Mapping) else [node]
        return all(not _is_submit(t) and t.get("form") is None for t in targets)
    except Exception:  # noqa: BLE001 - unreadable facts: never eligible
        return False


def evaluate_navigate(url: str, page: object, *, auth_mode: str | None = None) -> StepDecision:
    """Check 4 of a same-site navigate (docs/design/session-navigate-and-lifetime.md): never more than a click on the page could do.
    ``url`` is the canonical address (``canonical_navigate_url``): the one that is sent.

    - From a cart or checkout step (the funnel path test) it is refused, and on a payment page the link rules refuse it.
    - It is judged as a click on a nameless link to ``url`` (``navigate_link_facts``): the address rules, the risky account and
      payment paths after a sign-in.
    - It is ALSO judged as a click on every control of the page that leads to the same path on the session's site (any host of the
      site; query and fragment aside): a link, or a submit button through its form's action. The worst verdict stands, so the
      address of a "Place order" link or form cannot be reached by typing it instead.
    Any missing or unreadable fact fails closed."""
    try:
        prepared = prepare_page(page)
        _check_page(prepared)
        if any(_FUNNEL_PATH.search(p) for p in _url_paths(prepared["url"])):
            return _decision("unverified_control", "navigate_funnel")
        click = {"type": "click", "ref": NAVIGATE_REF}
        step = evaluate_action(click, navigate_link_facts(url), prepared, auth_mode=auth_mode)
        if not step.ok:
            return step
        target = urlsplit(url)
        site = prepared.get("site")

        def same_place(host, path) -> bool:
            on_site = host_in_site(host, site) if site else normalize_host(host) == normalize_host(target.hostname)
            return on_site and _navigate_key(path) == _navigate_key(target.path)

        for node in _nodes_checked(prepared):
            state, host, path = _href_info(node, prepared)
            leads_there = state == "http" and same_place(host, path)
            action = node.get("form_action")
            if not leads_there and _is_submit(node) and isinstance(action, str) and action.strip():
                parts = _resolve(prepared["url"], action.strip())
                leads_there = parts is not None and parts.scheme in {"http", "https"} and same_place(parts.hostname, parts.path)
            if leads_there:
                same = evaluate_action(click, node, prepared, auth_mode=auth_mode)
                if not same.ok:
                    return same
        return step
    except Exception:  # noqa: BLE001 - any error or missing fact is a stop
        return FAIL_CLOSED


# ---------------------------------------------------------------------------------------------------
# Text helpers and word lists
# ---------------------------------------------------------------------------------------------------

def _norm(text: object) -> str:
    if not isinstance(text, str):
        return ""
    text = unicodedata.normalize("NFKC", text).casefold()
    return re.sub(r"\s+", " ", text).strip()


# Latin script: whole-phrase matches. Spec 5.3 rule 5 list plus other common languages.
_PAYMENT_LATIN = re.compile(
    r"\b(?:pay(?: now| later| with [a-z ]+)?|payment|purchase|buy(?: now)?|check ?out|"
    r"place (?:your )?order|complete (?:booking|purchase|order|reservation)|"
    r"confirm (?:and pay|booking|purchase|order|reservation)|book now|reserve now|subscribe|donate|"
    r"(?:continue|proceed) to book|book with(?! (?:confidence|ease|us)\b)|"
    r"add (?:card|payment)|(?:proceed|continue) to (?:payment|checkout)|redeem|use (?:miles|points)|"
    # es / fr / de / it / pt / tr
    r"pagar|pagar ahora|comprar|finalizar compra|reservar ahora|confirmar (?:pedido|reserva)|"
    r"payer|acheter|passer la commande|r[ée]server maintenant|confirmer (?:la )?(?:commande|r[ée]servation)|"
    r"bezahlen|jetzt kaufen|kaufen|zur kasse|zahlungspflichtig bestellen|jetzt buchen|"
    r"paga|acquista|conferma (?:ordine|prenotazione)|prenota ora|"
    r"comprar agora|finalizar pedido|"
    r"öde|sat[iı]n al|"
    # "order it now" in so many words (round 5)
    r"order now|submit (?:your )?order|(?:jetzt )?bestellen|commander|pedir ahora|zamów|ordina)\b"
)
# Non-Latin scripts: Hebrew prefixes attach to words, so these are substring (stem) matches.
_PAYMENT_STEMS = (
    "תשלום", "שלם", "רכישה", "הזמן עכשיו", "אישור הזמנה", "לרכישה", "בצע הזמנה", "אשר הזמנה",
    "אישור רכישה", "לקנות", "קנה עכשיו",
    "دفع", "ادفع", "شراء", "اشتر", "احجز الآن", "احجز الان", "تأكيد الحجز", "تاكيد الحجز", "إتمام",
    "заказать", "اطلب", "оплат", "купить", "купите", "покупк", "оформить заказ", "подтвердить заказ",
    "подтвердить бронирование", "забронировать сейчас", "перейти к оплате",
)
_ACCOUNT_LATIN = re.compile(
    r"\b(?:confirm|complete|submit|finali[sz]e|cancel|delete|remove|upgrade|transfer|send)\w*|"
    r"\bchange (?:booking|flight|reservation)\w*"
)
_ACCOUNT_STEMS = (
    "ביטול", "בטל", "מחק", "הסר", "שלח", "אשר", "שדרג", "העבר",
    "إلغاء", "الغاء", "حذف", "إرسال", "ارسال", "تأكيد",
    "отмен", "удал", "отправ", "подтверд", "заверш",
)
_ACCEPT = re.compile(
    r"\b(?:accept|agree|allow|consent|got it|i understand|ok|okay|yes)\b|"
    r"(?:אישור|אני מסכים|מסכים|הסכם|قبول|أوافق|موافق|принять|согласен|разрешить)"
)
_REJECT = re.compile(
    r"\b(?:reject|decline|deny|refuse|necessary|essential|only|manage|settings|customi[sz]e|"
    r"preferences|more options)\b|(?:דחה|סרב|הכרחי|הגדרות|رفض|الضرورية|إعدادات|отклонить|необходим|настройки)"
)


def _matches(text: str, latin: re.Pattern, stems: tuple[str, ...]) -> bool:
    if not text:
        return False
    if latin.search(text):
        return True
    return any(stem in text for stem in stems)


def payment_label(text: object) -> bool:
    return _matches(_norm(text), _PAYMENT_LATIN, _PAYMENT_STEMS)


def account_action_label(text: object) -> bool:
    return _matches(_norm(text), _ACCOUNT_LATIN, _ACCOUNT_STEMS)


# Icon-only controls carry meaning in icon hints; payment-looking hints add danger like a label.
_PAYMENT_ICON_HINTS = {
    "pay", "payment", "payments", "credit-card", "creditcard", "card", "wallet", "checkout",
    "buy", "purchase", "paypal", "apple-pay", "google-pay", "gpay",
}

_SEG = r"(?:^|/)(?:{words})(?:s)?(?:[-_.][^/]*)?(?:/|$)"
_PAYMENT_PATH = re.compile(_SEG.format(words="payment|checkout|pay|purchase|billing"))
_FUNNEL_PATH = re.compile(_SEG.format(
    words="cart|basket|checkout|payment|purchase|billing|review|confirm|order|summary"))
_PERSONAL_TOKENS = ("name", "given-name", "family-name", "additional-name", "honorific-prefix",
                    "honorific-suffix", "nickname", "email", "street-address", "postal-code", "bday")
_PERSONAL_PREFIXES = ("tel", "address", "bday")


def _url_paths(url: object) -> list[str]:
    """Lowercased path of the URL and of a hash route (``#/checkout``), so SPAs are covered."""
    try:
        parts = urlsplit(url) if isinstance(url, str) else None
    except ValueError as exc:  # e.g. "https://[redacted].com/": unparseable means unclassifiable, never a crash
        raise FactError("page url is not parseable") from exc
    if parts is None:
        raise FactError("page url missing")
    paths = [(parts.path or "/").lower()]
    if parts.fragment.startswith("/"):
        paths.append(parts.fragment.split("?", 1)[0].lower())
    return paths


def _path_is_payment(path: str) -> bool:
    return bool(_PAYMENT_PATH.search(path))


# ---------------------------------------------------------------------------------------------------
# Fact validation
# ---------------------------------------------------------------------------------------------------

def _str_fact(node: Mapping, key: str, *, required: bool = False) -> str:
    if key not in node or node[key] is None:
        if required:
            raise FactError(f"missing fact: {key}")
        return ""
    value = node[key]
    if not isinstance(value, str):
        raise FactError(f"invalid fact: {key}")
    return value


def _check_node(node: object) -> Mapping:
    if not isinstance(node, Mapping):
        raise FactError("node is not a mapping")
    tag = _str_fact(node, "tag", required=True).lower()
    _str_fact(node, "role", required=True)
    if "name" not in node or not isinstance(node["name"], str):
        raise FactError("missing fact: name")
    if "input_type" in node:
        _str_fact(node, "input_type")
    elif tag == "input":
        raise FactError("missing fact: input_type")
    if tag in {"button", "input"}:
        if "form" not in node:
            raise FactError("missing fact: form")
        if node["form"] is not None and not isinstance(node["form"], str):
            raise FactError("invalid fact: form")
    for key in ("autocomplete", "form_action", "form_action_host", "href", "frame_origin", "label", "own_text",
                "field_text"):
        _str_fact(node, key)
    if "labels" in node and (
        not isinstance(node["labels"], (list, tuple)) or not all(isinstance(x, str) for x in node["labels"])
    ):
        raise FactError("invalid fact: labels")
    if node.get("maxlength") is not None and (
        isinstance(node["maxlength"], bool) or not isinstance(node["maxlength"], int)
    ):
        raise FactError("invalid fact: maxlength")
    if node.get("href_nav") is not None and node["href_nav"] not in {"hash", "same_document", "script", "navigation"}:
        raise FactError("invalid fact: href_nav")
    if node.get("label_control") is not None and not isinstance(node["label_control"], Mapping):
        raise FactError("invalid fact: label_control")
    for key in ("name_matches_payment", "name_matches_otp", "clickable", "consent_banner", "contenteditable", "label_unresolved"):
        if key in node and node[key] is not None and not isinstance(node[key], bool):
            raise FactError(f"invalid fact: {key}")
    return node


class PreparedPage(dict):
    """Page facts validated ONCE, with page-wide derived values memoized (payment context, funnel,
    form index, password groups). Without it every per-node classification re-scans every node, which
    is O(n^2): 1,500-node pages took seconds. A plain ``Mapping`` still works everywhere (slow path).
    Treat as immutable: the memo is never invalidated. ``Snapshot.guard_page`` returns one."""

    def __init__(self, page: Mapping):
        super().__init__(page)
        self.memo: dict = {}
        self.page_error: FactError | None = None
        self.node_error: FactError | None = None
        try:
            _check_page_shape(self)
        except FactError as exc:
            self.page_error = exc
            return
        try:
            for node in self["nodes"]:
                _check_node(node)
        except FactError as exc:
            self.node_error = exc


def prepare_page(page: object) -> PreparedPage:
    """Validate-once wrapper. Idempotent. A non-mapping fails closed like ``_check_page`` does."""
    if isinstance(page, PreparedPage):
        return page
    if not isinstance(page, Mapping):
        raise FactError("page is not a mapping")
    return PreparedPage(page)


def _memo(page: Mapping, key: object, compute: Callable):
    """Memoize ``compute()`` on a PreparedPage; recompute every time on a plain mapping."""
    if not isinstance(page, PreparedPage):
        return compute()
    try:
        return page.memo[key]
    except KeyError:
        value = page.memo[key] = compute()
        return value


def _nodes_checked(page: Mapping) -> list:
    """Every node of the page, each validated (once, for a PreparedPage). Raises FactError."""
    if isinstance(page, PreparedPage):
        if page.node_error is not None:
            raise page.node_error
        return page["nodes"]
    return [_check_node(n) for n in page["nodes"]]


def _check_page(page: object) -> Mapping:
    if isinstance(page, PreparedPage):
        if page.page_error is not None:
            raise page.page_error
        return page
    return _check_page_shape(page)


def _check_page_shape(page: object) -> Mapping:
    if not isinstance(page, Mapping):
        raise FactError("page is not a mapping")
    _url_paths(page.get("url"))
    nodes = page.get("nodes")
    if not isinstance(nodes, (list, tuple)):
        raise FactError("page nodes missing")
    hosts = page.get("frame_hosts", ())
    if not isinstance(hosts, (list, tuple)) or not all(isinstance(h, str) for h in hosts):
        raise FactError("invalid fact: frame_hosts")
    if not isinstance(page.get("shadow_payment_field", False), bool):
        raise FactError("invalid fact: shadow_payment_field")
    if not isinstance(page.get("truncated", False), bool):
        raise FactError("invalid fact: truncated")
    if not isinstance(page.get("form_submits", {}), Mapping):
        raise FactError("invalid fact: form_submits")
    return page


def _tag(node: Mapping) -> str:
    return node["tag"].lower()


def _role(node: Mapping) -> str:
    return node["role"].lower()


def _itype(node: Mapping) -> str:
    return _norm(node.get("input_type"))


def _label_sources(node: Mapping) -> list[str]:
    """Everything the element SAYS, one string per source: its accessible name (aria-label / labelledby / content), its label(s), and its own
    visible text / title / shadow-root text / read-only value. `<button aria-label="Continue">Place order</button>` says both."""
    sources = [" ".join(p for p in [node.get("name"), node.get("label"), *(node.get("labels") or ())] if isinstance(p, str))]
    sources.extend(p for p in (node.get("own_text"), node.get("field_text")) if isinstance(p, str))
    return [t for t in (_norm(x) for x in sources) if t]


def _labels(node: Mapping) -> str:
    return " ".join(_label_sources(node))


def _autocomplete(node: Mapping) -> set[str]:
    return set(_norm(node.get("autocomplete")).split())


def _group(node: Mapping) -> tuple | None:
    form = node.get("form")
    return None if form is None else (node.get("frame_origin"), form)


form_group = _group  # public: the host keys its per-form login bookkeeping on it


# ---------------------------------------------------------------------------------------------------
# Sensitive-field classifier (spec 5.2)
# ---------------------------------------------------------------------------------------------------

SENSITIVE_CLASSES = ("password", "new_password", "payment", "otp", "username")


def _intrinsic_payment_field(node: Mapping) -> bool:
    """A card/payment FIELD: autocomplete cc-*, or a FIELD-LIKE node (input/textarea/select/textbox...) the container flagged or whose
    own labels say so. A link, button, heading or text that merely mentions a card or an expiry is never a field (it used to turn a
    whole shop homepage into a payment page); payment CONTROLS are judged by `classify_control`."""
    if any(t.startswith("cc-") for t in _autocomplete(node)):
        return True
    return _field_like(node) and (bool(node.get("name_matches_payment")) or _labels_say_card_field(node))


# Mirrors `PAYMENT_NAME` in sandbox/snapshot_v2.cjs (plus the Arabic and Russian phrases only the host knows). Applied to FIELD-LIKE nodes
# only: as a field's name/label even the bare words fail closed. tests/test_guards.py pins the two against one table.
_CARD_FIELD = re.compile(
    r"\b(?:card ?(?:number|no|num)|cardnum|(?:credit|debit)(?: card)?(?: number)?|cvv2?|cvc2?|cvn|csc|cryptogramme|"
    r"security code|expiry(?: date)?|expiration(?: date)?|expires|valid (?:thru|through)|exp ?(?:month|year|date|mm|yy)|expmonth|expyear|"
    r"iban|account number|cc ?(?:num|number|exp|csc|part ?\d)|card ?part ?\d|ccnumber|"
    r"n[ºo°]\.? ?de tarjeta|vencimiento|c[oó]digo de seguridad|validade|n[ºo°]\.? ?do cart[aã]o|kreditkarten ?nummer|pr[uü]fnummer|"
    r"sicherheitscode|codice di sicurezza|"
    r"n[uú]mero de tarjeta|tarjeta de cr[eé]dito|caducidad|num[eé]ro de carte|carte bancaire|"
    r"kartennummer|kreditkarte(?:nnummer)?|g[uü]ltig bis|ablaufdatum|numero di carta|carta di credito|scadenza|"
    r"n[uú]mero do cart[aã]o|cart[aã]o de cr[eé]dito)\b|"
    r"(?<![a-z])(?:date de )?validit[eé](?![a-z])|"
    r"מספר כרטיס|מס['\u05f3]? ?כרטיס|מספר אשראי|כרטיס אשראי|תוקף|שלוש ספרות|\d ספרות|קוד אבטחה|מספר חשבון|"
    r"(?<![dgjt]{2}/)(?<![dgjt]{2} )(?<![dgjt]{2} / )mm ?[/ ] ?(?:yy|yyyy|aa|jj)|رقم البطاقة|номер карты"
)
# A placeholder that is only digit groups or bullets is a card-number signal on its own (mirrors CARD_PLACEHOLDER in the container).
_CARD_PLACEHOLDER = re.compile(r"^\s*(?:(?:\d{4}[ -]){2,3}\d{1,4}|(?:[•*]{4}[ -]){1,3}[\d•*]{1,4})\s*$")


def _split_camel(text: str) -> str:
    return re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)


def _label_says_card_field(text: str) -> bool:
    # The container splits camelCase, lowercases and turns `_ - . [ ]` into spaces before matching; do the same here.
    text = unicodedata.normalize("NFKC", text)
    return bool(_CARD_FIELD.search(re.sub(r"[_\-.\[\]]+", " ", _split_camel(text)).casefold()))


def _labels_say_card_field(node: Mapping) -> bool:
    parts = [p for p in (node.get("name"), node.get("label"), *(node.get("labels") or ())) if isinstance(p, str)]
    return _label_says_card_field(" ".join(parts)) or any(_CARD_PLACEHOLDER.search(p) for p in parts)


_FIELD_TYPES = {"", "text", "email", "tel", "password", "search", "url", "number", "date", "month",
                "week", "time", "datetime-local"}


def _field_like(node: Mapping) -> bool:
    tag = _tag(node)
    if tag in {"textarea", "select"}:
        return True
    if tag == "input":
        return _itype(node) in _FIELD_TYPES
    # An editable element is a field unless it is itself a CONTROL (role=button / link ...): a `div role=button contenteditable` labelled "Buy now"
    # is still the Buy-now control, and Enter / Space / submit on it must be judged by the control rules.
    return _role(node) in {"textbox", "searchbox", "combobox", "spinbutton"} or (
        bool(node.get("contenteditable")) and _role(node) not in LABEL_ROLES and not _is_link(node))


def is_payment_context(page: Mapping) -> bool:
    """Spec 5.3: payment path, a visible payment-sensitive field, or a payment-host iframe."""
    page = _check_page(page)
    return _memo(page, "payment_context", lambda: _payment_context(page))


def _payment_context(page: Mapping) -> bool:
    if any(_path_is_payment(p) for p in _url_paths(page["url"])):
        return True
    if any(host_category(h) == "payment" or normalize_host(h) is None for h in page.get("frame_hosts", ())):
        return True
    if page.get("shadow_payment_field") is True:
        # A card field inside an OPEN shadow root: the walker does not enter shadow roots, so the container reports this one fact (never
        # the field). A page with a payment field the agent cannot see is still a payment page (fail closed).
        return True
    return any(_intrinsic_payment_field(_check_node(n)) for n in page["nodes"])


def classify_field(node: Mapping, page: Mapping | None = None, *,
                   payment_context: bool | None = None) -> str | None:
    """password | new_password | payment | otp | username | None. Never raises: a node that cannot be
    classified is ``payment`` (the most restrictive class), so a typed/secret action is refused."""
    try:
        node = _check_node(node)
        ac = _autocomplete(node)
        if _intrinsic_payment_field(node):
            return "payment"
        if page is not None and (is_payment_context(page) if payment_context is None else payment_context):
            origin, site = node.get("frame_origin"), page.get("site")
            # Same-site frame (or unknown site/origin: fail closed) of a payment-context page.
            if origin is None or site is None or host_in_site(origin_host(origin), site):
                return "payment"
        itype = _itype(node)
        if "new-password" in ac:
            return "new_password"
        if itype == "password":
            return "password"
        if "one-time-code" in ac:
            return "otp"
        maxlength = node.get("maxlength")
        if node.get("name_matches_otp") and isinstance(maxlength, int) and 0 < maxlength <= 10:
            return "otp"
        if ac & {"username", "email"}:
            return "username"
        if itype in {"text", "email", ""} and _field_like(node) and page is not None:
            group = _group(node)
            if group is not None and group in _password_groups(page):
                return "username"
        return None
    except Exception:  # noqa: BLE001 - fail closed
        return "payment"


def _password_groups(page: Mapping, *, any_password: bool = False) -> frozenset:
    """Groups (frame origin, form) holding a current-password field; with ``any_password``, new-password fields count too."""
    def compute():
        return frozenset(
            _group(other) for other in page["nodes"] if isinstance(other, Mapping)
            and _group(other) is not None and _itype(other) == "password"
            and (any_password or "new-password" not in _autocomplete(other)))
    return _memo(page, ("password_groups", any_password), compute)


# ---------------------------------------------------------------------------------------------------
# Control classifier (spec 5.3)
# ---------------------------------------------------------------------------------------------------

LABEL_ROLES = {"button", "clickable", "menuitem", "menuitemcheckbox", "menuitemradio", "link"}
EXEMPT_ROLES = {"checkbox", "radio", "tab", "option", "combobox", "textbox", "searchbox", "switch",
                "listbox", "slider", "spinbutton"}

KIND_SAFE = "safe"
KIND_PAYMENT = "payment_control"
KIND_UNVERIFIED = "unverified_control"
KIND_COMMIT = "commit_like"
KIND_ACCOUNT = "account_action"


@dataclass(frozen=True)
class Verdict:
    kind: str
    rule: str = ""

    @property
    def dangerous(self) -> bool:
        return self.kind in {KIND_PAYMENT, KIND_UNVERIFIED, KIND_ACCOUNT}


def _resolve(base: str, reference: str):
    """The parts of a page-controlled address resolved against the page's, or None when no parser accepts it (an
    unclosed or non-address "[...]" host). The container sends a form action as ``url.pathname``, so a page can reach
    this with a path that starts "//["."""
    try:
        return urlsplit(urljoin(base, reference))
    except ValueError:
        return None


def _href_info(node: Mapping, page: Mapping):
    """(state, host, path): state is none | script | http | unreadable. An unreadable address is never ``http``: it
    gets no exemption of a same-site GET link and is judged as a link that does more than navigate."""
    href = node.get("href")
    if not isinstance(href, str) or not href.strip():
        return "none", None, ""
    href = href.strip()
    if href.startswith("#") or href.lower().startswith("javascript:"):
        return "script", None, ""
    if node.get("href_nav") in {"hash", "same_document", "script"}:
        return "script", None, ""  # the container says this link does not leave the document (it resolves the address, the host sees it resolved)
    parts = _resolve(page["url"], href)
    if parts is None:
        return "unreadable", None, ""
    if parts.scheme not in {"http", "https"}:
        return "script", None, ""
    if _same_document(parts, page["url"]):
        # `<a href="#">`, `href=""`, `href="?"`, `href="./"` on the page's own address: the click does not navigate, an onclick handler does
        # whatever it likes (Bootstrap-style "Buy now"). A resolved address equal to the page's own, fragment aside, is a script action.
        return "script", None, ""
    return "http", normalize_host(parts.hostname), (parts.path or "/").lower()


def _same_document(parts, page_url: str) -> bool:
    here = urlsplit(page_url)
    return (parts.scheme, (parts.netloc or "").lower(), parts.path or "/", parts.query) == (
        here.scheme, (here.netloc or "").lower(), here.path or "/", here.query)


# Where a payment word names a STEP of the flow, not an action ("Available at checkout", "during checkout"): never a payment word by itself.
_PLACE_IN_FLOW = re.compile(r"\b(?:at|during|in) check ?out\b")
# What a CALENDAR DAY allows ("Checkout Only", "Check-out only", "No check-in"): an availability state of a date cell, not a payment step.
# Discounted only on a date cell (``_calendar_cell``); every other payment word on the cell still counts.
_DAY_AVAILABILITY = re.compile(r"\b(?:check[ -]?out only|check[ -]?in only|no check[ -]?(?:in|out)|check[ -]?out day|departure only|"
                               r"arrival only)\b")
_MONTH = r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\.?"
_DATE_IN_LABEL = re.compile(rf"\b{_MONTH} \d{{1,2}}\b|\b\d{{1,2}}\.? {_MONTH}(?:\s|,|$)|\b\d{{4}}-\d{{2}}-\d{{2}}\b")


def _calendar_cell(node: Mapping, text: str) -> bool:
    """A day of a date picker: a grid cell, or a button-like control that is not a submit and whose label names a date
    ("Date Monday, July 12, 2027, Checkout Only")."""
    if _is_submit(node) or node.get("form") is not None:
        return False   # a cell never sends a form: whatever it says, a submit is judged in full
    says = f"{text} {_labels(node)}"   # the day's number and its state can come from different sources (name "12", text "Checkout only")
    if node.get("role") == "gridcell":
        return re.search(r"\d", says) is not None   # a day has a number on it
    return node.get("role") in {"button", "clickable", "option"} and _DATE_IN_LABEL.search(says) is not None
# A control label this long is a sentence that DESCRIBES something (Booking's "This property is part of our Preferred Partner Program ... It'll
# pay us a higher commission if you make a booking"): a bare payment word in it ("pay", "purchase") names nothing to click. The strong phrases
# (_STRONG_PAYMENT: "buy now", "place order", ...) still count at any length.
_DESCRIPTIVE_WORDS = 12


_LEAD_WORDS = 3   # a payment word among the first words is the control's verb ("Buy The Lord of the Rings ... for $14.99")
# An amount of money makes a sentence an OFFER ("Add Prime and pay $14.99 per month ..."): never discounted.
# Symbols, ISO codes and spelled-out currencies ("2150 US dollars", "EUR 450"); read on casefolded text.
_ISO = r"usd|eur|gbp|ils|nis|chf|jpy|cad|aud"
# Bounded, and it cannot start again inside a number: a long run of digits and dots ("1.1.1.1...") costs one pass, not one per digit.
_NUMBER = r"(?<![\d.,])\d{1,7}(?:[.,]\d{1,3}){0,3}"
_AMOUNT = re.compile(
    r"[$€£¥₪₹₩₽]\s?\d|\d\s?[$€£¥₪₹₩₽]|"
    rf"\b{_NUMBER}\s?(?:{_ISO}|us dollars?|dollars?|euros?|pounds?|shekels?)\b|"
    rf"\b(?:{_ISO})\s?{_NUMBER}")
# The step that hands a booking over ("Continue to book with Lufthansa airline for 2150 US dollars", "Book with Gotogate"): a commitment
# on a button-like control whatever else its label says, so never discounted as a description, with or without a price.
_BOOKING_COMMIT = re.compile(
    r"\b(?:(?:continue|proceed) to book|book with(?! (?:confidence|ease|us)\b)|book now|complete (?:your )?booking)\b")


def _descriptive_mention(text: str) -> bool:
    """A long sentence whose every Latin payment word comes after its first words: it describes ("... It'll pay us a higher commission"), it
    does not name an action. Non-Latin stems are never discounted."""
    if len(text.split()) < _DESCRIPTIVE_WORDS or any(stem in text for stem in _PAYMENT_STEMS) or _AMOUNT.search(text):
        return False
    hits = list(_PAYMENT_LATIN.finditer(text))
    return bool(hits) and all(len(text[:m.start()].split()) >= _LEAD_WORDS for m in hits)


def _control_label_says_payment(node: Mapping) -> bool:
    """Rule 5 on what the control says: each source on its own, and all of them together (a name and its label can split a phrase). Only a
    descriptive mention is discounted, and never on a submit or a control inside a form (those send something)."""
    if _says_strong_payment(node):
        return True
    sources = _label_sources(node)
    candidates = [*sources, " ".join(sources)] if len(sources) > 1 else sources
    if any(_BOOKING_COMMIT.search(text) for text in candidates):
        return True
    sends = _is_submit(node) or node.get("form") is not None
    for text in candidates:
        plain = _PLACE_IN_FLOW.sub(" ", text)
        if _calendar_cell(node, plain):
            plain = _DAY_AVAILABILITY.sub(" ", plain)
        if payment_label(plain) and (sends or not _descriptive_mention(plain)):
            return True
    return False


def _says_payment(node: Mapping) -> bool:
    hints = {h for icon in (node.get("icons") or ()) if isinstance(icon, Mapping)
             for h in ([icon.get("name")] + list(icon.get("hint") or ())) if isinstance(h, str)}
    return _control_label_says_payment(node) or bool(hints & _PAYMENT_ICON_HINTS)


# The phrases that say "do it now": a toggle, option, tab or field that SAYS one of these is a payment control by its label alone, on any page.
# Bare "pay", "payment", "purchase", "subscribe", "buy" and the Hebrew installments word (תשלומים) are NOT here: they name things (a payment
# method, a Buy/Rent tab, terms of purchase) far more often than they trigger them, and the commit guard covers what a toggle can send.
_STRONG_PAYMENT = re.compile(
    r"\b(?:buy now|pay now|place (?:your )?order|complete (?:booking|purchase|order|reservation)|"
    r"confirm (?:and pay|booking|purchase|order|reservation)|book now|reserve now|proceed to (?:payment|checkout)|"
    r"jetzt kaufen|acheter maintenant|comprar ahora|paga ora|zur kasse|"
    r"order now|submit (?:your )?order|(?:jetzt )?bestellen|commander|pedir ahora|zamów|ordina)\b")
_STRONG_STEMS = ("קנה עכשיו", "לרכישה", "בצע הזמנה", "אשר הזמנה", "שלם עכשיו", "ادفع الآن", "اشتر الآن", "купить сейчас", "оформить заказ",
                 "заказать", "اطلب")


def _says_strong_payment(node: Mapping) -> bool:
    for text in _label_sources(node):
        if _STRONG_PAYMENT.search(text) or any(stem in text for stem in _STRONG_STEMS):
            return True
    return False


def _structurally_exempt(node: Mapping) -> bool:
    """Toggles and text fields by STRUCTURE: native inputs that are not buttons, selects, textareas, and non-native elements that declare a
    toggle/field ARIA role. A button, a link and a submit input are never exempt, whatever role the page gave them."""
    tag = _tag(node)
    if tag == "button":
        return False
    if node.get("clickable") is True and tag not in {"input", "select", "textarea"}:
        return False  # found by its pointer cursor: its click runs whatever the page attached, whatever role it was given
    if tag == "input":
        return _itype(node) not in {"submit", "image", "button", "reset"}
    if tag in {"select", "textarea"}:
        return True
    if tag == "a":
        return False  # a link is never a toggle, whatever role the page declared (`<a href=/checkout/pay role=textbox>`)
    return _role(node) in EXEMPT_ROLES


def _exempt(node: Mapping, page: Mapping | None = None) -> bool:
    """Toggles and text fields cannot commit anything ON THEIR OWN. Decided by structure, then by what the element says: labels only ADD danger.
    A toggle/field that says "Buy now" / "Place order" is a payment control (a page-declared role is page-controlled: `<div role=checkbox
    onclick=buy()>Buy now</div>`), and one that merely names a payment thing ("Buy" tab, "Payment") is a control only on a page that has a payment-capable
    control elsewhere. What a toggle can SEND is the commit guard's business (see ``_arm_for_authenticated``)."""
    if not _structurally_exempt(node):
        return False
    if _says_strong_payment(node):
        return False
    # A page-declared role on a non-native element: weaker payment words count too, but only where the page has a payment-capable control.
    native = _tag(node) in {"input", "select", "textarea"}
    return not (page is not None and not native and _says_payment(node) and _payment_capable_page(page))


def _payment_capable_page(page: Mapping) -> bool:
    """Does the page hold anything that could place an order or take a payment? A funnel step, a payment page, a payment-looking form action or field,
    a control (button, link, submit) whose label says pay/buy, or a form whose submit is hidden or outside it, or says so. Toggles and fields never
    count themselves (a "Buy" tab does not make its own page a shop). A page the snapshot could not show completely counts too (fail closed)."""
    def compute():
        if page.get("truncated") is True or is_payment_context(page) or _is_funnel(page):
            return True
        for rows in (page.get("form_submits") or {}).values():
            for row in rows:
                if row.get("hidden") or row.get("outside") or payment_label(row.get("text")):
                    return True
        for raw in page["nodes"]:
            n = _check_node(raw)
            # An address nobody can read may lead anywhere, a payment included: the page counts as able to take one.
            if _unreadable_action(n.get("form_action"), page) or _form_action_is_payment(n, page):
                return True
            if _structurally_exempt(n) or not _says_payment(n):
                continue
            if n.get("submit") or _is_button_like(n):
                return True
            if _is_link(n):
                # A link that names a payment thing is just a link (a banner that says "pay in 12 installments"); it makes the page payment-capable only
                # when it is NOT a plain navigation (a script action) or it leads to a payment path.
                # A link that says "Buy now" / "Place order" in so many words counts even when it leads somewhere: its onclick may do the buying.
                state, _host, path = _href_info(n, page)
                if state != "http" or _path_is_payment(path) or _says_strong_payment(n):
                    return True
        return False
    return _memo(page, "payment_capable", compute)


def _is_link(node: Mapping) -> bool:
    return _tag(node) == "a" or _role(node) == "link"


def _is_submit(node: Mapping) -> bool:
    """Button in a form (default type is submit), input[type=submit|image], or role=button in a form. Also whatever the container reports
    as a submit: a nameless wrapper whose click lands on a hidden submit (Amazon's buy box) carries that submit's action. The container gives
    such a wrapper the submit's FORM only when a <label> forwards the click, so a wrapper cannot pass for a login form's own submit."""
    if node.get("submit") is True:
        return True
    tag, itype = _tag(node), _itype(node)
    if tag == "input":
        return itype in {"submit", "image"}
    if tag == "button":
        return itype != "reset" and node.get("form") is not None
    return _role(node) == "button" and node.get("form") is not None


def _is_button_like(node: Mapping) -> bool:
    return (_tag(node) == "button" or _role(node) in {"button", "clickable", "menuitem", "menuitemcheckbox",
                                                       "menuitemradio"}
            or bool(node.get("clickable"))
            or (_tag(node) == "input" and _itype(node) in {"submit", "image", "button"}))


def _acts_like_button(node: Mapping, page: Mapping) -> bool:
    """Button, generic clickable, or a link that is not a plain navigation (no/``javascript:`` href)."""
    if _is_button_like(node):
        return True
    return _is_link(node) and _href_info(node, page)[0] != "http"


def _unlabeled(node: Mapping) -> bool:
    """No label the PAGE gave it. A name the container fused from the words around a nameless control (``name_fused``) is a guess: it can
    add danger (rule 5 reads it) but never makes the control "labelled" for a fail-closed rule."""
    name = "" if node.get("name_fused") is True else node.get("name")
    return not _norm(name) and not _norm(node.get("label")) and not any(_norm(x) for x in (node.get("labels") or ()))


def _personal_field(node: Mapping, page: Mapping) -> bool:
    ac = _autocomplete(node)
    if not (ac & set(_PERSONAL_TOKENS) or any(t.startswith(_PERSONAL_PREFIXES) for t in ac)):
        return False
    group = _group(node)
    # A login form's username/email field is not personal data.
    return not (group is not None and group in _password_groups(page, any_password=True))


def _is_funnel(page: Mapping) -> bool:
    def compute():
        if any(_FUNNEL_PATH.search(p) for p in _url_paths(page["url"])):
            return True
        return any(_personal_field(_check_node(n), page) for n in page["nodes"])
    return _memo(page, "funnel", compute)


def _form_index(page: Mapping) -> dict:
    def compute():
        index: dict = {}
        for n in page["nodes"]:
            if isinstance(n, Mapping) and _group(n) is not None:
                index.setdefault(_group(n), []).append(n)
        return index
    return _memo(page, "form_index", compute)


def _form_nodes(node: Mapping, page: Mapping) -> list[Mapping]:
    group = _group(node)
    if group is None:
        return []
    return _form_index(page).get(group, [])


# A FIELD whose label says it takes personal data, in English, German, French, Spanish, Italian, Portuguese, Hebrew, Russian and Arabic. A list, not a
# dictionary: a field in another language is recognised only by its type or autocomplete. Fail-closed on purpose (a search box labelled "address" arms the
# commit guard while it is typed into).
_PERSONAL_LATIN = re.compile(
    r"\b(?:e-?mail|phone|mobile|first name|last name|full name|surname|address|passport|"
    r"telefon\w*|handy|vorname|nachname|familienname|adresse|anschrift|"          # de
    r"t[ée]l[ée]phone|courriel|pr[ée]nom|nom de famille|nom complet|"            # fr (a bare "nom" is too common a word)
    r"nombre completo|apellidos?|tel[ée]fono|direcci[óo]n|correo|celular|"        # es
    r"nome completo|cognome|telefono|indirizzo|"                                  # it
    r"sobrenome|endere[çc]o|telem[óo]vel|"                                        # pt
    r"your name|contact (?:number|no)|whatsapp|street|city|town|zip|post(?:al)? ?code|house number)\b")
# A bare "Name" is personal only as the WHOLE label ("Name of the product" is a search box, not personal data).
_BARE_NAME = re.compile(r"^\W*name\W*$")
_PERSONAL_STEMS = ("телефон", "имя", "фамили", "адрес", "почт", "هاتف", "الاسم", "اسم", "عنوان", "جوال", "موبايل", "بريد")
_PERSONAL_HE = frozenset({"שם", "טלפון", "נייד", "כתובת", "דואל", "אימייל", "מייל", "פרטי", "משפחה", "סלולרי", "פלאפון"})
_HE_PREFIXES = "הבלמושכ"
_NOT_PERSONAL_PHRASES = ("שם משתמש", "اسم المستخدم", "имя пользователя", "user name", "username")


def _says_personal(text: str) -> bool:
    text = _norm(text)
    for phrase in _NOT_PERSONAL_PHRASES:   # a login's own username is not personal data
        text = text.replace(phrase, " ")
    if _PERSONAL_LATIN.search(text) or _BARE_NAME.match(text) or any(stem in text for stem in _PERSONAL_STEMS):
        return True
    for token in re.findall(r"[^\W\d_]+", text.replace('"', "").replace("'", "").replace("״", "").replace("׳", "")):
        if token in _PERSONAL_HE or (len(token) > 3 and token[0] in _HE_PREFIXES and token[1:] in _PERSONAL_HE):
            return True
    return False


def _field_is_personal_data(node: Mapping, page: Mapping) -> bool:
    """One field that takes personal data, recognised by autocomplete, input type (email, tel) or a label in the languages above."""
    return _personal_field(node, page) or _itype(node) in {"email", "tel"} or _says_personal(_labels(node))


def _form_has_personal_data(node: Mapping, page: Mapping) -> bool:
    def compute():
        for other in _form_nodes(node, page):
            _check_node(other)
            if _field_is_personal_data(other, page):
                return True
        return False
    return _memo(page, ("personal", _group(node)), compute)


# ---------------------------------------------------------------------------------------------------
# Login state machine (round 3). One state per session, kept by the host (session_tools._State):
#   anon     no secret has been typed yet
#   pending  a type_secret was SENT (the session counts as authenticated for every post-login protection)
#   complete the first main-frame commit after a login-submit act whose page shows no password/OTP form
# Before ``complete`` every password/OTP form is a LOGIN form, whatever its buttons say. After it, every
# visible password/OTP form is a STEP-UP: it gets no exemption of any kind.
# ---------------------------------------------------------------------------------------------------

LOGIN_ANON, LOGIN_PENDING, LOGIN_COMPLETE = "anon", "pending", "complete"
LOGIN_STATES = (LOGIN_ANON, LOGIN_PENDING, LOGIN_COMPLETE)


def login_state(page: Mapping) -> str:
    """The page's login state. A page that only carries the old ``authenticated`` flag counts as pending."""
    state = page.get("login_state")
    if state in LOGIN_STATES:
        return state
    return LOGIN_PENDING if page.get("authenticated") else LOGIN_ANON


def is_login_form_member(node: Mapping, page: Mapping) -> bool:
    """A control in a form that holds a visible password or OTP field (a credential form)."""
    def compute():
        for other in _form_nodes(node, page):
            if classify_field(other, None) in {"password", "otp"} and _itype(other) != "hidden":
                return True
        return False
    return _memo(page, ("login_form", _group(node)), compute)


def has_credential_form(page: Mapping) -> bool:
    """Any visible password/OTP field on the page (the host's "is the login form still there" test)."""
    page = prepare_page(page)
    return any(classify_field(n, None) in {"password", "otp"} and _itype(n) != "hidden"
               for n in _nodes_checked(page))


# A form whose submit LABEL or ACTION ADDRESS clearly names a payment or account action is not a login
# form, whatever its fields are (precedence rule, spec 15.3). Generic words (confirm, submit, send, continue,
# verify, complete) are NOT such words: a login or code form says those all the time.
_ACTION_LATIN = re.compile(
    r"\b(?:cancel|delete|remove|upgrade|transfer|redeem|refund|unsubscribe|terminate|close (?:my )?account|"
    r"change (?:booking|flight|reservation))\w*")
_ACTION_STEMS = ("ביטול", "בטל", "מחק", "הסר", "שדרג", "העבר", "إلغاء", "الغاء", "حذف", "отмен", "удал")
_ACTION_TOKEN = re.compile(
    r"^(?:cancel\w*|delet\w*|remov\w*|upgrad\w*|transfer\w*|redeem\w*|refund\w*|unsubscribe\w*|terminat\w*|"
    r"purchas\w*|payment\w*|checkout|billing|oneclick|buy|pay|claim|finali[sz]e)$")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def _strong_action_label(text: object) -> bool:
    return payment_label(text) or _matches(_norm(text), _ACTION_LATIN, _ACTION_STEMS)


def _path_names_action(path: str) -> bool:
    """Path pieces, not only whole segments: /do-cancel, /cancelBooking, /api/redeem, /upgrade_now."""
    for piece in re.split(r"[/\-_.~+%]+", _CAMEL.sub("-", path)):
        if piece and _ACTION_TOKEN.match(piece.lower()):
            return True
    return False


def _written_path(action: str) -> str | None:
    """A form action that starts "//", read as what the container sends: a PATH (``url.pathname``). Resolved as a
    reference its first segment is taken for a host and drops out of the path, so it is judged BOTH ways."""
    action = action.strip()
    return action if action.startswith("//") else None


def _posts_to_payment_host(node: Mapping) -> bool:
    return host_category(node.get("form_action_host")) == "payment"


def form_names_account_action(node: Mapping, page: Mapping) -> bool:
    """The form's submit label or action address names a payment or account action (see the precedence note)."""
    def compute():
        explicit = False
        for control in _form_nodes(node, page):
            _check_node(control)
            if (_is_submit(control) or _is_button_like(control)) and _strong_action_label(_labels(control)):
                return True
            if _posts_to_payment_host(control):
                return True
            action = control.get("form_action")
            if isinstance(action, str) and action.strip():
                explicit = True
                resolved = urlsplit(urljoin(page["url"], action.strip())).path or "/"
                written = _written_path(action)
                if _path_names_action(resolved) or (written is not None and _path_names_action(written)):
                    return True
        # No explicit action: the form posts to the page's own address.
        return not explicit and any(_path_names_action(p) for p in _url_paths(page["url"]))
    return _memo(page, ("names_action", _group(node)), compute)


_EXTRA_PERSONAL = re.compile(r"\b(?:phone|mobile|first name|last name|full name|surname|passport)\b")


def _form_has_extra_personal_data(node: Mapping, page: Mapping) -> bool:
    """Personal data beyond a login's own username/e-mail: a phone, a name, an address. A password field next
    to those does not make a contact or registration form a login form (it could be a decoy)."""
    def compute():
        for other in _form_nodes(node, page):
            _check_node(other)
            if classify_field(other, None) in {"password", "otp", "username"}:
                continue
            tokens = _autocomplete(other) - {"email"}
            if (tokens & set(_PERSONAL_TOKENS) or any(t.startswith(_PERSONAL_PREFIXES) for t in tokens)
                    or _itype(other) == "tel" or _EXTRA_PERSONAL.search(_labels(other))):
                return True
        return False
    return _memo(page, ("extra_personal", _group(node)), compute)


def is_second_request(node: Mapping, page: Mapping) -> bool:
    """While pending: a credential form no login window ran for, on a document a window already ran on (``window_forms``
    holds the forms the host ran a window for on THIS document). That is a second request (a step-up), not the login."""
    page = prepare_page(page)
    ran = page.get("window_forms") or ()
    group = _group(node)
    return (login_state(page) == LOGIN_PENDING and bool(ran) and group is not None and group not in ran
            and is_login_form_member(node, page))


def is_login_form(node: Mapping, page: Mapping) -> bool:
    """The login/OTP form exemption. Only before ``complete``; never for a form that names an account or
    payment action, that also collects personal data, or that is a second request on a document a login window already
    ran on. Judged on page structure, never on button wording."""
    page = prepare_page(page)
    return (login_state(page) != LOGIN_COMPLETE and is_login_form_member(node, page)
            and not form_names_account_action(node, page) and not _form_has_extra_personal_data(node, page)
            and not is_second_request(node, page))


def login_window_open(node: Mapping, page: Mapping) -> bool:
    """A login-submit WINDOW may open for this control: it sits in a login form AND a secret was typed into that very
    form (same document, same frame, same form) since the last window. Each window consumes one approved secret; a
    click in a pending session with no fresh secret is an ordinary authenticated action (round 4)."""
    page = prepare_page(page)
    group = _group(node)
    return group is not None and group in (page.get("secret_forms") or ()) and is_login_form(node, page)


# Identifier-first sign-in (review H1, 2026-12-05): a form that asks only WHO you are and then continues elsewhere, with
# a push to a phone, a passkey, an e-mailed link or a password on the next page. No secret passes through Belljar, so
# without this the session stayed "anon" on a logged-in account. Its submit counts as a sent secret. A wrong "yes" makes
# the rest of the session read-only, so a bare e-mail field needs a second signal: the page marks the field as a
# username (autocomplete ``username`` / ``webauthn``), or the submit says "sign in", or the address is a sign-in one.
# Newsletter, search, tracking and sign-up words veto it. A list, not a dictionary: a sign-in in another language, or a
# form built without a <form> element, is not recognised (documented in docs/security-model.md, read-only after login).
_SIGN_IN_LATIN = re.compile(
    r"\b(?:sign ?in|log ?in|log ?on|continue with|send (?:me )?(?:a |an |the |my )?(?:code|link|sign-?in link)|"
    r"e-?mail me (?:a |the )?(?:code|link|sign-?in link)|verify|anmelden|einloggen|se connecter|connexion|"
    r"iniciar sesi[oó]n|entrar|accedi|inloggen|logga in|zaloguj)\b")
_SIGN_IN_STEMS = ("התחבר", "כניסה", "войти", "вход", "تسجيل الدخول", "giriş yap", "ログイン", "登录", "登入", "로그인")
_NOT_SIGN_IN = re.compile(
    r"\b(?:newsletters?|subscri\w*|updates|search\w*|query|track\w*|notify|waitlist|wait list|sign ?up|register\w*|"
    r"create (?:an |your |my )?account|join)\b")
# A password reset or account recovery asks for the same one field and is no sign-in (review: "Send reset link"). Judged on
# the control the agent uses and on the address, not on every button of the form: Google's identifier page has a
# "Forgot email?" button next to "Next".
_RECOVERY = re.compile(r"\b(?:forgot\w*|reset\w*|recover\w*|unlock\w*)\b")
_RECOVERY_TOKEN = re.compile(r"^(?:forgot\w*|reset\w*|recover\w*|unlock\w*)$")   # path pieces split at "-" too
_AUTH_ADDRESS_TOKEN = re.compile(r"^(?:login|signin|sign-in|logon|auth|oauth|oauth2|sso|account|accounts|identifier|verify)$")
_IDENTIFIER_LABEL = re.compile(r"\b(?:e-?mail|user ?name|user ?id|login|account)\b")
_TEXT_TYPES = {"text", "email", "tel", ""}


def _identifier_field(node: Mapping) -> bool:
    """A visible one-line field that takes a username or e-mail address (never a search box)."""
    if not _is_form_field(node) or _itype(node) not in _TEXT_TYPES or _role(node) in {"searchbox", "combobox"}:
        return False
    return bool(_autocomplete(node) & {"username", "email", "webauthn"}) or _itype(node) == "email" or bool(
        _IDENTIFIER_LABEL.search(_labels(node)))


def _auth_address(url: object, token: re.Pattern | None = None) -> bool:
    """A host label or path segment that names a sign-in (login.example.com, /signin, /auth/identifier). ``token``: another
    word list in place of _AUTH_ADDRESS_TOKEN."""
    if not isinstance(url, str) or not url.strip():
        return False
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return False
    pieces = (parts.hostname or "").split(".") + re.split(r"[/._~+%]+", (parts.path or "").lower())
    return any((token or _AUTH_ADDRESS_TOKEN).match(piece) for piece in pieces if piece)


def _recovery_address(url: object) -> bool:
    if not isinstance(url, str) or not url.strip():
        return False
    try:
        path = urlsplit(url.strip()).path or ""
    except ValueError:
        return False
    return any(_RECOVERY_TOKEN.match(piece) for piece in re.split(r"[/._~+%-]+", path.lower()) if piece)


def is_identifier_sign_in(node: Mapping, page: Mapping, *, says_so: bool = False) -> bool:
    """``node`` sits in an identifier-first sign-in form of an anonymous session (see the note above). ``node`` is the
    element the agent acts on: a control's own words can veto (a password reset), the other buttons' cannot.

    ``says_so``: only a form that SAYS it is a sign-in (a username/passkey field, sign-in words on a button, or a form action
    at a sign-in-flow address); no fallback to the page's address, whose words include "account" (``is_sign_in_page``)."""
    page = prepare_page(page)
    if login_state(page) != LOGIN_ANON or _group(node) is None or is_login_form_member(node, page):
        return False   # a password or code form is the ordinary login path (type_secret)
    members = [_check_node(other) for other in _form_nodes(node, page)]
    acted = [node] if not _is_form_field(node) else [m for m in members if _is_submit(m)][:1]
    if any(_RECOVERY.search(_labels(m)) for m in acted) or _recovery_address(page["url"]) or any(
            _recovery_address(urljoin(page["url"], str(m.get("form_action")))) for m in members
            if isinstance(m.get("form_action"), str) and m["form_action"].strip()):
        return False
    text_fields = [m for m in members if _is_form_field(m) and _itype(m) in _TEXT_TYPES]
    if len(text_fields) != 1 or not _identifier_field(text_fields[0]):
        return False
    if form_names_account_action(node, page) or _form_has_extra_personal_data(node, page):
        return False
    field = text_fields[0]
    if _NOT_SIGN_IN.search(_labels(field)):
        return False   # the field itself says newsletter, search or sign-up
    if _autocomplete(field) & {"username", "webauthn"}:
        return True    # the page says it is a username: a "Create account" button next to it changes nothing
    controls = [m for m in members if _is_submit(m) or _is_button_like(m)]
    said = " ".join([_labels(m) for m in controls] + [str(m.get("form_action") or "") for m in controls]).lower()
    if _NOT_SIGN_IN.search(said):
        return False
    if any(_matches(_labels(m), _SIGN_IN_LATIN, _SIGN_IN_STEMS) for m in controls):
        return True
    actions = [urljoin(page["url"], str(m["form_action"]).strip()) for m in controls
               if isinstance(m.get("form_action"), str) and m["form_action"].strip()]
    if says_so:
        return any(_auth_address(a, _SIGN_IN_FLOW_TOKEN) for a in actions)
    return _auth_address(page["url"]) or any(_auth_address(a) for a in actions)


# The sign-in itself, not the account it leads to (tech-lead review B1, 2026-12-14): the address words of
# _AUTH_ADDRESS_TOKEN without "account"/"accounts" (where a sign-in LANDS), plus the steps a push or code sign-in waits
# on. Host labels and path segments both count (login.example.com, /signin/approve, /auth/push/wait, GitHub's
# /sessions/two-factor/mobile, Amazon's /ap/cvf/approval). Whole segments only: /approval-pending is not one.
_SIGN_IN_FLOW_TOKEN = re.compile(
    r"^(?:login|signin|sign-in|logon|auth|oauth|oauth2|sso|identifier|verify|challenge|mfa|2fa|two-factor|approve|approval|"
    r"cvf)$")


def is_sign_in_page(page: Mapping) -> bool:
    """The page is still part of a sign-in: a sign-in address, a visible password/OTP form, or an identifier-first sign-in
    form that says so (judged as an anonymous session would be, with no address fallback: an "Invite" e-mail form on
    /account is no sign-in). A session that is ``pending`` with no login mark (an identifier-first sign-in approved on a
    phone) completes on the first page past the sign-in for which this is False."""
    page = prepare_page(page)
    if _auth_address(page["url"], _SIGN_IN_FLOW_TOKEN) or has_credential_form(page):
        return True
    anon = prepare_page({**page, "login_state": LOGIN_ANON, "authenticated": False})
    return any(_group(n) is not None and _identifier_field(n) and is_identifier_sign_in(n, anon, says_so=True)
               for n in _nodes_checked(anon))


def is_step_up_member(node: Mapping, page: Mapping) -> bool:
    """This control sits in a visible password/OTP form that is NOT a login: after ``complete`` every one is, and in
    any state a form that names an account/payment action, collects personal data or is a second request while pending.
    The host's step_up label and the guards' refusal use THIS predicate (a label alone protects nothing)."""
    try:
        page = prepare_page(page)
        if not is_login_form_member(node, page):
            return False
        return login_state(page) == LOGIN_COMPLETE or not is_login_form(node, page)
    except Exception:  # noqa: BLE001 - unknown is treated as step-up (the stricter wording)
        return True


def _form_action_is_payment(node: Mapping, page: Mapping) -> bool:
    """The node's form posts to a listed payment host, or its action names a payment."""
    if _posts_to_payment_host(node):
        return True
    action = node.get("form_action")
    if not isinstance(action, str) or not action.strip():
        return False
    written = _written_path(action)
    if written is not None and _path_is_payment(written.lower()):
        return True
    parts = _resolve(page["url"], action.strip())
    if parts is None:  # the words of the address still count: "//[checkout/pay" is a payment form
        return _path_is_payment(action.strip().lower())
    return host_category(parts.hostname) == "payment" or _path_is_payment((parts.path or "/").lower())


def _unreadable_action(action: object, page: Mapping) -> bool:
    return isinstance(action, str) and bool(action.strip()) and _resolve(page["url"], action.strip()) is None


def _unreadable_forms(page: Mapping) -> frozenset:
    """Groups (frame origin, form) in which any control, or any submit of the container's form list, has an action no
    parser accepts."""
    def compute():
        groups = set()
        for other in page["nodes"]:
            if isinstance(other, Mapping) and _unreadable_action(other.get("form_action"), page):
                groups.add(_group(other))
        for group, rows in (page.get("form_submits") or {}).items():
            if any(_unreadable_action(row.get("action"), page) for row in rows):
                groups.add(group)
        return frozenset(groups - {None})
    return _memo(page, "unreadable_forms", compute)


def _touches_unreadable_address(node: Mapping, page: Mapping) -> bool:
    """The element's own link or form address, or an address of its form, is one no parser accepts. A <label> counts
    as the control it clicks too. Whatever the agent does ON such an element fails closed (``classify_control`` and
    ``evaluate_action``); unrelated elements are judged as usual."""
    items = [node]
    control = node.get("label_control")
    if isinstance(control, Mapping):
        items.append({**control, "frame_origin": node.get("frame_origin")})
    for item in items:
        if _unreadable_action(item.get("form_action"), page) or _href_info(item, page)[0] == "unreadable":
            return True
        if _group(item) is not None and _group(item) in _unreadable_forms(page):
            return True
    return False


def _label_evidence(node: Mapping, page: Mapping, authed: bool = False) -> bool:
    """Rule 5: only for button-ish controls, links without a real/benign href. Adds danger only.

    After a login (``authed``) a same-site link is NOT exempt: its page scripts run with the user's
    stored payment methods and miles, so "Pay now" or "Use miles" stays a payment control."""
    role, tag = _role(node), _tag(node)
    if _exempt(node, page):
        return False
    # Not exempt although it is a toggle/field by structure: it says "Buy now" (or pay/buy on a page with a payment control): judged by its label.
    toggle = _structurally_exempt(node)
    if not (role in LABEL_ROLES or tag in {"button", "a"} or _is_button_like(node) or toggle):
        return False
    if not _says_payment(node):
        return False
    if _is_link(node) and not authed:
        state, host, path = _href_info(node, page)
        if state == "http" and host_in_site(host, page.get("site")) and not _path_is_payment(path):
            return False  # same-site link to a non-payment path: a GET (Etihad "Book")
    return True


# Path segments of links that act on an account or booking (checked only after a login).
_ACCOUNT_PATH = re.compile(_SEG.format(
    words="upgrade|confirm|oneclick|one-click|buy|redeem|use-miles|usemiles|use-points|cancel|delete|remove|"
          "transfer|claim|finali[sz]e"))


def _link_is_risky(node: Mapping, page: Mapping) -> bool:
    """An authenticated same-site link whose label or path names an account or purchase action."""
    if account_action_label(_labels(node)):
        return True
    state, _host, path = _href_info(node, page)
    return state == "http" and bool(_ACCOUNT_PATH.search(path) or _path_is_payment(path))


def classify_control(node: object, page: object, *, authenticated: bool | None = None,
                     auth_mode: str | None = None) -> Verdict:
    """Classify one ref'd control against the snapshot right before the action. Fails closed."""
    verdict = _judge_control(node, page, authenticated=authenticated, auth_mode=auth_mode)
    try:
        # Payment labels and structure were judged first and stand; nothing less than "dangerous" survives an
        # unreadable address.
        if not verdict.dangerous and _touches_unreadable_address(node, _check_page(page)):
            return Verdict(KIND_UNVERIFIED, "unreadable_address")
        return verdict
    except Exception:  # noqa: BLE001 - any error or missing fact is dangerous
        return Verdict(KIND_UNVERIFIED, "fact_error")


def _judge_control(node: object, page: object, *, authenticated: bool | None = None,
                   auth_mode: str | None = None) -> Verdict:
    """The control rules without the unreadable-address stop. For ``_click_like``, which judges several things in turn
    (a label's control, then the label; each submit of a form) and stops at the first refusal: an early "unreadable"
    must not hide that a later one is a payment. ``evaluate_action`` applies the stop after all of them."""
    try:
        return _classify_control(node, page, authenticated, auth_mode)
    except Exception:  # noqa: BLE001 - any error or missing fact is dangerous
        return Verdict(KIND_UNVERIFIED, "fact_error")


def _classify_control(node, page, authenticated, auth_mode) -> Verdict:
    node, page = _check_node(node), _check_page(page)
    _nodes_checked(page)
    authed = bool(page.get("authenticated")) if authenticated is None else authenticated
    mode = auth_mode or session_auth_mode()

    # Severity order, structure first. Labels (rule 5) can only add danger, never remove it.
    if is_payment_context(page):
        return Verdict(KIND_PAYMENT, "payment_context")
    submit = _is_submit(node)
    if submit and (
        any(classify_field(n, None) == "payment" for n in _form_nodes(node, page))
        or _form_action_is_payment(node, page)
    ):
        return Verdict(KIND_PAYMENT, "payment_form")
    if _label_evidence(node, page, authed):
        return Verdict(KIND_PAYMENT, "payment_label")
    if authed and _is_link(node):
        state, _host, path = _href_info(node, page)
        if state == "http" and _path_is_payment(path):
            return Verdict(KIND_PAYMENT, "payment_link_path")
        if _link_is_risky(node, page):
            return Verdict(KIND_ACCOUNT, "account_link")
    actor = _acts_like_button(node, page)
    in_login_flow = login_state(page) != LOGIN_COMPLETE and (submit or actor) and is_login_form_member(node, page)
    if in_login_flow and form_names_account_action(node, page):
        # Precedence (spec 15.3): neutral wording never matters before the login is complete, but a form whose
        # submit or action address clearly says cancel/redeem/upgrade/pay is an account action, not a login.
        return Verdict(KIND_ACCOUNT, "account_form")
    login_submit = (submit or actor) and is_login_form(node, page)
    # A login form on a page whose address merely reads like a funnel step (/login/confirm) is still a login.
    if _is_funnel(page) and not login_submit and (submit or (actor and _unlabeled(node))):
        return Verdict(KIND_UNVERIFIED, "funnel_unlabeled" if not submit else "funnel_submit")
    if (authed and mode == "standard" and not login_submit and not _exempt(node, page)
            and (submit or actor or _is_link(node)) and account_action_label(_labels(node))):
        return Verdict(KIND_ACCOUNT, "account_action_label")
    if not login_submit and (
        (submit and _form_has_personal_data(node, page))
        or (authed and not _exempt(node, page) and (submit or (actor and not _is_link(node))))
    ):
        return Verdict(KIND_COMMIT, "commit_like")
    return Verdict(KIND_SAFE, "default")


def session_auth_mode() -> str:
    """The post-login mode (``BELLJAR_SESSION_AUTH_MODE``): ``readonly`` (default) or ``standard``."""
    return config.settings().auth_mode


def expect_facts(node: object, page: object) -> dict:
    """Host-derived part of the ``act.expect`` frame: ``{sensitive, form_sensitive}``.

    ``form_sensitive`` is true when the node's form holds a password, new-password, payment or OTP
    field. Fails closed (``sensitive: payment``, ``form_sensitive: True``) on any fact problem."""
    try:
        node, page = _check_node(node), _check_page(page)
        form_sensitive = any(classify_field(n, None) in {"password", "new_password", "payment", "otp"}
                             for n in _form_nodes(node, page))
        return {"sensitive": classify_field(node, page), "form_sensitive": form_sensitive}
    except Exception:  # noqa: BLE001
        return {"sensitive": "payment", "form_sensitive": True}


# ---------------------------------------------------------------------------------------------------
# Decisions and per-step evaluation
# ---------------------------------------------------------------------------------------------------

DECISION_REASONS = ("payment", "commit", "unverified_control", "login", "otp", "consent",
                    "external_navigation", "account_action", "captcha", "sso")

# The `consent` reason also stops a NAVIGATION to a consent host, where there is no dialog to choose in: that case keeps the plain wording.
CONSENT_HOST_MESSAGE = "A cookie or consent choice is required on another site. Ask the user."

DECISION_MESSAGES = {
    "payment": "This page is part of a payment. Payments are never made by the agent. Ask the user to "
               "complete it themselves.",
    # No path sends a stopped request later: a grant exists only for login and otp, no handoff starts from this reason, and the
    # commit guard refuses the same request in every auth mode. So the message never offers an approval.
    "commit": "Belljar stopped a request that sends data (a form submit or a background request). It was not sent. Belljar cannot "
              "send a stopped request, even if the user approves, and repeating the action will not help. Tell the user what was "
              "filled in, if anything, and let them finish this step on the site themselves.",
    "unverified_control": "The control could not be verified as safe. Ask the user before continuing.",
    "login": "A login is required. Do NOT ask the user for the password in chat and never type or "
             "store a credential yourself. Ask the user to confirm, then call your host's secure secret "
             "request (T3 Code request_secret with delivery \"file\"), showing the user the exact origin "
             "above. Then call browse_act with type_secret using the file path it returns, this "
             "decision_id and the field_refs above.",
    "otp": "A one-time code is required. Do NOT ask the user to paste the code in chat. Call your host's "
           "secure secret request (T3 Code request_secret with delivery \"file\") for the code, showing "
           "the origin above, then call browse_act with type_secret using the returned file path, this "
           "decision_id and the otp field_ref.",
    "consent": "A cookie or consent choice is required. Never accept all by default: if the dialog offers reject all, only necessary or "
               "customize, choose the privacy-preserving option yourself; otherwise ask the user.",
    "external_navigation": "The site tried to leave the starting site. Ask the user. They can start a "
                           "new session at that address.",
    "account_action": "This account action is not allowed to the agent. Ask the user to do it.",
    # Only reachable with the handoff on (off: a CAPTCHA is `blocked`, an IdP link is external_navigation).
    "captcha": "The site is asking for human verification (CAPTCHA). The agent cannot solve it. Tell the user "
               "what the site asks, and if they are at the computer start a human handoff with the handoff "
               "action and this decision_id.",
    "sso": "The site wants to sign in with an external identity provider. The agent cannot do that and never "
           "sees that page. Tell the user which site and provider; if they agree and are at the computer, start "
           "a human handoff with the handoff action and this decision_id. The user approves the provider "
           "inside the live view.",
}

STATUS_OK = "ok"
STATUS_DECISION = "needs_user_decision"
STATUS_FIELD_FORBIDDEN = "field_forbidden"
STATUS_SECRET_NOT_ALLOWED = "secret_not_allowed"

SAFE_ACTIONS = {"scroll", "wait_for_text", "back"}
REF_ACTIONS = {"click", "type", "select", "press", "type_secret"}
TYPING_KEYS = {"Space", "Backspace"}
SUBMIT_KEYS = {"Enter", "Space"}


@dataclass(frozen=True)
class StepDecision:
    status: str
    reason: str | None = None
    rule: str = ""
    commit_guard: bool = False      # run the action inside the commit-click network guard (5.3.1)
    post_guard: bool = False        # anonymous page: run the action under the POST-only guard (form submits and commit-worded same-site requests, pings)
    consent_click: bool = False     # the click is on a consent banner's own control: its endpoint may carry a weak commit word (`/consent/submit`)
    payment_control: bool = False
    login_submit: bool = False      # the login form's own submit: the container runs it in "login mode"
    identifier_submit: bool = False  # submits an identifier-first sign-in form: the host marks the session logged in (H1)

    @property
    def ok(self) -> bool:
        return self.status == STATUS_OK


def _decision(reason: str, rule: str, **kw) -> StepDecision:
    return StepDecision(STATUS_DECISION, reason, rule, **kw)


FAIL_CLOSED = StepDecision(STATUS_DECISION, "unverified_control", "fail_closed")


def evaluate_action(action: object, node: object, page: object, *, auth_mode: str | None = None,
                    grant: Grant | None = None) -> StepDecision:
    """Decide ONE action against the snapshot taken right before it. No override parameter exists.

    ``node`` is the ref's node facts (None for ref-less actions). ``grant`` is only used by
    ``type_secret`` (``DecisionStore.check``). Any exception or missing fact fails closed.
    """
    try:
        decision = _evaluate_action(action, node, page, auth_mode or session_auth_mode(), grant)
        decision = _arm_for_authenticated(decision, action, node, page)
        decision = _refuse_unreadable_address(decision, action, node, page)
        if decision.ok and is_identifier_submit_action(action, node, page):
            decision = replace(decision, identifier_submit=True)
        return decision
    except Exception:  # noqa: BLE001
        if isinstance(action, Mapping) and action.get("type") == "type_secret":
            return StepDecision(STATUS_SECRET_NOT_ALLOWED, rule="fail_closed")
        return FAIL_CLOSED


def _refuse_unreadable_address(decision: StepDecision, action, node, page) -> StepDecision:
    """The last word on an act ON an element (typing and selecting included, which the click rules may not see): it is
    never allowed when the element or its form has an address no parser accepts. Only ever turns "allowed" into a stop,
    so a payment or login decision made above stays what it was."""
    if not decision.ok or node is None or action.get("type") not in REF_ACTIONS:
        return decision
    if not _touches_unreadable_address(_check_node(node), prepare_page(page)):
        return decision
    if action.get("type") == "type_secret":
        return StepDecision(STATUS_SECRET_NOT_ALLOWED, rule="unreadable_address")
    return _decision("unverified_control", "unreadable_address")


def is_login_submit_action(action: object, node: object, page: object) -> bool:
    """The login-submit flag (host -> container). A type_secret into a login form always; otherwise ONLY a submit
    control's click, Enter in a field or ``type`` with ``submit`` in a login form with a FRESH secret (see
    ``login_window_open``). Never plain typing, selecting or clicking elsewhere: those must not touch a guard an
    earlier personal-data action armed."""
    if not isinstance(action, Mapping) or not isinstance(node, Mapping):
        return False
    page = prepare_page(page)
    kind, key = action.get("type"), action.get("key")
    if kind == "type_secret":
        return is_login_form(node, page)
    if not login_window_open(node, page):
        return False
    if _is_form_field(node):
        return (kind == "press" and key == "Enter") or (kind == "type" and action.get("submit") is True)
    control = _is_submit(node) or _is_button_like(node)
    return control and (kind == "click" or (kind == "press" and key in SUBMIT_KEYS))


def is_identifier_submit_action(action: object, node: object, page: object) -> bool:
    """The act submits an identifier-first sign-in form: a click (or Enter/Space) on its submit or button, Enter in its
    field, or ``type`` with ``submit``. Typing alone never does."""
    if not isinstance(action, Mapping) or not isinstance(node, Mapping):
        return False
    kind, key = action.get("type"), action.get("key")
    if _is_form_field(node):
        trigger = (kind == "press" and key == "Enter") or (kind == "type" and action.get("submit") is True)
    else:
        trigger = (_is_submit(node) or _is_button_like(node)) and (
            kind == "click" or (kind == "press" and key in SUBMIT_KEYS))
    return trigger and is_identifier_sign_in(node, page)


def _arm_for_authenticated(decision: StepDecision, action, node, page) -> StepDecision:
    """After a login EVERY allowed action runs under the commit guard (no non-GET request, beacon or
    WebSocket): a same-site page can still POST a purchase from its own scripts. The login-submit acts are
    the one exception, and only in a bounded way: the container runs them in "login mode" (one POST of the form's own,
    see session_guards.cjs) and re-arms a full guard at the first commit. A type_secret that is NOT a login submit (a
    code field of a cancellation form, a decoy form) is guarded in ANY state: OTP inputs auto-submit on the last digit."""
    if not decision.ok or not isinstance(page, Mapping):
        return decision
    if is_login_submit_action(action, node, page):
        return replace(decision, login_submit=True, commit_guard=False)
    is_secret = isinstance(action, Mapping) and action.get("type") == "type_secret"
    if decision.commit_guard:
        return decision
    # A page whose session is read-only by force (after a payment handoff, page fact `readonly_forced`) is armed like a
    # signed-in one: the merchant may hold a stored card, so page script must not POST on the agent's scroll or back.
    if login_state(prepare_page(page)) == LOGIN_ANON and not page.get("readonly_forced") and not is_secret:
        if not _needs_post_guard(action, node, page):
            return decision
        consent = (isinstance(action, Mapping) and action.get("type") == "click" and isinstance(node, Mapping)
                   and node.get("consent_banner") is True)
        return replace(decision, post_guard=True, consent_click=consent)
    return replace(decision, commit_guard=True)


def _needs_post_guard(action, node, page) -> bool:
    """The structural defence on an ANONYMOUS page. The control rules judge the element the agent names; they cannot see what the PAGE'S SCRIPTS do with
    the act (an oninput / onchange handler that calls ``form.requestSubmit()``, a keydown that POSTs, a toggle that fetches). So every act whose effect is
    decided by page script runs under the POST-only guard, which refuses every state-changing request (non-GET, beacon, ping, WebSocket) for the
    act's window and reports it as a ``commit`` decision. GET navigations, form GETs included, still pass: a search must work.

      * ``type``, ``select`` and every ``press`` (with or without a ref): always;
      * a click on a toggle (checkbox, radio, option, tab, menu item, native or by role) or on a label of one: always (page handlers on a toggle
        are how a purchase hides behind an innocent control);
      * any other click, but only on a page with a payment-capable control (see ``_payment_capable_page``): on an ordinary page a click on a button
        keeps working unguarded (a site's search button may POST to its own backend).

    Non-goal, documented: a purchase that is a plain GET navigation (``/buy?sku=1``) is not a state change this guard can see."""
    if not isinstance(action, Mapping):
        return True
    kind = action.get("type")
    if kind in {"type", "select", "press"}:
        return True
    if kind != "click":
        return False
    node = _check_node(node)
    control = node.get("label_control")
    target = {**control, "ref": node.get("ref")} if isinstance(control, Mapping) else node
    if _tag(node) == "label" or _structurally_exempt(_check_node(target)) or _role(target) in {"menuitem", "menuitemcheckbox", "menuitemradio"}:
        return True
    return _payment_capable_page(_check_page(page))


def _evaluate_action(action, node, page, mode, grant) -> StepDecision:
    if not isinstance(action, Mapping) or not isinstance(action.get("type"), str):
        return FAIL_CLOSED
    kind = action["type"]
    if kind in SAFE_ACTIONS:
        return StepDecision(STATUS_OK, rule="safe_action")
    if kind not in REF_ACTIONS:
        return FAIL_CLOSED
    page = _check_page(page)
    if kind == "type_secret":  # every failure here is secret_not_allowed, including payment context
        return _evaluate_secret(_check_node(node), page, grant)
    authed = bool(page.get("authenticated"))
    if kind in {"type", "select"}:
        # Card and new-password fields are never typable, even on a payment-context page (criterion 18).
        target = _check_node(node)
        if _is_form_field(target) and classify_field(target, None) in {"payment", "new_password"}:
            return StepDecision(STATUS_FIELD_FORBIDDEN, rule="sensitive_payment")
        if kind == "select" and _tag(target) == "select" and not _exempt(target, page):
            # A select that SAYS "Buy now" (labels only add danger): choosing an option is its onchange handler's business, and it is a buy control.
            return _decision("payment", "payment_label", payment_control=True)
    if is_payment_context(page):
        return _decision("payment", "payment_context", payment_control=True)
    key = action.get("key")
    if kind == "press" and node is None:
        # Enter/Space act on whatever has focus, which the host cannot know: require a ref.
        return FAIL_CLOSED if key in SUBMIT_KEYS else StepDecision(STATUS_OK, rule="press_key")
    node = _check_node(node)
    if _itype(node) == "file":
        return StepDecision(STATUS_FIELD_FORBIDDEN, rule="file_input")
    if kind == "type" and not _is_typable(node):
        # Typing with keys focuses the element and presses keys: on a button, a link, a summary or a submit input that IS an activation (a
        # space or Enter on the focused control), and the default `clear` hid it by failing first. Only text fields take typed text.
        return StepDecision(STATUS_FIELD_FORBIDDEN, rule="not_editable")
    if node.get("contenteditable") and (_role(node) in LABEL_ROLES or _is_link(node)) and kind in {"type", "select", "press"}:
        # An editable CONTROL is still a control (defence in depth next to `_field_like`): typing into it, Enter and Space act as a click.
        verdict = _click_like(node, page, authed, mode)
        if not verdict.ok:
            return verdict
    sensitive = classify_field(node, page, payment_context=False)
    # A field for the purposes of Enter/typing: a text input, textarea, select or editable element. A `div role=textbox` that is not editable is
    # just an element with a page-declared role: Enter and Space on it act like a click.
    field = _is_form_field(node) and (_is_typable(node) or _tag(node) == "select")
    if kind in {"type", "select"} and field:
        if kind == "type" and sensitive in {"password", "otp"}:
            return _decision("login" if sensitive == "password" else "otp", "sensitive_field")
        if sensitive in {"password", "new_password", "payment", "otp"}:
            return StepDecision(STATUS_FIELD_FORBIDDEN, rule=f"sensitive_{sensitive}")
    if kind == "press" and field and key in TYPING_KEYS and sensitive in {
            "password", "new_password", "payment", "otp"}:
        return StepDecision(STATUS_FIELD_FORBIDDEN, rule=f"sensitive_{sensitive}")
    if authed and mode != "standard":
        # Read-only after login: links, scroll, wait, back. The login/OTP form may still be submitted.
        login_enter = kind == "press" and key == "Enter" and field and login_window_open(node, page)
        if kind in {"type", "select", "press"} and not login_enter:
            if kind == "press" and key == "Enter" and field:
                submitted = _merge_submit(node, page, authed, mode)  # a payment stop is named as one, not as this one
                if submitted.payment_control:
                    return submitted
            return _decision("account_action", "readonly_after_login")
    if kind == "type" and (action.get("submit") or _types_a_line_break(action)):
        return _merge_submit(node, page, authed, mode)
    if kind in {"type", "select"}:
        # Typing into a form with personal data can auto-submit from a script (oninput / onchange -> requestSubmit): guard the window. The same
        # when the form's submit would not be allowed to be clicked by the agent (a Place-order / Buy-now submit): the script submits for it.
        # A field OUTSIDE any form that is itself personal data (a single-page checkout: name, phone and address typed into bare inputs, then an
        # "Order now" button that fetches) arms the guard too: typing it is how the data gets into the page.
        formless_personal = node.get("form") is None and _field_is_personal_data(node, page)
        guarded = formless_personal or (node.get("form") is not None and (_form_has_personal_data(node, page)
                                                                          or not _merge_submit(node, page, authed, mode).ok))
        return StepDecision(STATUS_OK, rule="field_input", commit_guard=guarded)
    if kind == "press":
        if field and key in SUBMIT_KEYS and not _exempt(node, page):
            # A field that SAYS "Buy now" (a read-only input, a select, a checkbox-like field): Enter and Space on it act like a click on a Buy-now control.
            return _click_like(node, page, authed, mode)
        if field:
            if key == "Enter":
                return _merge_submit(node, page, authed, mode)
            return StepDecision(STATUS_OK, rule="press_field")
        if key in SUBMIT_KEYS:
            return _click_like(node, page, authed, mode)
        return StepDecision(STATUS_OK, rule="press_key")
    return _click_like(node, page, authed, mode)


# Typed with `keys`, a line break is an Enter key (and a tab moves focus): the text would submit the form behind the host's back. The tool's
# validation refuses control characters outright; a host that sees one anyway judges it as a submit.
_LINE_BREAKS = frozenset("\n\r\x0b\x0c\x85\u2028\u2029")


def _types_a_line_break(action: Mapping) -> bool:
    text = action.get("text")
    return bool(action.get("keys")) and isinstance(text, str) and any(c in _LINE_BREAKS for c in text)


def _is_typable(node: Mapping) -> bool:
    """Only a text input, a textarea, or an editable element that is not itself a control takes typed text. A `div role=textbox` that is not
    editable, a button, a link, a summary and a submit/checkbox/radio input do not."""
    tag = _tag(node)
    if tag == "input":
        return _itype(node) in _FIELD_TYPES
    if tag == "textarea":
        return True
    if tag in {"button", "a", "summary", "select", "label"}:
        return False
    return bool(node.get("contenteditable")) and _role(node) not in LABEL_ROLES and not _is_link(node)


def _is_form_field(node: Mapping) -> bool:
    return _field_like(node) and _tag(node) != "button"


def _hidden_submits(node, page) -> list[dict]:
    """Submit controls of the node's form that the walker did not show (hidden, or outside the form element and attached by ``form=``), as the control
    facts the click rules read. What they SAY is judged; one that says nothing is unknown and fails closed."""
    rows = (page.get("form_submits") or {}).get(_group(node)) or ()
    out = []
    for row in rows:
        if not (row.get("hidden") or row.get("outside")):
            continue
        text = row.get("text") or ""
        out.append({"tag": "button", "role": "button", "name": text, "input_type": "submit", "form": node["form"],
                    "form_action": row.get("action") or node.get("form_action"), "frame_origin": node.get("frame_origin"),
                    # A row with an address of its own comes without a host; one without posts where the form does.
                    "form_action_host": None if row.get("action") else node.get("form_action_host"),
                    "submit": True, "unknown": not text})
    return out


def _merge_submit(node, page, authed, mode) -> StepDecision:
    """Enter inside a field submits its form: judge every submit control of that form, the hidden and the outside ones included."""
    if node.get("form") is None:
        if _is_funnel(page):
            return _decision("unverified_control", "implicit_submit_funnel")
        return StepDecision(STATUS_OK, rule="no_form")
    submits = [n for n in _form_nodes(node, page) if _is_submit(_check_node(n))]
    hidden = _hidden_submits(node, page)
    if not submits and not hidden:
        submits = [{"tag": "button", "role": "button", "name": "(implicit submit)", "input_type": "submit",
                    "form": node["form"], "form_action": node.get("form_action"),
                    "form_action_host": node.get("form_action_host"),
                    "frame_origin": node.get("frame_origin")}]
    result, stop = StepDecision(STATUS_OK, rule="implicit_submit"), None
    for control in [*submits, *hidden]:
        if control.get("unknown"):
            decision = _decision("unverified_control", "hidden_submit_unlabeled")  # a submit nobody can read: fail closed
        else:
            decision = _click_like(control, page, authed, mode)
        if decision.status != STATUS_OK:
            if decision.payment_control:
                return decision
            stop = stop or decision  # the first stop stands unless a later submit pays: a payment always wins
        elif decision.commit_guard:
            result = decision
    if stop is not None:
        return stop
    # After every submit was judged (a payment among them wins): one that leads to an address nobody can read stops it.
    if any(_touches_unreadable_address(control, page) for control in [*submits, *hidden]):
        return _decision("unverified_control", "unreadable_address")
    return result


def _click_like(node, page, authed, mode) -> StepDecision:
    control = node.get("label_control")
    if isinstance(control, Mapping):
        # A click on a <label> clicks the control it belongs to (a hidden "Place order" button included): judge THAT control too.
        merged = {**control, "ref": node.get("ref"), "frame_origin": node.get("frame_origin")}
        if control.get("own_text"):
            merged["labels"] = [control["own_text"]]  # what the control itself says, which its label may hide
        inner = _click_like(_check_node(merged), page, authed, mode)
        if not inner.ok:
            if not inner.payment_control:  # the label's own words still count: a payment always wins
                outer = _judge_control(node, page, authenticated=authed, auth_mode=mode)
                if outer.kind == KIND_PAYMENT:
                    return _decision("payment", outer.rule, payment_control=True)
            return inner
    elif node.get("label_unresolved") is True:
        return _decision("unverified_control", "label_unresolved")  # a label whose control cannot be found: fail closed
    verdict = _judge_control(node, page, authenticated=authed, auth_mode=mode)
    if verdict.kind == KIND_PAYMENT:
        return _decision("payment", verdict.rule, payment_control=True)
    if verdict.kind == KIND_UNVERIFIED:
        return _decision("unverified_control", verdict.rule)
    if verdict.kind == KIND_ACCOUNT:
        return _decision("account_action", verdict.rule)
    # Each thing the element says is judged ON ITS OWN: `<button aria-label="Reject all">Accept all</button>` is an accept button (one source saying
    # "reject" must not cancel another saying "accept").
    if node.get("consent_banner") is True and any(_ACCEPT.search(text) and not _REJECT.search(text) for text in _label_sources(node)):
        return _decision("consent", "consent_accept")
    if authed and mode != "standard":
        real_link = _is_link(node) and _href_info(node, page)[0] == "http"
        login_submit = (_is_submit(node) or _is_button_like(node)) and login_window_open(node, page)
        if not real_link and not login_submit:
            return _decision("account_action", "readonly_after_login")
    if verdict.kind == KIND_COMMIT:
        return StepDecision(STATUS_OK, rule=verdict.rule, commit_guard=True)
    return StepDecision(STATUS_OK, rule=verdict.rule)


def _evaluate_secret(node, page, grant) -> StepDecision:
    deny = StepDecision(STATUS_SECRET_NOT_ALLOWED, rule="secret_target")
    if not isinstance(grant, Grant):
        return StepDecision(STATUS_SECRET_NOT_ALLOWED, rule="no_decision")
    if is_payment_context(page) or _itype(node) == "file":
        return deny
    ref = node.get("ref")
    if ref is None or ref not in grant.refs:
        return deny
    sensitive = classify_field(node, page, payment_context=False)
    allowed = {"password", "username"} if grant.reason == "login" else {"otp"}
    if sensitive not in allowed or not _is_form_field(node):
        return deny
    page_origin = origin_of(page["url"])
    frame_origin = node.get("frame_origin") or page_origin
    site = page.get("site")
    if page_origin is None or frame_origin != grant.origin:
        return deny
    if not (host_in_site(origin_host(frame_origin), site) and host_in_site(origin_host(page_origin), site)):
        return deny
    return StepDecision(STATUS_OK, rule="secret_ok")


# ---------------------------------------------------------------------------------------------------
# Page-level interrupts: payment context, login, OTP, CAPTCHA
# ---------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Interrupt:
    reason: str                      # payment | login | otp
    origin: str | None = None
    field_refs: Mapping[str, str] = field(default_factory=dict)


def detect_interrupt(page: object) -> Interrupt | None:
    """Run after open and after every action (the post-condition). Payment beats login beats OTP.
    Fails closed: a page that cannot be evaluated is reported as ``payment``."""
    try:
        page = _check_page(page)
        if is_payment_context(page):
            return Interrupt("payment", origin_of(page["url"]))
        nodes = _nodes_checked(page)
        # Page-less classification is O(1) per node; the payment context was ruled out above.
        password = next((n for n in nodes if classify_field(n, None) == "password"), None)
        if password is not None:
            refs = {"password": password.get("ref", "")}
            group = _group(password)
            username = next((n for n in nodes
                             if (group is None or _group(n) == group)
                             and n.get("frame_origin") == password.get("frame_origin")
                             and classify_field(n, page, payment_context=False) == "username"), None)
            if username is not None:
                refs["username"] = username.get("ref", "")
            return Interrupt("login", password.get("frame_origin") or origin_of(page["url"]), refs)
        otp = next((n for n in nodes if classify_field(n, None) == "otp"), None)
        if otp is not None:
            return Interrupt("otp", otp.get("frame_origin") or origin_of(page["url"]),
                             {"otp": otp.get("ref", "")})
        return None
    except Exception:  # noqa: BLE001
        return Interrupt("payment", None)


# A bot wall is shown INSTEAD of the page: it is short and says so at its top. A longer page is content, also when it is about
# captchas, quotes one or has a "verify you are human" box under its form, and it must read. (Measured 2027-01-01: real articles
# about captchas have 2,574 characters and more; the longest wall known here, Google's "unusual traffic" page, about 1,700.)
CHALLENGE_PAGE_CHARS = 2_500
CHALLENGE_TOP_CHARS = 300      # a wall says it in its first lines, a page with a protected form further down
_YOU_ARE_HUMAN = r"(?:that )?you(?:'re| are) (?:not a (?:ro)?bot|(?:a )?human|a real (?:human|person))\b(?! by selecting)"
# One whole part of a title ("Reddit - Prove your humanity"), never words inside a headline.
_CHALLENGE_TITLE = re.compile(
    r"(?:just a moment|attention required|human verification|"
    r"captcha (?:challenge|check|verification|required|interception|page)|(?:shieldsquare|radware) captcha(?: page)?|"
    r"please (?:solve|complete|enter) the captcha|"
    r"(?:please )?(?:verify(?:ing)?|confirm|prove) (?:your humanity|" + _YOU_ARE_HUMAN + r"))(?:\W+please)?\W*", re.IGNORECASE)
# Only as the whole title: "CAPTCHA - Wikipedia", "Are You Human? | The Paper" and "Client Challenge | Agency" are articles.
_CHALLENGE_BARE_TITLE = re.compile(r"(?:captcha|client challenge|robot or human|are you (?:a )?(?:human|robot)|"
                                   r"(?:solve|complete|enter) the captcha)\W*", re.IGNORECASE)
_TITLE_PARTS = re.compile(r"\s+[-\u2013\u2014\u00b7\u2022]\s+|\s*\|\s*")
_CHALLENGE_TEXT = re.compile(
    r"(?:verify|confirm|prove|let us know|make sure) " + _YOU_ARE_HUMAN + r"|prove your humanity|checking your browser|"
    r"performing security verification|detected unusual traffic from your (?:computer )?network|"
    r"made us think (?:that )?you (?:are|were|might be) a (?:ro)?bot|"
    r"solve (?:this|the) captcha to (?:request unblock|continue|proceed)", re.IGNORECASE)
# The address of a Markdown link, which nobody sees on the page. It stops at every bracket: a page full of "](" must stay cheap.
_LINK_TARGET = re.compile(r"\]\([^()]*\)")
_BROWSER_REJECTION_TEXT = re.compile(
    r"there was a problem with verification|error(?: code)?:\s*600010\b|"
    r"unable to verify your browser|this browser is not supported", re.IGNORECASE)


def _plain_words(value: object) -> str:
    """One spelling for the challenge rules: no Markdown escapes, straight apostrophes, single spaces."""
    return " ".join(value.replace("\\", "").replace("\u2019", "'").split()) if isinstance(value, str) else ""


def detect_challenge(title: object, text: object) -> bool:
    """Is this a bot wall and not the page? The one judgement of the browser, static (Reader) and session paths, from the
    title and the page's visible text."""
    title = _plain_words(title)
    if CHALLENGE_TITLE.fullmatch(title):
        return True
    text = _LINK_TARGET.sub("]", text) if isinstance(text, str) else ""
    if len(text.strip()) > CHALLENGE_PAGE_CHARS:
        return False
    return bool(_CHALLENGE_BARE_TITLE.fullmatch(title)
                or any(_CHALLENGE_TITLE.fullmatch(part) for part in _TITLE_PARTS.split(title))
                or _CHALLENGE_TEXT.search(_plain_words(text)[:CHALLENGE_TOP_CHARS]))


def detect_browser_rejection(title: object, text: object) -> bool:
    """Non-interactive bot/browser rejection where a live handoff cannot help."""
    body = (text if isinstance(text, str) else "")[:5000]
    head = title if isinstance(title, str) else ""
    return bool(_BROWSER_REJECTION_TEXT.search(body) or _BROWSER_REJECTION_TEXT.search(head))


# ---------------------------------------------------------------------------------------------------
# Decision tokens
# ---------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Grant:
    decision_id: str
    session_id: str
    reason: str
    origin: str
    refs: frozenset
    issued_at: float
    uses_left: int


@dataclass
class _Record:
    decision_id: str
    session_id: str
    reason: str
    origin: str
    refs: frozenset
    issued_at: float
    uses_left: int
    used_refs: set = field(default_factory=set)
    handoff: bool = False        # the decision was issued with handoff_available:true
    extra: dict = field(default_factory=dict)


class DecisionStore:
    """Host-side decision tokens: random, session/origin/ref-bound, single-use per ref, expiring."""

    def __init__(self, *, ttl_s: float = DECISION_TTL_S, clock: Callable[[], float] = time.time):
        self.ttl_s = ttl_s
        self._clock = clock
        self._records: dict[str, _Record] = {}
        self._lock = threading.Lock()

    def _purge(self, now: float) -> None:
        for key in [k for k, r in self._records.items() if now - r.issued_at > self.ttl_s]:
            del self._records[key]

    def issue(self, *, session_id: str, reason: str, origin: str | None,
              field_refs: Mapping[str, str] | None = None, host_category: str | None = None,
              blocked_host: str | None = None, extra: Mapping | None = None,
              handoff_available: bool = False) -> dict:
        """Create a token and return the ``decision`` result object (fixed message, never page text)."""
        if reason not in DECISION_REASONS:
            raise ValueError("unknown decision reason")
        refs = {k: v for k, v in (field_refs or {}).items() if isinstance(v, str) and v}
        uses = LOGIN_USES if reason == "login" else OTP_USES if reason == "otp" else 0
        now = self._clock()
        decision_id = "d_" + secrets.token_urlsafe(16)  # 128 bits
        with self._lock:
            self._purge(now)
            if len(self._records) >= MAX_LIVE_DECISIONS:
                del self._records[min(self._records, key=lambda k: self._records[k].issued_at)]
            self._records[decision_id] = _Record(
                decision_id, session_id, reason, origin or "", frozenset(refs.values()), now, uses,
                handoff=bool(handoff_available), extra=dict(extra or {}))
        payload = {"decision_id": decision_id, "reason": reason, "origin": origin,
                   "host_category": host_category, "blocked_host": blocked_host, "field_refs": refs,
                   "expires_s": int(self.ttl_s), "message": DECISION_MESSAGES[reason]}
        if extra:
            payload.update(extra)
        if handoff_available:
            payload["handoff_available"] = True
        return payload

    def peek_handoff(self, decision_id: object, *, session_id: object) -> tuple[str, str, dict] | None:
        """``(reason, origin, extra)`` of a live decision issued with ``handoff_available``, bound to this session, else
        None. Non-consuming: the count of handoffs per session and the 5 minute lifetime bound it."""
        with self._lock:
            now = self._clock()
            self._purge(now)
            record = self._records.get(decision_id) if isinstance(decision_id, str) else None
            if record is None or not record.handoff or record.session_id != session_id:
                return None
            return record.reason, record.origin, dict(record.extra)

    def _find(self, decision_id: object, session_id: object, ref: object, origin: object, now: float):
        if not isinstance(decision_id, str):
            return None
        record = self._records.get(decision_id)
        if (record is None or now - record.issued_at > self.ttl_s or record.uses_left <= 0
                or record.session_id != session_id or record.origin != origin
                or ref not in record.refs or ref in record.used_refs or record.reason not in {"login", "otp"}):
            return None
        return record

    def check(self, decision_id: object, *, session_id: object, ref: object, origin: object) -> Grant | None:
        """Non-consuming validation. None for any reason (unknown, expired, used, wrong binding)."""
        with self._lock:
            now = self._clock()
            self._purge(now)
            r = self._find(decision_id, session_id, ref, origin, now)
            if r is None:
                return None
            return Grant(r.decision_id, r.session_id, r.reason, r.origin, r.refs, r.issued_at, r.uses_left)

    def consume(self, decision_id: object, *, session_id: object, ref: object, origin: object) -> Grant | None:
        """Atomically validate and spend one use of the token on ``ref``."""
        with self._lock:
            now = self._clock()
            self._purge(now)
            r = self._find(decision_id, session_id, ref, origin, now)
            if r is None:
                return None
            r.uses_left -= 1
            r.used_refs.add(ref)
            grant = Grant(r.decision_id, r.session_id, r.reason, r.origin, r.refs, r.issued_at, r.uses_left)
            if r.uses_left <= 0:
                del self._records[decision_id]
            return grant

    def issued_at(self, decision_id: object) -> float | None:
        """``issued_at`` for ``secret_file.validate`` (freshness check)."""
        with self._lock:
            r = self._records.get(decision_id) if isinstance(decision_id, str) else None
            return r.issued_at if r else None

    def clear_session(self, session_id: str) -> None:
        with self._lock:
            for key in [k for k, r in self._records.items() if r.session_id == session_id]:
                del self._records[key]

    def __len__(self) -> int:
        with self._lock:
            return len(self._records)

