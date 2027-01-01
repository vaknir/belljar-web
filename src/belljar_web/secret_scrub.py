"""Host-side backstop for typed secrets: scrub every page-text string the model will see.

The container scrubs first, but the host cleans text again (soft hyphens, zero-width characters and
controls vanish, whitespace collapses), and that can REBUILD a secret the container left in pieces. So the
host scrubs AFTER its own cleaning, with the same normalization as the container (``normalizeText`` in
``sandbox/snapshot_v2.cjs``): NFKC, invisible characters removed, controls and every Unicode space become
one space, then a case-insensitive match of every spelling (as typed, whitespace-flexible, percent- and
form-encoded). Minimum secret length is 1.

Only page-text fields are scrubbed (``scrub_snapshot``): never refs, ids, tags, roles or any other protocol
field, so a secret of ``e`` or ``1`` cannot corrupt ``[e41]``. Icon names are page text; icon HINTS are tokens a
page can build out of a secret (``<i class="icon-<secret>">``), so they are matched on the secret's token form.

The scrubber holds the plaintext secrets of ONE session in memory until ``clear()`` (the container holds
them the same way, for the same reason). That is a deliberate, documented residual: a ``Secret`` buffer is
zeroed after use, this copy lives until the session ends.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import replace
from urllib.parse import quote, quote_plus, unquote, unquote_plus, urlsplit

from .outbound import INVISIBLE


def _class(*ranges: tuple[int, int]) -> str:
    """A regex character class built from code point ranges (no raw invisible characters in this source)."""
    return "[" + "".join(re.escape(chr(lo)) + ("-" + re.escape(chr(hi)) if hi != lo else "") for lo, hi in ranges) + "]"


# Every character of outbound.INVISIBLE (the one list), mirrored by INVISIBLE / CONTROL in sandbox/snapshot_v2.cjs. A
# variation selector or a filler between the letters of a secret must not stop the match (tests pin the copies).
_INVISIBLE = re.compile(f"[{INVISIBLE}]")
_CONTROL = re.compile(_class((0x00, 0x1F), (0x7F, 0x9F), (0x2028, 0x2029)))
_WHITESPACE = re.compile(r"\s")
_ORIGIN = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*://[^/?#]*)([\s\S]*)$")
REDACTED = "[redacted]"


def normalize(text: str) -> str:
    """The text as the model will see it, for matching. Same rules as the container's normalizeText."""
    text = unicodedata.normalize("NFKC", str(text))
    text = _INVISIBLE.sub("", text)
    text = _CONTROL.sub(" ", text)
    return _WHITESPACE.sub(" ", text)


def _patterns(secret: str) -> set[str]:
    sources = set()
    for variant in {secret, normalize(secret)}:
        if not variant:
            continue
        sources.add(re.sub(r"(?:\\ |\s)+", r"\\s+", re.escape(variant)))
        for encoded in {quote(variant, safe=""), quote(variant, safe="!'()*~"), quote_plus(variant, safe=""),
                        quote_plus(variant)}:
            sources.add(re.sub(r"(?:%20|\\\+)+", r"(?:%20|\\+|\\s)+", re.escape(encoded)))
    return sources


_HINT_SEPARATORS = re.compile(r"[^a-z0-9]+")


def _hint_form(secret: str) -> str:
    """How a secret reads once it is turned into an icon hint token (``[a-z0-9-]``, see snapshot.hint_token)."""
    return _HINT_SEPARATORS.sub("-", normalize(secret).lower()).strip("-")


# The shortest value a navigate address is checked for: a 1-3 character value (a quantity, `en`) matches most addresses.
URL_SECRET_MIN = 4
_PERCENT_U = re.compile(r"%u([0-9a-fA-F]{4})")


def _unicode_host(url: str) -> str:
    """The host of ``url`` with its punycode labels decoded (``xn--pswort-jua`` -> ``päswort``); empty when unreadable."""
    try:
        host = urlsplit(url).hostname or ""
        return ".".join(label.encode("ascii").decode("idna") if label.startswith("xn--") else label for label in host.split("."))
    except (ValueError, UnicodeError):
        return ""


class SecretScrubber:
    def __init__(self):
        self._secrets: list[str] = []
        self._url_secrets: list[str] = []   # the values in_url looks for (not a connection's cookies; at least URL_SECRET_MIN)
        self._compiled: list[re.Pattern] = []
        self._search: re.Pattern | None = None      # the same spellings, without the redaction marker: "is a secret in it?"
        self._hint_forms: set[str] = set()

    def __bool__(self) -> bool:
        return bool(self._compiled)

    def add(self, secret: str, *, in_urls: bool = True) -> None:
        """Scrub ``secret`` from every result. ``in_urls``: also refuse a navigate address that carries it (a connection's
        cookie values are scrubbed but not looked for there: the site holds them already, and a ``1`` would refuse most addresses)."""
        self.add_many((secret,), in_urls=in_urls)

    def add_many(self, secrets, *, in_urls: bool = True) -> None:
        """Scrub all ``secrets`` from every result, compiling the alternation regexes once."""
        url_added = False
        secret_added = False
        for secret in secrets:
            if not isinstance(secret, str) or not secret:
                continue
            if in_urls and len(secret.strip()) >= URL_SECRET_MIN and secret not in self._url_secrets:
                self._url_secrets.append(secret)
                url_added = True
            if secret not in self._secrets:
                self._secrets.append(secret)
                self._hint_forms.update(form for form in (_hint_form(secret),) if form)
                secret_added = True
        if url_added:
            url_sources = set()
            for item in self._url_secrets:
                url_sources |= _patterns(item)
            self._search = re.compile("|".join(f"(?:{src})" for src in sorted(url_sources, key=len, reverse=True)), re.IGNORECASE)
        if secret_added:
            sources = set()
            for item in self._secrets:
                sources |= _patterns(item)
            # ONE alternation, longest first, applied in a single pass (a second pass would rewrite the letters of
            # the marker the first one left behind when the secret is a single character).
            # The marker is the FIRST alternative, so scrubbing already scrubbed text is a no-op (idempotent).
            marker = re.escape(REDACTED)
            ordered = sorted(sources, key=len, reverse=True)
            self._compiled = [re.compile("|".join(f"(?:{src})" for src in [marker, *ordered]), re.IGNORECASE)]

    def clear(self) -> None:
        self._secrets.clear()
        self._url_secrets.clear()
        self._compiled = []
        self._search = None
        self._hint_forms.clear()

    def scrub(self, text):
        """Normalized text with every spelling replaced. Non-strings and the no-secret case pass through."""
        if not self._compiled or not isinstance(text, str) or not text:
            return text
        out = normalize(text)
        for pattern in self._compiled:
            out = pattern.sub(lambda m: REDACTED if m.group(0).lower() != REDACTED else m.group(0), out)
        return out

    def in_url(self, url) -> bool:
        """Does an address the agent wants to load carry a value typed in this session? Its raw, normalized and percent-encoded
        spellings (the scrubber's own patterns, case-insensitive) are looked for in the address as written and after one and two
        rounds of percent-decoding (``%``-escapes, and ``+`` as a space), read as Latin-1 too, with ``%uXXXX`` escapes read, and in a
        punycode host. A value split across parameters or re-encoded (base64, hex) is NOT caught: a documented limit."""
        if self._search is None or not isinstance(url, str) or not url:
            return False
        forms = {url}
        current = url
        for _ in range(2):
            current = unquote(current)
            forms.update({current, unquote_plus(current)})
        forms |= {unquote(form, encoding="latin-1") for form in forms}                         # %E4 for ä
        forms |= {_PERCENT_U.sub(lambda m: chr(int(m.group(1), 16)), form) for form in forms}  # %u00E4
        forms.add(_unicode_host(url))                                                          # xn--... host labels
        return any(self._search.search(normalize(form)) or self._search.search(form) for form in forms if form)

    def scrub_url(self, url):
        """Scheme and host stay (a rewritten host is unparseable and never carries typed data); the rest is scrubbed."""
        if not self._compiled or not isinstance(url, str):
            return url
        match = _ORIGIN.match(url)
        return match.group(1) + self.scrub(match.group(2)) if match else self.scrub(url)

    def scrub_hint(self, hint):
        """An icon hint token (``[a-z0-9-]``, derived from page class names or file names). A page can build one
        out of a typed secret, so a hint that contains the secret's token form, or is a 32-character cut of one,
        becomes the neutral word ``redacted``."""
        if not self._hint_forms or not isinstance(hint, str) or not hint:
            return hint
        for form in self._hint_forms:
            if form in hint:
                return "redacted"
            if len(hint) >= 30:  # hint_token cuts at 32 characters: compare every cut-off tail with the form
                for start in [0, *(i + 1 for i, c in enumerate(hint) if c == "-")]:
                    tail = hint[start:]
                    if len(tail) >= 4 and form.startswith(tail):
                        return "redacted"
        return hint

    def scrub_host(self, host):
        """A hostname result field: scrubbed, but still a valid hostname."""
        out = self.scrub(host)
        return out.replace(REDACTED, "redacted") if isinstance(out, str) else out


# (frame_host is a hostname the payment-context rule reads: never rewritten.)
_TEXT_FIELDS = ("name", "desc", "text", "passage", "label", "value")
_URL_FIELDS = ("href", "form_action")


def scrub_snapshot(snapshot, scrubber: SecretScrubber):
    """A copy of a validated Snapshot with the page-text fields scrubbed. Identity when nothing to hide."""
    if not scrubber or not hasattr(snapshot, "nodes"):
        return snapshot
    nodes = []
    for node in snapshot.nodes:
        changes = {}
        for field in _TEXT_FIELDS:
            value = getattr(node, field, None)
            if isinstance(value, str) and value:
                scrubbed = scrubber.scrub(value)
                if scrubbed != value:
                    changes[field] = scrubbed
        for field in _URL_FIELDS:
            value = getattr(node, field, None)
            if isinstance(value, str) and value:
                scrubbed = scrubber.scrub_url(value)
                if scrubbed != value:
                    changes[field] = scrubbed
        icons = getattr(node, "icons", ())
        if icons:
            clean = []
            for icon in icons:
                hints = tuple(dict.fromkeys(scrubber.scrub_hint(h) for h in icon.hints))
                clean.append(replace(icon, name=scrubber.scrub(icon.name), hints=hints))
            if tuple(clean) != tuple(icons):
                changes["icons"] = tuple(clean)
        nodes.append(replace(node, **changes) if changes else node)
    layout = getattr(snapshot, "layout", None)
    if layout is not None:
        layout = replace(layout, overlay_name=scrubber.scrub(layout.overlay_name),
                         table_headers=tuple((group, tuple(scrubber.scrub(h) for h in headers))
                                             for group, headers in layout.table_headers))
    return replace(snapshot, title=scrubber.scrub(snapshot.title), url=scrubber.scrub_url(snapshot.url),
                   nodes=tuple(nodes), layout=layout)
