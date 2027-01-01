"""Session snapshot v2, host side: validate the container JSON, render it as text, diff it.

The container (sandbox/snapshot_v2.cjs) sends facts; this module owns everything that reaches the
model. Pure functions plus one small stateful object (``SnapshotTracker``), no I/O, so all of it is
unit tested without Docker. Spec: docs/design/session-mode-design.md sections 4.2 and 4.3.

Data flow::

    raw = act_result["snapshot"]          # container JSON
    snap = validate_snapshot(raw)         # strict schema, strings cleaned, caps re-applied
    snap = snap.classified(field=guards.classify_field, control=guards.classify_control, ...)
    out = tracker.render(snap, "delta")   # Rendered(mode, delta_fallback, text, truncated, ...)

Every string that is page-controlled is cleaned (``outbound.strip_invisible``: invisible and bidi characters out of
place removed; controls to a space; whitespace collapsed to one line) when it is parsed, and ``<`` / ``>`` are escaped when
it is rendered, so page text can neither forge a node line nor close the evidence wrapper. The other
strings of a result (title, address, decision fields) are sealed on the way out by ``evidence.VacuumSeal``.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from html import escape as html_escape
from urllib.parse import quote, urldefrag, urljoin, urlsplit

from .evidence import CLOSE_TAG, open_tag
from .network import Blocked, validate_url
from .outbound import PAGE_ADDRESS_CHARS, safe_address, strip_invisible

FULL_LIMIT = 40_000
DELTA_LIMIT = 12_000
MAX_DEPTH = 6
MAX_NODES = 1500
MAX_FRAMES = 8
REMOVED_CAP = 50
REMOVED_NAME_CHARS = 80
WAS_CHARS = 80
HREF_RENDER_CHARS = 100      # a longer address is left out of a page view, never cut: a cut one looks like a working link
HREF_STORED_CHARS = 2000    # the container keeps at most this much of an address, so one this long may be incomplete
HREF_OMITTED = "href_omitted"
LARGE_CHANGE_RATIO = 0.5
URL_CHANGE_SURVIVAL = 0.5   # an in-document address change keeps deltas while more than this share of the page's frame is still there
GONE_LINES = 8              # ... and lists at most this many of the nodes it removed; more are one summary line
LOCAL_SURVIVAL = 0.8        # an in-place expand: at least this share of the previous snapshot survives ...
LOCAL_DENSITY = 0.8         # ... and at least this share of the stretch from the first to the last new node is new

STATE_VOCAB = frozenset({"available", "unavailable", "disabled", "included", "excluded", "not-included",
                         "selected", "sold-out", "error", "warning", "success"})
BOOL_STATES = ("disabled", "selected", "required", "invalid", "readonly", "focused", "struck", "expanded")
TRISTATE = ("checked", "pressed")  # True / False / "mixed"
CONTROL_KINDS = frozenset({"payment_control", "commit_like", "unverified_control", "account_action"})
SENSITIVE_CLASSES = frozenset({"password", "new_password", "payment", "otp", "username"})
SECRET_CLASSES = frozenset({"password", "new_password", "payment", "otp"})  # values are never rendered

# Snapshot v3 (BELLJAR_SNAPSHOT_V3): what the container may report about the layout, and how much of it is drawn.
OVERLAY_ROLES = frozenset({"dialog", "alertdialog", "listbox"})
LAYOUT_DEGRADED = frozenset({"no_cdp", "timeout", "size", "drift", "no_document", "no_body", "error"})
MAX_GROUPS = 40
MAX_TABLE_COLS = 64
MAX_ROWS = 20           # rows shown per folded list
ROW_TEXT_CHARS = 300    # the text of one row
NAME_CHARS = 500        # a node's name as it is stored: the container's cap (snapshot_v2.cjs NAME_CHARS)
NAME_RENDER_CHARS = 200  # ... and as an ordinary line shows it
TEXT_CHARS = 300        # a text node's text as it is stored: the container's cap (snapshot_v2.cjs MAX_TEXT)
PASSAGE_CHARS = 6000    # ... and the whole paragraph behind it (MAX_PASSAGE)
ROW_NAME_CHARS = 80     # the name of one control inside a folded row
ROW_LEAD_CHARS = 280    # ... except the row's FIRST control, which usually describes the whole row (a flight: price, airline, both times,
                        # duration, layover); cut at a word, never inside one
ROW_REFS_CHARS = 560    # the controls of one row of a WINDOWED list (the lead plus what fits of the others)
ROW_FULL_CHARS = 1200   # a whole row where it is shown in full: read_results, and the row a delta reports as changed (just expanded)
WINDOW_ROWS = 10        # rows an action snapshot shows of a list whose rows `page.read_results` returns in full


class SnapshotError(ValueError):
    """The container sent something that is not a valid snapshot. The session must be terminated."""


# ---------------------------------------------------------------------------------------------
# Text hygiene
# ---------------------------------------------------------------------------------------------

_LINE_BREAKERS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")
_HEX_RUN = re.compile(r"[0-9a-f]{8,}")


def clean_text(value: str, limit: int) -> str:
    """One line, no invisible obfuscation, no control or bidi override characters. Invisible characters are REMOVED,
    not read as a space: the host's secret scrubber runs on this text and must see a secret whole (outbound.INVISIBLE)."""
    value = strip_invisible(value)
    value = _LINE_BREAKERS.sub(" ", value)
    return " ".join(value.split())[:limit]


def escape_text(value: str) -> str:
    """Same rule as ``fetch``: angle brackets can never reach the evidence wrapper."""
    return value.replace("<", "&lt;").replace(">", "&gt;")


def quoted(value: str) -> str:
    return '"' + escape_text(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


def hint_token(raw: object) -> str:
    """Icon hint: ``[a-z0-9-]{1,32}``, and never a hashed file name (a run of 8+ hex characters)."""
    if not isinstance(raw, str):
        return ""
    lowered = raw.lower()
    if _HEX_RUN.search(lowered):
        return ""
    token = re.sub(r"[^a-z0-9]+", "-", lowered).strip("-")[:32].rstrip("-")
    return "" if not token or _HEX_RUN.search(token) else token


# ---------------------------------------------------------------------------------------------
# Model
# ---------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Icon:
    name: str
    hints: tuple[str, ...]


@dataclass(frozen=True)
class Node:
    id: str
    frame: int = 0
    depth: int = 0
    tag: str = ""
    role: str = ""
    name: str = ""
    desc: str = ""
    text: str = ""
    value: str | None = None
    filled: bool | None = None
    state: tuple[tuple[str, object], ...] = ()
    href: str | None = None
    href_kind: str = "none"  # none | valid | javascript | invalid
    href_cut: bool = False      # the container may have cut this address
    icons: tuple[Icon, ...] = ()
    cls_state: tuple[str, ...] = ()
    input_type: str | None = None
    autocomplete: str = ""
    form: str | None = None
    form_action: str = ""
    form_action_host: str = ""
    maxlength: int | None = None
    label: str = ""
    name_matches_payment: bool | None = None  # None: the container did not say, so unknown
    name_matches_otp: bool | None = None
    sensitive_prefilter: bool | None = None
    submit: bool = False
    clickable: bool = False
    name_fused: bool = False    # the container gave a nameless control the words it shows, its covered control's or its wrapper's
    consent_banner: bool = False
    contenteditable: bool = False
    href_nav: str = ""          # hash | same_document | script | navigation: whether a link leaves the document (the container resolves it)
    label_control: dict | None = None   # a <label>'s control, as facts (a click on the label clicks it)
    label_unresolved: bool = False
    own_text: str = ""      # what the element says besides its accessible name (visible text, title, shadow-root text): the host judges the union
    # For reading only, never for a guard, a delta or a ref (the container: snapshot_v2.cjs passageText). `text` is cut at TEXT_CHARS
    # and leaves out the words of links, which are nodes of their own.
    text_cut: bool = False
    passage: str = ""       # the whole paragraph with those words in place, only where it differs from `text`
    passage_cut: bool = False
    within: str | None = None       # the id of the text node whose passage holds this node's words
    title_level: int | None = None  # a link that is all the words of a heading: that heading's level
    field_text: str = ""    # the words of a read-only input or a `div role=textbox|searchbox|combobox|spinbutton`
    box: tuple[int, int, int, int] | None = None
    frame_host: str | None = None
    frame_origin: str = ""
    # Snapshot v3 layout marks (absent from v2): (list id, item) of a repeated card, inside the active overlay, and an
    # interactive element the layout shows is invisible. Presentation only: the guards read every node regardless.
    card: tuple[int, int] | None = None
    cell: int | None = None
    overlay: bool = False
    layout_hidden: bool = False
    page_group: int | None = None
    card_runs: tuple[int, ...] = ()  # non-space code point counts, presentation only
    # Added by the host classifier (``Snapshot.classified``).
    sensitive: str | None = None
    control: str | None = None

    @property
    def kind(self) -> str:
        return self.id[0]

    @property
    def payment_control(self) -> bool:
        return self.control == "payment_control"

    @property
    def commit_like(self) -> bool:
        return self.control == "commit_like"

    def facts(self) -> dict:
        """Plain-dict node facts in the shape ``guards.py`` documents (interactive nodes only)."""
        facts: dict = {
            "ref": self.id, "tag": self.tag, "role": self.role, "name": self.name,
            "frame_origin": self.frame_origin or None, "clickable": self.clickable,
            "consent_banner": self.consent_banner, "icons": [{"name": i.name, "hint": list(i.hints)}
                                                             for i in self.icons],
        }
        if self.input_type is not None:
            facts["input_type"] = self.input_type
        # guards.py wants a frame-local form id as a string, or None.
        facts["form"] = self.form
        for key in ("autocomplete", "form_action", "form_action_host", "label"):
            if getattr(self, key):
                facts[key] = getattr(self, key)
        if self.maxlength is not None:
            facts["maxlength"] = self.maxlength
        if self.contenteditable:
            facts["contenteditable"] = True
        if self.name_fused:
            facts["name_fused"] = True
        if self.href_nav:
            facts["href_nav"] = self.href_nav
        if self.label_control is not None:
            facts["label_control"] = self.label_control
        if self.label_unresolved:
            facts["label_unresolved"] = True
        if self.own_text:
            facts["own_text"] = self.own_text
        if self.field_text:
            facts["field_text"] = self.field_text
        # Unknown stays None so the classifier can fail closed.
        facts["name_matches_payment"] = self.name_matches_payment
        facts["name_matches_otp"] = self.name_matches_otp
        facts["submit"] = self.submit
        if self.href_kind == "valid":
            facts["href"] = self.href
        elif self.href_kind == "javascript":
            facts["href"] = "javascript:"
        elif self.href_kind == "invalid":
            facts["href"] = "invalid:"
        return facts


@dataclass(frozen=True)
class Frame:
    index: int
    origin: str
    same_site: bool
    document_id: int


@dataclass(frozen=True)
class Layout:
    """Snapshot v3's page-level layout report. ``groups`` is ``((list id, item count), ...)``."""
    overlay_role: str | None = None
    overlay_name: str = ""
    groups: tuple[tuple[int, int], ...] = ()
    table_groups: tuple[int, ...] = ()
    table_headers: tuple[tuple[int, tuple[str, ...]], ...] = ()
    pruned: int = 0
    degraded: str | None = None


@dataclass(frozen=True)
class Snapshot:
    title: str
    url: str
    document_id: int
    nodes: tuple[Node, ...]
    truncated: bool = False
    omitted: int = 0
    frames: tuple[Frame, ...] = ()
    limited_by: str | None = None
    # What lives in OPEN shadow roots, which the walker does not enter: counts only, plus one security fact (a payment field in there).
    shadow_controls: int = 0
    shadow_payment_field: bool = False
    # Every submit control of every form the container found, visible or not: (frame origin, form id) -> ({text, hidden, outside, action}, ...). A hidden
    # submit is judged by what it says; its presence makes the page payment-capable.
    form_submits: tuple = ()
    layout: Layout | None = None   # snapshot v3 only

    def guard_page(self, *, site: str | None = None, authenticated: bool = False,
                   login_state: str | None = None, secret_forms: frozenset = frozenset(),
                   window_forms: frozenset = frozenset(), readonly_forced: bool = False) -> dict:
        """Page facts for ``guards.py``: every interactive node plus the cross-site frame hosts.

        ``login_state`` (anon | pending | complete, guards.LOGIN_*) is the session's login state machine;
        ``authenticated`` alone means pending."""
        # Validated once, page-wide facts memoized (see guards.PreparedPage).
        from .guards import LOGIN_ANON, LOGIN_PENDING, prepare_page

        state = login_state or (LOGIN_PENDING if authenticated else LOGIN_ANON)
        # ``readonly_forced`` (after a payment handoff): every post-login protection applies, read-only included, while the
        # login state itself stays what it was (no sign-in happened).
        return prepare_page({"url": self.url, "site": site, "authenticated": state != LOGIN_ANON or readonly_forced,
                             "readonly_forced": readonly_forced,
                             "login_state": state, "secret_forms": secret_forms,
                             "window_forms": window_forms,
                             "shadow_payment_field": self.shadow_payment_field,
                             "form_submits": {key: list(rows) for key, rows in self.form_submits},
                             "truncated": bool(self.truncated or self.omitted or self.limited_by),
                             "nodes": [n.facts() for n in self.nodes if n.kind == "e"],
                             "frame_hosts": [n.frame_host for n in self.nodes if n.frame_host]})

    def classified(self, *, field: Callable | None = None, control: Callable | None = None,
                   site: str | None = None, authenticated: bool = False,
                   login_state: str | None = None, secret_forms: frozenset = frozenset(),
                   window_forms: frozenset = frozenset(), readonly_forced: bool = False) -> Snapshot:
        """Return a copy with ``sensitive`` and ``control`` set from the guards classifiers.

        ``field(facts, page) -> str | None`` (guards.classify_field) and
        ``control(facts, page, authenticated=...) -> Verdict`` (guards.classify_control). A classifier
        that raises marks the node ``payment`` / ``unverified_control`` (fail closed)."""
        page = self.guard_page(site=site, authenticated=authenticated, login_state=login_state,
                               secret_forms=secret_forms, window_forms=window_forms, readonly_forced=readonly_forced)
        authenticated = bool(page["authenticated"])
        nodes = []
        for node in self.nodes:
            if node.kind != "e":
                nodes.append(node)
                continue
            facts = node.facts()
            sensitive, kind = node.sensitive, node.control
            if field is not None:
                try:
                    sensitive = field(facts, page)
                except Exception:  # noqa: BLE001 - fail closed
                    sensitive = "payment"
            if control is not None:
                try:
                    verdict = control(facts, page, authenticated=authenticated)
                    kind = getattr(verdict, "kind", None)
                except Exception:  # noqa: BLE001 - fail closed
                    kind = "unverified_control"
                kind = kind if kind in CONTROL_KINDS else None
            sensitive = sensitive if sensitive in SENSITIVE_CLASSES else None
            changes: dict = {"sensitive": sensitive, "control": kind}
            if sensitive in SECRET_CLASSES and node.value is not None:
                changes.update(value=None, filled=bool(node.value))  # a secret-class value is never shown
            nodes.append(replace(node, **changes))
        return replace(self, nodes=tuple(nodes))


# ---------------------------------------------------------------------------------------------
# Validation (container JSON -> Snapshot)
# ---------------------------------------------------------------------------------------------

_ID = re.compile(r"[et][1-9][0-9]{0,8}\Z")
_ROLE = re.compile(r"[a-z]{0,30}\Z")
_TAG = re.compile(r"[a-z][a-z0-9-]{0,30}\Z")


def _fail(message: str):
    raise SnapshotError(message)


def _str(raw: Mapping, key: str, limit: int, default: str = "") -> str:
    value = raw.get(key)
    if value is None:
        return default
    if not isinstance(value, str):
        _fail(f"{key}: expected string")
    return clean_text(value, limit)


def _opt_bool(raw: Mapping, key: str) -> bool | None:
    value = raw.get(key)
    if value is None:
        return None
    if not isinstance(value, bool):
        _fail(f"{key}: expected boolean")
    return value


def _int(value: object, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        _fail(f"{name}: expected integer {low}..{high}")
    return value


def _href(raw: object, base_url: str) -> tuple[str | None, str]:
    """Same URL rule as ``to_markdown``: validated public http(s), parentheses/quotes escaped."""
    if raw is None or raw == "":
        return None, "none"
    if not isinstance(raw, str):
        _fail("href: expected string")
    if raw.strip().lower().startswith("javascript:"):
        return None, "javascript"
    try:
        absolute = urljoin(base_url, raw)
        validate_url(absolute)
        return quote(absolute, safe=":/?#[]@!$&'*+,;=%"), "valid"
    except (Blocked, ValueError):
        return None, "invalid"


def _state(raw: object) -> tuple[tuple[str, object], ...]:
    if raw is None:
        return ()
    if not isinstance(raw, dict):
        _fail("state: expected object")
    state: dict[str, object] = {}
    for key, value in raw.items():
        if key in BOOL_STATES:
            if not isinstance(value, bool):
                _fail(f"state.{key}: expected boolean")
            state[key] = value
        elif key in TRISTATE:
            if not (isinstance(value, bool) or value == "mixed"):
                _fail(f"state.{key}: expected boolean or 'mixed'")
            state[key] = value
        elif key == "level":
            state[key] = _int(value, "state.level", 1, 9)
    return tuple(sorted(state.items()))


def _icons(raw: object) -> tuple[Icon, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        _fail("icons: expected list")
    icons = []
    for item in raw[:3]:
        if not isinstance(item, dict):
            _fail("icons: expected objects")
        hints = item.get("hint", [])
        if not isinstance(hints, list):
            _fail("icons.hint: expected list")
        clean_hints: list[str] = []
        for hint in hints[:6]:
            token = hint_token(hint)
            if token and token not in clean_hints:
                clean_hints.append(token)
        name = _str(item, "name", 60)
        if clean_hints or name:
            icons.append(Icon(name, tuple(clean_hints[:3])))
    return tuple(icons)


def _origin(value: object) -> str:
    if not isinstance(value, str) or len(value) > 300:
        _fail("frame.origin: expected string")
    if value == "":
        return ""
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.path not in {"", "/"}:
        _fail("frame.origin: expected an http(s) origin")
    return clean_text(value, 300)


def _parse_frames(raw: object) -> tuple[Frame, ...]:
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_FRAMES:
        _fail("frames: expected 1..8 entries")
    frames = []
    for position, item in enumerate(raw):
        if not isinstance(item, dict):
            _fail("frames: expected objects")
        if _int(item.get("index"), "frame.index", 0, MAX_FRAMES) != position:
            _fail("frames: indexes must be 0..n in order")
        same_site = item.get("same_site")
        if not isinstance(same_site, bool):
            _fail("frame.same_site: expected boolean")
        frames.append(Frame(position, _origin(item.get("origin", "")), same_site,
                            _int(item.get("document_id"), "frame.document_id", 1, 2**31)))
    return tuple(frames)


def _card_runs(raw: Mapping) -> tuple[int, ...]:
    runs = raw.get("card_runs")
    name = raw.get("name")
    if (not isinstance(runs, list) or not 2 <= len(runs) <= 24
            or not isinstance(name, str) or len(name) > NAME_CHARS
            or any(type(n) is not int or not 1 <= n <= NAME_CHARS for n in runs)):
        return ()
    compact = "".join(name.split())
    if sum(runs) != len(compact):
        return ()
    # Rebase over the same removal of bidi controls used for the accessible name.
    lengths = []
    start = 0
    for n in runs:
        size = len("".join(clean_text(compact[start:start+n], NAME_CHARS).split()))
        if size:
            lengths.append(size)
        start += n
    return tuple(lengths) if len(lengths) >= 2 else ()


def _parse_node(raw: object, frames: tuple[Frame, ...], base_url: str, layout: Layout | None = None) -> Node:
    if not isinstance(raw, dict):
        _fail("node: expected object")
    node_id = raw.get("id")
    if not isinstance(node_id, str) or not _ID.match(node_id):
        _fail("node.id: expected e<n> or t<n>")
    frame = _int(raw.get("frame", 0), "node.frame", 0, len(frames) - 1)
    depth = min(_int(raw.get("depth", 0), "node.depth", 0, 1000), MAX_DEPTH)
    kind = node_id[0]
    tag = raw.get("tag", "")
    if not isinstance(tag, str) or (tag and not _TAG.match(tag)):
        _fail("node.tag: invalid")
    role = raw.get("role", "")
    if not isinstance(role, str) or not _ROLE.match(role):
        _fail("node.role: invalid")
    box = raw.get("box")
    if box is not None:
        if not isinstance(box, list) or len(box) != 4:
            _fail("node.box: expected four integers")
        box = tuple(_int(v, "node.box", -10**7, 10**7) for v in box)
    maxlength = raw.get("maxlength")
    if maxlength is not None:
        maxlength = _int(maxlength, "node.maxlength", 0, 10**6)
    form = raw.get("form")
    if form is not None:
        form = f"f{frame}:{_int(form, 'node.form', 1, 2**31)}"
    frame_host = _str(raw, "frame_host", 253, "") or None
    within = raw.get("within")
    if within is not None and not (isinstance(within, str) and within[:1] == "t" and _ID.match(within)):
        _fail("node.within: expected t<n>")
    title_level = raw.get("title_level")
    if title_level is not None:
        title_level = _int(title_level, "node.title_level", 1, 6)
    if kind == "e":
        if not tag or not role:
            _fail("interactive node needs tag and role")
        # Missing safety facts stay None (unknown): the classifier fails closed on them.
        facts = {key: _opt_bool(raw, key) for key in ("name_matches_payment", "name_matches_otp",
                                                       "sensitive_prefilter")}
    else:
        facts = {"name_matches_payment": False, "name_matches_otp": False, "sensitive_prefilter": False}
    href, href_kind = _href(raw.get("href"), base_url)
    input_type = raw.get("input_type")
    if input_type is not None and (not isinstance(input_type, str) or not re.fullmatch(r"[a-z-]{0,20}", input_type)):
        _fail("node.input_type: invalid")
    value = raw.get("value")
    if value is not None and not isinstance(value, str):
        _fail("value: expected string")
    filled = _opt_bool(raw, "filled")
    if kind == "e" and value is not None and looks_like_card_number(value):
        # A 13-19 digit value that passes the Luhn check is a card number, whatever the field is called: only that it is filled.
        filled = True
        value = None
    if kind == "e" and facts["sensitive_prefilter"] is not False and value is not None:
        # The container never sends a value for a field it considers sensitive (or does not know
        # about). If one arrives anyway it is dropped here and only its emptiness survives.
        filled = bool(value)
        value = None
    href_nav = raw.get("href_nav", "")
    if href_nav not in {"", "hash", "same_document", "script", "navigation"}:
        _fail("node.href_nav: invalid")
    label_control = _label_control(raw.get("label_control"), frame)
    cls_state = raw.get("cls_state", [])
    if not isinstance(cls_state, list):
        _fail("node.cls_state: expected list")
    return Node(
        id=node_id, frame=frame, depth=depth, tag=tag, role=role,
        name=_str(raw, "name", NAME_CHARS), desc=_str(raw, "desc", 150), text=_str(raw, "text", TEXT_CHARS),
        text_cut=kind == "t" and bool(_opt_bool(raw, "text_cut")), passage=_str(raw, "passage", PASSAGE_CHARS) if kind == "t" else "",
        passage_cut=kind == "t" and bool(_opt_bool(raw, "passage_cut")), within=within,
        title_level=title_level if kind == "e" and role == "link" else None,
        value=None if value is None else clean_text(value, 200), filled=filled, state=_state(raw.get("state")), href=href, href_kind=href_kind,
        href_cut=len(raw.get("href") or "") >= HREF_STORED_CHARS,
        icons=_icons(raw.get("icons")),
        card_runs=_card_runs(raw) if role == "link" and kind == "e" else (),
        cls_state=tuple(dict.fromkeys(s for s in cls_state[:6] if isinstance(s, str) and s in STATE_VOCAB))[:3],
        input_type=input_type, autocomplete=_str(raw, "autocomplete", 100).lower(), form=form,
        form_action=_str(raw, "form_action", 300), form_action_host=_str(raw, "form_action_host", 253).lower(),
        maxlength=maxlength, label=_str(raw, "label", 200),
        name_matches_payment=facts["name_matches_payment"], name_matches_otp=facts["name_matches_otp"],
        sensitive_prefilter=facts["sensitive_prefilter"],
        submit=bool(_opt_bool(raw, "submit")), clickable=bool(_opt_bool(raw, "clickable")),
        name_fused=bool(_opt_bool(raw, "name_fused")),
        consent_banner=bool(_opt_bool(raw, "consent_banner")), contenteditable=bool(_opt_bool(raw, "contenteditable")),
        href_nav=href_nav, label_control=label_control, label_unresolved=bool(_opt_bool(raw, "label_unresolved")),
        own_text=_str(raw, "own_text", 200), field_text=_str(raw, "field_text", 200),
        box=box, frame_host=frame_host, frame_origin=frames[frame].origin,
        **_layout_marks(raw, layout, kind, frame),
    )


def _layout_marks(raw: Mapping, layout: Layout | None, kind: str, frame: int) -> dict:
    """A node's v3 marks, validated against the page-level report. Without a report (v2, or a degraded v3) any mark is
    dropped: the container clears them itself, so one that arrives anyway is ignored, never trusted."""
    if layout is None or layout.degraded is not None:
        return {}
    out: dict = {}
    card = raw.get("cg")
    if card is not None:
        if not isinstance(card, list) or len(card) != 2:
            _fail("node.cg: expected [list, item]")
        group = _int(card[0], "node.cg", 0, MAX_GROUPS - 1)
        items = dict(layout.groups).get(group)
        if items is None:
            _fail("node.cg: unknown list")
        out["card"] = (group, _int(card[1], "node.cg", 0, items - 1))
    if raw.get("cell") is not None:
        if out.get("card") is None or frame != 0:
            _fail("node.cell requires a main-frame grouped node")
        out["cell"] = _int(raw["cell"], "node.cell", 0, MAX_TABLE_COLS - 1)
    if raw.get("page_group") is not None:
        target = _int(raw["page_group"], "node.page_group", 0, MAX_GROUPS - 1)
        if kind != "e" or frame != 0 or target not in dict(layout.groups):
            _fail("page_group requires a main-frame control and a known group")
        out["page_group"] = target
    if raw.get("ov") is not None:
        if raw.get("ov") is not True:
            _fail("node.ov: expected true")
        if layout.overlay_role is None:
            _fail("node.ov without an overlay")
        out["overlay"] = True
    if raw.get("lh") is not None:
        if raw.get("lh") is not True or kind != "e":
            _fail("node.lh: expected true on an interactive node")
        out["layout_hidden"] = True
    if frame != 0 and (out.get("card") is not None or out.get("layout_hidden")):
        _fail("card and hidden marks are for the main frame only")   # `ov` may sit on a frame inside the overlay
    return out


def _layout(raw: object) -> Layout | None:
    """Snapshot v3's ``layout`` report, strictly: unknown keys are dropped, everything else is checked."""
    if raw is None:
        return None
    if not isinstance(raw, dict) or raw.get("engine") != "v3":
        _fail("layout: expected the v3 report")
    degraded = raw.get("degraded")
    if degraded is not None and degraded not in LAYOUT_DEGRADED:
        _fail("layout.degraded: invalid")
    overlay = raw.get("overlay")
    role, name = None, ""
    if overlay is not None:
        if not isinstance(overlay, dict) or overlay.get("role") not in OVERLAY_ROLES:
            _fail("layout.overlay: invalid")
        role, name = overlay["role"], _str(overlay, "name", 200)
    groups_raw = raw.get("groups", [])
    if not isinstance(groups_raw, list) or len(groups_raw) > MAX_GROUPS:
        _fail(f"layout.groups: expected at most {MAX_GROUPS}")
    groups: dict[int, int] = {}
    table_groups: list[int] = []
    table_headers: list[tuple[int, tuple[str, ...]]] = []
    for item in groups_raw:
        if not isinstance(item, dict):
            _fail("layout.groups: expected objects")
        group = _int(item.get("id"), "layout.groups.id", 0, MAX_GROUPS - 1)
        if group in groups:
            _fail("layout.groups: duplicate id")
        groups[group] = _int(item.get("items"), "layout.groups.items", 3, 100_000)
        is_table = _opt_bool(item, "table")
        if is_table:
            table_groups.append(group)
            raw_headers = item.get("headers")
            if raw_headers is not None:
                if not isinstance(raw_headers, list) or len(raw_headers) > MAX_TABLE_COLS:
                    _fail("layout.groups.headers: invalid list")
                cleaned = tuple(clean_text(h, 60) if isinstance(h, str) else "" for h in raw_headers)
                if any(cleaned):
                    table_headers.append((group, cleaned))
    return Layout(overlay_role=role, overlay_name=name, groups=tuple(groups.items()),
                  table_groups=tuple(table_groups), table_headers=tuple(table_headers),
                  pruned=_int(raw.get("pruned", 0), "layout.pruned", 0, 10**6), degraded=degraded)


def _form_submits(raw: object, frames: tuple[Frame, ...]) -> tuple:
    """The container's per-form submit controls, validated and capped: ``(((frame origin, form id), (row, ...)), ...)``."""
    if raw is None:
        return ()
    if not isinstance(raw, list) or len(raw) > 80:
        _fail("form_submits: expected a short list")
    out: dict = {}
    for item in raw:
        if not isinstance(item, dict):
            _fail("form_submits: expected objects")
        frame = _int(item.get("frame", 0), "form_submits.frame", 0, len(frames) - 1)
        form = f"f{frame}:{_int(item.get('form'), 'form_submits.form', 1, 2**31)}"
        submits = item.get("submits")
        if not isinstance(submits, list) or len(submits) > 12:
            _fail("form_submits.submits: expected a short list")
        rows = []
        for submit in submits:
            if not isinstance(submit, dict):
                _fail("form_submits.submits: expected objects")
            text, action = submit.get("text", ""), submit.get("action", "")
            if not isinstance(text, str) or not isinstance(action, str):
                _fail("form_submits.submits: invalid")
            rows.append({"text": clean_text(text, 120), "hidden": bool(_opt_bool(submit, "hidden")),
                         "outside": bool(_opt_bool(submit, "outside")), "action": clean_text(action, 200)})
        if _opt_bool(item, "more"):  # more submits than the container reported: one row that fails closed
            rows.append({"text": "", "hidden": True, "outside": False, "action": ""})
        out[(frames[frame].origin or None, form)] = tuple(rows)
    return tuple(out.items())


_LABEL_CONTROL_STRINGS = ("tag", "role", "name", "label", "input_type", "autocomplete", "form_action", "own_text")


def _label_control(raw: object, frame: int) -> dict | None:
    """The facts of the control a <label> belongs to, validated and capped: only the keys the control rules read."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        _fail("node.label_control: expected object")
    out: dict = {}
    for key in _LABEL_CONTROL_STRINGS:
        value = raw.get(key, "")
        if not isinstance(value, str) or len(value) > 300:
            _fail(f"node.label_control.{key}: invalid")
        if value or key in {"tag", "role", "name"}:
            out[key] = clean_text(value, 300) if key in {"name", "label", "own_text"} else value
    if not out.get("tag") or not out.get("role"):
        _fail("node.label_control: needs tag and role")
    out["tag"] = out["tag"].lower()
    if out["tag"] == "input":
        out.setdefault("input_type", "text")
    form = raw.get("form")
    out["form"] = None if form is None else f"f{frame}:{_int(form, 'node.label_control.form', 1, 2**31)}"
    for key in ("submit", "name_matches_payment", "name_matches_otp"):
        out[key] = bool(_opt_bool(raw, key))
    if _opt_bool(raw, "name_fused"):
        out["name_fused"] = True
    return out


def looks_like_card_number(value: object) -> bool:
    """13-19 digits (spaces and dashes allowed) that pass the Luhn check. Mirrors `looksLikeCardNumber` in sandbox/snapshot_v2.cjs."""
    if not isinstance(value, str) or not re.fullmatch(r"[0-9 -]{13,40}", value):
        return False
    digits = value.replace(" ", "").replace("-", "")
    if not re.fullmatch(r"[0-9]{13,19}", digits):
        return False
    total = 0
    for index, char in enumerate(reversed(digits)):
        digit = int(char)
        if index % 2:
            digit = digit * 2 - 9 if digit > 4 else digit * 2
        total += digit
    return total % 10 == 0


def validate_snapshot(raw: object) -> Snapshot:
    """Strict schema check of the container's ``snapshot`` object. Unknown keys are dropped, enums
    are enforced, lengths are capped again. Anything else raises ``SnapshotError``."""
    if not isinstance(raw, dict):
        _fail("snapshot: expected object")
    nodes_raw = raw.get("nodes")
    if not isinstance(nodes_raw, list) or len(nodes_raw) > MAX_NODES:
        _fail(f"nodes: expected a list of at most {MAX_NODES}")
    url = raw.get("url")
    if not isinstance(url, str) or len(url) > 4096:
        _fail("url: expected string")
    url = clean_text(url, 4096)
    empty = not nodes_raw  # the container's failure path sends a bare empty snapshot
    frames = (Frame(0, "", True, 0),) if empty and "frames" not in raw else _parse_frames(raw.get("frames"))
    truncated, omitted = raw.get("truncated", False), raw.get("omitted", 0)
    if not isinstance(truncated, bool):
        _fail("truncated: expected boolean")
    limited_by = raw.get("limited_by")
    if limited_by not in {None, "nodes", "bytes"}:
        _fail("limited_by: invalid")
    layout = _layout(raw.get("layout"))
    nodes, seen = [], set()
    for item in nodes_raw:
        node = _parse_node(item, frames, url, layout)
        if node.id in seen:
            _fail("duplicate node id")
        seen.add(node.id)
        nodes.append(node)
    nodes = _unfold_sections(nodes)
    shadow = raw.get("shadow", {})
    if not isinstance(shadow, dict):
        _fail("shadow: expected object")
    if not isinstance(shadow.get("payment_field", False), bool):
        _fail("shadow.payment_field: expected boolean")
    return Snapshot(
        shadow_controls=_int(shadow.get("controls", 0), "shadow.controls", 0, 10**6),
        shadow_payment_field=shadow.get("payment_field", False),
        form_submits=_form_submits(raw.get("form_submits"), frames),
        title=_str(raw, "title", 300), url=url,
        document_id=0 if empty and "document_id" not in raw else _int(raw.get("document_id"), "document_id", 1, 2**31),
        nodes=tuple(nodes), truncated=truncated, omitted=_int(omitted, "omitted", 0, 10**9),
        frames=frames, limited_by=limited_by, layout=layout)


def _is_heading(node: Node) -> bool:
    return node.kind == "t" and (node.role == "heading" or dict(node.state).get("level") is not None)


def _unfold_sections(nodes: list[Node]) -> list[Node]:
    """Snapshot v3 marks repeated siblings as the cards of a list. Page SECTIONS can look repeated too (Google Flights' booking page: the
    selected flights, the baggage notes and the booking options came as ONE card, and its itinerary text was folded into the row of an
    unrelated "bag fees" button). A card with a SECTION heading (level 1 or 2) in its middle (after its first two texts; a card's own
    title comes first and is usually level 3 or deeper), or with two headings, is a section, not a result row: its nodes lose the card
    mark and are drawn as ordinary lines. Presentation only, like the marks themselves."""
    texts: dict[tuple[int, int], int] = {}
    headings: dict[tuple[int, int], int] = {}
    sections: set[tuple[int, int]] = set()
    for node in nodes:
        if node.card is None or node.kind != "t":
            continue
        texts[node.card] = texts.get(node.card, 0) + 1
        if _is_heading(node):
            headings[node.card] = headings.get(node.card, 0) + 1
            level = dict(node.state).get("level")
            if headings[node.card] > 1 or (texts[node.card] > 2 and isinstance(level, int) and level <= 2):
                sections.add(node.card)
    if not sections:
        return nodes
    return [replace(n, card=None) if n.card in sections else n for n in nodes]


# ---------------------------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------------------------

CUT = "…"   # ends a text the snapshot does not hold or show whole


def whole_text(node: Node) -> Node:
    """A copy whose text is the whole passage. The id stays, so a ref means what it meant."""
    return replace(node, text=node.passage, text_cut=node.passage_cut, passage="") if node.passage else node


# A word of a script that puts spaces between words, or else one character: Thai, Chinese, Japanese and Korean links end inside a run.
_WORD = re.compile(r"[^\W\u0e00-\u0eff\u1000-\u109f\u1780-\u17ff\u2e80-\U0003ffff]+|[^\s~]")


def whole_words(text: str) -> str:
    """Text to look for other text in with ``in``: only whole words match ("Map" does not stand in "from April"), whatever spaces or
    marks of struck-out text are between them."""
    words = _WORD.findall(text.casefold())
    return f"\0{chr(0).join(words)}\0" if words else ""


def reading_nodes(nodes: Iterable[Node], *, links: bool = True, cells: bool = False,
                  said: dict[str, list[str]] | None = None) -> list[Node]:
    """Copies for reading, in the same order: a text node says its whole passage, and a text node whose words stand in another one's
    passage is not repeated. ``links=False`` leaves out such links too, unless their name says more than the page shows. ``cells=True``
    is for a table: words that stand in another column, or in a row that has no column itself, are kept in their own cell.
    ``said`` gets, by the id of the node with the passage, the words of each node that stand in it: spaces and marks can differ there."""
    nodes = list(nodes)
    whole = {(n.id, cells and n.cell): whole_words(n.passage) for n in nodes if n.passage}
    kept = []
    for n in nodes:
        holder = whole.get((n.within, cells and n.cell))
        repeated = holder is not None and (n.kind == "t" or whole_words(n.name) in holder)
        if repeated and said is not None:
            said.setdefault(n.within, []).append(n.text if n.kind == "t" else n.name)
        if not repeated or (links and n.kind == "e"):
            kept.append(whole_text(n))
    return kept


def _cut(text: str, limit: int) -> str:
    """``text`` in at most ``limit`` characters, cut at a word (never inside one, unless the last word is very long), marked with an
    ellipsis."""
    if len(text) <= limit:
        return text
    head = text[:limit]
    space = head.rfind(" ")
    if space >= limit - 32:
        head = head[:space]
    return head.rstrip(" ,;:·(") + "…"


def _state_words(node: Node) -> list[str]:
    words = []
    for key, value in node.state:
        if key == "checked":
            words.append("checked=mixed" if value == "mixed" else "checked" if value else "unchecked")
        elif key == "pressed":
            words.append("pressed=mixed" if value == "mixed" else "pressed" if value else "unpressed")
        elif key == "expanded":
            words.append("expanded" if value else "collapsed")
        elif key == "level":
            words.append(f"level={value}")
        elif value:
            words.append(key)
    return words


def _icon_groups(node: Node) -> list[str]:
    groups = []
    for icon in node.icons:
        if icon.hints:
            groups.append("{icon: " + "/".join(icon.hints) + "}")
        elif icon.name and icon.name.lower() not in (node.name.lower(), node.text.lower()):
            groups.append("{icon: " + quoted(icon.name) + "}")
    if node.cls_state:
        groups.append("{state: " + ", ".join(node.cls_state) + "}")
    return groups


def _href_text(node: Node, page_url: str, *, full: bool = False) -> str:
    """The complete address of a link (same-origin ones without the origin), or a marker that it was left out. Never a part of one."""
    if node.href_kind != "valid" or not node.href:
        return ""
    href = node.href
    try:
        base, target = urlsplit(page_url), urlsplit(href)
    except ValueError:  # an unreadable page address shortens nothing
        base = target = None
    if base is not None and (base.scheme, base.netloc) == (target.scheme, target.netloc):
        href = (target.path or "/") + (f"?{target.query}" if target.query else "") + (f"#{target.fragment}" if target.fragment else "")
    if node.href_cut or (len(href) > HREF_RENDER_CHARS and not full):
        return f" {HREF_OMITTED}"
    return f" href={quoted(href)}"


def render_node(node: Node, *, page_url: str = "", indent: bool = True, href: bool = True,
                name_chars: int | None = NAME_RENDER_CHARS, full_href: bool = False) -> str:
    """One line for one node. Never contains a newline. ``href=False`` leaves the link address out (a folded row);
    ``full_href`` shows a long one too (the caller asked for this link). A name longer than
    ``name_chars`` is cut at a word (None: the caller already sized it)."""
    prefix = "  " * node.depth if indent else ""
    if node.kind == "t":
        if node.frame_host is not None:
            body = f"[frame host={escape_text(node.frame_host)}]"
        else:
            body = escape_text(node.text) + (CUT if node.text_cut else "")
            if node.role == "heading":
                level = dict(node.state).get("level")
                body = f"heading({level}) {body}" if level else f"heading {body}"
            if dict(node.state).get("struck") and "~~" not in body:
                body = f"~~{body}~~"
        parts = [f"{prefix}[{node.id}] {body}".rstrip(), *_icon_groups(node)]
        return " ".join(parts)
    parts = [f"{prefix}[{node.id}] {node.role or node.tag}"]
    if node.name:
        parts.append(quoted(node.name if name_chars is None else _cut(node.name, name_chars)))
    if node.desc:
        parts.append(f"desc={quoted(node.desc)}")
    parts.extend(_state_words(node))
    if node.value is not None and node.sensitive not in SECRET_CLASSES:
        parts.append(f"value={quoted(node.value)}")
    if node.filled is not None:
        parts.append("filled" if node.filled else "empty")
    line = " ".join(parts) + (_href_text(node, page_url, full=full_href) if href else "")
    extra = []
    if node.sensitive:
        extra.append(f"sensitive={node.sensitive}")
    elif node.sensitive_prefilter:
        extra.append("sensitive")
    if node.control:
        extra.append(node.control)
    if node.submit:
        extra.append("submit")
    return " ".join([line, *extra, *_icon_groups(node)])


def _wrapper(url: str) -> tuple[str, str]:
    safe = html_escape(safe_address(url, PAGE_ADDRESS_CHARS), quote=True)
    return open_tag(safe), CLOSE_TAG


@dataclass(frozen=True)
class Rendered:
    mode: str  # full | delta
    delta_fallback: str | None
    text: str
    truncated: bool
    nodes: int
    omitted: int


def _wrap(url: str, lines: Iterable[str]) -> str:
    opening, closing = _wrapper(url)
    return "\n".join([opening, *lines, closing])


# ---------------------------------------------------------------------------------------------
# Snapshot v3 presentation: what is drawn, and how a repeated list is folded. Nothing here changes what the guards see.
# ---------------------------------------------------------------------------------------------

def overlay_focus(snapshot: Snapshot) -> tuple[str, str] | None:
    """(role, name) of the overlay the view is focused on, or None (no v3 report, no overlay, or none of its nodes)."""
    layout = snapshot.layout
    if layout is None or layout.overlay_role is None or not any(n.overlay for n in snapshot.nodes):
        return None
    return layout.overlay_role, layout.overlay_name


def view_nodes(snapshot: Snapshot) -> list[Node]:
    """The nodes the model is shown, in document order: without the controls the layout shows are invisible and, while
    an overlay is open, without the page behind it (its refs are not shown until the overlay closes)."""
    focus = overlay_focus(snapshot) is not None
    return [n for n in snapshot.nodes if not n.layout_hidden and (not focus or n.overlay)]


_REF_LOOKALIKE = re.compile(r"\[(?=[et][0-9])")


def card_text(nodes: Iterable[Node], limit: int | None = None) -> str:
    """The words of one card (prices, times, labels): its text nodes as the full render draws them (struck-through prices,
    heading levels and icons included), without their own ids, joined and capped. Page text, escaped; a "[e7]" the page
    wrote cannot pass for a ref (its bracket becomes "(")."""
    words = []
    cap = ROW_TEXT_CHARS if limit is None else limit
    size = 0
    for n in nodes:
        if n.kind != "t" or n.frame_host is not None or not (n.text or n.icons):
            continue
        line = render_node(n, indent=False)
        word = _REF_LOOKALIKE.sub("(", line.removeprefix(f"[{n.id}] "))
        if not word:
            continue
        size += len(word) + (3 if words else 0)
        words.append(word)
        # Keep the first overflowing field for the existing word/ellipsis rules.
        if size > cap:
            break
    joined = " · ".join(words)
    if limit is None:
        return joined[:ROW_TEXT_CHARS] + ("…" if len(joined) > ROW_TEXT_CHARS else "")
    if len(joined) <= limit:
        return joined
    kept: list[str] = []     # whole fields only: a row shown in full is cut between two of its texts, never inside one
    used = 0
    for word in words:
        if used + len(word) + 3 > limit:
            break
        kept.append(word)
        used += len(word) + 3
    return " · ".join([*kept, "…"]) if kept else _cut(joined, limit)


def _offsite_host(node: Node, page_url: str) -> str | None:
    """The host a link goes to when it is not the page's own host (shown in a row instead of the whole address), else None."""
    if node.href_kind != "valid" or not node.href:
        return None
    try:
        here, there = urlsplit(page_url).hostname, urlsplit(node.href).hostname
    except ValueError:
        return None
    return there if there and there != here else None


def _row_refs(nodes: list[Node], page_url: str, *, lead: int = ROW_LEAD_CHARS, limit: int | None = None) -> str:
    """The controls of one card, compactly: a link shows only where it leaves the page's host ("-> host"), never its whole address (the
    ref is what the agent acts on, and the guards judge the real address when it is clicked); names are capped at ROW_NAME_CHARS, except
    the card's FIRST control, which may use ``lead`` characters (it usually describes the whole row); a LINK that repeats an earlier one
    of the card exactly (same name, same address and mark: a card's title link and its image link) is left out and its ref counted as
    shown with the row. Buttons are never merged (two "View deal" buttons can be two providers). With ``limit`` a row that is too long
    first shortens the names of its other controls (every ref stays: the agent acts on refs), and only then stops at the last control
    that fits (never inside one), saying so with an ellipsis."""
    controls: list[Node] = []
    seen: set[tuple] = set()
    for n in nodes:
        if n.kind != "e":
            continue
        if (n.role or n.tag) == "link" or n.tag == "a":
            key = (n.name.casefold(), n.href, n.control)
            if key in seen:
                continue
            seen.add(key)
        controls.append(n)

    def parts(name_chars: int, *, brief: bool = False) -> list[str]:
        out = []
        for k, n in enumerate(controls):
            if k == 0 and len(n.name) > ROW_NAME_CHARS:
                shown = replace(n, name=_cut(n.name, lead))
            else:
                shown = replace(n, name=n.name[:name_chars] + "…") if len(n.name) > name_chars else n
            if brief and k and shown.desc:
                shown = replace(shown, desc=_cut(shown.desc, 32))
            line = render_node(shown, page_url=page_url, indent=False, href=False, name_chars=None)
            host = _offsite_host(n, page_url)
            out.append(f"{line} -> {escape_text(host)[:80]}" if host else line)
        return out

    out = parts(ROW_NAME_CHARS)
    if limit is not None:
        for shorter in (40, 20):
            if len(" · ".join(out)) <= limit:
                break
            out = parts(shorter)
        # Keep the final control (often the details button) when verbose secondary
        # descriptions crowd it out. Retain states, control and payment marks intact.
        if len(" · ".join(out)) > limit and any(n.desc for n in controls[1:]):
            shorter = parts(20, brief=True)
            if len(" · ".join(shorter)) <= limit:
                return " · ".join(shorter)
        # Spend leftover space on complete labels, smallest expansion first.
        # Keep every visible ref and security marker before adding more text.
        spare = limit - len(" · ".join(out))
        if spare > 0 and any(len(n.name) > 20 for n in controls[1:]):
            longer = parts(ROW_NAME_CHARS)
            for cost, i in sorted((len(line) - len(out[i]), i) for i, line in enumerate(longer)
                                  if len(controls[i].name) <= ROW_NAME_CHARS and line != out[i]):
                if 0 <= cost <= spare:
                    out[i] = longer[i]
                    spare -= cost
        kept: list[str] = []
        used = 0
        for part in out:
            if kept and used + len(part) + 3 > limit:
                kept.append("…")
                break
            kept.append(part)
            used += len(part) + 3
        out = kept
    return " · ".join(out)


def _row(nodes: list[Node], page_url: str, *, refs_limit: int | None = None) -> str:
    refs = _row_refs(nodes, page_url, limit=refs_limit)
    words = card_text(nodes)
    if refs and words:
        return f"- {refs} ({words})"
    return f"- {refs or words}"


def full_row(nodes: list[Node], page_url: str, total: int = ROW_FULL_CHARS) -> str:
    """One card in full, in at most ``total`` characters: its first control's whole name, the other controls, then as many of its texts
    as fit (whole ones). For read_results and for the row a delta reports as changed (an itinerary the agent just expanded)."""
    refs = _row_refs(nodes, page_url, lead=total, limit=total)
    text = card_text(nodes, total)
    if not refs:
        return f"- {text}"
    wanted = len(text)
    if wanted and len(refs) + wanted + 5 > total:
        # Too much for one row: the card's own texts (the legs of an itinerary) come before the long names of its secondary controls,
        # which shrink first (their refs stay). The controls keep at least half of the row.
        refs = _row_refs(nodes, page_url, lead=total, limit=max(total - wanted - 5, total // 2))
    room = total - len(refs) - 5
    words = ""
    if room > 20:
        words = text if wanted <= room and not text.endswith("…") else card_text(nodes, room)
    if refs and words:
        return f"- {refs} ({words})"
    return f"- {refs}"


def _items(nodes: Iterable[Node], group: int) -> dict[int, list[Node]]:
    items: dict[int, list[Node]] = {}
    for node in nodes:
        if node.card is not None and node.card[0] == group:
            items.setdefault(node.card[1], []).append(node)
    return items


# ---- calendar grids -------------------------------------------------------------------------------------------------------------
# A date picker is a list of weeks whose controls are days ("Date Monday, July 12, 2027, Checkout Only"). Drawn as week rows it costs
# several thousand characters a month; folded, it is one line per month in which EVERY day keeps its ref ("12:e804"), and the states
# the days share ("Checkout Only", "Date unavailable", a minimum stay) are listed once with their days. A state only one day has
# (a price on that day) stays beside it.
CALENDAR_MIN_DAYS = 7          # a group with other controls among its days
CALENDAR_MIN_ONLY_DAYS = 3     # a group of nothing but days (a picker's first or last partial week, split off by the layout)
CALENDAR_LINE_CHARS = 2400     # a fold that would need more is not made: the group is drawn as ordinary rows (nothing is cut)
CALENDAR_NOTE_CHARS = 120      # what one day's label says besides its date; a longer one means the group is drawn as rows
CALENDAR_TEXT_CHARS = 400      # the group's own texts that come along ("Prices per night in EUR", a selected range)
CALENDAR_MAX_MONTHS = 3
_MONTH_NAMES = ("january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november",
                "december")
_MONTH_RE = r"(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|" \
            r"nov(?:ember)?|dec(?:ember)?)\.?"
_DAY_LABEL = re.compile(
    rf"(?i)\b{_MONTH_RE}\s+(\d{{1,2}})(?:st|nd|rd|th)?,?\s+(\d{{4}})\b|\b(\d{{1,2}})(?:st|nd|rd|th)?\.?\s+{_MONTH_RE}\s+(\d{{4}})\b|"
    r"\b(\d{4})-(\d{2})-(\d{2})\b")
_DAY_ROLES = frozenset({"button", "gridcell", "option", "link", "clickable"})
_LEADING_DAY_WORDS = re.compile(r"(?i)\b(?:date|day|(?:mon|tues?|wed(?:nes)?|thu(?:rs)?|fri|sat(?:ur)?|sun)(?:day)?\.?)\b")


def _month_label(month: str, year: str) -> str:
    key = month.lower().rstrip(".")
    for full in _MONTH_NAMES:
        if full.startswith(key[:3]):
            return f"{full.capitalize()} {year}"
    return year


def calendar_day(node: Node) -> tuple[str, int, str] | None:
    """(month, day, what else the label says) for a day of a date picker; None for anything else (a submit or a form control is
    never a day). A grid cell may be named by its number alone; its month is then unknown ("")."""
    if node.kind != "e" or (node.role or node.tag) not in _DAY_ROLES or node.submit or node.form is not None:
        return None
    m = _DAY_LABEL.search(node.name)
    # The date LEADS a day's label: before it only "Date" and a weekday ("Date Monday, July 12, 2027, ..."). A result that mentions a
    # date ("From 3045 US dollars, leaves Mar 5, 2027") is not a day.
    if m and re.sub(_LEADING_DAY_WORDS, "", node.name[:m.start()]).strip(" ,.;:-–"):
        m = None
    if m:
        if m.group(1):
            month, day, year = m.group(1), int(m.group(2)), m.group(3)
            label = _month_label(month, year)
        elif m.group(4):
            day, month, year = int(m.group(4)), m.group(5), m.group(6)
            label = _month_label(month, year)
        else:
            year, number, day = m.group(7), int(m.group(8)), int(m.group(9))
            label = f"{_MONTH_NAMES[number - 1].capitalize()} {year}" if 1 <= number <= 12 else year
        rest = (node.name[:m.start()].replace("Date", " ") + " " + node.name[m.end():])
        rest = re.sub(r"(?i)\b(?:mon|tues?|wed(?:nes)?|thu(?:rs)?|fri|sat(?:ur)?|sun)(?:day)?\b", " ", rest)
        rest = re.sub(r"^[\s,.;:–-]+|[\s,.;:–-]+$", "", re.sub(r"\s+", " ", rest))
        return (label, day, rest) if 1 <= day <= 31 else None
    if (node.role or node.tag) == "gridcell" and re.fullmatch(r"\d{1,2}", node.name.strip() or node.text.strip()):
        day = int(node.name.strip() or node.text.strip())
        return ("", day, "") if 1 <= day <= 31 else None
    return None


def _calendar_days(group_nodes: list[Node]) -> list[tuple[Node, tuple[str, int, str]]] | None:
    """The days of a list group that is a date picker, or None. A picker: at least CALENDAR_MIN_DAYS days making up 80% of the group's
    controls, or a group of nothing but days (at least CALENDAR_MIN_ONLY_DAYS of them named by their date); one control per day; DENSE
    (its days run on, 1, 2, 3 ..., across at most CALENDAR_MAX_MONTHS months). Dated events spread over a year are results, not days."""
    controls = [n for n in group_nodes if n.kind == "e"]
    days = [(n, d) for n in controls if (d := calendar_day(n)) is not None]
    only_days = len(days) == len(controls) and len(days) >= CALENDAR_MIN_ONLY_DAYS
    if not only_days and (len(days) < CALENDAR_MIN_DAYS or len(days) * 5 < len(controls) * 4):
        return None
    if all(d[0] == "" for _, d in days) and len(days) < CALENDAR_MIN_DAYS:
        return None   # bare numbered cells: only a whole week or more reads as a picker (a quantity grid is not one)
    if len({d[:2] for _, d in days}) != len(days):   # a picker has ONE control per day: "12:e21 12:e60" would be ambiguous
        return None
    if len({d[0] == "" for _, d in days}) > 1:   # bare numbered cells beside dated ones: a "5" could be either month
        return None
    by_month: dict[str, list[int]] = {}
    for _, (month, day, _rest) in days:
        by_month.setdefault(month, []).append(day)
    if len(by_month) > CALENDAR_MAX_MONTHS:
        return None
    steps = sum(1 for numbers in by_month.values() for a, b in zip(sorted(numbers), sorted(numbers)[1:]) if b - a == 1)
    if steps * 5 < (len(days) - len(by_month)) * 4:   # 80% of the days follow the one before them
        return None
    return days


# Page text in a fold is escaped like every other page text, and cannot pass for a ref: "[e5]" loses its bracket (as in card_text) and
# "13:e999" its colon.
_DAY_REF_LOOKALIKE = re.compile(r"(\d)\s*:\s*(?=[et]\d)")


def _page_words(value: str) -> str:
    return _DAY_REF_LOOKALIKE.sub(r"\1 ", _REF_LOOKALIKE.sub("(", escape_text(value)))


def _day_said(node: Node, rest: str, page_url: str) -> str | None:
    """What one day says besides its date, as the full render would show it; None when it is too long to list uncut."""
    if len(rest) > CALENDAR_NOTE_CHARS or len(node.desc) > CALENDAR_NOTE_CHARS:
        return None
    words = [_page_words(rest)] if rest else []
    if node.desc:
        words.append(_page_words(node.desc))
    words.extend(w for w in _state_words(node) if w != "focused")   # focus moves on every click: not a state of the day
    words.extend(g.strip("{}") for g in _icon_groups(node))
    host = _offsite_host(node, page_url)
    if host:
        words.append(f"-> {escape_text(host)[:80]}")
    return ", ".join(w for w in words if w)


def calendar_fold(group_nodes: list[Node], page_url: str) -> str | None:
    """One line for a date picker, or None when the group is not one or would lose anything folded. Nothing is ever cut: every day keeps
    its ref, a day a guard marked (payment_control) and every other control of the group are drawn in full, the group's own texts come
    along, and each day's own details (state, description, icons, an off-site address) are listed. If that does not fit in
    CALENDAR_LINE_CHARS, the group is drawn as ordinary rows."""
    days = _calendar_days(group_nodes)
    if days is None:
        return None
    day_ids = {n.id for n, _ in days}
    texts = card_text(group_nodes, 10 ** 6)
    if len(texts) > CALENDAR_TEXT_CHARS:
        return None
    notes: dict[str, list[str]] = {}
    months: dict[str, list[str]] = {}
    multi = len({d[0] for _, d in days}) > 1
    for node, (month, day, rest) in days:
        said = _day_said(node, rest, page_url)
        if said is None:
            return None   # nothing is cut: a day that says too much is drawn in its row
        if said:
            notes.setdefault(said, []).append(f"{month[:3]} {day}" if multi and month else str(day))
        months.setdefault(month, []).append(f"{day}:{node.id}")
    parts = [f"{month + ': ' if month and len(months) > 1 else ''}{' '.join(pairs)}" for month, pairs in months.items()]
    lines = [f"[calendar {' / '.join(m for m in months if m) or 'days'}] " + " | ".join(parts)]
    # A day with a guard's marker or a field's facts (sensitive, a value, filled) is drawn in full, as render_node draws it.
    marked = [n for n, _ in days if n.control or n.sensitive or n.sensitive_prefilter or n.value is not None or n.filled is not None]
    others = [n for n in group_nodes if n.kind == "e" and n.id not in day_ids]
    full = [render_node(n, page_url=page_url, indent=False) + (f" -> {escape_text(h)[:80]}" if (h := _offsite_host(n, page_url)) else "")
            for n in [*marked, *others]]
    if full:
        lines.append(" · ".join(full))
    if texts:
        lines.append(f"text: {texts}")
    shared = sorted((s for s, tags in notes.items() if len(tags) > 1), key=lambda s: -len(notes[s]))
    lines.extend(f"{said}: {', '.join(notes[said])}" for said in shared)
    singles = [f"{tag} {said}" for said, tags in notes.items() if len(tags) == 1 for tag in tags]
    if singles:
        lines.append("; ".join(singles))
    text = " || ".join(lines)
    return text if len(text) <= CALENDAR_LINE_CHARS else None


MORE_ROWS = "... +{count} more rows (call read_results)"


def _entries(snapshot: Snapshot, nodes: list[Node], window: frozenset = frozenset()) -> Iterable[tuple[str, tuple[str, ...]]]:
    """Full-render lines with the ids each one stands for. A repeated list becomes one header, one row per card (at most
    MAX_ROWS) and a count of the rest; a folded-away card counts as shown (it is summarised), so the next delta does not
    pour it out. A list in ``window`` (its rows are what `page.read_results` returns in full) shows only its first WINDOW_ROWS rows, each
    with a bounded controls part, and says how to read the rest."""
    focus = overlay_focus(snapshot)
    if focus is not None:
        role, name = focus
        label = f" {quoted(name)}" if name else ""
        header = (f"[overlay {role}{label}: only its content is shown; the page behind it "
                  f"({quoted(snapshot.title)}) returns when it closes]")
        yield header, ()
    sizes = dict(snapshot.layout.groups) if snapshot.layout else {}
    grouped: dict[int, dict[int, list[Node]]] = {}
    for node in nodes:
        if node.card is not None:
            grouped.setdefault(node.card[0], {}).setdefault(node.card[1], []).append(node)
    done: set[int] = set()
    for node in nodes:
        if node.card is None:
            yield render_node(node, page_url=snapshot.url), (node.id,)
            continue
        group = node.card[0]
        if group in done:
            continue
        done.add(group)
        items = grouped[group]
        indent = "  " * min(node.depth, MAX_DEPTH)
        members = [n for number in sorted(items) for n in items[number]]
        folded = calendar_fold(members, snapshot.url)
        if folded is not None:
            yield indent + folded, tuple(n.id for n in members)
            continue
        yield f"{indent}[list: {sizes.get(group, len(items))} items]", ()
        numbers = sorted(items)
        windowed = group in window
        shown = WINDOW_ROWS if windowed else MAX_ROWS
        for number in numbers[:shown]:
            row = _row(items[number], snapshot.url, refs_limit=ROW_REFS_CHARS if windowed else None)
            yield indent + row, tuple(n.id for n in items[number])
        rest = numbers[shown:]
        if rest:
            folded = tuple(n.id for number in rest for n in items[number])
            more = (MORE_ROWS.format(count=len(rest)) if windowed else
                    f"[{len(rest)} more items in this list not shown; narrow the search or filter to see others]")
            yield indent + more, folded


def _full(snapshot: Snapshot, limit: int, window: frozenset = frozenset()) -> tuple[str, list[Node], int]:
    """Document-order render under ``limit`` chars. Returns (text, rendered nodes, nodes cut)."""
    opening, closing = _wrapper(snapshot.url)
    shadow = (f"[note: {snapshot.shadow_controls} controls inside shadow roots are not listed: a limitation of this tool]"
              if snapshot.shadow_controls else "")
    footer_room = 80 + (len(shadow) + 1 if shadow else 0)
    budget = limit - len(opening) - len(closing) - 2 - footer_room
    nodes = view_nodes(snapshot)
    by_id = {n.id: n for n in nodes}
    lines, rendered, used = [], [], 0
    for line, ids in _entries(snapshot, nodes, window):
        if used + len(line) + 1 > budget:
            break
        lines.append(line)
        rendered.extend(by_id[i] for i in ids)
        used += len(line) + 1
    cut = len(nodes) - len(rendered)
    hidden = cut + snapshot.omitted
    if hidden:
        lines.append(f"[truncated: {hidden} more nodes not shown]")
    if shadow:
        lines.append(shadow)
    return _wrap(snapshot.url, lines), rendered, cut


# ---------------------------------------------------------------------------------------------
# Delta (spec 4.3)
# ---------------------------------------------------------------------------------------------

Signature = tuple


def signature(node: Node) -> Signature:
    """What the model sees of a node. Position and order are ignored. ``control`` is included
    so a safety reclassification is never silent."""
    return (node.role, node.name, node.desc, node.value, node.filled, node.state, node.icons,
            node.cls_state, node.text, node.sensitive, node.control, node.frame_host)


_SIGNATURE_FIELDS = ("role", "name", "desc", "value", "filled", "state", "icons", "cls_state", "text",
                     "sensitive", "control", "frame_host")


@dataclass(frozen=True)
class Delta:
    added: tuple[str, ...]
    removed: tuple[str, ...]
    changed: tuple[tuple[str, tuple[str, ...]], ...]  # (id, changed field names)

    @property
    def size(self) -> int:
        return len(self.added) + len(self.removed) + len(self.changed)


def diff(prev: Mapping[str, Signature], curr: Mapping[str, Signature]) -> Delta:
    """Pure keyed diff. ``curr`` iteration order is document order, ``prev`` iteration order decides
    the order of removals."""
    added = tuple(i for i in curr if i not in prev)
    removed = tuple(i for i in prev if i not in curr)
    changed = tuple(
        (i, tuple(name for name, a, b in zip(_SIGNATURE_FIELDS, prev[i], curr[i], strict=True) if a != b))
        for i in curr if i in prev and prev[i] != curr[i])
    return Delta(added, removed, changed)


def _field_text(node: Node, name: str) -> str:
    value = getattr(node, name)
    if name == "state":
        text = ",".join(_state_words(node)) or "none"
    elif name == "icons":
        text = "; ".join(g for g in _icon_groups(node) if g.startswith("{icon")) or "none"
    elif name == "cls_state":
        text = ",".join(value) or "none"
    elif value is None:
        text = "none"
    else:
        text = str(value)
    return text[:WAS_CHARS] + ("…" if len(text) > WAS_CHARS else "")


def _was(old: Node, names: tuple[str, ...]) -> str:
    shown = [f"{n}={quoted(_field_text(old, n))}" for n in names]
    return " (was: " + ", ".join(shown) + ")"


def _removed_line(node: Node) -> str:
    label = node.name if node.kind == "e" else (node.text or (f"[frame {node.frame_host}]" if node.frame_host else ""))
    label = label[:REMOVED_NAME_CHARS] + ("…" if len(label) > REMOVED_NAME_CHARS else "")
    kind = node.role or node.tag if node.kind == "e" else ""
    inner = f"{kind} {quoted(label)}".strip() if node.kind == "e" else escape_text(label)
    return f"- [{node.id}] {inner}"


def _is_control(node: Node) -> bool:
    return node.kind == "e" and (node.submit or node.control in CONTROL_KINDS)


FULL_ROWS_IN_DELTA = 3   # up to this many changed rows of one list are shown in full (an expanded itinerary); more are shown folded


def _delta_text(snapshot: Snapshot, prev: Mapping[str, Node], delta: Delta,
                withheld: int = 0, nodes: list[Node] | None = None, *, window: frozenset = frozenset(),
                new_url: bool = False) -> tuple[str, set[str]]:
    nodes = snapshot.nodes if nodes is None else nodes
    added, changed = set(delta.added), dict(delta.changed)
    lines = [f"delta: {len(delta.added)} added, {len(delta.changed)} changed, {len(delta.removed)} removed"]
    if new_url:
        # The page rewrote its address in place (history.pushState): same document, same refs. Said in one line instead of a full dump.
        lines.append(f"url: {escape_text(safe_address(snapshot.url, PAGE_ADDRESS_CHARS))}")
    shown: set[str] = set()
    rows_done: set[int] = set()
    for node in nodes:  # document order
        if node.card is not None and (node.id in added or node.id in changed):
            # A card with anything new is shown whole, as one row: its text is what makes a ref meaningful.
            group = node.card[0]
            if group in rows_done:
                continue
            rows_done.add(group)
            items = _items(nodes, group)
            members = [n for number in sorted(items) for n in items[number]]
            folded = calendar_fold(members, snapshot.url)
            if folded is not None:   # a date picker that changed: its one line again, never its weeks
                mark = "+" if all(n.id in added for n in members) else "~"
                lines.append(f"{mark} {folded}")
                shown.update(n.id for n in members)
                continue
            touched = [k for k in sorted(items) if any(n.id in added or n.id in changed for n in items[k])]
            windowed = group in window
            cap = WINDOW_ROWS if windowed else MAX_ROWS
            whole = len(touched) <= FULL_ROWS_IN_DELTA   # the row the agent just opened: all of it, up to ROW_FULL_CHARS
            for number in touched[:cap]:
                mark = "+" if any(n.id in added for n in items[number]) else "~"
                row = (full_row(items[number], snapshot.url) if whole else
                       _row(items[number], snapshot.url, refs_limit=ROW_REFS_CHARS if windowed else None))
                lines.append(f"{mark} {row}")
            if len(touched) > cap:
                rest = len(touched) - cap
                lines.append(MORE_ROWS.format(count=rest) if windowed else f"… and {rest} more items of this list changed")
            shown.update(n.id for number in touched for n in items[number])
            continue
        if node.id in added:
            lines.append("+ " + render_node(node, page_url=snapshot.url, indent=False))
        elif node.id in changed:
            lines.append("~ " + render_node(node, page_url=snapshot.url, indent=False)
                         + _was(prev[node.id], changed[node.id]))
        else:
            continue
        shown.add(node.id)
    if new_url and len(delta.removed) > GONE_LINES:
        # The page re-rendered part of itself under its new address (the result rows of the old search): their refs are simply gone.
        lines.append(f"- {len(delta.removed)} nodes of the previous address are gone; their refs no longer exist")
    else:
        for removed_id in delta.removed[:REMOVED_CAP]:
            lines.append(_removed_line(prev[removed_id]))
        if len(delta.removed) > REMOVED_CAP:
            lines.append(f"… and {len(delta.removed) - REMOVED_CAP} more removed")
    controls = [n for n in nodes if _is_control(n) and n.id not in shown]
    if controls:
        lines.append("= controls:")
        lines.extend("  " + render_node(n, page_url=snapshot.url, indent=False) for n in controls)
        shown.update(n.id for n in controls)
    if withheld:
        lines.append(f"[{withheld} nodes cut off earlier are still not shown; request snapshot \"full\" to read them]")
    return _wrap(snapshot.url, lines), shown


def _same_document_key(snapshot: Snapshot) -> tuple[int, str]:
    try:
        return snapshot.document_id, urldefrag(snapshot.url)[0]
    except ValueError:
        return snapshot.document_id, snapshot.url


class SnapshotTracker:
    """Per-session delta state. Call ``render`` once per ``browse_act`` call (and once on open) with
    the FINAL snapshot of the call; intermediate per-action snapshots are for guards only.

    The baseline holds only the nodes that were actually rendered to the model, so a node cut off by
    the 40k cap shows up as ``+`` on the next delta instead of being treated as already seen."""

    def __init__(self, *, full_limit: int = FULL_LIMIT, delta_limit: int = DELTA_LIMIT):
        self.full_limit, self.delta_limit = full_limit, delta_limit
        self._key: tuple[int, str] | None = None
        self._baseline: dict[str, Node] = {}
        self._prev_ids: frozenset[str] = frozenset()  # EVERY id of the previous snapshot, rendered or not
        self._prev_frame: frozenset[str] = frozenset()  # ... and those outside any result list: the page's frame
        self._focus: tuple[str, str] | None = None     # the overlay the last render was focused on (snapshot v3)
        self._promised: frozenset[str] = frozenset()    # ids of rows a window folded away (they count as shown: read_results has them)

    def reset(self) -> None:
        self._key, self._baseline, self._prev_ids, self._focus = None, {}, frozenset(), None
        self._prev_frame, self._promised = frozenset(), frozenset()

    @property
    def baseline_ids(self) -> tuple[str, ...]:
        return tuple(self._baseline)

    def render(self, snapshot: Snapshot, mode: str = "delta", *, window: frozenset = frozenset()) -> Rendered:
        """``window``: the v3 lists whose rows the agent can read in full another way (`page.read_results`). Only those are cut to
        their first WINDOW_ROWS rows; without it every list is shown as before."""
        if mode not in {"full", "delta"}:
            raise ValueError("mode must be 'full' or 'delta'")
        key = _same_document_key(snapshot)
        fallback = None
        if mode == "delta":
            fallback = self._fallback_reason(key)
            new_url = False
            if fallback == "url_change" and self._survival(snapshot) > URL_CHANGE_SURVIVAL:
                # history.pushState / replaceState: the address changed but the document did not, and most of what the agent was shown
                # is still there. A real load has another document id ("navigation"); a route that replaced the page fails this test.
                fallback, new_url = None, True
            if fallback is None and overlay_focus(snapshot) != self._focus:
                fallback = "overlay"  # an overlay opened, closed or changed: what is in view changed wholesale
            if fallback is None and self._broken_promise(snapshot, window):
                # Rows a window folded away count as shown, on the promise that page.read_results returns them. When such a row is still
                # on the page but its list is no longer covered, the page is drawn again in full. A list that joins the window, or one
                # that leaves it without having folded anything away (an autocomplete list, a passenger stepper), changes nothing.
                fallback = "window"
            if fallback is None:
                result = self._try_delta(snapshot, key, window=window, new_url=new_url)
                if isinstance(result, Rendered):
                    return result
                fallback = "url_change" if new_url else result
        return self._render_full(snapshot, key, fallback, window)

    def _broken_promise(self, snapshot: Snapshot, window: frozenset) -> bool:
        if not self._promised:
            return False
        return any(n.id in self._promised and (n.card is None or n.card[0] not in window) for n in view_nodes(snapshot))

    def _promise(self, nodes: list[Node], window: frozenset, page_url: str = "") -> frozenset[str]:
        """The ids of the rows a render with ``window`` folds away (each windowed list beyond its first WINDOW_ROWS rows). A folded
        calendar shows every day: nothing of it is promised."""
        ids: set[str] = set()
        for group in window:
            items = _items(nodes, group)
            if calendar_fold([n for number in sorted(items) for n in items[number]], page_url) is not None:
                continue
            for number in sorted(items)[WINDOW_ROWS:]:
                ids.update(n.id for n in items[number])
        return frozenset(ids)

    def _survival(self, snapshot: Snapshot) -> float:
        """The share of the previous page's FRAME that is still in this snapshot (ids are stable within a document). The frame is what
        lies outside result lists: a filter or a date change re-mounts every result row by design (Google Flights replaces the whole
        results area), while the search form, the filter bar and the footer stay. Rows are new content either way."""
        frame = self._prev_frame or self._prev_ids
        if not frame:
            return 0.0
        now = {n.id for n in snapshot.nodes}
        return len(frame & now) / len(frame)

    def _fallback_reason(self, key: tuple[int, str]) -> str | None:
        if self._key is None:
            return "no_baseline"
        if self._key[0] != key[0]:
            return "navigation"
        if self._key[1] != key[1]:
            return "url_change"
        return None

    def _try_delta(self, snapshot: Snapshot, key: tuple[int, str], *, window: frozenset = frozenset(),
                   new_url: bool = False) -> Rendered | str:
        nodes = view_nodes(snapshot)
        prev_sigs = {i: signature(n) for i, n in self._baseline.items()}
        curr_sigs = {n.id: signature(n) for n in nodes}
        delta = diff(prev_sigs, curr_sigs)
        # Nodes that existed last time but were never rendered (cut off by the 40k cap) show up as "added"
        # because the baseline holds only what the model saw. They are not CHANGE: the large-change ratio
        # is measured against the previous snapshot's full id set, so a truncated 1,500-node page still
        # gets deltas.
        unseen = {i for i in delta.added if i in self._prev_ids}
        counted = delta.size - len(unseen)
        # With a new address in the same document the frame test in ``render`` already judged the size of the change.
        if (not new_url and counted > LARGE_CHANGE_RATIO * max(len(self._prev_ids), len(prev_sigs), len(curr_sigs)) and counted
                and not self._local_change(delta, nodes, curr_sigs)):
            return "large_change"
        text, shown = _delta_text(snapshot, self._baseline, delta, nodes=nodes, window=window, new_url=new_url)
        if len(text) > self.delta_limit and unseen:
            # Withhold the previously-unseen nodes (they stay out of the baseline, so they appear in a
            # later delta) rather than falling back to a full render of the whole page.
            trimmed = Delta(tuple(i for i in delta.added if i not in unseen), delta.removed, delta.changed)
            text, shown = _delta_text(snapshot, self._baseline, trimmed, withheld=len(unseen), nodes=nodes, window=window,
                                      new_url=new_url)
        if len(text) > self.delta_limit:
            return "delta_too_large"
        changed_ids = {i for i, _ in delta.changed}
        baseline = {}
        for node in nodes:
            if node.id in shown or (node.id in self._baseline and node.id not in changed_ids):
                baseline[node.id] = node
        self._key, self._baseline = key, baseline
        self._prev_ids = frozenset(curr_sigs)
        self._prev_frame = frozenset(n.id for n in nodes if n.card is None)
        self._promised = self._promise(nodes, window, snapshot.url)
        return Rendered("delta", None, text, snapshot.truncated, len(snapshot.nodes), snapshot.omitted)

    def _local_change(self, delta: Delta, nodes: list[Node], curr_sigs: Mapping[str, Signature]) -> bool:
        """An in-place expand (an accordion, a result row opening its details, `aria-expanded` going true): many nodes are new, but they
        sit together in ONE stretch of the document and the page around them is still there. That is a subtree to report, not a new
        page: most of the previous snapshot survives, little of it was rewritten, and at least LOCAL_DENSITY of the stretch from the
        first to the last added node is new."""
        if not self._prev_ids or len(self._prev_ids & set(curr_sigs)) < LOCAL_SURVIVAL * len(self._prev_ids):
            return False
        # What was REWRITTEN (changed or removed) must be small by the ordinary rule: only newly mounted nodes are excused.
        if len(delta.changed) + len(delta.removed) > LARGE_CHANGE_RATIO * len(self._prev_ids):
            return False
        added = set(delta.added)
        positions = [k for k, node in enumerate(nodes) if node.id in added]
        if not positions:
            return False
        span = positions[-1] - positions[0] + 1
        return len(positions) >= LOCAL_DENSITY * span

    def _render_full(self, snapshot: Snapshot, key: tuple[int, str], fallback: str | None,
                     window: frozenset = frozenset()) -> Rendered:
        text, rendered, cut = _full(snapshot, self.full_limit, window)
        self._key = key
        self._baseline = {n.id: n for n in rendered}
        viewed = view_nodes(snapshot)
        self._prev_ids = frozenset(n.id for n in viewed)
        self._prev_frame = frozenset(n.id for n in viewed if n.card is None)
        self._promised = self._promise(viewed, window, snapshot.url)
        self._focus = overlay_focus(snapshot)
        return Rendered("full", fallback, text, snapshot.truncated or cut > 0, len(snapshot.nodes),
                        snapshot.omitted + cut)

