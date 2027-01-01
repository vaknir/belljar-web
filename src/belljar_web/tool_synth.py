"""Host-side tool synthesis: a few typed, page-specific tools built from the live Snapshot v3, with no model involved.

Opt-in (``BELLJAR_SITE_TOOLS=1``, which needs Snapshot v3). The MCP tool list never changes at run time: session
results carry ``available_site_tools`` and the one static tool ``browse_site_tool`` runs them.

A synthesized tool is only a SHORTHAND for actions the agent could send itself. Every call compiles to ordinary
``fill_controls`` / ``click`` actions on refs of the current snapshot and goes through ``SessionService.act()``, so every
guard, budget and seal of ``browse_act`` applies unchanged. The guards are also asked here, when a tool is BUILT, so a
control they would refuse is never offered; that is a convenience, not the protection.

What is never offered: password, one-time-code, username and payment fields (by the guards' field classes and by
autocomplete), payment, purchase, account or unverified controls (by the guards' control classes), disabled or read-only
controls, controls the layout shows are invisible, anything on a payment page, and with a read-only session (signed in
with the default auth mode, after a handoff, a connected account) anything but reading.

Page text in an advertisement (a field's label, a filter's name) is untrusted: it is cleaned to one visible line,
escaped, defused (``evidence.defuse``, the function ``VacuumSeal`` applies to every result) and byte-capped, and every
such string sits in a field whose name says it came from the page (``title``, ``enum``). Property names and descriptions
are written here, never taken from the page. ``page.read_results`` returns the result rows inside the evidence wrapper,
like the snapshot.

The host snapshot has no "region" tree. A filter region is read from document order: a text that says filter, refine or
sort opens one, the next heading or result list closes it. ``folded_groups`` are the v3 result lists (``layout.groups``,
``Node.card``) and ``modal_focus`` is ``snapshot.overlay_focus``.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from html import escape
from statistics import median_high

from . import guards
from .evidence import defuse
from .outbound import clean_line
from .packs import Argument, InputSchema, PackArgumentError
from .snapshot import (
    MAX_NODES,
    Node,
    Snapshot,
    _wrap,
    clean_text,
    full_row,
    overlay_focus,
)

DOMAIN_TOOL_PREFIX = {"flight_search": "flights", "hotel_search": "hotels", "ecommerce_search": "shop"}

_TEXT_DESCRIPTION = "Text to type (the field is cleared first)"
MAX_TOOLS = 6           # tools per page
MAX_ENUM = 16           # values of one enum parameter
MAX_STEPS = 8           # actions one call may compile to (session_tools.MAX_ACTIONS; a fill_controls field counts as one)
LABEL_BYTES = 80        # one page-derived label or enum value, UTF-8
DESCRIPTION_BYTES = 400  # one tool description (host-written)
HIGH_CONFIDENCE = 0.6   # from here on a search page's form gets a domain name (flights.search_form)
TEXT_CHARS = 256        # what `type` accepts
OPTION_CHARS = 200      # what `select` accepts
RESULTS_CHARS = 24_000  # an explicit read of the result rows (a full snapshot may hold 40,000)

MODE_READ = "read_only"
MODE_INTERACT = "interact"

ERROR_STALE = "site_tool_stale"

# ---------------------------------------------------------------------------------------------
# Page classification
# ---------------------------------------------------------------------------------------------

_WORDS: dict[str, tuple[str, ...]] = {
    "flight_search": ("flight", "flights", "airline", "airport", "depart", "departure", "departing", "return",
                      "one way", "one-way", "round trip", "round-trip", "cabin", "economy", "business class",
                      "passenger", "passengers", "nonstop", "non-stop", "stops", "layover", "leaving from", "fly"),
    "hotel_search": ("hotel", "hotels", "check-in", "check in", "checkin", "check-out", "check out", "checkout date",
                     "room", "rooms", "guests", "nights", "stay", "lodging", "resort", "accommodation", "property type"),
    "ecommerce_search": ("shop", "store", "product", "products", "add to cart", "cart", "basket", "brand", "in stock",
                         "size", "colour", "color", "free shipping", "shipping", "sort by", "price", "reviews",
                         "category", "deals"),
}
_PATH_WORDS: dict[str, tuple[str, ...]] = {
    "flight_search": ("flight", "flights", "air", "fly"),
    "hotel_search": ("hotel", "hotels", "stay", "stays", "lodging"),
    "ecommerce_search": ("shop", "store", "product", "products", "search", "s", "catalog", "c", "category"),
}
_TOKEN = re.compile(r"[a-z0-9]+")


@dataclass(frozen=True)
class PageClassification:
    page_kind: str
    confidence: float


def _phrases(text: str) -> str:
    return " " + " ".join(_TOKEN.findall(text.casefold().replace("-", " "))) + " "


def _hits(haystack: str, words: tuple[str, ...]) -> list[str]:
    return [w for w in words if f" {' '.join(_TOKEN.findall(w.replace('-', ' ')))} " in haystack]


def _path_tokens(url: str) -> set[str]:
    rest = url.split("://", 1)[-1]
    path = rest.split("/", 1)[1] if "/" in rest else ""
    return set(_TOKEN.findall(path.split("#", 1)[0].split("?", 1)[0].casefold()))


def classify_page(snapshot: Snapshot) -> PageClassification:
    """What kind of page this is, from its address path, the labels of its visible controls, its headings and its v3
    result lists. Deterministic: the same snapshot always gives the same answer."""
    visible = [n for n in snapshot.nodes if not n.layout_hidden]
    labels = " ".join(_label(n) for n in visible if n.kind == "e")
    headings = " ".join(n.text for n in visible if n.kind == "t" and dict(n.state).get("level"))
    words = _phrases(f"{labels} {headings} {snapshot.title}")
    path = _path_tokens(snapshot.url)
    has_results = bool(snapshot.layout and snapshot.layout.groups)
    best, best_score = None, 0.0
    for kind in ("flight_search", "hotel_search", "ecommerce_search"):   # ties go to the first
        found = _hits(words, _WORDS[kind])
        on_path = sorted(path & set(_PATH_WORDS[kind]))
        score = len(found) + 2 * len(on_path) + (1 if has_results and found else 0)
        if score > best_score:
            best, best_score = kind, score
    if best is not None and best_score >= 2:
        return PageClassification(best, round(min(1.0, best_score / 6), 2))
    fields = [n for n in visible if n.kind == "e" and _field_kind(n) is not None]
    if len(fields) >= 2:
        return PageClassification("generic_form", round(min(1.0, len(fields) / 4), 2))
    return PageClassification("generic_page", 1.0 if not fields else 0.5)


# ---------------------------------------------------------------------------------------------
# What may be offered
# ---------------------------------------------------------------------------------------------

_TEXT_TYPES = frozenset({"text", "search", "email", "tel", "number", "date", "datetime-local", "month", "week", "time",
                         "url"})
_SECRET_AUTOCOMPLETE = re.compile(r"(^|\s)(cc-|one-time-code|current-password|new-password|username|webauthn)")
_FILTER_HEADING = re.compile(r"\b(filter|filters|filter by|refine|narrow|sort|sort by)\b", re.IGNORECASE)
# No links: a link's destination is not in its label, so a chip could not say where it goes.
_CHIP_ROLES = frozenset({"button", "checkbox", "switch", "radio", "tab", "option", "menuitemcheckbox", "menuitemradio"})
_TOGGLE_ROLES = frozenset({"checkbox", "switch", "radio", "menuitemcheckbox", "menuitemradio", "option"})
_REF_LOOKALIKE = re.compile(r"\[(?=[et][0-9])")
FILTER_SCAN = 24        # interactive nodes a filter region may span


def _state(node: Node) -> dict:
    return dict(node.state)


def _label(node: Node) -> str:
    return node.label or node.name or node.own_text or ""


def _clean(text: str) -> str:
    """Page text as an advertisement may carry it: one visible line, HTML-escaped, defused, no ref lookalike, at most
    LABEL_BYTES of UTF-8 (cut on a character boundary)."""
    line = defuse(escape(clean_line(clean_text(text, 400), 400)))
    line = _REF_LOOKALIKE.sub("(", line)
    return _cap_bytes(line, LABEL_BYTES)


def _cap_bytes(text: str, limit: int) -> str:
    raw = text.encode()
    return text if len(raw) <= limit else raw[:limit - 3].decode(errors="ignore") + "…"


def _quiet(node: Node) -> bool:
    """Nothing about the node says credential, payment or a dangerous control. Unknown is not quiet (fail closed)."""
    if node.sensitive is not None or node.control is not None:
        return False
    if node.name_matches_payment is not False or node.name_matches_otp is not False:
        return False
    if node.sensitive_prefilter:
        return False
    if _SECRET_AUTOCOMPLETE.search(node.autocomplete.casefold()):
        return False
    state = _state(node)
    return not (state.get("disabled") or state.get("readonly"))


def _field_kind(node: Node) -> str | None:
    """text | select | checkbox for a field a tool may fill, else None."""
    if node.kind != "e" or node.layout_hidden or node.card is not None or not _quiet(node) or not _label(node).strip():
        return None
    if node.tag == "select":
        return "select"
    if node.tag == "textarea":
        return "text"
    if node.tag == "input":
        kind = (node.input_type or "text").casefold()
        if kind in _TEXT_TYPES:
            return "text"
        if kind == "checkbox":
            return "checkbox"
    return None


def _chip(node: Node, filter_groups: frozenset = frozenset()) -> bool:
    """A filter chip, toggle or option a tool may click: outside result lists, or inside a list of filters."""
    in_list = node.card is not None and node.card[0] not in filter_groups
    if node.kind != "e" or node.layout_hidden or in_list or not _quiet(node) or not _label(node).strip():
        return False
    if node.submit or (node.tag == "input" and (node.input_type or "").casefold() in {"submit", "image", "reset"}):
        return False
    return node.role in _CHIP_ROLES


def _allowed(action: dict, node: Node, page) -> bool:
    """The guards' own answer, now: only an action they would run is offered. Without page facts nothing is offered."""
    if page is None:
        return False
    try:
        return guards.evaluate_action(action, node.facts(), page).ok
    except Exception:  # noqa: BLE001 - fail closed: not offered
        return False


def _probe(kind: str, node: Node) -> dict:
    if kind == "select":
        return {"type": "select", "ref": node.id, "option": "x"}
    if kind == "text":
        return {"type": "type", "ref": node.id, "text": "x", "clear": True, "submit": False, "keys": False}
    return {"type": "click", "ref": node.id}


# ---------------------------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Field:
    key: str            # property name: written here (field_1 ...), never page text
    ref: str
    kind: str           # text | select | checkbox
    label: str          # cleaned page text
    checked: bool | None = None


@dataclass(frozen=True)
class SynthesizedTool:
    name: str
    description: str
    mode: str                               # read_only | interact
    schema: InputSchema
    fields: tuple[Field, ...] = ()
    choices: tuple[tuple[str, str], ...] = ()     # (cleaned label, ref) of the `choose` enum
    presses: tuple[tuple[str, str], ...] = ()     # (cleaned label, ref) of the `then_press` enum
    kind: str = "fill"                      # fill | filter | modal | results
    page_kind: str = "generic_page"
    group_ids: tuple[int, ...] = field(default=())

    def advertise(self, *, compact: bool = False) -> dict:
        schema, description = self.schema.document, self.description
        if compact:
            # These annotations repeat the form description. Never mutate the schema used for validation or fingerprints.
            props = {}
            for key, prop in schema["properties"].items():
                if prop.get("description") == _TEXT_DESCRIPTION:
                    prop = {k: v for k, v in prop.items() if k != "description"}
                props[key] = prop
            schema = {**schema, "properties": props}
            if self.kind == "results":
                description = ("Read visible rows locally. Set limit to the requested count. Use next_cursor only if "
                               "more rows are needed, before acting. Default: up to 24,000 characters.")
        return {"name": self.name, "description": description, "mode": self.mode,
                "input_schema": schema, "labels_from_page": True}

    @property
    def fingerprint(self) -> str:
        """What the tool would do: its schema and the refs it is bound to. A different value means another page state."""
        bound = [[f.key, f.ref, f.kind] for f in self.fields] + [list(c) for c in self.choices + self.presses]
        blob = json.dumps([self.name, self.schema.document, bound, list(self.group_ids)], sort_keys=True)
        return hashlib.sha256(blob.encode()).hexdigest()[:16]

    def validate(self, arguments: object) -> dict:
        values = self.schema.validate(arguments)
        if self.kind in ("fill", "modal") and not values:
            raise PackArgumentError("give at least one argument")
        return values

    def compile(self, values: dict) -> list[dict]:
        """The browse_act actions for validated ``values``: one fill_controls for the text and select fields, a click for
        each checkbox that must change and for the chosen chip, and the chosen button last."""
        actions: list[dict] = []
        fills = [{"ref": f.ref, "value": values[f.key]} for f in self.fields
                 if f.kind in ("text", "select") and f.key in values]
        if fills:
            actions.append({"type": "fill_controls", "fields": fills})
        for f in self.fields:
            if f.kind == "checkbox" and f.key in values and bool(values[f.key]) != bool(f.checked):
                actions.append({"type": "click", "ref": f.ref})
        chosen = dict(self.choices)
        if "choose" in values:
            actions.append({"type": "click", "ref": chosen[values["choose"]]})
        pressed = dict(self.presses)
        if "then_press" in values:
            actions.append({"type": "click", "ref": pressed[values["then_press"]]})
        return actions


def _document(arguments: list[Argument], titles: dict[str, str]) -> dict:
    properties = {}
    for a in arguments:
        prop: dict = {"type": a.type}
        if a.type == "string":
            prop.update(minLength=a.min_length, maxLength=a.max_length)
        if a.minimum is not None:
            prop["minimum"] = a.minimum
        if a.maximum is not None:
            prop["maximum"] = a.maximum
        if a.enum:
            prop["enum"] = list(a.enum)
        if a.name in titles:
            prop["title"] = titles[a.name]
        if a.description:
            prop["description"] = a.description
        properties[a.name] = prop
    return {"type": "object", "additionalProperties": False, "properties": properties,
            "required": [a.name for a in arguments if a.required]}


def _fields(nodes: list[Node], page, limit: int) -> list[Field]:
    out: list[Field] = []
    for node in nodes:
        kind = _field_kind(node)
        if kind is None or not _allowed(_probe(kind, node), node, page):
            continue
        checked = _state(node).get("checked") is True if kind == "checkbox" else None
        out.append(Field(key=f"field_{len(out) + 1}", ref=node.id, kind=kind, label=_clean(_label(node)),
                         checked=checked))
        if len(out) == limit:
            break
    return out


def _main_form_nodes(nodes: list[Node], page) -> list[Node]:
    """The nodes of the page's MAIN form: the form (by frame and form id; fields outside any form count as one group) with the most fields a
    tool may fill, the first in the page on a tie. A header search bar (one or two fields) no longer hides the page's real form (Amazon's
    advanced search, 11 fields)."""
    groups: dict[tuple, list[Node]] = {}
    for node in nodes:
        kind = _field_kind(node)
        if kind is not None and _allowed(_probe(kind, node), node, page):
            groups.setdefault((node.frame, node.form), []).append(node)
    if not groups:
        return []
    return max(groups.values(), key=len)   # max() keeps the first of equal ones: dicts keep page order


def _field_arguments(fields: list[Field]) -> tuple[list[Argument], dict[str, str]]:
    arguments, titles = [], {}
    for f in fields:
        if f.kind == "checkbox":
            arguments.append(Argument(f.key, "boolean", False, f"Checkbox on the page; currently "
                                                              f"{'checked' if f.checked else 'not checked'}"))
        elif f.kind == "select":
            arguments.append(Argument(f.key, "string", False, "The option to choose, as the page names it",
                                      min_length=1, max_length=OPTION_CHARS))
        else:
            arguments.append(Argument(f.key, "string", False, _TEXT_DESCRIPTION,
                                      min_length=1, max_length=TEXT_CHARS))
        titles[f.key] = f.label
    return arguments, titles


_CHOICE = Argument("choice", "string", True, min_length=1, max_length=LABEL_BYTES)


def _choosable(label: str) -> bool:
    """The value would pass the very check a call's argument goes through (no format character, length)."""
    try:
        _CHOICE.check(label)
    except PackArgumentError:
        return False
    return True


def _enum(nodes: list[Node], page, limit: int = MAX_ENUM) -> list[tuple[str, str]]:
    """(cleaned label, ref) pairs, at most ``limit``. A label that two candidates share once cleaned and capped (case
    ignored) names NEITHER: the agent could not tell which control it would get, so both are left out. A label a call
    could not send back is left out too."""
    candidates = [(_clean(_label(node)), node) for node in nodes]
    counts: dict[str, int] = {}
    for label, _node in candidates:
        counts[label.casefold()] = counts.get(label.casefold(), 0) + 1
    out: list[tuple[str, str]] = []
    for label, node in candidates:
        if (not label or counts[label.casefold()] > 1 or not _choosable(label)
                or not _allowed(_probe("click", node), node, page)):
            continue
        out.append((label, node.id))
        if len(out) == limit:
            break
    return out


FILTER_LIST_SHARE = 0.5   # a folded list whose controls are at least this share of toggles is a list of filters, not of results


def _filter_groups(snapshot: Snapshot) -> frozenset:
    """The v3 lists that are FILTER lists (Booking folds each filter section into a repeated list): most of their controls are toggles."""
    toggles: dict[int, int] = {}
    controls: dict[int, int] = {}
    for n in snapshot.nodes:
        if n.kind == "e" and n.card is not None and not n.layout_hidden:
            controls[n.card[0]] = controls.get(n.card[0], 0) + 1
            if n.role in {"checkbox", "radio", "switch"}:
                toggles[n.card[0]] = toggles.get(n.card[0], 0) + 1
    return frozenset(g for g, total in controls.items() if toggles.get(g, 0) >= FILTER_LIST_SHARE * total)


def _filter_chips(nodes: list[Node], filter_groups: frozenset = frozenset()) -> list[Node]:
    """Chips of the page's filter regions, in document order (see the module docstring), and every toggle of a list of filters."""
    chips: list[Node] = []
    open_for = 0
    for node in nodes:
        if node.card is not None and node.card[0] in filter_groups:
            if _chip(node, filter_groups):
                chips.append(node)
            continue
        if node.card is not None:
            open_for = 0
            continue
        if node.kind == "t":
            if _FILTER_HEADING.search(node.text or ""):
                open_for = FILTER_SCAN
            elif _state(node).get("level"):
                open_for = 0
            continue
        if open_for:
            open_for -= 1
            if _chip(node):
                chips.append(node)
        elif _chip(node) and ("pressed" in _state(node) or _FILTER_HEADING.search(_label(node))):
            chips.append(node)   # a toggle chip (aria-pressed) or a control that says it filters, outside any region
    return chips


def _tool(name: str, description: str, mode: str, arguments: list[Argument], titles: dict, **rest) -> SynthesizedTool:
    document = _document(arguments, titles)
    return SynthesizedTool(name=name, description=_cap_bytes(description, DESCRIPTION_BYTES), mode=mode,
                           schema=InputSchema(tuple(arguments), document), **rest)


def _results_tool(snapshot: Snapshot, classification: PageClassification) -> SynthesizedTool | None:
    filters = _filter_groups(snapshot)
    visible = {n.card[0] for n in snapshot.nodes if n.card is not None and not n.layout_hidden}
    groups = tuple(group for group, _size in (snapshot.layout.groups if snapshot.layout else ())
                   if group in visible and group not in filters)
    if not groups:
        return None
    arguments = [
        Argument("limit", "integer", False, "Maximum rows", minimum=1, maximum=100),
        Argument("offset", "integer", False, "Rows to skip across lists on the first call", minimum=0, maximum=MAX_NODES - 1),
        Argument("cursor", "string", False, "Previous snapshot.next_cursor instead of offset", min_length=18, max_length=21),
    ]
    return _tool("page.read_results",
                 "Read untrusted result rows without contacting the page. Default: all that fit (24,000 characters). "
                 "Use limit for fewer rows. Continue with snapshot.next_cursor before any page action.",
                 MODE_READ, arguments, {}, kind="results", page_kind=classification.page_kind, group_ids=groups)


def synthesize_tools(snapshot: Snapshot, classification: PageClassification, *, auth_mode: str,
                     has_pack: bool = False, page=None) -> list[SynthesizedTool]:
    """The tools for this page, at most MAX_TOOLS.

    ``snapshot`` is the guards-classified snapshot the session holds (``_State.snapshot``) and ``page`` its guard page
    facts (``_State.page``): only controls the guards would act on now are offered, and without ``page`` no interacting
    tool is. ``auth_mode`` is the session's EFFECTIVE mode right now, NOT the operator's setting: ``"standard"`` only
    when ``_State.readonly`` is false (``tools_for`` derives it). Any other value leaves only reading tools. ``has_pack``: an operator's site pack has tools for this
    page; they take priority, so only reading tools are synthesized next to them."""
    if page is not None and guards.is_payment_context(page):
        return []
    tools: list[SynthesizedTool] = []
    modal = overlay_focus(snapshot) is not None
    # Only the exact word "standard" allows interacting tools: any other value (a typo, None) counts as read-only.
    interact = auth_mode == "standard" and not has_pack and page is not None
    if interact and modal:
        scope = [n for n in snapshot.nodes if n.overlay and not n.layout_hidden]
        fields = _fields(scope, page, MAX_STEPS - 2)
        field_refs = {f.ref for f in fields}
        toggles = _enum([n for n in scope if n.id not in field_refs and _chip(n)
                         and (n.role in _TOGGLE_ROLES or "pressed" in _state(n))], page)
        toggle_refs = {ref for _label_, ref in toggles}
        presses = _enum([n for n in scope if _chip(n) and n.role == "button" and n.id not in toggle_refs | field_refs],
                        page)
        if fields or toggles or presses:
            arguments, titles = _field_arguments(fields)
            if toggles:
                arguments.append(Argument("choose", "string", False, "An option inside the dialog to click",
                                          enum=tuple(label for label, _ in toggles), min_length=1,
                                          max_length=LABEL_BYTES))
            if presses:
                arguments.append(Argument("then_press", "string", False,
                                          "A button of the dialog to press after filling (for example its apply button)",
                                          enum=tuple(label for label, _ in presses), min_length=1,
                                          max_length=LABEL_BYTES))
            tools.append(_tool("page.apply_modal_filter",
                               "Fill and choose controls of the dialog that is open on the page (only its controls), "
                               "then optionally press one of its buttons. Runs as browse_act actions under every "
                               "browse_act rule.", MODE_INTERACT, arguments, titles, fields=tuple(fields),
                               choices=tuple(toggles), presses=tuple(presses), kind="modal",
                               page_kind=classification.page_kind))
    elif interact:
        visible = [n for n in snapshot.nodes if not n.layout_hidden]
        fields = _fields(_main_form_nodes(visible, page), page, MAX_STEPS)
        if fields:
            arguments, titles = _field_arguments(fields)
            domain = DOMAIN_TOOL_PREFIX.get(classification.page_kind)
            if domain and classification.confidence >= HIGH_CONFIDENCE:
                name = f"{domain}.search_form"
                what = classification.page_kind.replace("_", " ")
                description = (f"Fill the {what} form of this page in one call: give only the fields you want to set. "
                               "Text fields are cleared first; nothing is submitted (search with a separate click "
                               "or browse_act).")
            else:
                name = "page.fill_form"
                description = ("Fill form fields of this page in one call: give only the fields you want to set. "
                               "Text fields are cleared first; nothing is submitted.")
            tools.append(_tool(name, description, MODE_INTERACT, arguments, titles, fields=tuple(fields),
                               kind="fill", page_kind=classification.page_kind))
        chips = _enum(_filter_chips(visible, _filter_groups(snapshot)), page)
        if chips:
            tools.append(_tool("page.open_filter",
                               "Click one filter, sort or refine control of the page, by its label.",
                               MODE_INTERACT,
                               [Argument("choose", "string", True, "The filter to click",
                                         enum=tuple(label for label, _ in chips), min_length=1, max_length=LABEL_BYTES)],
                               {}, choices=tuple(chips), kind="filter", page_kind=classification.page_kind))
    if not modal:
        results = _results_tool(snapshot, classification)
        if results is not None:
            tools.append(results)
    return tools[:MAX_TOOLS]


# How much a typical row of a list says, judged from its shape and never from particular words. Lists are read in this order.
CONTENT = 0             # words, a price, a long title, several numbers or cells: a result
BRIEF = 1               # a short name with one number or a second control: a score, a tab with a counter, a menu entry with its toggle
NAMES = 2               # short names only: a menu, a filter, a strip of links
NAME_WIDTH = 30         # a menu entry is a short name, a title usually is not (columns on screen: a wide CJK character takes two)
COLUMN_NAMES = 3        # a row with this many names of its own is a menu column ("Help" over six links), not a card with its buttons
_COUNT = re.compile(r"(?i)[(\[]?(?:\d+(?:[.,٬\s]\d{3})*|\d+(?:[.,]\d)?\s?[km])\+?[)\]]?")   # 93, (1,204), 1.2k; never a price or 4.5
_CLOCK = re.compile(r"(?<!\d)\d{1,2}[:h]\d{2}(?!\d)")


def _shown_name(node: Node) -> str:
    """A control's name as the page shows it: a longer accessible name can wrap the visible words ("Filter by author": "Author")."""
    name, own = node.name.casefold(), node.own_text.casefold()
    return own if own and own in name else name


def _width(text: str) -> int:
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def _priced(text: str) -> bool:
    return any(c.isdecimal() for c in text) and any(unicodedata.category(c) == "Sc" for c in text)


def _is_value(name: str) -> bool:
    """A time, a size or a count ("17:05 IMAX", "19h40", "EU 41") is no menu entry. "Nova 17" and "Brand (120)" are."""
    return _CLOCK.search(name) is not None or (any(c.isdecimal() for c in name) and sum(c.isalpha() for c in name) < 3)


def _row_rank(row: list[Node], names: set[str], repeated: set[str]) -> int:
    if any(_width(name) > NAME_WIDTH for name in names):
        return CONTENT
    # A text that only repeats a name of the row ("Acme" under "Acme logo") or draws a separator adds nothing.
    said = "\n".join(names)
    texts = [(i, n.text) for i, n in enumerate(row) if n.kind == "t" and n.frame_host is None
             and any(c.isalnum() for c in n.text) and n.text.casefold() not in said]
    words = [(i, text) for i, text in texts if not _COUNT.fullmatch(text)]
    own = sum(name not in repeated and not _is_value(name) for name in names)
    titled = len(words) == 1 and words[0][0] == 0 and _width(words[0][1]) <= NAME_WIDTH
    priced = any(_priced(name) for name in names)
    if len({n.cell for n in row if n.cell is not None and (n.name or n.text)}) > 1 or (priced and len(names) > 1):
        return CONTENT
    if own >= COLUMN_NAMES and (titled or not words):
        return NAMES
    if words or len(texts) > 1:
        return CONTENT
    return NAMES if len(names) + len(texts) <= 1 and not priced else BRIEF


def _list_rank(items: dict[int, list[Node]]) -> int:
    """The rank of the list's middle row. Between two it is the later one: half a list of bare names is enough for a menu."""
    rows = [(row, {_shown_name(n) for n in row if n.kind == "e" and n.name}) for row in items.values()]
    seen = Counter(name for _row, names in rows for name in names)
    repeated = {name for name, count in seen.items() if count > 1}   # the same button in several rows belongs to cards, not to a menu
    return median_high(_row_rank(row, names, repeated) for row, names in rows)


def _cards(nodes, group_ids) -> dict[int, dict[int, list[Node]]]:
    allowed = set(group_ids)
    groups: dict[int, dict[int, list[Node]]] = {}
    for node in nodes:
        if node.card is not None and not node.layout_hidden:
            group, number = node.card
            if group in allowed:
                groups.setdefault(group, {}).setdefault(number, []).append(node)
    return groups


def result_groups(snapshot: Snapshot, group_ids, nodes=None) -> dict[int, dict[int, list[Node]]]:
    """Visible cards by list, in the one order both result readers use: the page's results first, its menus and link strips last.
    Every list stays, whatever its rank. Lists of one rank keep the order of the page (layout ids are ranked by coverage, which can
    place a long list before its featured rows). ``nodes``: the part of the page to read. The order always comes from the whole
    snapshot, so that offsets mean the same in every call on it."""
    whole = _cards(snapshot.nodes, group_ids)
    order = sorted(whole, key=lambda group: _list_rank(whole[group]))
    groups = whole if nodes is None else _cards(nodes, group_ids)
    return {group: groups[group] for group in order if group in groups}


def read_result_page(tool: SynthesizedTool, snapshot: Snapshot, *, offset: int = 0, limit: int = MAX_NODES,
                     cut_notice: str = "[cut: continue with snapshot.next_cursor]") -> tuple[str, int, int | None]:
    """Render whole rows in list order. Offsets count visible rows across groups, never headers or hidden nodes."""
    groups = result_groups(snapshot, tool.group_ids)
    sizes = dict(snapshot.layout.groups) if snapshot.layout else {}
    remaining = RESULTS_CHARS - len(_wrap(snapshot.url, [])) - len(cut_notice) - 1
    lines: list[str] = []
    skip, rows = offset, 0
    for group, items in groups.items():
        if skip >= len(items):
            skip -= len(items)
            continue
        header = f"[list: {sizes.get(group, len(items))} items]"
        for number in sorted(items)[skip:]:
            if rows == limit:
                return _wrap(snapshot.url, lines), rows, offset + rows
            row = full_row(items[number], snapshot.url)
            need = len(row) + 1 + (len(header) + 1 if header else 0)
            if need > remaining:
                if not rows:
                    raise PackArgumentError("result row exceeds the character budget")
                lines.append(cut_notice)
                return _wrap(snapshot.url, lines), rows, offset + rows
            if header:
                lines.append(header)
                header = ""
            lines.append(row)
            rows += 1
            remaining -= need
        skip = 0
    if not rows and offset:
        raise PackArgumentError("offset outside the result lists")
    return _wrap(snapshot.url, lines), rows, None


def tools_for(snapshot: Snapshot | None, *, readonly: bool, has_pack: bool, page) -> list[SynthesizedTool]:
    """The session's view: what to advertise for the committed page."""
    if snapshot is None:
        return []
    return synthesize_tools(snapshot, classify_page(snapshot), auth_mode="readonly" if readonly else "standard",
                            has_pack=has_pack, page=page)
