"""Host-compiled site packs: declarative tools for one ``origin + path_prefix``, compiled into ordinary browse_act actions.

A pack is a directory ``<BELLJAR_PACK_DIR>/<pack_id>/`` with one ``pack.json`` or ``pack.toml`` (no new dependency:
``json`` and ``tomllib`` are in the standard library). The operator writes it; the agent never can (the directory must
be the operator's own and not writable by anyone else), and it is never mounted into the container. A pack adds no
browser capability. Each tool is a short list of steps that this module turns into the SAME action dictionaries
``browse_act`` takes (click, type, select, press, scroll, wait_for_text, back), against the host's latest snapshot. They
then go through ``SessionService.act()``, so whole-batch validation, every guard of ``_one_action()``, the budgets and the
evidence seal apply exactly as for an action the agent wrote itself.

What a pack may and may not do:

- It applies only where the committed page is on exactly ``origin`` (scheme, host, port) and its path is
  ``path_prefix`` or below it (on a path-segment boundary unless the prefix ends in "/"). That is strictly narrower than the session's registrable-site scope: a subdomain, another port or a
  same-site redirect outside the prefix matches nothing.
- ``read_only`` tools use click, scroll, wait_for_text and back. ``interactive`` tools add type, select and press.
  ``type_secret``, handoffs and payment have no step, and there is no payment mode. A pack cannot make an action
  allowed that the guards refuse.
- Every step names its target by facts of the snapshot (role plus an exact or regular-expression name or label, and an
  optional ``nth``). A target that is missing or ambiguous stops the tool BEFORE anything is sent (``PackMismatch``).
  All steps are compiled against the one snapshot the host holds now, so a later step cannot name an element that only
  appears after an earlier one: split such a flow into two tools.
- Output is bounded: at most ``output_cap.max_items`` items and ``max_bytes`` bytes of extracted names, under hard
  ceilings no manifest can raise.
"""

from __future__ import annotations

import json
import math
import os
import re
import stat
import tomllib
import unicodedata
from dataclasses import dataclass
from html import escape
from urllib.parse import urlsplit

from .outbound import clean_line
from .session_limits import KEY_ALLOWLIST
from .snapshot import Node, Snapshot, card_text, clean_text

# Hard limits: only a code change moves them.
MAX_PACKS = 32
MAX_TOOLS_PER_PACK = 16
MAX_STEPS = 8                      # the browse_act batch limit (session_tools.MAX_ACTIONS)
MAX_MANIFEST_BYTES = 64_000
MAX_DESCRIPTION_CHARS = 300
MAX_ARGUMENTS = 8
MAX_ARGUMENT_CHARS = 256           # what `type` accepts
MAX_PATTERN_CHARS = 100
OUTPUT_MAX_ITEMS_CEILING = 50
OUTPUT_MAX_BYTES_CEILING = 8_192
OUTPUT_DEFAULT = (20, 4_096)
NAME_CHARS = 200                   # the longest element name that is matched or returned

MODES = ("read_only", "interactive")
READ_ONLY_ACTIONS = frozenset({"click", "scroll", "wait_for_text", "back"})
ACTIONS = READ_ONLY_ACTIONS | {"type", "select", "press"}
MANIFEST_NAMES = ("pack.json", "pack.toml")

_PACK_ID = re.compile(r"[a-z][a-z0-9_-]{0,39}\Z")
_TOOL_NAME = re.compile(r"[a-z][a-z0-9_]{0,39}\Z")
_ARG_NAME = re.compile(r"[a-z][a-z0-9_]{0,29}\Z")
_ROLE = re.compile(r"[a-z]{1,30}\Z")
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z._+-]{0,31}\Z")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST = re.compile(rf"(?:{_LABEL}\.)+{_LABEL}\Z")
_PLACEHOLDER = re.compile(r"\{([a-z][a-z0-9_]{0,29})\}")
_PATH_CHARS = re.compile(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*\Z")
# A pattern runs on the event loop against page-supplied names, so it must stay cheap whatever the page says:
# no repeated group, no back-reference, only plain `(` or `(?:` groups (no look-around), and at most this many
# variable quantifiers (`*`, `+`, `?`, `{m,n}`), which bounds the work to about NAME_CHARS ** MAX_VARIABLE_QUANTIFIERS.
MAX_VARIABLE_QUANTIFIERS = 2
_REPEATED_GROUP = re.compile(r"\)\s*(?:[*+?]|\{)")
_BACKREFERENCE = re.compile(r"\\[1-9]|\(\?P=|\(\?\(")
_COUNTED = re.compile(r"\{\d*,\d*\}")


def variable_quantifiers(pattern: str) -> int | None:
    """How many variable quantifiers ``pattern`` has (a lazy or possessive suffix is not another one), or None if it
    uses a group form other than ``(`` and ``(?:``. Character classes and escaped characters are skipped."""
    count, index, in_class, after_quantifier = 0, 0, False, False
    while index < len(pattern):
        char = pattern[index]
        if char == "\\":
            index += 2
            after_quantifier = False
            continue
        if in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
            index += 1 if pattern[index + 1:index + 2] != "]" else 2   # a leading ']' is part of the class
            after_quantifier = False
            continue
        elif char == "(":
            if pattern.startswith("(?", index) and not pattern.startswith("(?:", index):
                return None
            index += 3 if pattern.startswith("(?:", index) else 1
            after_quantifier = False
            continue
        elif char in "*+?":
            if not after_quantifier:
                count += 1
            after_quantifier = not after_quantifier or char not in "?+"
            index += 1
            continue
        elif char == "{":
            found = _COUNTED.match(pattern, index)
            if found:
                count += 1
                after_quantifier = True
                index = found.end()
                continue
        after_quantifier = False
        index += 1
    return count


class PackError(ValueError):
    """A manifest cannot be used. The message is fixed text naming the pack and the field, never a value."""


class PackArgumentError(ValueError):
    """The arguments do not satisfy the tool's input schema. The message names a schema property, never a value."""


class PackMismatch(Exception):  # a result, not a failure: the page no longer looks like the pack expects
    """A step's target cannot be resolved against the latest snapshot. Nothing has been sent."""

    def __init__(self, reason: str, step: int):
        super().__init__(reason)
        self.reason = reason
        self.step = step


# ---------------------------------------------------------------------------------------------
# Input schema: the strict subset of JSON Schema a tool may declare, validated here on the host.
# ---------------------------------------------------------------------------------------------

_TYPES = ("string", "integer", "number", "boolean")
_PROPERTY_KEYS = {"type", "description", "enum", "minLength", "maxLength", "minimum", "maximum", "default"}
_UNSET = object()


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: object) -> bool:
    return (_is_int(value) or isinstance(value, float)) and math.isfinite(value)


def _text_ok(value: object, low: int, high: int) -> bool:
    return (isinstance(value, str) and low <= len(value) <= high
            and not any(ord(c) < 32 or ord(c) == 127 for c in value))


@dataclass(frozen=True)
class Argument:
    name: str
    type: str
    required: bool
    description: str = ""
    enum: tuple = ()
    min_length: int = 0
    max_length: int = MAX_ARGUMENT_CHARS
    minimum: float | None = None
    maximum: float | None = None
    default: object = _UNSET

    def check(self, value: object) -> object:
        """``value`` itself if it satisfies this property, else ``PackArgumentError`` (naming the property only)."""
        bad = PackArgumentError(f"argument {self.name} is invalid")
        if self.type == "string":
            if (not isinstance(value, str) or not self.min_length <= len(value) <= self.max_length
                    or any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in value)):
                raise bad
        elif self.type == "boolean":
            if not isinstance(value, bool):
                raise bad
        elif self.type == "integer":
            if not _is_int(value):
                raise bad
        elif not _is_number(value):
            raise bad
        if self.type in ("integer", "number") and (
                (self.minimum is not None and value < self.minimum)
                or (self.maximum is not None and value > self.maximum)):
            raise bad
        if self.enum and value not in self.enum:
            raise bad
        return value


@dataclass(frozen=True)
class InputSchema:
    arguments: tuple[Argument, ...]
    document: dict          # the validated manifest object, exactly as advertised to the agent

    def validate(self, values: object) -> dict:
        """The arguments with defaults filled in, or ``PackArgumentError``. Unknown names, missing required ones and
        wrong types or bounds are refused; nothing is coerced."""
        if not isinstance(values, dict):
            raise PackArgumentError("arguments must be an object")
        known = {a.name for a in self.arguments}
        if any(not isinstance(key, str) or key not in known for key in values):
            raise PackArgumentError("unexpected argument")
        clean: dict = {}
        for argument in self.arguments:
            if argument.name in values:
                clean[argument.name] = argument.check(values[argument.name])
            elif argument.default is not _UNSET:
                clean[argument.name] = argument.default
            elif argument.required:
                raise PackArgumentError(f"argument {argument.name} is required")
        return clean


def _parse_argument(name: str, raw: object, required: bool, where: str) -> Argument:
    if not _ARG_NAME.fullmatch(name):
        raise PackError(f"{where}: invalid argument name")
    if not isinstance(raw, dict) or set(raw) - _PROPERTY_KEYS or raw.get("type") not in _TYPES:
        raise PackError(f"{where}: argument {name} must be an object with a type of {', '.join(_TYPES)} and known keys")
    kind = raw["type"]
    description = raw.get("description", "")
    if not _text_ok(description, 0, 200):
        raise PackError(f"{where}: argument {name} has an invalid description")
    text_only = {"minLength", "maxLength"}
    number_only = {"minimum", "maximum"}
    if kind != "string" and text_only & set(raw):
        raise PackError(f"{where}: argument {name}: minLength/maxLength are for strings")
    if kind not in ("integer", "number") and number_only & set(raw):
        raise PackError(f"{where}: argument {name}: minimum/maximum are for numbers")
    min_length, max_length = raw.get("minLength", 0), raw.get("maxLength", MAX_ARGUMENT_CHARS)
    if kind == "string" and not (_is_int(min_length) and _is_int(max_length)
                                 and 0 <= min_length <= max_length <= MAX_ARGUMENT_CHARS):
        raise PackError(f"{where}: argument {name}: lengths must satisfy 0 <= minLength <= maxLength <= {MAX_ARGUMENT_CHARS}")
    minimum, maximum = raw.get("minimum"), raw.get("maximum")
    for bound in (minimum, maximum):
        if bound is not None and not (_is_number(bound) and (kind == "number" or _is_int(bound))):
            raise PackError(f"{where}: argument {name}: invalid minimum or maximum")
    if minimum is not None and maximum is not None and minimum > maximum:
        raise PackError(f"{where}: argument {name}: minimum is above maximum")
    argument = Argument(name=name, type=kind, required=required, description=description,
                        min_length=min_length if kind == "string" else 0,
                        max_length=max_length if kind == "string" else MAX_ARGUMENT_CHARS,
                        minimum=minimum, maximum=maximum)
    enum = raw.get("enum", [])
    if not isinstance(enum, list) or len(enum) > 32 or (("enum" in raw) and not enum):
        raise PackError(f"{where}: argument {name}: enum must be a short non-empty list")
    try:
        members = tuple(argument.check(member) for member in enum)
    except PackArgumentError as exc:
        raise PackError(f"{where}: argument {name}: an enum member does not fit its type") from exc
    if len(set(members)) != len(members):
        raise PackError(f"{where}: argument {name}: duplicate enum member")
    argument = Argument(**{**argument.__dict__, "enum": members})
    if "default" in raw:
        try:
            argument = Argument(**{**argument.__dict__, "default": argument.check(raw["default"])})
        except PackArgumentError as exc:
            raise PackError(f"{where}: argument {name}: the default does not satisfy its own schema") from exc
    return argument


def parse_input_schema(raw: object, where: str) -> InputSchema:
    """``{"type": "object", "properties": {...}, "required": [...], "additionalProperties": false}`` and nothing else."""
    if (not isinstance(raw, dict) or set(raw) - {"type", "properties", "required", "additionalProperties"}
            or raw.get("type") != "object" or raw.get("additionalProperties") is not False
            or not isinstance(raw.get("properties"), dict)):
        raise PackError(f"{where}: input_schema must be an object schema with type object, properties and "
                        "additionalProperties false")
    properties, required = raw["properties"], raw.get("required", [])
    if (not isinstance(required, list) or not all(isinstance(n, str) for n in required)
            or len(set(required)) != len(required) or set(required) - set(properties)
            or len(properties) > MAX_ARGUMENTS):
        raise PackError(f"{where}: input_schema has a bad required list or more than {MAX_ARGUMENTS} properties")
    arguments = tuple(_parse_argument(name, spec, name in required, where) for name, spec in properties.items())
    return InputSchema(arguments, {"type": "object", "properties": json.loads(json.dumps(properties)),
                                   "required": list(required), "additionalProperties": False})


# ---------------------------------------------------------------------------------------------
# Steps
# ---------------------------------------------------------------------------------------------

_MATCHERS = ("name", "name_regex", "label", "label_regex")
_TEMPLATED = {"name", "label"}


@dataclass(frozen=True)
class Target:
    role: str
    matcher: str            # one of _MATCHERS
    value: str              # a template for name and label, a compiled-at-load pattern's source for the regex ones
    nth: int | None


@dataclass(frozen=True)
class Step:
    action: str
    target: Target | None = None
    fields: tuple[tuple[str, object], ...] = ()   # literal action fields, and templates for text / option


def _template(value: object, schema: InputSchema, where: str, low: int = 1, high: int = MAX_ARGUMENT_CHARS) -> str:
    if not _text_ok(value, low, high):
        raise PackError(f"{where}: invalid text")
    names = {a.name for a in schema.arguments if a.required or a.default is not _UNSET}   # always present at run time
    leftover = _PLACEHOLDER.sub("", value)
    if "{" in leftover or "}" in leftover:
        raise PackError(f"{where}: a brace that is not a {{argument}} placeholder")
    if any(name not in names for name in _PLACEHOLDER.findall(value)):
        raise PackError(f"{where}: a placeholder names an argument that is not declared, or is neither required nor "
                        "given a default")
    return value


def _pattern(value: object, where: str) -> str:
    if (not _text_ok(value, 1, MAX_PATTERN_CHARS) or _REPEATED_GROUP.search(value) or _BACKREFERENCE.search(value)
            or (variable_quantifiers(value) or 0) > MAX_VARIABLE_QUANTIFIERS or variable_quantifiers(value) is None):
        raise PackError(f"{where}: pattern is empty, too long, repeats a group, uses a back-reference or look-around, "
                        f"or has more than {MAX_VARIABLE_QUANTIFIERS} variable quantifiers")
    try:
        re.compile(value)
    except re.error as exc:
        raise PackError(f"{where}: pattern does not compile") from exc
    return value


def _parse_target(raw: object, schema: InputSchema, where: str) -> Target:
    if not isinstance(raw, dict) or set(raw) - {"role", "nth", *_MATCHERS}:
        raise PackError(f"{where}: target has unknown keys")
    chosen = [m for m in _MATCHERS if m in raw]
    if len(chosen) != 1 or not isinstance(raw.get("role"), str) or not _ROLE.fullmatch(raw["role"]):
        raise PackError(f"{where}: target needs a role and exactly one of {', '.join(_MATCHERS)}")
    nth = raw.get("nth")
    if nth is not None and not (_is_int(nth) and 0 <= nth <= 99):
        raise PackError(f"{where}: nth must be a whole number from 0 to 99")
    matcher = chosen[0]
    value = (_template(raw[matcher], schema, where, 1, NAME_CHARS) if matcher in _TEMPLATED
             else _pattern(raw[matcher], where))
    return Target(raw["role"], matcher, value, nth)


def _parse_step(raw: object, mode: str, schema: InputSchema, where: str) -> Step:
    if not isinstance(raw, dict) or raw.get("action") not in ACTIONS:
        raise PackError(f"{where}: action must be one of {', '.join(sorted(ACTIONS))}")
    action = raw["action"]
    if mode == "read_only" and action not in READ_ONLY_ACTIONS:
        raise PackError(f"{where}: a read_only tool cannot {action}")
    allowed = {
        "click": {"target"}, "back": set(), "scroll": {"direction", "amount", "target"},
        "type": {"target", "text", "clear", "submit", "keys"}, "select": {"target", "option"},
        "press": {"key", "target"}, "wait_for_text": {"text", "timeout_ms"},
    }[action]
    required = {"click": {"target"}, "scroll": {"direction"}, "type": {"target", "text"},
                "select": {"target", "option"}, "press": {"key"}, "wait_for_text": {"text"}}.get(action, set())
    keys = set(raw) - {"action"}
    if keys - allowed or required - keys:
        raise PackError(f"{where}: {action} takes {', '.join(sorted(allowed)) or 'no fields'} "
                        f"(required: {', '.join(sorted(required)) or 'none'})")
    target = _parse_target(raw["target"], schema, where) if "target" in raw else None
    fields: list[tuple[str, object]] = []
    for key in sorted(keys - {"target"}):
        value = raw[key]
        if key in ("text", "option"):
            value = _template(value, schema, where, 1, 200 if key == "option" or action == "wait_for_text" else 256)
        elif key in ("clear", "submit", "keys"):
            if not isinstance(value, bool):
                raise PackError(f"{where}: {key} must be true or false")
        elif key == "direction" and value not in ("up", "down"):
            raise PackError(f"{where}: direction must be up or down")
        elif key == "amount" and value not in ("page", "half"):
            raise PackError(f"{where}: amount must be page or half")
        elif key == "key" and value not in KEY_ALLOWLIST:
            raise PackError(f"{where}: key is not one browse_act allows")
        elif key == "timeout_ms" and not (_is_int(value) and 100 <= value <= 20_000):
            raise PackError(f"{where}: timeout_ms must be from 100 to 20000")
        fields.append((key, value))
    return Step(action, target, tuple(fields))


# ---------------------------------------------------------------------------------------------
# Tools, packs and the registry
# ---------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class OutputCap:
    max_items: int = OUTPUT_DEFAULT[0]
    max_bytes: int = OUTPUT_DEFAULT[1]


@dataclass(frozen=True)
class Extract:
    """Which interactive elements of the page AFTER the steps ran are reported back: those with this role (and, if
    given, a name matching ``name_regex``). Only ref, role and the cleaned name are returned."""
    role: str
    name_regex: str | None = None


@dataclass(frozen=True)
class PackToolSpec:
    name: str               # "<pack_id>.<tool>": the one name the agent uses, unique across packs by construction
    pack_id: str
    version: str
    host: str
    port: int
    path_prefix: str
    description: str
    mode: str
    schema: InputSchema
    output_cap: OutputCap
    steps: tuple[Step, ...]
    extract: Extract | None = None

    @property
    def origin(self) -> str:
        return f"https://{self.host}" + ("" if self.port == 443 else f":{self.port}")

    def matches(self, committed_url: object) -> bool:
        """Exactly this origin and a path starting with the prefix. Fails closed on anything it cannot read."""
        found = committed_origin_and_path(committed_url)
        if found is None or found[0] != (self.host, self.port):
            return False
        path, prefix = found[1], self.path_prefix
        # A prefix ending in "/" is a directory; any other prefix names a path and what is below it, on a segment
        # boundary: "/travel/flights" is "/travel/flights" and "/travel/flights/...", never "/travel/flights-admin".
        return path.startswith(prefix) if prefix.endswith("/") else path == prefix or path.startswith(prefix + "/")

    def advertise(self) -> dict:
        return {"name": self.name, "description": self.description, "mode": self.mode,
                "input_schema": json.loads(json.dumps(self.schema.document))}


def committed_origin_and_path(url: object) -> tuple[tuple[str, int], str] | None:
    """((host, port), path) of an https address with no credentials and no dot segments, else None."""
    if not isinstance(url, str) or len(url) > 4096 or not url.isascii() or not url.isprintable():
        return None
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    host = parts.hostname
    if parts.scheme != "https" or not host or host.endswith(".") or parts.username is not None or parts.password is not None:
        return None
    path = parts.path or "/"
    segments = path.split("/")
    if any(s in (".", "..") for s in segments) or "\\" in path or re.search(r"%(?:2e|2f|5c)", path, re.IGNORECASE):
        return None
    return (host, 443 if port is None else port), path


def _parse_origin(raw: object, where: str) -> tuple[str, int]:
    if not isinstance(raw, str) or len(raw) > 300 or "*" in raw:
        raise PackError(f"{where}: origin must be one exact https origin, no wildcard")
    found = re.fullmatch(r"https://([a-z0-9.-]{1,253})(?::([0-9]{1,5}))?", raw.lower())
    host = found.group(1) if found else ""
    # At least two labels, and a last label with a letter in it: a numeric address is not a name.
    if found is None or not _HOST.fullmatch(host) or not re.search(r"[a-z]", host.rsplit(".", 1)[-1]):
        raise PackError(f"{where}: origin must look like https://host or https://host:port")
    port = int(found.group(2)) if found.group(2) else 443
    if not 1 <= port <= 65535:
        raise PackError(f"{where}: origin port is out of range")
    return host, port


def _parse_path_prefix(raw: object, where: str) -> str:
    if (not isinstance(raw, str) or not 1 <= len(raw) <= 200 or not _PATH_CHARS.fullmatch(raw)
            or any(s in (".", "..") for s in raw.split("/")) or re.search(r"%(?:2e|2f|5c)", raw, re.IGNORECASE)):
        raise PackError(f"{where}: path_prefix must start with / and hold only plain path characters")
    return raw


def _parse_output_cap(raw: object, where: str) -> OutputCap:
    if raw is None:
        return OutputCap()
    if (not isinstance(raw, dict) or set(raw) - {"max_items", "max_bytes"}
            or not all(_is_int(v) for v in raw.values())):
        raise PackError(f"{where}: output_cap takes max_items and max_bytes, whole numbers")
    items, size = raw.get("max_items", OUTPUT_DEFAULT[0]), raw.get("max_bytes", OUTPUT_DEFAULT[1])
    if not (1 <= items <= OUTPUT_MAX_ITEMS_CEILING and 1 <= size <= OUTPUT_MAX_BYTES_CEILING):
        raise PackError(f"{where}: output_cap is above the ceiling ({OUTPUT_MAX_ITEMS_CEILING} items, "
                        f"{OUTPUT_MAX_BYTES_CEILING} bytes) or below 1")
    return OutputCap(items, size)


def _parse_extract(raw: object, where: str) -> Extract | None:
    if raw is None:
        return None
    if not isinstance(raw, dict) or set(raw) - {"role", "name_regex"} or not isinstance(raw.get("role"), str) \
            or not _ROLE.fullmatch(raw["role"]):
        raise PackError(f"{where}: extract takes a role and an optional name_regex")
    pattern = _pattern(raw["name_regex"], where) if "name_regex" in raw else None
    return Extract(raw["role"], pattern)


def _parse_tool(raw: object, pack: dict, where: str) -> PackToolSpec:
    if not isinstance(raw, dict) or set(raw) - {"name", "description", "mode", "input_schema", "output_cap", "steps",
                                                "extract"}:
        raise PackError(f"{where}: unknown or missing tool keys")
    name = raw.get("name")
    if not isinstance(name, str) or not _TOOL_NAME.fullmatch(name):
        raise PackError(f"{where}: tool name must be lowercase letters, digits and underscores")
    where = f"{where}, tool {name}"
    if not _text_ok(raw.get("description"), 1, MAX_DESCRIPTION_CHARS):
        raise PackError(f"{where}: description is required, one line of at most {MAX_DESCRIPTION_CHARS} characters")
    if raw.get("mode") not in MODES:
        raise PackError(f"{where}: mode must be read_only or interactive")
    schema = parse_input_schema(raw.get("input_schema"), where)
    steps_raw = raw.get("steps")
    if not isinstance(steps_raw, list) or not 1 <= len(steps_raw) <= MAX_STEPS:
        raise PackError(f"{where}: steps must be a list of 1 to {MAX_STEPS}")
    steps = tuple(_parse_step(step, raw["mode"], schema, f"{where}, step {index}") for index, step in enumerate(steps_raw))
    return PackToolSpec(
        name=f"{pack['pack_id']}.{name}", pack_id=pack["pack_id"], version=pack["version"], host=pack["host"],
        port=pack["port"], path_prefix=pack["path_prefix"], description=raw["description"], mode=raw["mode"],
        schema=schema, output_cap=_parse_output_cap(raw.get("output_cap"), where), steps=steps,
        extract=_parse_extract(raw.get("extract"), where))


def parse_manifest(raw: object, directory_name: str) -> tuple[PackToolSpec, ...]:
    """The tools of one manifest (none when it is disabled), or ``PackError``. Strict: an unknown key is an error."""
    where = f"pack {directory_name}"
    if not isinstance(raw, dict) or set(raw) - {"pack_id", "version", "enabled", "origin", "path_prefix", "tools"}:
        raise PackError(f"{where}: unknown or missing top-level keys")
    pack_id = raw.get("pack_id")
    if not isinstance(pack_id, str) or not _PACK_ID.fullmatch(pack_id) or pack_id != directory_name:
        raise PackError(f"{where}: pack_id must equal the directory name (lowercase letters, digits, - and _)")
    version = raw.get("version")
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise PackError(f"{where}: version must be a short plain string")
    enabled = raw.get("enabled", True)
    if not isinstance(enabled, bool):
        raise PackError(f"{where}: enabled must be true or false")
    host, port = _parse_origin(raw.get("origin"), where)
    prefix = _parse_path_prefix(raw.get("path_prefix", "/"), where)
    tools = raw.get("tools")
    if not isinstance(tools, list) or not 1 <= len(tools) <= MAX_TOOLS_PER_PACK:
        raise PackError(f"{where}: tools must be a list of 1 to {MAX_TOOLS_PER_PACK}")
    pack = {"pack_id": pack_id, "version": version, "host": host, "port": port, "path_prefix": prefix}
    specs = tuple(_parse_tool(tool, pack, where) for tool in tools)
    if len({s.name for s in specs}) != len(specs):
        raise PackError(f"{where}: two tools have the same name")
    return specs if enabled else ()


class PackRegistry:
    """The enabled tools of every pack in the pack directory. Immutable after loading."""

    def __init__(self, tools: tuple[PackToolSpec, ...] = ()):
        self._tools = {tool.name: tool for tool in tools}
        if len(self._tools) != len(tools):
            raise PackError("two tools have the same name")

    def __len__(self) -> int:
        return len(self._tools)

    def get(self, name: object) -> PackToolSpec | None:
        return self._tools.get(name) if isinstance(name, str) else None

    def match(self, committed_url: object) -> list[PackToolSpec]:
        """The tools that apply on this committed page: exact https origin, path under the prefix, nothing broader."""
        return [tool for tool in self._tools.values() if tool.matches(committed_url)]


def directory_problem(directory: str) -> str | None:
    """Why ``directory`` cannot hold site packs, or None. Packs steer the agent's browser, so only the operator may be
    able to change them: the directory is theirs and nobody else can write to it. The path is never in the message."""
    try:
        info = os.stat(directory)
    except OSError:
        return "must be an existing directory."
    if not stat.S_ISDIR(info.st_mode):
        return "must be an existing directory."
    if not os.access(directory, os.R_OK | os.X_OK):
        return "must be readable by this user."
    if not _operators(info) or info.st_mode & 0o022:
        return "must belong to the user running this server and not be writable by group or others."
    return None


def _operators(info: os.stat_result) -> bool:
    """Does this file or directory belong to the user running the server? (Always true where there are no user ids.)"""
    uid = getattr(os, "getuid", None)
    return uid is None or info.st_uid == uid()


def _read_manifest(directory: str) -> object:
    present = [n for n in MANIFEST_NAMES if os.path.lexists(os.path.join(directory, n))]
    if len(present) != 1:
        raise PackError(f"pack {os.path.basename(directory)}: exactly one of pack.json and pack.toml is required")
    path = os.path.join(directory, present[0])
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        raise PackError(f"pack {os.path.basename(directory)}: {present[0]} cannot be opened (a link is refused)") from exc
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_size > MAX_MANIFEST_BYTES or info.st_mode & 0o022
                or not _operators(info) or info.st_nlink != 1):
            raise PackError(f"pack {os.path.basename(directory)}: {present[0]} must be your own regular file of at most "
                            f"{MAX_MANIFEST_BYTES} bytes, with one link, that others cannot write")
        data = handle.read(MAX_MANIFEST_BYTES + 1)
        if len(data) > MAX_MANIFEST_BYTES:
            raise PackError(f"pack {os.path.basename(directory)}: {present[0]} is too large")
    try:
        text = data.decode("utf-8")
        if present[0].endswith(".toml"):
            return tomllib.loads(text)
        return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:  # the decode errors are ValueErrors; deep nesting is not
        raise PackError(f"pack {os.path.basename(directory)}: {present[0]} is not valid") from exc


def _no_duplicates(pairs: list) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def _no_constant(_name: str):
    raise ValueError("NaN and Infinity are not JSON")


def load_registry(pack_dir: str) -> PackRegistry:
    """Read and strictly validate every pack under ``pack_dir`` (one level of directories, no links)."""
    problem = directory_problem(pack_dir)
    if problem:
        raise PackError(f"the pack directory {problem}")
    try:
        entries = sorted(e for e in os.listdir(pack_dir) if not e.startswith("."))
    except OSError as exc:
        raise PackError("the pack directory cannot be read") from exc
    tools: list[PackToolSpec] = []
    packs = 0
    for entry in entries:
        path = os.path.join(pack_dir, entry)
        try:
            info = os.lstat(path)
        except OSError as exc:
            raise PackError("a pack directory cannot be read") from exc
        if not stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode):
            continue
        if not _PACK_ID.fullmatch(entry):
            raise PackError("a pack directory name is not a valid pack_id (lowercase letters, digits, - and _)")
        if stat.S_ISLNK(info.st_mode):
            raise PackError(f"pack {entry}: a link is refused")
        if info.st_mode & 0o022 or not _operators(info):
            raise PackError(f"pack {entry}: the directory must be yours and not writable by group or others")
        packs += 1
        if packs > MAX_PACKS:
            raise PackError(f"more than {MAX_PACKS} packs")
        tools.extend(parse_manifest(_read_manifest(path), entry))
    return PackRegistry(tuple(tools))


# ---------------------------------------------------------------------------------------------
# Compiler: steps + validated arguments + the host's latest nodes -> browse_act action dictionaries
# ---------------------------------------------------------------------------------------------

def _fill(template: str, values: dict) -> str:
    def one(found: re.Match) -> str:
        value = values[found.group(1)]
        return ("true" if value else "false") if isinstance(value, bool) else str(value)

    return _PLACEHOLDER.sub(one, template)


def _squash(text: str) -> str:
    return " ".join(text.split())


def in_scope(spec: PackToolSpec, node: Node) -> bool:
    """Is this element in the main document or in a frame on exactly the pack's origin? An element of a third-party
    frame (an ad, a widget) is never a target and never extracted."""
    if node.frame == 0:
        return True
    found = committed_origin_and_path(node.frame_origin)
    return found is not None and found[0] == (spec.host, spec.port)


def resolve_target(spec: PackToolSpec, target: Target, values: dict, nodes: dict, step: int) -> str:
    """The ref of the ONE in-scope interactive node that satisfies ``target``, or ``PackMismatch``."""
    matched = []
    for ref, node in nodes.items():
        if node.role != target.role or node.layout_hidden or not in_scope(spec, node):
            continue
        subject = _squash(node.name if target.matcher.startswith("name") else node.label)[:NAME_CHARS]
        if target.matcher in _TEMPLATED:
            ok = subject == _squash(_fill(target.value, values))
        else:
            ok = re.fullmatch(target.value, subject) is not None
        if ok:
            matched.append(ref)
    if not matched:
        raise PackMismatch("target_not_found", step)
    if target.nth is None:
        if len(matched) > 1:
            raise PackMismatch("target_ambiguous", step)
        return matched[0]
    if target.nth >= len(matched):
        raise PackMismatch("target_not_found", step)
    return matched[target.nth]


def compile_steps(spec: PackToolSpec, arguments: dict, nodes: dict[str, Node]) -> list[dict]:
    """Every step as a browse_act action against ``nodes``. All targets are resolved before anything is returned, so a
    failure sends nothing. ``arguments`` must already have passed ``spec.schema.validate``."""
    actions = []
    for index, step in enumerate(spec.steps):
        action: dict = {"type": step.action}
        for key, value in step.fields:
            action[key] = _fill(value, arguments) if key in ("text", "option") else value
        if step.target is not None:
            action["ref"] = resolve_target(spec, step.target, arguments, nodes, index)
        actions.append(action)
    return actions


def extract_items(spec: PackToolSpec, nodes: dict[str, Node], snapshot: Snapshot | None = None) -> dict | None:
    """The elements ``spec.extract`` asks for, cleaned and capped by ``output_cap``; None when the tool extracts nothing.
    Page text, untrusted like everything the page supplied: names are cleaned and HTML-escaped like a title, and
    ``context`` is escaped like snapshot text (`<` and `>`), with ref lookalikes neutralised.

    With snapshot v3 (``snapshot`` given, and the element in a repeated card), an item also carries ``context``: the
    card's own text, such as the price and times printed next to a "Select" button. Elements the layout shows are
    invisible are never extracted."""
    if spec.extract is None:
        return None
    cards: dict[tuple[int, int], list[Node]] = {}
    if snapshot is not None:
        for node in snapshot.nodes:
            if node.card is not None:
                cards.setdefault(node.card, []).append(node)
    cap, items, used, truncated = spec.output_cap, [], 2, False
    for ref, node in nodes.items():
        if node.role != spec.extract.role or node.layout_hidden or not in_scope(spec, node):
            continue
        name = _squash(node.name)[:NAME_CHARS]
        if spec.extract.name_regex is not None and re.fullmatch(spec.extract.name_regex, name) is None:
            continue
        item = {"ref": ref, "role": node.role, "name": escape(clean_line(clean_text(name, NAME_CHARS), NAME_CHARS))}
        context = (clean_line(card_text(cards.get(node.card, ())), NAME_CHARS + 100) if node.card is not None else "")
        if context:
            item["context"] = context
        size = len(json.dumps(item, separators=(",", ":")).encode()) + 1
        if len(items) >= cap.max_items or used + size > cap.max_bytes:
            truncated = True
            break
        items.append(item)
        used += size
    return {"items": items, "truncated": truncated}
