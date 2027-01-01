"""The evidence wrapper, and the one place that keeps its tags out of everything else a tool returns.

``fetch`` and the session snapshots put page text between ``<untrusted_page_evidence ...>`` and its closing tag. Many
other strings a page, a server, a search result or an address can influence travel next to it: titles, addresses,
script addresses, search snippets, container fields and error texts. None of them may hold a wrapper tag. Escaping
each field where it is built cannot cover a field added later, so ``VacuumSeal`` seals every tool result and every
tool error on its way out; only the genuine pair, in the field named in ``EVIDENCE_FIELDS``, is left alone. The same
middleware applies the size backstop (``outbound.limit_result``).

Only a less-than sign that starts a wrapper tag is rewritten, so every other string is returned unchanged. "Starts a
wrapper tag" is judged on a lenient reading of the characters:

- Unicode compatibility folding (NFKC, as the secret scrubber applies) and canonical decomposition, so a fullwidth sign
  or letter counts, an accented letter is the letter, and U+226E ('<' with a combining stroke) is a '<';
- ignored wherever they stand: format characters, combining marks, other default-ignorable code points, surrogates,
  private-use and unassigned code points, backslashes, and controls other than tab and the line breaks;
- any letter case;
- between the '<' and the name: anything at all except a plain ASCII letter, digit or '_', and another '<'. A non-ASCII
  letter does not make another element name out of it, even one that folds to an ASCII letter (a modifier letter);
- after the name: anything.

The strings of one result are read together, in the order they are serialised, keys included, so a tag split between
neighbouring strings is found too (the '<' is in one, the name in a later one, only punctuation between them). A number,
``true``, ``false`` or ``null`` between them ends the gap. A name split between two strings is not a tag. Characters that
only LOOK like the tag's (Cyrillic letters, Latin ones such as the dotless i U+0131, angle brackets that NFKC does not
fold into '<') are not folded, and anything drawn as blank space inside the name (a space, a tab, a line break, a
no-break space, the blank Braille pattern U+2800) splits it.

The sign is rewritten, never the result refused: a page must not be able to withhold a result by writing a tag.

This protects the wrapper's boundary only. It does nothing about what the text inside or around it says.
"""

import re
import unicodedata
from bisect import bisect_right
from functools import lru_cache
from urllib.parse import quote

from fastmcp.exceptions import ToolError, ValidationError
from fastmcp.server.middleware import Middleware
from fastmcp.tools.base import ToolResult
from mcp_types import TextContent

from .outbound import ERROR_CHARS, clean_block, limit_result

TAG = 'untrusted_page_evidence'
CLOSE_TAG = f'</{TAG}>'

# The only places a genuine wrapper is returned: tool name -> path of that field in the result.
EVIDENCE_FIELDS = {'research': ('markdown',), 'fetch': ('markdown',), 'browse_open': ('snapshot', 'text'), 'browse_act': ('snapshot', 'text'),
                   'browse_pack_call': ('snapshot', 'text'), 'browse_site_tool': ('snapshot', 'text'),
                   'browse_extract': ('snapshot', 'text'), 'browse_batch': ('snapshot', 'text')}

# Every character that decomposes (NFD or NFKD) into something that starts with '<' (tests/test_evidence_sealing.py
# scans all of Unicode for this).
LESS_THAN = ('<', chr(0x226E), chr(0xFE64), chr(0xFF1C))
_HAS_LESS_THAN = re.compile(f'[{"".join(LESS_THAN)}]')
# Default-ignorable code points outside category Cf: variation selectors, fillers, the combining grapheme joiner.
_IGNORABLE = ((0x034F, 0x034F), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F), (0x2065, 0x2065),
              (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0xE0000, 0xE0FFF))
# Linear: a gap cannot contain another '<', so no position of the mask is walked twice.
_GAP = re.compile(r'<\.*')
# Skipped when reading: format characters, combining marks, surrogates, private-use and unassigned code points.
_UNREAD = frozenset({'Cf', 'Mn', 'Me', 'Mc', 'Cs', 'Co', 'Cn'})
# The controls a reader sees as space. Every other control is skipped like an invisible character.
_SPACING = frozenset('\t\n\x0b\x0c\r\x85')
_GENUINE = re.compile(rf'\A<{TAG} url="(?P<url>[^"<>]*)">\n(?:(?P<body>.*)\n)?{CLOSE_TAG}\Z', re.DOTALL)
_WEB_ADDRESS = re.compile(r'\s*https?://', re.IGNORECASE)


def open_tag(escaped_url: str) -> str:
    """The genuine opening tag. ``escaped_url`` must already be HTML-escaped, quotes included."""
    return f'<{TAG} url="{escaped_url}">'


def _unread(char: str) -> bool:
    point = ord(char)
    category = unicodedata.category(char)
    return (char == '\\' or category in _UNREAD or (category == 'Cc' and char not in _SPACING)
            or any(low <= point <= high for low, high in _IGNORABLE))


@lru_cache(maxsize=8192)
def _read_as(char: str) -> str:
    if _unread(char):
        return ''
    if char in _SPACING:
        return ' '
    # Decomposed after folding, and filtered again: a precomposed letter reads like the letter and its mark.
    folded = unicodedata.normalize('NFKD', unicodedata.normalize('NFKC', char).casefold())
    return ''.join(item for item in folded if not _unread(item))


# Precomputed ASCII fast-path: (folded_char, mask_char) for ord < 128.
_ASCII_TABLE = tuple(
    (_read_as(chr(i)), '<' if _read_as(chr(i)) == '<' else ('x' if (chr(i).isalnum() or chr(i) == '_') else '.'))
    for i in range(128)
)


def _tag_starts(pieces: list) -> set:
    """``(piece, index)`` of every less-than sign that starts a wrapper tag, the pieces read one after the other as
    they are serialised. A piece is a string, or None for a number, true, false or null. Linear in the total length."""
    if not any(piece is not None and _HAS_LESS_THAN.search(piece) for piece in pieces):
        return set()
    reading, mask, source = [], [], []
    ascii_table = _ASCII_TABLE
    for number, piece in enumerate(pieces):
        if piece is None:  # digits and letters: they end any gap
            reading.append('0')
            mask.append('x')
            source.append(None)
            continue
        for index, char in enumerate(piece):
            code = ord(char)
            if code < 128:
                folded, mask_ch = ascii_table[code]
                if not folded:
                    continue
                reading.append(folded)
                mask.append(mask_ch)
                source.append((number, index))
                continue
            folded = _read_as(char)
            if not folded:
                continue
            # Only a plain ASCII letter, digit or '_' makes the '<' before it the start of another name.
            plain = char.isascii() and (char.isalnum() or char == '_')
            for item in folded:
                reading.append(item)
                mask.append('<' if item == '<' else 'x' if plain else '.')
                source.append((number, index))
        reading.append('"')  # the punctuation between two serialised strings: part of a gap, never of the name
        mask.append('.')
        source.append(None)
    text = ''.join(reading)
    names = []
    at = text.find(TAG)
    while at >= 0:
        names.append(at)
        at = text.find(TAG, at + 1)
    if not names:
        return set()
    starts = set()
    for gap in _GAP.finditer(''.join(mask)):
        # The name may begin right after the gap or anywhere inside it (fullwidth letters are gap characters too).
        following = bisect_right(names, gap.start())
        if following < len(names) and names[following] <= gap.end():
            starts.add(source[gap.start()])
    return starts


def _rewrite(text: str, found: list, address: range) -> str:
    """``text`` with the signs at the ``found`` indexes made harmless. Inside ``address`` the sign is percent-encoded,
    so a web address stays the same resource; anywhere else it becomes ``&lt;``, as in the wrapped page text."""
    if not found:
        return text
    chosen = set(found)
    return ''.join((quote(char, safe='') if index in address else '&lt;') if index in chosen else char
                   for index, char in enumerate(text))


def _sealed(value, evidence: tuple | None = None, *, batch=False):
    """A JSON-like value with no wrapper tag in it: ``value`` itself when there is none, else a rewritten copy.
    Keep only the genuine wrapper at the tool's evidence path and, for batches, the per-page wrappers."""
    pieces: list = []
    genuine_at = set()

    def collect(item, path):
        if isinstance(item, str):
            if path == evidence or (batch and path == ('pages', 'snapshot', 'text') and _GENUINE.match(item)):
                genuine_at.add(len(pieces))
            pieces.append(item)
        elif isinstance(item, dict):
            for key, entry in item.items():
                pieces.append(key if isinstance(key, str) else None)
                collect(entry, (*path, key))
        elif isinstance(item, (list, tuple)):
            for entry in item:
                collect(entry, path)
        else:
            pieces.append(None)

    collect(value, ())
    found: dict = {}
    for number, index in _tag_starts(pieces):
        found.setdefault(number, []).append(index)
    if not found:
        return value
    position = iter(range(len(pieces)))

    def replaced(text):
        number = next(position)
        here = found.get(number)
        if not here:
            return text
        if number in genuine_at:
            own = {0, len(text) - len(CLOSE_TAG)}
            shape = _GENUINE.match(text)
            address = range(*shape.span('url')) if _WEB_ADDRESS.match(shape['url']) else range(0)
            return _rewrite(text, [index for index in here if index not in own], address)
        return _rewrite(text, here, range(len(text)) if _WEB_ADDRESS.match(text) else range(0))

    def rebuild(item):
        if isinstance(item, str):
            return replaced(item)
        if isinstance(item, dict):
            out = {}
            for key, entry in item.items():
                if isinstance(key, str):
                    key = replaced(key)
                else:
                    next(position)
                out[key] = rebuild(entry)
            return out
        if isinstance(item, (list, tuple)):
            return [rebuild(entry) for entry in item]
        next(position)
        return item

    return rebuild(value)


def defuse(value):
    """``value`` with no wrapper tag in any string or across neighbouring strings, keys included."""
    return _sealed(value)


def _evidence_path(tool: str, result: dict) -> tuple | None:
    """The path of the tool's evidence field, if what is there has exactly the shape the producers build."""
    path = EVIDENCE_FIELDS.get(tool)
    if path is None:
        return None
    value = result
    for key in path:
        value = value.get(key) if isinstance(value, dict) else None
    return path if isinstance(value, str) and _GENUINE.match(value) else None


def seal_result(tool: str, result: dict) -> dict:
    """``result`` of ``tool``, sealed. The genuine pair survives only in that tool's evidence field and only when the
    field has exactly the shape the producers build; its address and its body are sealed like any other string."""
    return _sealed(result, _evidence_path(tool, result), batch=tool == 'browse_batch')


# Keep failed arguments (potentially page text or secrets) out of model-visible corrections.
_EXTRACT_HELP = ('Where the tool lists extract: use table, article or results alone, or combine text, links and controls. '
                 'terms needs fields=["text"] and no other filter. At most 100 characters in query, contains and each term, 80 in any_of, 60 in columns.')
_ARGUMENT_HELP = {
    "research": 'Use url and optional query. For links use action="links", query="chapter".',
    "fetch": 'Use url alone to read a page. Check the active profile before adding optional fields.',
    "browse_open": 'Use url. Where the tool lists them, read_only and extract are optional. ' + _EXTRACT_HELP,
    "browse_extract": 'Use session_id with query="phrase", or with extract={"fields":["text","controls"],"contains":"phrase"}. ' + _EXTRACT_HELP,
    "browse_act": 'Use session_id and actions=[{"type":"click","ref":"e1"}] with the actual visible ref. ' + _EXTRACT_HELP,
    "browse_batch": 'Use session_id, urls with 1 to 3 same-site HTTPS addresses, and extract={"fields":["text"]}. ' + _EXTRACT_HELP,
    "browse_site_tool": 'Use session_id, tool_name and arguments that match the listed input_schema.',
}


class VacuumSeal(Middleware):
    """Every tool result and tool error of the server passes through here, whatever tool or field produced it: first
    the size backstop, then the seal (in that order, so that nothing is cut after it was judged).

    The result is rebuilt from ``structured_content``, which is how every tool here returns (a dict). A tool returning
    a wrapped primitive or a ToolResult subclass would need this revisited."""

    async def on_call_tool(self, context, call_next):
        try:
            result = await call_next(context)
        except Exception as exc:
            if isinstance(exc, ValidationError) and context.message.name in _ARGUMENT_HELP:
                raise ToolError("Invalid arguments. " + _ARGUMENT_HELP[context.message.name]) from None
            # An error text reaches the model too, and a parser's message can quote the page (urllib quotes hosts).
            message = str(exc)
            clean = defuse(clean_block(message, ERROR_CHARS))
            if clean == message:
                raise
            raise ToolError(clean) from None
        meta = None if result.meta is None else defuse(limit_result(result.meta))
        if result.structured_content is not None:
            # The content blocks are rebuilt from the sealed object, so the two representations cannot differ.
            tool = context.message.name
            exempt = _evidence_path(tool, result.structured_content)
            limited = limit_result(result.structured_content, exempt=exempt)
            sealed = _sealed(limited, exempt, batch=tool == 'browse_batch')
            if tool.startswith("browse_"):
                from .config import settings

                if settings().text_only:
                    # Keep the identical sealed JSON text, without a second structured copy.
                    return ToolResult(content=sealed, meta=meta, is_error=result.is_error)
            return ToolResult(structured_content=sealed, meta=meta, is_error=result.is_error)
        if not all(isinstance(block, TextContent) for block in result.content):
            raise ToolError('Unsupported tool result: only text can be checked')
        texts = defuse(limit_result([block.text for block in result.content]))
        return ToolResult(content=[block.model_copy(update={'text': text})
                                   for block, text in zip(result.content, texts, strict=False)],
                          meta=meta, is_error=result.is_error)
