"""Cleaning and size limits for the strings that travel OUTSIDE the evidence body.

``fetch`` and the session snapshots put page text between the evidence wrapper tags, capped. Everything else a page, a
server, a search backend or the browser container can influence (titles, addresses, findings, reasons, counters, error
texts) goes through here:

- each producer calls ``clean_line``, ``safe_address``, ``bounded`` or ``counters`` with the limit that fits its field;
- ``limit_result`` is the backstop for a field a producer forgot, or one added later. It only limits SIZE (it does not
  clean), it shortens and never refuses, and its limits sit well above anything a legitimate result holds.

Nothing here changes what is fetched or what the guards read: these are the copies a result shows.
"""

import math
import re
import unicodedata
from urllib.parse import quote

MARK = '...[truncated]'

LINE_CHARS = 300
ADDRESS_CHARS = 300          # a script address in the security report
PAGE_ADDRESS_CHARS = 2048    # the address of the page itself, and of a search result
ERROR_CHARS = 2000

# The backstop.
STRING_CHARS = 8192
KEY_CHARS = 200
ITEMS = 200                  # entries of one list or object
DEPTH = 12
VALUES = 4000                # values in one result
TOTAL_CHARS = 120_000        # characters of all strings in one result; later strings keep at least FLOOR_CHARS
FLOOR_CHARS = 64
INT_LIMIT = 2 ** 63

# The top-level keys that tell the agent what happened and what it must do or not do. Each is taken with a budget of
# its OWN, so nothing else in the result, another of these included, can push it out.
SAFETY_KEYS = ('status', 'content_policy', 'trust', 'decision', 'stopped_reason', 'reason', 'handoff', 'refusal',
               'request_code', 'hint', 'hints', 'message', 'session_id', 'error_kind', 'http_status', 'results',
               'blocked_navigation', 'blocked_state_changes', 'dropped_state_changes', 'dropped_state_changes_hint',
               'blocked_connections', 'results_omitted', 'findings_omitted', 'network', 'snapshot')
SAFETY_BUDGET = (16_384, 400)            # characters, values: each key's own
RESULTS_BUDGET = (TOTAL_CHARS, 1_000)    # "results": per-action outcomes, and a search's (ten long addresses and snippets)
NOTICE_KEY = 'size_limit_notice'
NOTICE = f'Entries of this result were left out by the size limit; each place is marked {MARK}'

# Invisible and direction-changing characters removed from a line, besides what ``clean_evidence_text`` removes. Each
# one is also removed by the secret scrubber's normalisation (secret_scrub): lines are cleaned after the scrubber ran,
# so removing anything it keeps could join the two halves of a typed secret (tests pin this).
_HIDDEN = re.compile(r'[\u00ad\u061c\u180e\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufffc]')
# Read as a space: controls and line separators, and the invisible annotation, shorthand and musical format controls,
# which the scrubber keeps (so they are replaced, never removed).
_BREAKS = re.compile(r'[\x00-\x1f\x7f-\x9f\u2028\u2029\ufff9-\ufffb\U0001bca0-\U0001bca3\U0001d173-\U0001d17a]+')
_BLOCK_BREAKS = re.compile(r'[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\ufff9-\ufffb\U0001bca0-\U0001bca3\U0001d173-\U0001d17a]+')   # keeps tab and newline
_ANNOTATION = re.compile(r'[\ufff9-\ufffb]')   # interlinear annotation controls: removed from session text
_SURROGATES = re.compile(r'[\ud800-\udfff]')
# Unicode's Default_Ignorable_Code_Point (nothing is drawn for these; many are unassigned). In a line, what is left of
# them after the removals above becomes a SPACE, for the same reason as in _BREAKS: the scrubber keeps these.
_DEFAULT_IGNORABLE = ('\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f'
                      '\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8\U0001bca0-\U0001bca3\U0001d173-\U0001d17a'
                      '\U000e0000-\U000e0fff')
_IGNORABLE = re.compile(f'[{_DEFAULT_IGNORABLE}]')
# The Egyptian layout controls are not in that property, but draw nothing away from hieroglyphs.
_UNSEEN = re.compile(f'[{_DEFAULT_IGNORABLE}]|[\U00013430-\U0001343f]+')
# THE list of characters that draw nothing: Default_Ignorable_Code_Point, the interlinear annotation controls and the
# object replacement character (U+FFF9 to U+FFFC), and the Egyptian layout controls. Every cleaner judges exactly these:
# the secret scrubber removes all of them before it matches (secret_scrub.normalize, and its copy normalizeText in
# sandbox/snapshot_v2.cjs), session text removes them (it is cleaned BEFORE the host scrubs, so a space there would
# split a secret the scrubber then misses), and the fetch body and result lines read them as a space. Only a character
# in its real place (``_in_place``) is kept. tests/test_publication_review.py pins the copies to this list.
INVISIBLE = _DEFAULT_IGNORABLE + '\ufff9-\ufffc\U00013430-\U0001343f'
_JOINERS = '\u200c\u200d'           # judged by clean_evidence_text: kept between non-ASCII characters only
_EMOJI_PUNCTUATION = '\u203c\u2049\u2139\u3030'
MAX_HIEROGLYPH_CONTROLS = 3
_COUNTER_KEY = re.compile(r'[a-z_]{1,40}')


def clean_evidence_text(text):
    """Remove invisible obfuscation while preserving non-ASCII shaping/emoji joiners.

    A lone surrogate becomes U+FFFD: it cannot be serialised, so one of them would cost the whole result."""
    text = _SURROGATES.sub('\ufffd', text)
    text = re.sub(r"[\u200b\ufeff\U000e0000-\U000e007f]", "", text)

    def joiners(match):
        start, end = match.span()
        return match.group() if (start > 0 and end < len(text) and ord(text[start - 1]) > 127
                                 and ord(text[end]) > 127) else ""
    return re.sub(r"[\u200c\u200d]+", joiners, text)


def _in_place(match: re.Match, out: str = ' ') -> str:
    """The match itself where it is part of real text, else ``out``. Each exception needs a neighbour of its own kind
    and allows one such character there (up to MAX_HIEROGLYPH_CONTROLS among hieroglyphs), so a long run of them, which
    can carry hidden bytes, does not come through."""
    text, (start, end), found = match.string, match.span(), match.group()
    before = text[start - 1] if start else ''
    after = text[end] if end < len(text) else ''
    if found in _JOINERS:
        return found
    if found in '\ufe0e\ufe0f':                   # text or emoji presentation: after a symbol, or in a keycap
        symbol = before > '\x7f' and (unicodedata.category(before) in {'So', 'Sm'} or before in _EMOJI_PUNCTUATION)
        keycap = before != '' and before in '#*0123456789' and after == '\u20e3'
        return found if symbol or keycap else out
    if found in '\u180b\u180c\u180d\u180f':       # Mongolian free variation selectors: after a Mongolian letter
        return found if '\u1820' <= before <= '\u18aa' else out
    if found == '\u034f':                          # keeps the order of two vowel points (pointed Hebrew)
        marks = all(c and unicodedata.category(c) == 'Mn' and not _IGNORABLE.match(c) for c in (before, after))
        return found if marks else out
    if '\U00013430' <= found[0] <= '\U0001343f':
        sign = any('\U00013000' <= c <= '\U0001342f' for c in (before, after) if c)
        return found if sign and len(found) <= MAX_HIEROGLYPH_CONTROLS else out
    return out


def _visible(text: str, out: str = ' ') -> str:
    """``text`` with every invisible character that is out of place replaced by ``out`` (a space by default)."""
    replaced = _UNSEEN.sub(lambda match: _in_place(match, out), text)
    # A joiner that is left next to such a space joins nothing: judged again, and removed.
    return text if replaced == text else clean_evidence_text(replaced)


def strip_invisible(text: str) -> str:
    """Session text: every character of ``INVISIBLE`` that is out of place REMOVED (the host's secret scrubber runs
    after this, on the result, and a space would split a typed secret it then fails to match). Controls are left to the
    caller."""
    return _visible(_HIDDEN.sub('', _ANNOTATION.sub('', clean_evidence_text(text))), '')


def clean_evidence_body(text: str) -> str:
    """The fetch body: like ``clean_block`` (invisible characters out of place read as a space, controls other than tab
    and line break too), without a cap. No typed secret is ever in it."""
    return _BLOCK_BREAKS.sub(' ', _visible(_HIDDEN.sub('', clean_evidence_text(text))))


_MARKDOWN_LINE = re.compile(r'([\\`*_\[\]!])')


def markdown_line(text: str, limit: int = LINE_CHARS) -> str:
    """A page-derived line shown NEXT TO the evidence (a fetch title): cleaned, capped, and inert as Markdown and HTML, so a
    client that renders results cannot be made to load an image or follow a link by it."""
    line = clean_line(text, max(limit, len(text)))    # escaped whole, then capped: the cap stays the limit
    return cap(_MARKDOWN_LINE.sub(r'\\\1', line).replace('<', '&lt;').replace('>', '&gt;'), limit)


def cap(text: str, limit: int) -> str:
    """At most ``limit`` characters, marked when something was cut."""
    return text if len(text) <= limit else text[:max(0, limit - len(MARK))] + MARK[:limit]


def clean_line(text: str, limit: int = LINE_CHARS) -> str:
    """One line with no invisible, bidirectional or control character, capped."""
    text = _visible(_HIDDEN.sub('', clean_evidence_text(text)))
    return cap(' '.join(_BREAKS.sub(' ', text).split()), limit)


def clean_block(text: str, limit: int) -> str:
    """Like ``clean_line`` for a text whose line breaks are part of it (an error message)."""
    return cap(_BLOCK_BREAKS.sub(' ', _visible(_HIDDEN.sub('', clean_evidence_text(text[:limit + 1])))), limit)


_SAFE = ":/?#[]@!$&'*+,;=%"   # as link targets in the wrapped text are; '%' stays, so nothing is encoded twice
_AUTHORITY = re.compile(r'\A((?:[A-Za-z][A-Za-z0-9+.-]{0,30}:)?//)([^/?#]*)')


def _authority_char(char: str) -> str:
    # Letters, marks and digits of an international host name stay: percent-encoded, the address could not be used.
    if not char.isascii() and unicodedata.category(char)[0] in 'LMN' and not _IGNORABLE.match(char):
        return char
    return quote(char, safe=_SAFE)


def safe_address(url: str, limit: int = ADDRESS_CHARS) -> str:
    """A web address as a result shows it: cleaned, percent-encoded like a link target (an address that already is
    comes back unchanged) and capped. A cut address ends with ``MARK`` and never inside a percent escape."""
    text = clean_evidence_text(url)
    shortened = len(text) > limit
    text = text[:limit + 1]
    start = ''
    match = _AUTHORITY.match(text)
    if match:
        start = match[1] + ''.join(_authority_char(char) for char in match[2])
        text = text[match.end():]
    out = start + quote(text, safe=_SAFE)
    if len(out) <= limit and not shortened:
        return out
    return re.sub(r'%[0-9A-Fa-f]?\Z', '', out[:max(0, limit - len(MARK))]) + MARK


def counters(value: object, *, items: int = 40) -> dict:
    """The numeric fields of a counter object from the browser container; anything else is dropped."""
    if not isinstance(value, dict):
        return {}
    out: dict = {}
    for key, item in value.items():
        if (len(out) < items and isinstance(key, str) and _COUNTER_KEY.fullmatch(key)
                and (item is None or isinstance(item, bool)
                     or (isinstance(item, int) and abs(item) < INT_LIMIT)
                     or (isinstance(item, float) and math.isfinite(item)))):
            out[key] = item
    return out


def bounded(value: object, *, text: int = LINE_CHARS, items: int = 8, depth: int = 3) -> object:
    """A copy of a small structure from a third party (a script finding): lines cleaned and capped, short lists and
    objects, shallow nesting, numbers in range."""
    if isinstance(value, str):
        return clean_line(value, text)
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return max(-INT_LIMIT, min(INT_LIMIT, value))
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if depth <= 0:
        return None
    if isinstance(value, dict):
        return {clean_line(str(key), 40): bounded(item, text=text, items=items, depth=depth - 1)
                for key, item in list(value.items())[:items]}
    if isinstance(value, (list, tuple)):
        return [bounded(item, text=text, items=items, depth=depth - 1) for item in list(value)[:items]]
    return None


def limit_result(value: object, exempt: tuple | None = None) -> object:
    """The backstop: ``value`` within the size limits above. ``exempt`` is the path of the one field that is capped by
    its own producer (the wrapped evidence); it is returned whole, and the way to it is never cut off.

    The top-level ``SAFETY_KEYS`` have a budget each; everything else shares one, in order. A cut string ends with
    ``MARK``. Where entries are left out, a list gets a last element ``MARK``, an object a ``MARK`` key, and the result
    itself ``NOTICE_KEY``. The keys keep their order."""
    left_out = []

    def string(item: str, limit: int, budget: list) -> str:
        out = cap(item, max(FLOOR_CHARS, min(limit, budget[0])))
        budget[0] -= len(out)
        return out

    def leads_to_exempt(path: tuple) -> bool:
        return exempt is not None and exempt[:len(path)] == path

    def walk(item, path, depth, budget):
        budget[1] -= 1
        if isinstance(item, str):
            return item if path == exempt else string(item, STRING_CHARS, budget)
        if isinstance(item, int) and not isinstance(item, bool):
            return max(-INT_LIMIT, min(INT_LIMIT, item))
        if not isinstance(item, (dict, list, tuple)):
            return item
        if depth >= DEPTH:
            left_out.append(path)
            return MARK
        is_object = isinstance(item, dict)
        entries, taken, missing = {}, 0, False
        for position, entry in enumerate(item.items() if is_object else item):
            key, child = entry if is_object else (position, entry)
            # Past the counts, the way to the exempt field is still taken, and so is the first level of the result.
            if not leads_to_exempt((*path, key)) and (taken >= ITEMS or (budget[1] <= 0 and depth > 0)):
                missing = True
                continue
            name = string(key, KEY_CHARS, budget) if is_object and isinstance(key, str) else key
            if name in entries:  # two long keys that read the same once cut
                missing = True
                continue
            entries[name] = walk(child, (*path, key), depth + 1, budget)
            taken += 1
        if missing:
            left_out.append(path)
        if not is_object:
            return [*entries.values(), *([MARK] if missing else [])]
        if missing and depth > 0:
            entries[MARK] = MARK
        return entries

    shared = [TOTAL_CHARS, VALUES]
    if not isinstance(value, dict):
        return walk(value, (), 0, shared)
    taken = {key: walk(value[key], (key,), 1, list(RESULTS_BUDGET if key == 'results' else SAFETY_BUDGET))
             for key in SAFETY_KEYS if key in value}
    others = 0
    for key, item in value.items():
        if key in SAFETY_KEYS:
            continue
        if others >= ITEMS and not leads_to_exempt((key,)):
            left_out.append(())
            continue
        taken[key] = walk(item, (key,), 1, shared)
        others += 1
    out: dict = {}
    for key in value:
        if key in taken:
            name = cap(key, KEY_CHARS) if isinstance(key, str) else key
            if name in out:
                left_out.append(())
                continue
            out[name] = taken[key]
    if left_out:
        out[NOTICE_KEY] = NOTICE
    return out
