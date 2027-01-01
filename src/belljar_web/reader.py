"""Short-lived, local reading snapshots for the stdio agent. Never refetch on a cache miss."""

import asyncio
import re
import secrets
from collections import Counter, OrderedDict
from time import monotonic
from urllib.parse import urlsplit

from .outbound import markdown_line

WINDOW = 40_000
TTL = 300
CAPACITY = 6
_pages = OrderedDict()


def remember(url, result):
    token = secrets.token_urlsafe(18)
    if len(_pages) >= CAPACITY:
        _pages.popitem(last=False)
    _pages[token] = (url, result)
    asyncio.get_running_loop().call_later(TTL, _pages.pop, token, None)
    return token


def mark_research(token):
    entry = _pages.get(token)
    if entry:
        entry[1]["_research_time"] = monotonic()


def static_snapshot(url, token):
    entry = _pages.get(token)
    return bool(entry and entry[0] == url and entry[1].get("rendering") == "static")


def recent_research(url):
    """Only the newest successful research read of this exact URL in this stdio process."""
    for token, (original, page) in reversed(_pages.items()):
        if original == url:
            stamp = page.get("_research_time")
            return token if stamp is not None and 0 <= monotonic() - stamp < 30 else ""
    return ""


def recent_partial(url):
    token = recent_research(url)
    return bool(token and _pages[token][1].get("partial_document"))


def _brief(result):
    # Keep warnings, errors and incomplete-read signals visible in every excerpt.
    if "static_inspection" in result:
        report = result["static_inspection"]
        result["static_inspection"] = {
            "decision": report["decision"],
            "complete": report["complete"],
            "severity_counts": dict(
                Counter(f.get("severity", "unknown") for f in report["findings"])
            ),
            "omitted": report.get("findings_omitted", 0),
        }
    if "security" in result:
        security = result["security"].copy()
        if scripts := security.pop("scripts", None):
            security["script_count"] = len(scripts)
        findings = security.get("findings", [])
        warnings = [f for f in findings if f.get("severity") != "info"]
        if len(warnings) < len(findings):
            security["info_count"] = len(findings) - len(warnings)
            security["findings"] = warnings
        # Only collapse repeated diagnostics. The underlying snapshot stays intact.
        counts = Counter((f.get("rule"), f.get("severity")) for f in warnings)
        if len(counts) < len(warnings):
            grouped = {}
            for f in warnings:
                key = f.get("rule"), f.get("severity")
                grouped[key] = (
                    f
                    if counts[key] == 1
                    else {"rule": key[0], "severity": key[1], "count": counts[key]}
                )
            security["findings"] = list(grouped.values())
            security["details_available"] = True
        result["security"] = security
    if "network" in result:
        result["network"] = {
            key: value
            for key, value in result["network"].items()
            if value
            and not key.endswith("_ms")
            and key
            not in {
                "requests",
                "wire_bytes",
                "api_responses",
                "navigation_attempts",
                "ready_early",
            }
        }
    result.pop("timings", None)


def has_text(page):
    """Anything a person could read: a letter or a digit, not only list marks or table lines."""
    return re.search(r"\w", page["markdown"]) is not None


def needs_render(page, links, find):
    """A requested passage or destination can be absent even on a text-rich shell."""
    if page.get("_dynamic") or not (has_text(page) or page.get("partial_document")):
        return True
    if not page.get("_scripted"):
        return False
    if find:
        return re.search(re.escape(find), page["markdown"], re.IGNORECASE) is None
    if links is not None:
        return not any(
            links.casefold() in label.casefold() for label, _ in page["_links"]
        )
    return False


def follow_target(url, token, label):
    """Only an unambiguous same-origin HTTPS link from this exact snapshot."""
    entry = _pages.get(token)
    if not entry or entry[0] != url or not label.strip() or entry[1].get("links_omitted"):
        return None
    targets = {href for name, href in entry[1].get("_links", ())
               if name.casefold() == label.casefold()}
    if len(targets) != 1:
        return None
    target = targets.pop()
    source, dest = urlsplit(url), urlsplit(target)
    if source.scheme == dest.scheme == "https" and source.netloc == dest.netloc:
        return target
    return None


def excerpt(url, token, offset, links, find, details=False, max_chars=WINDOW):
    entry = _pages.get(token)
    if not entry or entry[0] != url:
        return {
            "status": "unavailable",
            "reason": "Unknown or expired snapshot for this URL. Fetch again.",
        }
    page = entry[1]
    text = page["markdown"]
    result = {
        k: v for k, v in page.items() if not k.startswith("_") and k != "markdown"
    }
    if not details:
        _brief(result)
    result["snapshot"] = token
    if links is not None:
        matches = [
            (label, href)
            for label, href in page.get("_links", ())
            if links.casefold() in label.casefold()
        ]
        lines = []
        size = 0
        for label, href in matches[offset : offset + 25]:
            line = f"{markdown_line(label, 240)} — {href}"
            if lines and size + len(line) + 1 > max_chars:
                break
            lines.append(line)
            size += len(line) + 1
        end = offset + len(lines)
        if end < len(matches):
            result["next_offset"] = end
        result.update(
            markdown="\n".join(lines),
            matched_links=len(matches),
            truncated=end < len(matches) or bool(page.get("links_omitted")),
        )
        return result
    if find:
        pattern = re.compile(re.escape(_spaces(find)), re.IGNORECASE)
        match = pattern.search(_spaces(text), offset)
        result["found"] = bool(match)
        if not match:
            return dict(result, markdown="")
        if following := pattern.search(_spaces(text), match.end()):
            result["next_match_offset"] = following.start()
        offset = max(offset, match.start() - 260)
        result["match_offset"] = match.start()
    end = offset + (1200 if find else max_chars)
    if end < len(text):
        # Keep whole lines when practical, and preserve every character across windows.
        end = max(text.rfind("\n", end - 500, end) + 1, 0) or end
        result.update(next_offset=end, truncated=True)
    return dict(result, markdown=text[offset:end], offset=offset)


def _spaces(text):
    # Keep offsets identical even when dates and quantities contain nonbreaking spaces.
    return text.replace("\xa0", " ").replace("\u202f", " ")


def _anchors(text, term):
    """Prefer a definition to an index entry. Keep distant context for a repeated phrase."""
    pattern = re.compile(re.escape(term), re.IGNORECASE)
    first = body = heading = last = None
    for count, hit in enumerate(pattern.finditer(text)):
        if count >= 4096:
            break
        pos = hit.start()
        if first is None:
            first = pos
        last = pos
        if heading is not None:
            continue
        left = text.rfind("\n", max(0, pos - 96), pos) + 1
        if not left and pos > 96:
            if body is None:
                body = pos
            continue
        prefix = text[left:pos].lstrip()
        if prefix.startswith("#"):
            heading = pos
        elif body is None and not prefix.startswith(("- [", "* [", "[")):
            # A labelled data cell is evidence. Keep skipping single-cell indexes
            # and Markdown link labels, which often precede the real definition.
            if prefix.startswith("|") and (prefix.count("|") < 2 or "[" in prefix.rsplit("|", 1)[-1]):
                continue
            body = pos
    if first is None:
        return []
    anchor = heading if heading is not None else body if body is not None else first
    return [anchor, last] if last - anchor > 450 else [anchor]


def _nearby_terms(text, terms, offsets):
    """Prefer supporting values near matched section headings to unrelated index entries."""
    sections = []
    for marks in offsets:
        if marks:
            pos = marks[0]
            start = text.rfind("\n", 0, pos) + 1
            if text.startswith("#", start):
                sections.append((start, pos))
    if not sections:
        return
    for term, marks in zip(terms, offsets):
        if not marks or any(marks[0] == pos for _, pos in sections):
            continue
        candidates = []
        pattern = re.compile(re.escape(_spaces(term)), re.IGNORECASE)
        for start, _ in sections:
            end = text.find("\n#", start, start + 1200)
            hit = pattern.search(text, start, end if end >= 0 else start + 1200)
            if hit:
                candidates.append((hit.start() - start, hit.start()))
        if candidates:
            marks[:] = list(dict.fromkeys(pos for _, pos in sorted(candidates)))[:2]


def _support(text, terms, offsets):
    """Related evidence stays separate from literal hits. Never infer a fact from missing text."""
    hints = []
    # Signature formatting may insert Markdown emphasis between a name and its arguments.
    for term, marks in zip(terms, offsets):
        if not marks and "(" in term:
            name = term.partition("(")[0].strip()
            if len(name) >= 2 and name.isidentifier():
                match = re.search(r"(?im)^" + re.escape(name) + r"\(", text)
                if match:
                    hints.append((match.start(), len(name)))
    # Retain a nearby labelled date in a compact key/value table, even if its
    # label differs from the question. Do not follow links or interpret the value.
    for marks in offsets:
        if not marks:
            continue
        pos = marks[0]
        start = text.rfind("\n", 0, pos) + 1
        if not text.startswith("|", start):
            continue
        low = max(0, start - 1450, text.rfind("\n\n", 0, start) + 2)
        match = re.search(r"(?m)^\|[^|\n]{1,64}\|[^|\n]{0,80}\b[12][0-9]{3}\b(?!-\w)", text[low:start])
        if match:
            hints.append((low + match.start(), len(match.group())))
            break
    return hints[:3]


def _windows(text, terms, offsets, maximum=3600):
    extra = _support(text, terms, offsets)
    definitions = [pos for pos, length in extra if text[pos:pos+1] != "|"]
    primary, secondary = [], []
    for term, locations in zip(terms, offsets):
        if not locations:
            continue
        nearby = [pos for pos in locations if any(0 <= pos-start < 3600 for start in definitions)]
        choices = nearby or locations
        primary.append((choices[0], len(term)))
        if len(choices) > 1 and not nearby:
            secondary.append((choices[1], len(term)))
    if len(primary) <= 5:
        extra.extend(secondary)
    hits = sorted(set(primary + extra[:max(0, 12 - len(primary))]))
    if not hits:
        return []
    # Reserve a core for every match, then expand merged groups to natural boundaries.
    width = min(550, maximum // len(hits) - 4)
    spans = []
    for pos, length in hits:
        line = text.rfind("\n", 0, pos) + 1
        heading = text.startswith("#", line)
        start = max(0, pos - (width - length) // (2 if definitions else 3))
        if heading and pos - line < width - length:
            start = line
        end = min(len(text), start + width)
        if spans and start <= spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], end)
        else:
            spans.append([start, end])
    spare = maximum - sum(b-a+3 for a, b in spans)
    for i, span in enumerate(spans):
        low = spans[i-1][1] if i else 0
        high = spans[i+1][0] if i+1 < len(spans) else len(text)
        budget = min(950, spare // (len(spans)-i))
        heading = text.startswith("#", span[0])
        before = min(0 if heading else budget // 2, span[0]-low)
        after = min(budget-before, high-span[1])
        span[0] -= before
        span[1] += after
        spare -= before + after
    merged = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = end
        else:
            merged.append([start, end])
    return merged


def passage_inputs(url, token, terms):
    result = excerpt(url, token, 0, None, "")
    text = _pages[token][1]["markdown"] if result.get("status") == "ok" else None
    return result, text, terms


def passage_data(result, text, terms):
    """Search detached input only. Snapshot expiry and eviction stay on the event loop."""
    if text is None:
        return result
    searchable = _spaces(text)
    anchors = {key: _anchors(searchable, key) for key in dict.fromkeys(map(_spaces, terms))}
    offsets = [anchors[_spaces(term)].copy() for term in terms]
    _nearby_terms(searchable, terms, offsets)
    spans = _windows(searchable, terms, offsets)
    if spans and any(not positions for positions in offsets):
        result["match_note"] = "Empty offsets mean no literal hit. Nearby labels and related definitions may still appear."
    result.pop("next_offset", None)
    result.pop("offset", None)
    result.update(markdown="\n…\n".join(text[a:b] for a, b in spans), term_offsets=offsets,
                  passage_ranges=spans, found=any(offsets), truncated=bool(result.get("truncated") or spans != [[0, len(text)]]))
    return result


def definition_passage(url, token, query, first):
    """Prefer an exact heading or definition after an index hit. Preserve the raw index offset."""
    if not static_snapshot(url, token) or not query or first is None:
        return None
    text = _pages[token][1]["markdown"]
    start = text.rfind("\n", 0, first) + 1
    prefix = text[start:first].lstrip()
    if prefix.startswith("|") and prefix.count("|") >= 2 and "[" not in prefix.rsplit("|", 1)[-1]:
        return None
    if not prefix.startswith(("|", "- [", "* [")):
        return None
    text, query = _spaces(text), _spaces(query)
    pattern = re.compile(r"(?<!\w)" + re.escape(query) + r"(?!\w)", re.IGNORECASE)
    for match in pattern.finditer(text, first + len(query)):
        left = text.rfind("\n", max(0, match.start() - 180), match.start()) + 1
        if not left:
            continue
        prefix = text[left:match.start()].strip()
        suffix = text[match.end():match.end()+250].split("\n", 1)[0]
        if not (re.fullmatch(r"#{1,6} *`?", prefix) or (
                re.fullmatch(r"[\w.:`-]*", prefix) and suffix.startswith("(") and ")" in suffix)):
            continue
        passage = excerpt(url, token, match.start(), None, query, max_chars=3600)
        passage["index_match_offset"] = first
        return passage
    return None
