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


def recent_research(url):
    """Only the newest successful research read of this exact URL in this stdio process."""
    for token, (original, page) in reversed(_pages.items()):
        if original == url:
            stamp = page.get("_research_time")
            return token if stamp is not None and 0 <= monotonic() - stamp < 30 else ""
    return ""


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


def needs_render(page, links, find):
    """A requested passage or destination can be absent even on a text-rich shell."""
    if page.get("_dynamic"):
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
        pattern = re.compile(re.escape(find), re.IGNORECASE)
        match = pattern.search(text, offset)
        result["found"] = bool(match)
        if not match:
            return dict(result, markdown="")
        if following := pattern.search(text, match.end()):
            result["next_match_offset"] = following.start()
        offset = max(offset, match.start() - 260)
        result["match_offset"] = match.start()
    end = offset + (1200 if find else max_chars)
    if end < len(text):
        # Keep whole lines when practical, and preserve every character across windows.
        end = max(text.rfind("\n", end - 500, end) + 1, 0) or end
        result.update(next_offset=end, truncated=True)
    return dict(result, markdown=text[offset:end], offset=offset)
