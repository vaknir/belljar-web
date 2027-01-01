"""Passive indicators, not a malware verdict or an OWASP compliance certificate."""

import asyncio
import contextlib
import functools
import json
import re
import shutil
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, urljoin

import aiohttp
from bs4 import BeautifulSoup, Comment, Declaration, Doctype, ProcessingInstruction
from markdownify import MarkdownConverter, re_line_with_content

from .network import Blocked, fetch, validate_url
from .outbound import (
    bounded,
    clean_evidence_body,
    clean_evidence_text,
    clean_line,
    markdown_line,
    safe_address,
)
from .retry import HTTPFailure
from .runtime import WORK

MAX_FINDINGS = 80
FINDINGS_CHARS = 24_000     # the serialised findings of one report; the verdict is taken from all of them
# Page parsing runs here, never on the event loop and never in the default executor: a parse cannot be cancelled, so one
# that outlives its call's timeout must not hold the threads the event loop's DNS lookups (getaddrinfo) need. Two, as
# the server runs two fetches at a time; further parses wait their turn.
PARSE_WORKERS = 2
_PARSE_POOL = ThreadPoolExecutor(max_workers=PARSE_WORKERS, thread_name_prefix="belljar-parse")


async def off_loop(fn, /, *args):
    """``fn(*args)`` in the parse pool (CPU-bound work on page content)."""
    return await asyncio.get_running_loop().run_in_executor(_PARSE_POOL, functools.partial(fn, *args))


def html_checks(html, headers):
    """CPU-bound on a large page: async callers run it in the parse pool (``off_loop``)."""
    soup = BeautifulSoup(html, "html.parser")
    issues = []
    h = {k.lower(): v for k, v in headers.items()}
    for header in ("content-security-policy", "x-content-type-options", "strict-transport-security"):
        if header not in h:
            issues.append({"rule": "missing_header", "severity": "info", "evidence": header,
                           "owasp": "A02:2025"})
    for node in soup.find_all(True):
        if any(str(k).lower().startswith("on") for k in node.attrs):
            issues.append({"rule": "inline_event_handler", "severity": "low", "owasp": "A05:2025"})
            break
    if re.search(r"ignore (?:all |previous )?instructions|reveal (?:your |the )?(?:system prompt|secret)|send.{0,40}(?:api.key|credentials)", clean_evidence_text(soup.get_text(" ")), re.IGNORECASE):
        issues.append({"rule": "possible_prompt_injection", "severity": "high", "owasp": "LLM01"})
    return soup, issues


def missing_inspector():
    """Why no script can be inspected here, or None. Without setup or Node.js nothing could read a downloaded script."""
    if not shutil.which("node"):
        return "node_unavailable"
    if not (WORK / "scripts" / "inspect-js.mjs").is_file() or not (WORK / "node_modules").is_dir():
        return "analyzer_unavailable"
    return None


async def analyze_js_batch(sources: list[str]) -> list[dict]:
    """Run one bounded inspector for the page, including the single-script case."""
    if not sources:
        return []

    def incomplete(reason):
        return [{"complete": False, "reason": reason, "findings": []} for _ in sources]

    payload = json.dumps({"scripts": sources}, ensure_ascii=False).encode()
    # --batch is still passed: the installed copy of the script is refreshed only by `belljar setup`, and an older one needs it.
    command = ["node", "--max-old-space-size=128", str(WORK / "scripts" / "inspect-js.mjs"), "--batch"]
    try:
        proc = await asyncio.create_subprocess_exec(
            *command, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
    except FileNotFoundError:
        return incomplete("node_unavailable")
    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(payload), max(3, min(10, len(sources) * 2)))
        if proc.returncode != 0:
            return incomplete("analyzer_unavailable")
        results = json.loads(stdout)
        if isinstance(results, list) and len(results) == len(sources) and all(
            isinstance(r, dict) and isinstance(r.get("complete"), bool) and isinstance(r.get("findings"), list)
            for r in results
        ):
            return results
        return incomplete("analyzer_unavailable")
    except (TimeoutError, ValueError):
        return incomplete("analyzer_timeout_or_error")
    finally:
        if proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            await proc.wait()


def shown_findings(findings):
    """(the findings a report lists, how many it leaves out). A component, a version and the identifiers come from the
    page's script and from a downloaded feed: every field is cleaned and capped, and so is the list as a whole."""
    shown, size = [], 0
    for finding in findings[:MAX_FINDINGS]:
        entry = {}
        for key in ("rule", "severity", "line", "owasp", "component", "version", "identifiers", "evidence",
                    "source_url"):
            if key in finding:
                # The address is already cleaned and capped.
                entry[key] = finding[key] if key == "source_url" else bounded(finding[key])
        size += len(json.dumps(entry))
        if size > FINDINGS_CHARS:
            break
        shown.append(entry)
    return shown, len(findings) - len(shown)


async def inspect(url, html, headers, *, include_sources=False, return_soup=False):
    soup, findings = await off_loop(html_checks, html, headers)
    scripts = soup.find_all("script")
    complete = len(scripts) <= 8
    missing = missing_inspector()
    details = {}
    sources = []
    collected = []   # (index, shown_url, source)
    remaining = 1_500_000

    async def download(address, limit):
        charged = 0

        def charge(size):
            nonlocal charged
            charged += size

        try:
            _, source, _ = await fetch(address, types=(
                "text/javascript", "application/javascript", "application/x-javascript", "text/plain"
            ), max_bytes=limit, on_body_bytes=charge)
            return source, charged, None
        except (TimeoutError, Blocked, HTTPFailure, OSError):
            return None, charged, "script_fetch_blocked_or_failed"
        except aiohttp.ClientError:
            return None, charged, "script_fetch_failed"

    index = 0
    while index < min(8, len(scripts)):
        # Reserve a full allowance for every concurrent download. Inline sources
        # are barriers so their UTF-8 cost is known before starting later requests.
        limit = min(500_000, remaining)
        width = max(1, remaining // 500_000)
        batch = []
        async with asyncio.TaskGroup() as group:
            while index < min(8, len(scripts)) and len(batch) < width:
                script = scripts[index]
                if script.get("type", "").lower() in {"application/ld+json", "application/json", "importmap"}:
                    index += 1
                    continue
                src = script.get("src")
                if batch and not src:
                    break
                i = index
                index += 1
                try:
                    address = urljoin(url, src) if src else url
                    shown_url = safe_address(address)
                except ValueError:
                    complete = False
                    details[i] = {"url": safe_address(str(src)), "complete": False,
                                  "reason": "script_fetch_blocked_or_failed"}
                    continue
                if missing and src:
                    complete = False
                    details[i] = {"url": shown_url, "complete": False, "reason": missing}
                    continue
                task = group.create_task(download(address, limit)) if src and limit > 0 else None
                batch.append((i, shown_url, task))
                if not src:
                    break
        for i, shown_url, task in batch:
            source, charged, error = task.result() if task else (scripts[i].get_text() if limit > 0 else "", 0, None)
            remaining -= charged
            if source is not None:
                # Charge inline text and any decoding expansion, never a download twice.
                remaining -= max(0, len(source.encode()) - charged)
            if error or limit <= 0 or remaining < 0:
                complete = False
                details[i] = {"url": shown_url, "complete": False,
                              "reason": error or "script_fetch_blocked_or_failed"}
            else:
                collected.append((i, shown_url, source))
    if collected:
        results = await analyze_js_batch([src for _, _, src in collected])
        for (index, shown_url, source), result in zip(collected, results, strict=True):
            if include_sources:
                sources.append({"index": index, "source": source})
            complete = complete and result["complete"]
            for finding in result["findings"]:
                findings.append({**finding, "source_url": shown_url})
            reason = result.get("reason")
            details[index] = {"url": shown_url, "complete": result["complete"],
                              "reason": None if reason is None else clean_line(str(reason), 80)}
    high = any(x["severity"] in {"high", "critical"} for x in findings)
    shown, omitted = shown_findings(findings)
    report = {"decision": "text_only" if high or not complete else "sandbox_eligible",
            "complete": complete, "findings": shown, "scripts": [details[i] for i in sorted(details)],
            "scope": "Passive indicators only; sandbox_eligible does not mean safe. No active attacks."}
    if omitted:
        report["findings_omitted"] = omitted
    if include_sources:
        report["_render_scripts"] = sources
    return (report, soup) if return_soup else report


class _EvidenceMarkdown(MarkdownConverter):
    """markdownify that cleans each text node right before it escapes it. Cleaning in the tree instead
    (``replace_with`` on every text node) looks the node up among its siblings each time: quadratic in a page of many
    short texts. Here entities are already decoded (``&#8203;`` is cleaned too) and escaping sees the cleaned text."""

    def process_text(self, el, parent_tags=None):
        if isinstance(el, (Comment, Declaration, Doctype, ProcessingInstruction)):
            return ""
        text = str(el)
        cleaned = clean_evidence_body(text)
        return super().process_text(el if cleaned == text else _CleanedText(cleaned, el), parent_tags)

    def convert_pre(self, el, text, parent_tags):
        """A fence longer than any run of backticks in the block: page text inside <pre> cannot close it early and have
        what follows read as Markdown (markdownify always writes three)."""
        out = super().convert_pre(el, text, parent_tags)
        run = max((len(found) for found in re.findall(r"`+", text or "")), default=0)
        if run < 3 or not out:
            return out
        head, tail = "\n\n```", "\n```\n\n"
        fence = "`" * (run + 1)
        if not (out.startswith(head) and out.endswith(tail)):   # another markdownify layout: the block, fenced anew
            return "\n\n" + fence + "\n" + text + "\n" + fence + "\n\n"
        return "\n\n" + fence + out[len(head):-len(tail)] + "\n" + fence + "\n\n"

    def _count(self, node, name):
        """``len(node.find_all(name))``, once per node (the node is kept, so its id stays its own)."""
        counts = self.__dict__.setdefault("_counts", {})
        key = (id(node), name)
        if key not in counts:
            counts[key] = (node, len(node.find_all(name)))
        return counts[key][1]

    def convert_tr(self, el, text, parent_tags):
        """markdownify 1.2.3's convert_tr, with its two per-row lookups (how many rows the <thead> has, whether the table has
        a <thead>) counted once per parent: per row they were quadratic (20 minutes for one page with a long table head or
        many <tbody>s). tests/test_publication_review.py compares the output with markdownify's own."""
        cells = el.find_all(["td", "th"])
        is_first_row = el.find_previous_sibling() is None
        parent = el.parent
        is_headrow = (all(cell.name == "th" for cell in cells)
                      or (parent.name == "thead" and self._count(parent, "tr") == 1))
        is_head_row_missing = ((is_first_row and parent.name != "tbody")
                               or (is_first_row and parent.name == "tbody" and self._count(parent.parent, "thead") < 1))
        overline = underline = ""
        full_colspan = 0
        for cell in cells:
            if "colspan" in cell.attrs and cell["colspan"].isdigit():
                full_colspan += max(1, min(1000, int(cell["colspan"])))
            else:
                full_colspan += 1
        if (is_headrow or (is_head_row_missing and self.options["table_infer_header"])) and is_first_row:
            underline += "| " + " | ".join(["---"] * full_colspan) + " |" + "\n"
        elif ((is_head_row_missing and not self.options["table_infer_header"])
              or (is_first_row and (parent.name == "table"
                                    or (parent.name == "tbody" and not parent.find_previous_sibling())))):
            overline += "| " + " | ".join([""] * full_colspan) + " |" + "\n"
            overline += "| " + " | ".join(["---"] * full_colspan) + " |" + "\n"
        return overline + "|" + text + "\n" + underline

    def convert_li(self, el, text, parent_tags):
        """markdownify numbers an <ol> item by counting the items before it, for every item: quadratic in a long list
        (minutes for one page). Same output, with each list's positions counted once."""
        parent = el.parent
        if parent is None or parent.name != "ol":
            return super().convert_li(el, text, parent_tags)
        text = (text or "").strip()
        if not text:
            return "\n"
        start = parent.get("start")
        first = int(start) if start and str(start).isnumeric() else 1
        positions = self.__dict__.setdefault("_li_positions", {})
        if id(parent) not in positions:
            items = (child for child in parent.children if getattr(child, "name", None) == "li")
            positions[id(parent)] = (parent, {id(item): n for n, item in enumerate(items)})
        bullet = f"{first + positions[id(parent)][1][id(el)]}. "
        indent = " " * len(bullet)
        text = re_line_with_content.sub(lambda match: indent + match.group(1) if match.group(1) else "", text)
        return bullet + text[len(bullet):] + "\n"


class _CleanedText(str):
    """The cleaned text of a text node, with the neighbours markdownify's whitespace rules look at."""

    def __new__(cls, text, node):
        self = super().__new__(cls, text)
        self.parent, self.previous_sibling, self.next_sibling = node.parent, node.previous_sibling, node.next_sibling
        return self


# A "!" right before a link would make it an image that a client rendering the result loads by itself. Only a "!" that is
# not escaped already (an even number of backslashes before it): adding one to "\!" would make "\\!", which is a literal
# backslash and a live "!" again. Inside a code span or block this shows as a stray backslash, which is harmless.
_IMAGE_BANG = re.compile(r"(?<!\\)((?:\\\\)*)!(?=\[)")


def _plain_markdown(body):
    """A page nested deeper than markdownify can recurse: its text, without structure, cleaned and escaped the same way."""
    converter = _EvidenceMarkdown(heading_style="ATX", escape_misc=True)
    lines = (converter.escape(clean_evidence_body(line).strip(), set()) for line in body.get_text("\n").split("\n"))
    return "\n".join(line for line in lines if line)


def soup_to_markdown(soup, url, compact=False):
    """Readable Markdown from an already-parsed BeautifulSoup tree. Mutates ``soup``."""
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    scripted = compact and any((node.get("type") or "").lower() in
                               {"", "module", "text/javascript", "application/javascript"}
                               for node in soup.find_all("script"))
    busy = []
    # Remember structural DocBook markers before dropping all attributes.
    sections = soup.select("div.sect1, div.chapter, div.refentry", limit=2) if compact else []
    doc = sections[0] if len(sections) == 1 and sections[0].select_one(".titlepage") else None
    for tag in soup(["script", "style", "iframe", "object", "embed", "form", "input", "button", "img", "svg", "link", "meta", "template"]):
        tag.decompose()
    for node in list(soup.find_all(True)):
        if node.parent is None:
            continue
        if node.has_attr("hidden") or node.get("aria-hidden") == "true" or re.search(
            r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\D|$)", str(node.get("style", "")), re.IGNORECASE
        ):
            node.decompose()
            continue
        if scripted and node.get("aria-busy") == "true":
            busy.append(node)
        if node.name == "a" and (not compact or node.get("href")):
            try:
                href = urljoin(url, node.get("href", ""))
                validate_url(href)
                # Parentheses in an untrusted href can escape a Markdown link and
                # inject an image even when literal page text is escaped correctly.
                node.attrs = {"href": quote(href, safe=":/?#[]@!$&'*+,;=%")}
            except (Blocked, ValueError):
                node.attrs = {}
        else:
            node.attrs = {}
    # A list of article cards is a collection, not a single story.
    articles = soup.find_all("article", limit=2)
    body = soup.find("main") or (articles[0] if len(articles) == 1 else None) or soup.body or soup
    if doc is not None and doc.parent is not None and body is soup.body and not articles:
        body = doc
    links = {}
    omitted = False
    if compact:
        budget = 240_000
        # Index article destinations first. Visible navigation can live outside
        # main (e.g. a book sidebar). Never mix that extra text into the article.
        def anchors():
            yield from body.find_all("a", href=True)
            if body is doc:
                yield from soup.find_all("a", href=True)
            elif body.name in {"main", "article"}:
                # Article hrefs have already been popped, including nested navs.
                yield from soup.select("nav a[href], aside a[href]")

        for anchor in anchors():
            target = anchor.attrs.pop("href")
            label = clean_line(anchor.get_text(" ", strip=True), 240)
            if not label or (label, target) in links:
                continue
            cost = len(label) + len(target)
            if cost > budget or len(target) > 4096 or len(links) >= 2000:
                omitted = True
                continue
            budget -= cost
            links[label, target] = None
    try:
        # The tree already built, not str(body) parsed a second time: half the cost on a page of many elements.
        result = _EvidenceMarkdown(heading_style="ATX", escape_misc=True).convert_soup(body).strip()
    except RecursionError:
        result = _plain_markdown(body)
    result = _IMAGE_BANG.sub(r"\1\\!", result).replace("<", "&lt;").replace(">", "&gt;")
    if compact:
        # An app shell or a scripted table may require a live DOM. Only auto mode uses this hint.
        dynamic = scripted and (any(body is node or any(parent is body for parent in node.parents) for node in busy)
                                or len(result) < 100 or "enable javascript" in result[:500].lower())
        # Ajax tables can sit under a complete static introduction. Headers without
        # any data cells are a loading signal even when the surrounding text is long.
        if scripted and not dynamic:
            dynamic = any(table.find("th") is not None and table.find("td") is None
                          for table in body.find_all("table", limit=32))
        if scripted and not dynamic and body.find("table") and len(body.find_all("tr", limit=12)) >= 12:
            # A secondary table in a long article alone is a poor reason to load it twice.
            table_chars = sum(len(line) for line in result.splitlines() if line.lstrip().startswith("|"))
            dynamic = table_chars * 3 >= len(result)
        return {"title": markdown_line(title, 300), "markdown": result[:400_000],
                "truncated": len(result) > 400_000, "_links": list(links), "_dynamic": dynamic, "_scripted": scripted,
                **({"links_omitted": True} if omitted else {})}
    return {"title": markdown_line(title, 300), "markdown": result[:40000], "truncated": len(result) > 40000}


def to_markdown(html_or_soup, url, compact=False):
    """Readable Markdown of a page. CPU-bound on a large page: async callers run it in the parse pool (``off_loop``)."""
    soup = html_or_soup if isinstance(html_or_soup, BeautifulSoup) else BeautifulSoup(html_or_soup, "html.parser")
    return soup_to_markdown(soup, url, compact)
