"""Compare what two browser MCP servers send an agent for the same task: Belljar (``browse_*``) and the Playwright MCP (``browser_*``).

Every tool result the agent would receive is saved and measured: the tool, its exact character count, tokens
(by ``--encoding`` or estimated as characters / ``--chars-per-token``) and elapsed time. A summary adds the cumulative multi-turn input
``sum((N - i + 1) * tokens_i)``: each result stays in the conversation for every later turn.

Suites (all read-only and anonymous; nothing is ever bought, starred, posted or signed in to):

  github   5 steps on github.com/fastapi/fastapi: repo overview; closed issues sorted by comments; Next (page 2); the first issue of
           page 2; the open pull requests.
  flights  Google Flights: open a round-trip search (``--flights-url``, copied from the browser), choose the first outbound, choose a
           return, reach the booking page and read its "Continue to book" offers.
  hotel    A hotel booking engine results page (``--hotel-url``, a saved search with dates and guests already in it): open the
           rates of ``--hotel-room`` and its first "price breakdown & policies".

Usage:
  uv run python scripts/compare-mcp-tokens.py --suite github
  uv run python scripts/compare-mcp-tokens.py --suite flights --flights-url 'https://www.google.com/travel/flights/search?tfs=...'
  uv run python scripts/compare-mcp-tokens.py --suite github --servers belljar

The Playwright MCP is reached through the Docker MCP gateway by default (``docker mcp gateway run``); pass ``--playwright-command``
to use another launcher. The gateway's secret scanner can refuse a page whose text merely looks like a credential (a GitHub issue with
a token-shaped string in a code block): ``--playwright-command "docker mcp gateway run --block-secrets=false"`` measures such pages,
and says so in the summary. Google throttles repeated searches from one address: run the flights suite once, with a pause between
servers (``--pause``). Results go to ``--out`` (default ``./benchmark-results``)."""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import re
import shlex
import shutil
import sys
import time
from pathlib import Path

from fastmcp import Client
from fastmcp.client.transports import StdioTransport

GITHUB_REPO = "https://github.com/fastapi/fastapi"
GITHUB_ISSUES = "https://github.com/fastapi/fastapi/issues?q=is%3Aissue+is%3Aclosed+sort%3Acomments-desc"
GITHUB_PULLS = "https://github.com/fastapi/fastapi/pulls"
NEVER_CLICK = re.compile(r"(?i)^(sign in|sign up|star|unstar|fork|watch|notifications|new issue|new pull request)\b")
BOOKING_OFFER = re.compile(r'Continue to book with ([^"\n]{1,80}?) for (\d[\d,]*) US dollars')
OOPS = "Oops, something went wrong"


# ---- measuring --------------------------------------------------------------------------------------------------------------

def payload(result) -> str:
    """What the agent receives: the text blocks of the result, or its structured content as JSON."""
    texts = [getattr(block, "text", "") for block in result.content if getattr(block, "text", None)]
    return "\n".join(texts) if texts else json.dumps(result.structured_content, ensure_ascii=False)


def belljar_data(result) -> dict:
    if result.structured_content is not None:
        return result.structured_content
    try:
        data = json.loads(payload(result))
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


class GatewayRefusal(RuntimeError):
    """The gateway withheld a result. Never retry a refused page."""


class Run:
    def __init__(self, server: str, out: Path, chars_per_token: float, *, encoding=None):
        self.encoding = encoding
        self.server, self.out, self.cpt = server, out, chars_per_token
        self.calls: list[dict] = []
        self.started: float | None = None
        self.notes: list[str] = []

    async def call(self, client: Client, step: int, tool: str, args: dict, note: str = ""):
        self.started = self.started or time.monotonic()
        began = time.monotonic()
        try:
            result = await client.call_tool(tool, args, raise_on_error=False)
        except Exception as exc:
            if not re.fullmatch(r"a secret is being returned by the browser_\w+ tool", str(exc)):
                raise
            # A protocol error has no tool-result text. Count the attempt and its time.
            self.calls.append({"n": len(self.calls) + 1, "step": step, "tool": tool, "note": "gateway refused result",
                               "chars": 0, "tokens": 0, "secs": round(time.monotonic() - began, 2), "is_error": True})
            raise GatewayRefusal("gateway refused result") from exc
        elapsed = time.monotonic() - began
        text = payload(result)
        number = len(self.calls) + 1
        (self.out / f"{self.server}-{number:02d}-step{step}-{tool}.txt").write_text(text)
        record = {"n": number, "step": step, "tool": tool, "note": note, "chars": len(text),
                  "tokens": len(self.encoding.encode_ordinary(text)) if self.encoding else round(len(text) / self.cpt),
                  "secs": round(elapsed, 2), "is_error": result.is_error}
        if self.server == "belljar":
            data = belljar_data(result)
            record["status"] = data.get("status")
        else:
            data = result.structured_content or {}
        snapshot = data.get("snapshot") or {}
        if snapshot:
            record.update(mode=snapshot.get("mode"), delta_fallback=snapshot.get("delta_fallback"),
                          truncated=snapshot.get("truncated"), omitted=snapshot.get("omitted"))
        self.calls.append(record)
        print(self.server, json.dumps(record), flush=True)
        if result.is_error:
            raise RuntimeError(f"MCP error calling {tool}")
        return result, text

    def summary(self, finished: bool, answer: object) -> dict:
        n = len(self.calls)
        tokens = [c["tokens"] for c in self.calls]
        return {"server": self.server, "finished": finished, "answer": answer, "calls": n,
                "retries": sum(c["note"] == "reload" or c["note"].startswith("wait (") for c in self.calls),
                "encoding": self.encoding.name if self.encoding else None,
                "chars_per_token": None if self.encoding else self.cpt,
                "chars": sum(c["chars"] for c in self.calls), "tokens": sum(tokens),
                "cumulative_input_tokens": sum((n - i + 1) * t for i, t in enumerate(tokens, start=1)),
                "tool_secs": round(sum(c["secs"] for c in self.calls), 1),
                "wall_secs": round(time.monotonic() - self.started, 1) if self.started else 0.0,
                "notes": self.notes, "detail": self.calls}


# ---- Belljar ------------------------------------------------------------------------------------------------------------------

class Belljar:
    """browse_open / browse_act / browse_site_tool, in normal delta mode. Same-site `navigate` is used for direct addresses."""

    def __init__(self, run: Run, client: Client, *, compact=False):
        self.compact = compact
        self.run, self.client, self.sid = run, client, None
        self.catalog = {}

    def observe(self, result):
        data = belljar_data(result)
        if data.get("catalog_version") and not data.get("size_limit_notice"):
            self.catalog = {"catalog_version": data["catalog_version"]}
        else:
            self.catalog = {}
        return data

    @staticmethod
    def text(result) -> str:
        return (belljar_data(result).get("snapshot") or {}).get("text", "")

    async def open(self, step, url, *, extract=None):
        args = {"url": url}
        if self.compact and extract:
            args["extract"] = extract
        result, _ = await self.run.call(self.client, step, "browse_open", args)
        data = self.observe(result)
        self.sid = data.get("session_id")
        if not self.sid or data.get("status") != "ok":
            raise RuntimeError(f"browse_open did not open a session: {data.get('status')}")
        return result

    async def act(self, step, actions, note="", *, extract=None):
        args = {"session_id": self.sid, "actions": actions, **self.catalog}
        if self.compact and extract:
            args["extract"] = extract
        result, _ = await self.run.call(self.client, step, "browse_act", args, note)
        data = self.observe(result)
        status = data.get("status")
        if status == "ok" and data.get("stopped_reason"):
            raise RuntimeError(f"browse_act stopped: {data['stopped_reason']}")
        if status != "ok" and not (status == "action_failed" and OOPS in self.text(result)
                                   and any(a["type"] == "wait_for_text" for a in actions)):
            raise RuntimeError(f"browse_act returned {status}")
        return result

    async def read_results(self, step, *, limit=None):
        arguments = {} if limit is None else {"limit": limit}
        result, _ = await self.run.call(self.client, step, "browse_site_tool",
                                        {"session_id": self.sid, "tool_name": "page.read_results", "arguments": arguments, **self.catalog},
                                        "read_results (rows folded)")
        if self.observe(result).get("status") != "ok":
            raise RuntimeError("read_results failed")
        return result

    async def recover(self, step, result, expect):
        """Google's transient error page: wait, then press its own Reload (counted like any other call)."""
        for _ in range(2):
            text = self.text(result)
            if expect in text or OOPS not in text:
                return result
            await asyncio.sleep(20)
            reload_ref = re.search(r'\[(e\d+)\] button "Reload"', text).group(1)
            result = await self.act(step, [{"type": "click", "ref": reload_ref},
                                           {"type": "wait_for_text", "text": expect, "timeout_ms": 15000}], "reload")
        return result

    async def close(self):
        if self.sid:
            await self.client.call_tool("browse_close", {"session_id": self.sid}, raise_on_error=False)


def page_lines(text):
    """Remove presentation prefixes, retaining the displayed text of each observation."""
    for line in text.splitlines():
        line = re.sub(r'^\s*(?:[+~] )?(?:- )?(?:\[t\d+\] )?(?:paragraph(?: \[ref=e\d+\])?: |text: |heading(?:\(\d+\))? )?', '', line)
        yield re.sub(r'\s+\[level=\d+\].*$', '', line).strip(' "')


def overview(text):
    lines = iter(page_lines(text))
    for line in lines:
        if line == "About":
            return next(lines, "")
    return ""


def issue_resolution(text, title):
    if title not in text:
        return ""
    # Require positive, explicit evidence from the selected issue. A Closed badge alone is insufficient.
    for line in page_lines(text):
        if re.search(r'^(?:(?:this|it|the issue) (?:was |is |has been )?)?'
                     r'(?:fixed (?:in|by|with)|resolved (?:in|by|with)|closed as|completed in|'
                     r'closed this as|duplicate of|resolution:)\s+\S', line, re.IGNORECASE):
            return line[:300]
    # GitHub splits a timeline event into text, an optional actor link and a reason link.
    if re.search(r'(?im)^[ \t]*(?:\[t\d+\] |- text: )?closed this as[ \t]*\n'
                 r'(?:[ \t]*\[e\d+\] link "[^"\n]+" href="[^"\n]+"[^\n]*\n)?'
                 r'[ \t]*(?:\[e\d+\] |- )link "completed"(?= |$)', text):
        return "closed this as completed"
    return ""


def github_links(text, kind):
    """A link to an actual issue or PR, plus the part of its row containing its comment count."""
    target = rf'(?:https://github\.com)?/fastapi/fastapi/{kind}/\d+\b'
    pattern = re.compile(r'(?:\[e\d+\] )?link "([^"\n]+)"(?: \[ref=(e\d+)\])?'
                         rf'(?: href="{target}|[^\n]{{0,100}}\n\s*- /url: {target})')
    matches = list(pattern.finditer(text))
    for i, match in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        yield match[2], match[1], text[match.end():min(end, match.end() + 2000)]


def issue_rows(text, belljar):
    if not belljar:
        return list(github_links(text, "issues"))
    return [(ref, name, detail) for ref, name, detail in re.findall(
        r'^[ \t]*(?:[+~] )?- \[(e\d+)\] link "([^"\n]+)"([^\n]*)', text, re.MULTILINE)
        if not NEVER_CLICK.match(name) and re.search(r'#\d+|\bcomments?\b|/issues/\d+', detail, re.IGNORECASE)]


def closed_issues(rows):
    issues = []
    for _, title, detail in rows[:5]:
        number = re.search(r'\b([\d,]+)\s+comments?\b', detail, re.IGNORECASE)
        if not number:
            return []
        issues.append({"title": title, "comments": int(number[1].replace(",", ""))})
    return issues


def github_answer(about, closed, rows, detail, pulls):
    titles = [row[1] for row in rows[:5]]
    prs = list(dict.fromkeys(name for _, name, _ in github_links(pulls, "pull")))
    if not prs:
        # Folded Belljar rows omit link addresses.
        prs = re.findall(r'^[ \t]*(?:[+~] )?- \[e\d+\] link "([^"\n]+)"[^\n]*#\d+[^\n]*\bopened\b', pulls, re.MULTILINE | re.IGNORECASE)
    return {"overview": overview(about), "closed_issues": closed, "page2_top5": titles,
            "first_issue": titles[0], "resolution": issue_resolution(detail, titles[0]), "open_prs": prs[:3]}


async def belljar_github(b: Belljar):
    about = b.text(await b.open(1, GITHUB_REPO, extract={"fields":["text"], "from_heading":"About", "limit":2}))
    query = {"fields":["results"], "contains":"fastapi/fastapi#", "limit":5}
    page = b.text(await b.act(2, [{"type": "navigate", "url": GITHUB_ISSUES}], "navigate",
                              extract={**query, "include_links":["Next", "Next Page"]}))
    issues = b.text(await b.read_results(2, limit=5)) if "call read_results" in page else page
    closed = closed_issues(issue_rows(issues, True))
    nxt = re.search(r'\[(e\d+)\] link "Next(?: Page)?"', page).group(1)
    r = await b.act(3, [{"type": "click", "ref": nxt}, {"type": "wait_for_text", "text": "Previous", "timeout_ms": 10000}], "Next",
                    extract={**query, "include_links":["Previous", "Previous Page"]})
    rows = issue_rows(b.text(r), True)
    if "Previous" not in b.text(r) or not rows:
        raise RuntimeError("missing page-two issue list")
    detail = b.text(await b.act(4, [{"type": "click", "ref": rows[0][0]}], "first issue"))
    pulls = b.text(await b.act(5, [{"type": "navigate", "url": GITHUB_PULLS}], "navigate",
                               extract={"fields":["results"], "contains":"opened", "limit":3}))
    return github_answer(about, closed, rows, detail, pulls)


async def first_flight_details(b: Belljar, step: int, text: str) -> str:
    """A clipped row must never make the next flight's details look like the first."""
    lead = re.search(r'(?m)^[ \t]*(?:[+~] )?- \[(e\d+)\] link "From [\d,]+ US dollars[^\n]*', text)
    if lead:
        row = lead[0]
        if 'button "Flight details' not in row:
            full = b.text(await b.read_results(step, limit=1))
            row = next((line for line in full.splitlines() if line.startswith(f'- [{lead[1]}] link ')), "")
        match = re.search(r'\[(e\d+)\] button "Flight details\b', row)
    else:
        # A page without folded rows uses the original standalone button format.
        match = re.search(r'\[(e\d+)\] button "Flight details\. Leaves', text)
    if not match:
        raise RuntimeError("cannot verify the first flight's details control")
    return match[1]


async def belljar_flights(b: Belljar, url: str):
    r = await b.open(1, url)
    r = await b.recover(1, r, "Flight details")
    if "Flight details" not in b.text(r):
        r = await b.act(1, [{"type": "wait_for_text", "text": "Flight details", "timeout_ms": 15000}], "wait")
    details = await first_flight_details(b, 1, b.text(r))
    r = await b.act(2, [{"type": "click", "ref": details}], "outbound details")
    select = re.search(r'\[(e\d+)\] button "Select flight"', b.text(r)).group(1)
    r = await b.act(3, [{"type": "click", "ref": select},
                        {"type": "wait_for_text", "text": "returning flights", "timeout_ms": 15000}], "outbound select")
    r = await b.recover(3, r, "Flight details")
    details = await first_flight_details(b, 3, b.text(r))
    r = await b.act(4, [{"type": "click", "ref": details}], "return details")
    row = re.search(r'\[(e\d+)\] clickable "Return', b.text(r)).group(1)
    r = await b.act(5, [{"type": "click", "ref": row},
                        {"type": "wait_for_text", "text": "Booking options", "timeout_ms": 20000}], "return select")
    r = await b.recover(5, r, "Booking options")   # the same recovery the Playwright driver gets at every step
    offers = re.findall(r'\[e\d+\] button "(Continue to book [^"]+)"( payment_control)?', b.text(r))
    return {"offers": [{"label": label, "payment_control": bool(mark)} for label, mark in offers]}


async def belljar_hotel(b: Belljar, url: str, room: str):
    r = await b.open(1, url)
    rates = re.search(r'\[(e\d+)\] button "View Rates for ' + re.escape(room), b.text(r)).group(1)
    r = await b.act(2, [{"type": "click", "ref": rates}], "rates")
    breakdown = re.search(r'\[(e\d+)\] button "price breakdown & policies"', b.text(r)).group(1)
    r = await b.act(3, [{"type": "click", "ref": breakdown}], "price breakdown")
    total = re.search(r"total: (€\d+(?:[.,]\d+)*)", b.text(r))
    return {"total": total.group(1) if total else None}


# ---- Playwright MCP ------------------------------------------------------------------------------------------------------------

class Playwright:
    """browser_navigate / browser_click / browser_snapshot / browser_wait_for. A ref that is not in the last page the agent saw costs
    a browser_snapshot (counted as ref-lookup overhead)."""

    def __init__(self, run: Run, client: Client):
        self.run, self.client, self.page = run, client, ""
        self.click_key = None

    async def call(self, step, tool, args, note=""):
        if tool in {"browser_click", "browser_navigate", "browser_snapshot"}:
            self.page = ""
        if tool == "browser_click" and "ref" in args:
            if self.click_key is None:
                tools = await self.client.list_tools() if hasattr(self.client, "list_tools") else []
                props = next((t.input_schema.get("properties", {}) for t in tools if t.name == tool), {})
                self.click_key = "target" if "target" in props and "ref" not in props else "ref"
            args = dict(args)
            args[self.click_key] = args.pop("ref")
        _, text = await self.run.call(self.client, step, tool, args, note)
        if text.lstrip().startswith("### Error"):
            raise RuntimeError(f"Playwright failed during {tool}")
        if tool in {"browser_click", "browser_navigate"} and "[Snapshot](" in text and "[ref=" not in text:
            return await self.call(step, "browser_snapshot", {}, "read linked snapshot")
        if "Page Snapshot" in text or "[ref=" in text:
            self.page = text
        return text

    async def ref(self, step, pattern, label):
        for attempt in range(4):
            if re.search(r"detected unusual traffic|verify (?:that )?you(?:'re| are) human", self.page, re.IGNORECASE):
                raise RuntimeError("verification required by the site")
            for one in pattern.split(" || "):   # alternatives, in order of preference
                m = re.search("(?:" + one + r")[^\n]*?\[ref=(e\d+)\]", self.page)
                if m:
                    return m.group(m.lastindex)
            if OOPS in self.page:
                await asyncio.sleep(20)
                reload_ref = re.search(r'button "Reload"[^\n]*?\[ref=(e\d+)\]', self.page)
                if reload_ref:
                    await self.call(step, "browser_click", {"element": "Reload", "ref": reload_ref.group(1)}, "reload")
                    continue
            if attempt:
                await self.call(step, "browser_wait_for", {"time": 3}, f"wait ({label})")
            await self.call(step, "browser_snapshot", {}, f"ref lookup ({label})")
        raise RuntimeError(f"no {label} on the page")

    async def close(self):
        await self.client.call_tool("browser_close", {}, raise_on_error=False)


async def playwright_github(p: Playwright):
    about = await p.call(1, "browser_navigate", {"url": GITHUB_REPO})
    page = await p.call(2, "browser_navigate", {"url": GITHUB_ISSUES})
    closed = closed_issues(issue_rows(page, False))
    nxt = await p.ref(3, r'link "Next(?: Page)?"', "Next")
    page = await p.call(3, "browser_click", {"element": "Next page", "ref": nxt}, "Next")
    rows = issue_rows(page, False)
    for attempt in range(3):
        if len(rows) >= 5 and "Previous" in page and closed and rows[0][1] != closed[0]["title"]:
            break
        if attempt:
            await p.call(3, "browser_wait_for", {"time": 2}, "wait (page two)")
        page = await p.call(3, "browser_snapshot", {}, "ref lookup (first issue)")
        rows = issue_rows(page, False)
    if not closed or "Previous" not in page or len(rows) < 5 or not rows[0][0] or rows[0][1] == closed[0]["title"]:
        raise RuntimeError("missing page-two issue list")
    try:
        detail = await p.call(4, "browser_click", {"element": f"Issue: {rows[0][1][:60]}", "ref": rows[0][0]}, "first issue")
    except GatewayRefusal:
        p.run.notes.append("Step 4 refused by the gateway. The resolution remains unverified.")
        detail = ""
    pulls = await p.call(5, "browser_navigate", {"url": GITHUB_PULLS})
    return github_answer(about, closed, rows, detail, pulls)


async def playwright_flights(p: Playwright, url: str):
    await p.call(1, "browser_navigate", {"url": url})
    await p.call(2, "browser_click", {"element": "Flight details (first outbound)",
                                      "ref": await p.ref(2, r'button "Flight details\. Leaves', "outbound details")}, "outbound details")
    await p.call(3, "browser_click", {"element": "Select flight",
                                      "ref": await p.ref(3, r'button "Select flight"', "Select flight")}, "outbound select")
    await p.call(4, "browser_click", {"element": "Flight details (first return)",
                                      "ref": await p.ref(4, r'button "Flight details\. Leaves', "return details")}, "return details")
    # The row's own link often carries no ref in the Playwright snapshot; its clickable box is the next line
    # (`generic [ref=eN] [cursor=pointer]`), which is what an agent would click.
    row = await p.ref(5, r'(?:button|link) "Select flight" || link "From \d[\d,]* US dollars round trip total'
                         r' || link "From \d[\d,]* US dollars round trip total[^\n]*\n\s*- generic', "return row")
    await p.call(5, "browser_click", {"element": "Select the return flight", "ref": row}, "return select")
    for attempt in range(3):
        if BOOKING_OFFER.search(p.page):
            break
        if attempt:
            await p.call(5, "browser_wait_for", {"time": 5}, "wait (booking)")
        await p.call(5, "browser_snapshot", {}, "ref lookup (booking)")
    return {"offers": [{"label": m[0]} for m in BOOKING_OFFER.finditer(p.page)]}


async def playwright_hotel(p: Playwright, url: str, room: str):
    await p.call(1, "browser_navigate", {"url": url})
    if "Access Denied" in p.page:
        p.run.notes.append("the site answered Access Denied (bot protection)")
        return {"total": None}
    await p.call(2, "browser_click", {"element": f"View Rates for {room}",
                                      "ref": await p.ref(2, r'button "View Rates for ' + re.escape(room), "rates")}, "rates")
    await p.call(3, "browser_click", {"element": "price breakdown & policies",
                                      "ref": await p.ref(3, r'button "price breakdown & policies"', "breakdown")}, "price breakdown")
    total = re.search(r"total: (€\d+(?:[.,]\d+)*)", p.page)
    return {"total": total.group(1) if total else None}


# ---- running ----------------------------------------------------------------------------------------------------------------

def belljar_command(explicit: str | None) -> list[str]:
    if explicit:
        return shlex.split(explicit)
    beside = Path(sys.executable).with_name("belljar-web-mcp")
    found = str(beside) if beside.exists() else shutil.which("belljar-web-mcp")
    if not found:
        raise SystemExit("belljar-web-mcp not found: install the package or pass --belljar-command")
    return [found]


def answer_complete(suite: str, answer: dict) -> bool:
    if not isinstance(answer, dict):
        return False

    def present(value):
        return isinstance(value, str) and bool(value.strip())

    def titles(items, count):
        return isinstance(items, list) and len(items) == count and all(map(present, items))

    if suite == "github":
        issues = answer.get("closed_issues")
        return (present(answer.get("overview")) and present(answer.get("resolution"))
                and titles(answer.get("page2_top5"), 5) and titles(answer.get("open_prs"), 3)
                and answer.get("first_issue") == answer["page2_top5"][0]
                and isinstance(issues, list) and bool(issues)
                and all(isinstance(i, dict) and present(i.get("title")) and type(i.get("comments")) is int
                        and i["comments"] >= 0 for i in issues))
    if suite == "hotel":
        return bool(re.fullmatch(r'€\d[\d,.]*', str(answer.get("total"))))
    offers = answer.get("offers")
    return (isinstance(offers, list) and bool(offers)
            and all(isinstance(o, dict) and BOOKING_OFFER.search(str(o.get("label"))) for o in offers))


def answers_agree(suite, left, right):
    if not all(answer_complete(suite, answer) for answer in (left, right)):
        return False
    if suite == "flights":
        def providers_and_prices(answer):
            return sorted((m[1].strip().casefold(), int(m[2].replace(",", ""))) for offer in answer["offers"]
                          if (m := BOOKING_OFFER.search(offer["label"])))
        return providers_and_prices(left) == providers_and_prices(right)
    return left == right


def comparison(suite, summaries):
    complete = bool(summaries) and all(s["finished"] and answer_complete(suite, s["answer"]) for s in summaries)
    agree = complete and all(answers_agree(suite, summaries[0]["answer"], s["answer"]) for s in summaries[1:])
    return {"suite": suite, "success": agree, "answers_agree": agree if len(summaries) > 1 else None,
            "finished": {s["server"]: s["finished"] for s in summaries}}


async def run_server(server: str, args, out: Path) -> dict:
    run = Run(server, out, args.chars_per_token, encoding=args.encoding)
    env = dict(os.environ)
    if server == "belljar":
        env.update(BELLJAR_SESSIONS="1", BELLJAR_SNAPSHOT_V3="1", BELLJAR_SITE_TOOLS="1", BELLJAR_SITE_NAVIGATE="1")
        command = belljar_command(args.belljar_command)
    else:
        command = shlex.split(args.playwright_command)
        if "--block-secrets=false" in command:
            run.notes.append("Docker MCP gateway secret scanner disabled for this run (--block-secrets=false)")
    finished, answer = False, None
    async with Client(StdioTransport(command=command[0], args=command[1:], env=env), timeout=240) as client:
        driver = Belljar(run, client, compact=env.get("BELLJAR_COMPACT") == "1") if server == "belljar" else Playwright(run, client)
        try:
            if args.suite == "github":
                answer = await (belljar_github(driver) if server == "belljar" else playwright_github(driver))
            elif args.suite == "flights":
                answer = await (belljar_flights(driver, args.flights_url) if server == "belljar" else
                                playwright_flights(driver, args.flights_url))
            else:
                answer = await (belljar_hotel(driver, args.hotel_url, args.hotel_room) if server == "belljar" else
                                playwright_hotel(driver, args.hotel_url, args.hotel_room))
            finished = answer_complete(args.suite, answer)
        except Exception as exc:  # noqa: BLE001 - a run that stops is reported with what it measured
            run.notes.append(f"stopped: {type(exc).__name__}: {str(exc)[:200]}")
        finally:
            await driver.close()
    summary = run.summary(finished, answer)
    (out / f"summary-{server}.json").write_text(json.dumps(summary, indent=1, ensure_ascii=False))
    return summary


def report(summaries: list[dict]) -> str:
    lines = ["| | " + " | ".join(s["server"] for s in summaries) + " |", "|---|" + "---|" * len(summaries)]
    encoding = summaries[0]["encoding"]
    tokens_label = f"Tokens ({encoding})" if encoding else "Est. tokens"
    for key, label in (("finished", "Finished"), ("calls", "Tool calls"), ("retries", "Retries"), ("chars", "Returned chars"), ("tokens", tokens_label),
                       ("cumulative_input_tokens", "Modeled cumulative input tokens"), ("wall_secs", "Wall-clock s")):
        lines.append(f"| {label} | " + " | ".join(f"{s[key]:,}" if isinstance(s[key], int) and not isinstance(s[key], bool)
                                                   else str(s[key]) for s in summaries) + " |")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--suite", choices=("github", "flights", "hotel"), default="github")
    parser.add_argument("--servers", default="belljar,playwright", help="comma-separated: belljar, playwright")
    parser.add_argument("--flights-url", help="flights suite: a Google Flights round-trip search address")
    parser.add_argument("--hotel-url", help="hotel suite: a booking-engine results address with dates and guests set")
    parser.add_argument("--hotel-room", help="hotel suite (required): the room whose rates to open, as the page names it")
    parser.add_argument("--belljar-command", help="launcher for the Belljar MCP server (default: belljar-web-mcp)")
    parser.add_argument("--playwright-command", default="docker mcp gateway run", help="launcher for the Playwright MCP server")
    counting = parser.add_mutually_exclusive_group()
    counting.add_argument("--chars-per-token", type=float, default=3.6)
    counting.add_argument("--encoding", choices=("o200k_base", "cl100k_base"), help="count with optional tiktoken")
    parser.add_argument("--repeat", type=int, choices=range(1, 11), default=1)
    parser.add_argument("--pause", type=float, default=0, help="seconds to wait before each server (rate-limited sites)")
    parser.add_argument("--out", type=Path, default=Path("benchmark-results"))
    args = parser.parse_args()
    if not math.isfinite(args.chars_per_token) or args.chars_per_token <= 0:
        parser.error("--chars-per-token must be finite and positive")
    if args.encoding:
        try:
            import tiktoken
        except ImportError:
            parser.error("--encoding requires tiktoken (uv run --with tiktoken python scripts/compare-mcp-tokens.py ...)")
        args.encoding = tiktoken.get_encoding(args.encoding)
    if args.suite == "flights" and not args.flights_url:
        parser.error("--suite flights needs --flights-url")
    if args.suite == "hotel" and not (args.hotel_url and args.hotel_room):
        parser.error("--suite hotel needs --hotel-url and --hotel-room")
    servers = [s.strip() for s in args.servers.split(",") if s.strip()]
    if not servers or len(set(servers)) != len(servers) or any(s not in ("belljar", "playwright") for s in servers):
        parser.error("--servers must list belljar, playwright or both")
    out = args.out / args.suite
    out.mkdir(parents=True, exist_ok=True)

    async def go():
        checks = []
        for trial in range(args.repeat):
            folder = out if args.repeat == 1 else out / f"run-{trial + 1:02d}"
            folder.mkdir(exist_ok=True)
            summaries = []
            for server in servers:
                if args.pause:
                    await asyncio.sleep(args.pause)
                summaries.append(await run_server(server, args, folder))
            print(report(summaries))
            checks.append(comparison(args.suite, summaries))
            for s in summaries:
                for note in s["notes"]:
                    print(f"- {s['server']}: {note}")
            if not checks[-1]["success"]:
                print("Incomplete observations or different answers. Review the saved results.")
        rate = sum(c["success"] for c in checks) / len(checks)
        (out / "comparison.json").write_text(json.dumps({"success_rate": rate, "runs": checks}, indent=2))
        print(f"Successful runs: {rate:.0%} of {len(checks)}")
        if rate != 1:
            raise SystemExit(1)

    asyncio.run(go())


if __name__ == "__main__":
    main()
