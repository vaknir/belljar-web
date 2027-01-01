"""Opt-in session presentation. All evidence comes from the host's classified, scrubbed snapshot."""

import json
import unicodedata
from dataclasses import replace
from itertools import groupby
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .reader import _spaces
from .snapshot import (
    MAX_NODES,
    NAME_RENDER_CHARS,
    Snapshot,
    _is_heading,
    _wrap,
    escape_text,
    full_row,
    render_node,
    view_nodes,
)
from .tool_synth import result_groups

EXTRACT_CHARS = 8000


class Extract(BaseModel):
    """Select visible fields or use ["table"] alone for visible data rows with pagination. Match a literal substring ignoring case."""

    model_config = ConfigDict(extra="forbid", strict=True)
    fields: list[Literal["headings", "links", "buttons", "controls", "text", "results", "table", "article"]] = Field(min_length=1, max_length=5)
    refs: list[Annotated[str, Field(pattern=r"^[et][0-9]{1,10}$")]] = Field(
        default_factory=list, max_length=12, description=(
            "Expand stored labels and complete link addresses for these visible refs, without a page request. "
            "Use it where a link shows href_omitted or a result row shows only a ref."))
    records: bool = Field(default=False, description=(
        "Return JSON lines with ref, role and full stored text (complete link address included) for individual nodes."))
    brief: bool = Field(default=False, description=(
        "Omit routine telemetry and return site_tool_names instead of schemas. "
        "Before using a tool, get its schema via browse_extract without brief or catalog_version."))
    from_heading: str = Field(default="", max_length=100, description="Start at the first exact visible heading, inclusive.")
    contains: str = Field(default="", max_length=100)
    terms: list[Annotated[str, Field(min_length=1, max_length=100)]] = Field(
        default_factory=list, max_length=12, description="For text and nearby link labels, use fields=['text'] and up to 12 phrases.")
    any_of: list[Annotated[str, Field(min_length=1, max_length=80)]] = Field(
        default_factory=list, max_length=5, description="Also require one of these literal substrings, ignoring case.")
    limit: int = Field(default=10, ge=1, le=50)
    offset: int = Field(default=0, ge=0, lt=MAX_NODES)
    columns: list[Annotated[str, Field(min_length=1, max_length=60)]] = Field(
        default_factory=list, max_length=20, description="Optional column headers to include when fields=['table'].")
    include_links: list[Annotated[str, Field(min_length=1, max_length=100)]] = Field(
        default_factory=list, max_length=5, description="Also return the first visible link for each exact label, e.g. Next.")

    @model_validator(mode="after")
    def check_passages(self):
        if self.columns and (self.fields != ["table"] or self.include_links or self.refs):
            raise ValueError("Use columns with table alone.")
        # Text already includes headings. Keep the same passage projection when
        # a caller explicitly names both, without permitting any new evidence.
        if self.terms and self.fields in (["text", "headings"], ["headings", "text"]):
            self.fields = ["text"]
        if self.terms and (self.fields != ["text"] or self.contains or self.any_of or self.refs or self.records
                           or self.from_heading or self.offset or self.include_links or self.columns
                           or any(not term.strip() for term in self.terms)):
            raise ValueError("Use terms with text alone, without other filters.")
        return self

    @field_validator("fields")
    @classmethod
    def standalone_results(cls, fields):
        if "table" in fields and len(fields) != 1:
            raise ValueError("use table alone")
        if "article" in fields and len(fields) != 1:
            raise ValueError("use article alone")
        if "results" in fields and len(fields) != 1 and sorted(fields) != ["results", "text"]:
            raise ValueError("use results alone, with include_links for navigation")
        return fields


def _without_value(node):
    return replace(node, value=None) if node.value is not None else node


def _card_view(node):
    """Separate adjacent DOM fragments in a disposable copy of a scrubbed link."""
    if not node.card_runs or node.sensitive or node.role != "link" or "[redacted]" in node.name:
        return node
    positions = [i for i, ch in enumerate(node.name) if not ch.isspace()]
    if len(positions) != sum(node.card_runs):
        return node
    parts = []
    start = 0
    for length in node.card_runs:
        stop = start + length
        piece = node.name[positions[start]:positions[stop - 1] + 1]
        # A sentence-ending period is not part of a number. Join a separator
        # only between digits, including when it occupies its own DOM span.
        offset = positions[start]
        separators = ",.٫٬"
        before = parts[-1] if parts else ""
        after = node.name[positions[start+1]] if start+1 < len(positions) else ""
        adjacent = start and positions[start-1] + 1 == offset
        numeric = adjacent and (before and before[-1].isdecimal() and piece[0] in separators
                                and after.isdecimal() and positions[start+1] == offset+1
                                or len(before) >= 2 and before[-2].isdecimal() and before[-1] in separators and piece[0].isdecimal())
        currency = (len(before) == 1 and unicodedata.category(before) == "Sc" and piece[0].isdecimal()
                    or before and before[-1].isdecimal() and len(piece) == 1 and unicodedata.category(piece) == "Sc")
        if numeric or currency:
            parts[-1] += node.name[positions[start-1]+1:offset] + piece
        else:
            parts.append(piece)
        start = stop
    return replace(node, name=" | ".join(parts)) if len(parts) >= 2 else node


def card_view(snapshot):
    """Read-only display copy. Guard checks and tool targeting keep the original."""
    if not snapshot or not any(n.card_runs for n in snapshot.nodes):
        return snapshot
    return replace(snapshot, nodes=tuple(_card_view(n) for n in snapshot.nodes))


_CELL_ROLES = frozenset({"cell", "gridcell", "columnheader", "rowheader"})
UNREADABLE_MIN = 5


def _reads_as_text(node):
    """Page words: a text node, or a focusable grid cell that holds no input. A cell is a control only to the keyboard."""
    return node.kind == "t" or (node.role in _CELL_ROLES and bool(node.name) and node.filled is None and node.value is None
                                and not (node.sensitive or node.sensitive_prefilter or node.contenteditable))


def _row_target(node, page_url):
    """Where a nameless link leads, as one kind of place: rows of a list open one page with different queries, or neighbours in one
    folder, on this site. Unlabelled icons in a header or footer do neither."""
    if (node.kind != "e" or node.role != "link" or node.href_kind != "valid"
            or node.name or node.desc or node.own_text or node.icons):
        return None
    try:
        here, there = urlsplit(page_url), urlsplit(node.href)
    except ValueError:
        return None
    if here.netloc != there.netloc:
        return None
    folder = there.path.rstrip("/").rpartition("/")[0]
    return (node.frame, there.path + "?" if there.query else folder) if there.query or folder else None


def unreadable_rows(nodes, page_url):
    """How many list or table rows show only a link without any words: the longest unbroken run of nameless links to different pages.
    The page drew rows here and their contents are missing from the snapshot, which must not look like an empty page."""
    best, run, kind = 0, set(), None
    for node in nodes:
        target = _row_target(node, page_url)
        if target is None or target != kind:
            run, kind = set(), target
        if target is not None:
            run.add(node.href)
            best = max(best, len(run))
    return best if best >= UNREADABLE_MIN else 0


def _cell_piece(node):
    """Compact scrubbed text of a single visible node inside a semantic table cell."""
    if node.sensitive:
        return "[redacted]"
    clean = _without_value(node)
    raw = ""
    if clean.kind == "t":
        raw = clean.text.strip()
    elif clean.role in {"link", "button"} or clean.name or clean.own_text:
        raw = (clean.name or clean.own_text).strip()
    if not raw:
        return ""
    return escape_text(raw).replace("|", "/")


def _table_rows(snapshot, visible, *, table_groups=frozenset(), header_map=None, wanted_columns=(), match=None):
    header_map = header_map or {}
    wanted = [c.casefold() for c in wanted_columns]
    # Never infer rows across frame, layout group or card boundaries.
    for (_, card), group_nodes in groupby(visible, key=lambda n: (n.frame, n.card)):
        if card is None:
            continue
        nodes = list(group_nodes)
        group_id = card[0]
        semantic = group_id in table_groups or any(n.cell is not None for n in nodes)
        if semantic:
            by_col: dict[int, list[str]] = {}
            unindexed: list[str] = []
            for n in nodes:
                piece = _cell_piece(n)
                if not piece:
                    continue
                if n.cell is not None:
                    bucket = by_col.setdefault(n.cell, [])
                    if not bucket or bucket[-1] != piece:
                        bucket.append(piece)
                else:
                    if not unindexed or unindexed[-1] != piece:
                        unindexed.append(piece)
            if not by_col and not unindexed:
                continue
            headers = header_map.get(group_id, ())
            if by_col:
                col_count = max(max(by_col) + 1, len(headers))
                indices = range(col_count)
                if wanted and headers:
                    picked = [i for i, h in enumerate(headers) if h.casefold() in wanted]
                    if picked:
                        indices = picked
                parts = [by_col.get(i, ()) for i in indices]
                if not any(parts):
                    continue
                line = " | ".join(" · ".join(cell) for cell in parts)
                if match:
                    # A name can span a link and a text node. Treat only our own
                    # intra-cell delimiters as spaces, after redaction and projection.
                    alias = " | ".join(" ".join(cell) for cell in parts) if any(len(c) > 1 for c in parts) else ""
                    if not match(line, alias):
                        continue
                yield line
            elif unindexed and not wanted:
                line = " | ".join(unindexed)
                if not match or match(line):
                    yield line
            continue
        # Legacy v3 fixtures: grouped text nodes tagged directly as <td>.
        cells = [n for n in nodes if n.kind == "t" and n.tag == "td"]
        if cells:
            line = " | ".join(render_node(_without_value(n), page_url=snapshot.url, indent=False) for n in cells)
            if not match or match(line):
                yield line


def _article_lines(visible, *, skip_to_h1=True):
    """Clean read-only prose and headings, skipping top nav chrome before the first H1."""
    nodes = visible
    if skip_to_h1:
        h1 = next((i for i, n in enumerate(nodes)
                   if n.kind == "t" and _is_heading(n) and dict(n.state).get("level") == 1), None)
        if h1 is not None:
            nodes = nodes[h1:]
    prev = None
    for node in nodes:
        if node.kind != "t" or node.frame_host is not None or node.sensitive:
            continue
        raw = node.text.strip()
        if not raw:
            continue
        text = escape_text(raw)
        if _is_heading(node):
            level = dict(node.state).get("level")
            hashes = "#" * (level if type(level) is int and 1 <= level <= 6 else 2)
            line = f"{hashes} {text}"
        else:
            line = text
        if line == prev:
            continue
        prev = line
        yield line


def _matches(snapshot, visible, fields, groups, query, *, skip=0, mark_lists=False, table_groups=frozenset(),
             header_map=None, table_filter=None):
    if "article" in fields:
        yield from _article_lines(visible, skip_to_h1=not query.from_heading)
        return
    if "table" in fields:
        yield from _table_rows(snapshot, visible, table_groups=table_groups, header_map=header_map,
                               wanted_columns=query.columns, match=table_filter)
        return
    if "results" in fields:
        grouped = set()
        for group, items in result_groups(snapshot, groups, visible).items():
            for index in sorted(items):
                grouped.update(n.id for n in items[index])
                if skip:
                    skip -= 1
                    continue
                members = items[index]
                marker = f"[list {group} item {index+1}] " if mark_lists and any(n.card_runs for n in members) else ""
                yield marker + full_row([_without_value(n) for n in members], snapshot.url)
        if "text" not in fields:
            return
        visible = [n for n in visible if n.id not in grouped]
    for node in visible:
        if node.kind == "t" or ("text" in fields and _reads_as_text(node)):
            if "text" not in fields and not ("headings" in fields and _is_heading(node)):
                continue
        elif not ("controls" in fields or ("links" in fields and node.role == "link")
                  or ("buttons" in fields and node.role == "button")):
            continue
        if skip:
            skip -= 1
            continue
        clean = _without_value(node)
        line = render_node(clean, page_url=snapshot.url, indent=False,
                           full_href=bool(query.refs or query.records or fields == {"links"}),
                           **({"name_chars": None} if query.refs or query.records or query.contains or query.any_of else {}))
        if query.records:
            yield json.dumps({"ref": node.id, "role": node.role or node.tag, "text": line},
                             ensure_ascii=False, separators=(",", ":"))
        else:
            yield line


def extract_snapshot(snapshot: Snapshot, query: Extract, *, groups: tuple[int, ...] = (),
                     card_parts: bool = False) -> dict:
    fields = set(query.fields)
    needle = query.contains.casefold()
    terms = tuple(term.casefold() for term in query.any_of)

    def matches_filter(line, alias=""):
        folded, other = line.casefold(), alias.casefold()
        return (needle in folded or needle in other) and (not terms or any(term in folded or term in other for term in terms))

    lines = []
    skipped = 0
    remaining = EXTRACT_CHARS - len(_wrap(snapshot.url, []))
    meta = {"mode": "extract", "truncated": snapshot.truncated, "omitted": snapshot.omitted}
    if snapshot.shadow_controls:
        meta["shadow_controls"] = snapshot.shadow_controls
    if "results" in fields and not groups:
        meta["results_unavailable"] = True
    visible = view_nodes(snapshot)
    if not query.refs and (unreadable := unreadable_rows(visible, snapshot.url)):
        meta["unreadable_rows"] = unreadable
        meta["hint"] = (f"Found {unreadable} rows or list items whose contents could not be read. This is not an empty page. "
                        "Report the gap and never infer the values.")
    if query.terms:
        # Only classified, visible, scrubbed evidence. No form values or link destinations.
        nodes = [n for n in visible if n.role == "link" or _reads_as_text(n)]
        labels = [_spaces((n.text if n.kind == "t" else n.name).casefold())
                  for n in nodes]
        if card_parts:
            nodes = [_card_view(n) for n in nodes]
        hits = []
        positions = []
        for term in query.terms:
            literal = _spaces(term.casefold())
            hit = next((i for i, label in enumerate(labels) if literal in label), None)
            positions.append(hit)
            if hit is not None and hit not in hits:
                hits.append(hit)
        indexes, lines = set(), {}
        for shift in (0, -1, 1, -2, 2):
            for hit in hits:
                i = hit + shift
                if i in indexes or not 0 <= i < len(nodes) or nodes[i].frame != nodes[hit].frame:
                    continue
                line = render_node(_without_value(nodes[i]), indent=False, href=False, name_chars=None)
                if len(indexes) >= query.limit or len(line) + 1 > remaining:
                    meta["truncated"] = True
                    continue
                remaining -= len(line) + 1
                indexes.add(i)
                lines[i] = line
        for key, omitted in (
            ("missing_term_indexes", [i for i, pos in enumerate(positions) if pos is None]),
            ("omitted_term_indexes", [i for i, pos in enumerate(positions) if pos is not None and pos not in indexes]),
        ):
            if omitted:
                meta[key] = omitted
        ordered = [lines[i] for i in sorted(indexes)]
        return {**meta, "rows": len(ordered), "text": _wrap(snapshot.url, ordered)}
    links = []
    wanted = {label.casefold() for label in query.include_links}
    table = "table" in fields
    if "article" in fields:
        meta["layout"] = "article"
    pagers = set()
    table_groups = frozenset(snapshot.layout.table_groups) if snapshot.layout else frozenset()
    header_map = dict(snapshot.layout.table_headers) if snapshot.layout else {}
    header_line = None
    if table:
        if query.from_heading:
            heading = query.from_heading.casefold()
            start = next((i for i, n in enumerate(visible) if _is_heading(n) and n.text.casefold() == heading), len(visible))
            visible = visible[start:]
        wanted.difference_update(("next", "previous"))
        tables = {
            n.card[0] for n in visible
            if n.card is not None and (n.card[0] in table_groups or n.cell is not None or (n.kind == "t" and n.tag == "td"))
        }
        only = next(iter(tables)) if len(tables) == 1 else None
        headers = header_map.get(only, ())
        if query.columns:
            names = [h.casefold() for h in headers]
            wanted_names = [c.casefold() for c in query.columns]
            if (only not in table_groups or len(set(wanted_names)) != len(wanted_names)
                    or any(not name.strip() or names.count(name) != 1 for name in wanted_names)):
                return {**meta, "columns_unavailable": True, "rows": 0,
                        "text": _wrap(snapshot.url, [])}
            selected = {names.index(name) for name in wanted_names}
        else:
            selected = set(range(len(headers)))
        if not tables:
            meta["table_unavailable"] = True
        else:
            meta["layout"] = "table"
            # Count rows with evidence for every requested cell, independently
            # of the page size. Missing and redacted values are never verified.
            seen_cells = {}
            for n in visible:
                if n.card is None or n.card[0] not in tables or n.cell is None:
                    continue
                if not n.sensitive and _cell_piece(n):
                    seen_cells.setdefault((n.frame, n.card), set()).add(n.cell)
            group_sizes = dict(snapshot.layout.groups) if snapshot.layout else {}
            total = sum(group_sizes.get(g, 0) for g in tables)
            if total and only in table_groups and selected:
                captured = sum(selected <= indices for indices in seen_cells.values())
                meta.update(captured_rows=captured, total_rows=total,
                            coverage="complete" if captured == total and not snapshot.truncated else "partial")
            elif total:
                meta.update(total_rows=total, coverage="partial")
            if headers:
                projected = [h for i, h in enumerate(headers) if i in selected]
                meta["table_headers"] = projected
                if query.offset == 0:
                    header_line = " | ".join(escape_text(h).replace("|", "/") for h in projected)
        for label in ("next", "previous"):
            matches = [node for node in visible if node.role in {"link", "button"}
                       and node.name.casefold() == label and node.page_group in tables]
            if len(tables) == 1 and len(matches) == 1 and not snapshot.truncated:
                wanted.add(label)
                pagers.add(matches[0].id)
            elif matches or len(tables) > 1:
                meta["pagination_ambiguous"] = True
    if wanted:
        for node in visible:
            if table and node.name.casefold() in {"next", "previous"} and node.id not in pagers:
                continue
            if (node.role == "link" or (table and node.role == "button")) and node.name.casefold() in wanted:
                line = render_node(_without_value(node), page_url=snapshot.url, indent=False, full_href=True)
                if len(line) + 1 > remaining:
                    meta["truncated"] = True
                    break
                remaining -= len(line) + 1
                links.append(line)
                wanted.remove(node.name.casefold())
                if not wanted:
                    break
    if not table and query.from_heading:
        heading = query.from_heading.casefold()
        start = next((i for i, n in enumerate(visible) if _is_heading(n) and n.text.casefold() == heading), len(visible))
        visible = visible[start:]
    if query.refs:
        visible = [n for n in visible if n.id in query.refs]
        if any(len(n.name) >= 500 for n in visible):
            meta["label_may_be_clipped"] = True
    # Keep literal matching on the original names for filters spanning fragments.
    if card_parts and not needle and not terms:
        visible = [_card_view(n) for n in visible]
    if header_line and len(header_line) + 1 < remaining:
        remaining -= len(header_line) + 1
    else:
        header_line = None
    # Article and table projections can suppress rows during formatting. Filters
    # also depend on the rendered line. Only skip early for structural selections.
    filtered = bool(needle or terms)
    if not filtered and not fields.intersection({"article", "table"}):
        skipped = query.offset
    for line in _matches(snapshot, visible, fields, groups, query, skip=skipped, mark_lists=card_parts and not filtered,
                         table_groups=table_groups, header_map=header_map,
                         table_filter=matches_filter if filtered and table else None):
        if filtered and not table and not matches_filter(line):
            continue
        if skipped < query.offset:
            skipped += 1
            continue
        if len(lines) == query.limit or len(line) + 1 > remaining:
            if lines:
                meta["next_offset"] = skipped + len(lines)
            else:
                meta["truncated"] = True
            break
        lines.append(line)
        remaining -= len(line) + 1
    if ((needle or terms) and fields == {"text"} and not lines and not query.offset and not query.records
            and any(matches_filter(line) for line in _matches(snapshot, visible, {"controls"}, groups, query))):
        meta["hint"] = ('Matching controls found in this snapshot. Repeat browse_extract with '
                        'fields=["controls"] and the same filter. No page reload needed.')
    extra = [link for link in links if link not in lines]
    out_lines = ([header_line, *lines] if header_line and lines else lines)
    if meta.get("truncated") and meta.get("coverage") == "complete":
        meta["coverage"] = "partial"
    return {**meta, "rows": len(lines), "text": _wrap(snapshot.url, [*out_lines, *extra])}


def changed_detail_refs(before: Snapshot, after: Snapshot) -> list[str]:
    """Point to newly visible long controls without returning any unsolicited page text."""
    if before.document_id != after.document_id or before.url != after.url:
        return []
    prior = {n.id: n.name for n in view_nodes(before)}
    return [n.id for n in view_nodes(after) if n.role in {"link", "button"}
            and len(n.name) > NAME_RENDER_CHARS and prior.get(n.id) != n.name][:3]


# Only routine telemetry. Failures, limits, redirects and unknown future fields stay visible.
_TELEMETRY = frozenset({"requests", "navigation_attempts", "api_responses", "wire_bytes", "tunnels_opened",
                        "tunnels_peak", "commit_ms", "readable_ms", "controls_ms", "ready_early",
                        "readiness_ms", "snapshot_ms"})


def compact_result(out: dict, known: str = "", *, refresh: bool = False, brief: bool = False) -> dict:
    """Only trim successful responses. Retain policy, budgets, refusals, network failures and action outcomes."""
    if out.get("status") != "ok":
        return out
    brief = (brief and not refresh and not out.get("decision") and not out.get("stopped_reason")
             and (out.get("snapshot") or {}).get("mode") == "extract")
    acknowledged = known and known == out.get("catalog_version") and not refresh
    if acknowledged:
        out.pop("available_site_tools", None)
        out.pop("available_pack_tools", None)
    elif brief and "available_site_tools" in out:
        out["site_tool_names"] = [tool["name"] for tool in out.pop("available_site_tools")]
    for field in ("decision", "stopped_reason", "results"):
        if not out.get(field):
            out.pop(field, None)
    if "network" in out:
        out["network"] = {k: v for k, v in out["network"].items() if v and not ((acknowledged or brief) and k in _TELEMETRY)}
    for result in out.get("results", []):
        if result.get("error_kind") is None:
            result.pop("error_kind", None)
    snap = out.get("snapshot")
    if snap:
        for field in ("delta_fallback", "omitted", "truncated"):
            if not snap.get(field):
                snap.pop(field, None)
    return out
