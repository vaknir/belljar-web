"""Opt-in session presentation. All evidence comes from the host's classified, scrubbed snapshot."""

import json
import unicodedata
from dataclasses import replace
from itertools import groupby
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .snapshot import (
    MAX_NODES,
    NAME_RENDER_CHARS,
    Snapshot,
    _is_heading,
    _wrap,
    full_row,
    render_node,
    view_nodes,
)
from .tool_synth import result_groups

EXTRACT_CHARS = 8000


class Extract(BaseModel):
    """Select visible fields or use ["table"] alone for visible data rows with pagination. Match a literal substring ignoring case."""

    model_config = ConfigDict(extra="forbid", strict=True)
    fields: list[Literal["headings", "links", "buttons", "controls", "text", "results", "table"]] = Field(min_length=1, max_length=5)
    refs: list[Annotated[str, Field(pattern=r"^[et][0-9]{1,10}$")]] = Field(
        default_factory=list, max_length=12, description="Expand stored labels for these visible refs, without a page request.")
    records: bool = Field(default=False, description="Return JSON lines with ref, role and full stored text for individual nodes.")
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
    include_links: list[Annotated[str, Field(min_length=1, max_length=100)]] = Field(
        default_factory=list, max_length=5, description="Also return the first visible link for each exact label, e.g. Next.")

    @model_validator(mode="after")
    def check_passages(self):
        if self.terms and (self.fields != ["text"] or self.contains or self.any_of or self.refs or self.records
                           or self.from_heading or self.offset or self.include_links
                           or any(not term.strip() for term in self.terms)):
            raise ValueError("Use terms with text alone, without other filters.")
        return self

    @field_validator("fields")
    @classmethod
    def standalone_results(cls, fields):
        if "table" in fields and len(fields) != 1:
            raise ValueError("use table alone")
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


def _matches(snapshot, visible, fields, groups, query, *, mark_lists=False):
    if "table" in fields:
        # Never infer rows across frame, layout group or card boundaries.
        for _, nodes in groupby(visible, key=lambda n: (n.frame, n.card)):
            cells = [n for n in nodes if n.kind == "t" and n.tag == "td" and n.card is not None]
            if cells:
                yield " | ".join(render_node(_without_value(n), page_url=snapshot.url, indent=False) for n in cells)
        return
    if "results" in fields:
        grouped = set()
        for group, items in result_groups(visible, groups).items():
            for index in sorted(items):
                grouped.update(n.id for n in items[index])
                members = items[index]
                marker = f"[list {group} item {index+1}] " if mark_lists and any(n.card_runs for n in members) else ""
                yield marker + full_row([_without_value(n) for n in members], snapshot.url)
        if "text" not in fields:
            return
        visible = [n for n in visible if n.id not in grouped]
    for node in visible:
        if node.kind == "t":
            if "text" not in fields and not ("headings" in fields and _is_heading(node)):
                continue
        elif not ("controls" in fields or ("links" in fields and node.role == "link")
                  or ("buttons" in fields and node.role == "button")):
            continue
        clean = _without_value(node)
        line = render_node(clean, page_url=snapshot.url, indent=False,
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

    def matches_filter(line):
        folded = line.casefold()
        return needle in folded and (not terms or any(term in folded for term in terms))

    lines = []
    skipped = 0
    remaining = EXTRACT_CHARS - len(_wrap(snapshot.url, []))
    meta = {"mode": "extract", "truncated": snapshot.truncated, "omitted": snapshot.omitted}
    if snapshot.shadow_controls:
        meta["shadow_controls"] = snapshot.shadow_controls
    if "results" in fields and not groups:
        meta["results_unavailable"] = True
    visible = view_nodes(snapshot)
    if query.terms:
        # Only classified, visible, scrubbed evidence. No form values or link destinations.
        nodes = [n for n in visible if n.kind == "t" or n.role == "link"]
        labels = [(n.text if n.kind == "t" else n.name).casefold().replace("\xa0", " ").replace("\u202f", " ")
                  for n in nodes]
        if card_parts:
            nodes = [_card_view(n) for n in nodes]
        hits = []
        positions = []
        for term in query.terms:
            literal = term.casefold().replace("\xa0", " ").replace("\u202f", " ")
            hit = next((i for i, label in enumerate(labels) if literal in label), None)
            positions.append(hit)
            if hit is not None and hit not in hits:
                hits.append(hit)
        indexes = set()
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
        for key, omitted in (
            ("missing_term_indexes", [i for i, pos in enumerate(positions) if pos is None]),
            ("omitted_term_indexes", [i for i, pos in enumerate(positions) if pos is not None and pos not in indexes]),
        ):
            if omitted:
                meta[key] = omitted
        lines = [render_node(_without_value(nodes[i]), indent=False, href=False, name_chars=None)
                 for i in sorted(indexes)]
        return {**meta, "rows": len(lines), "text": _wrap(snapshot.url, lines)}
    links = []
    wanted = {label.casefold() for label in query.include_links}
    table = "table" in fields
    pagers = set()
    if table:
        if query.from_heading:
            heading = query.from_heading.casefold()
            start = next((i for i, n in enumerate(visible) if _is_heading(n) and n.text.casefold() == heading), len(visible))
            visible = visible[start:]
        wanted.difference_update(("next", "previous"))
        tables = {n.card[0] for n in visible if n.kind == "t" and n.tag == "td" and n.card is not None}
        if not tables:
            meta["table_unavailable"] = True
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
                line = render_node(_without_value(node), page_url=snapshot.url, indent=False)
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
    for line in _matches(snapshot, visible, fields, groups, query, mark_lists=card_parts and not needle and not terms):
        if not matches_filter(line):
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
    return {**meta, "rows": len(lines), "text": _wrap(snapshot.url, [*lines, *extra])}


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
