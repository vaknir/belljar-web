"""Opt-in session presentation. All evidence comes from the host's classified, scrubbed snapshot."""

from dataclasses import replace
from itertools import groupby
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .snapshot import (
    MAX_NODES,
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
    brief: bool = Field(default=False, description=(
        "Omit routine telemetry and return site_tool_names instead of schemas. "
        "Before using a tool, get its schema via browse_extract without brief or catalog_version."))
    from_heading: str = Field(default="", max_length=100, description="Start at the first exact visible heading, inclusive.")
    contains: str = Field(default="", max_length=100)
    limit: int = Field(default=10, ge=1, le=50)
    offset: int = Field(default=0, ge=0, lt=MAX_NODES)
    include_links: list[Annotated[str, Field(min_length=1, max_length=100)]] = Field(
        default_factory=list, max_length=5, description="Also return the first visible link for each exact label, e.g. Next.")

    @field_validator("fields")
    @classmethod
    def standalone_results(cls, fields):
        if "table" in fields and len(fields) != 1:
            raise ValueError("use table alone")
        if "results" in fields and len(fields) != 1:
            raise ValueError("use results alone, with include_links for navigation")
        return fields


def _without_value(node):
    return replace(node, value=None) if node.value is not None else node


def _matches(snapshot, visible, fields, groups):
    if "table" in fields:
        # Never infer rows across frame, layout group or card boundaries.
        for _, nodes in groupby(visible, key=lambda n: (n.frame, n.card)):
            cells = [n for n in nodes if n.kind == "t" and n.tag == "td" and n.card is not None]
            if cells:
                yield " | ".join(render_node(_without_value(n), page_url=snapshot.url, indent=False) for n in cells)
        return
    if "results" in fields:
        for items in result_groups(visible, groups).values():
            for index in sorted(items):
                yield full_row([_without_value(n) for n in items[index]], snapshot.url)
        return
    for node in visible:
        if node.kind == "t":
            if "text" not in fields and not ("headings" in fields and _is_heading(node)):
                continue
        elif not ("controls" in fields or ("links" in fields and node.role == "link")
                  or ("buttons" in fields and node.role == "button")):
            continue
        yield render_node(_without_value(node), page_url=snapshot.url, indent=False)


def extract_snapshot(snapshot: Snapshot, query: Extract, *, groups: tuple[int, ...] = ()) -> dict:
    fields = set(query.fields)
    needle = query.contains.casefold()
    lines = []
    skipped = 0
    remaining = EXTRACT_CHARS - len(_wrap(snapshot.url, []))
    meta = {"mode": "extract", "truncated": snapshot.truncated, "omitted": snapshot.omitted}
    if snapshot.shadow_controls:
        meta["shadow_controls"] = snapshot.shadow_controls
    if "results" in fields and not groups:
        meta["results_unavailable"] = True
    visible = view_nodes(snapshot)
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
    for line in _matches(snapshot, visible, fields, groups):
        if needle not in line.casefold():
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
    extra = [link for link in links if link not in lines]
    return {**meta, "rows": len(lines), "text": _wrap(snapshot.url, [*lines, *extra])}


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
