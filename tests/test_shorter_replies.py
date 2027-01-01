"""What a compact reply repeats. The first reply of a session says everything once; a later one leaves out only what has not changed,
never a warning, a refusal or a decision. And a site tool runs only when its current schema was really shown."""
import json
from copy import deepcopy

import pytest

from belljar_web.evidence import CLOSE_TAG
from belljar_web.session_limits import NAVIGATE_LIMIT, ShelfLife, low_budgets
from belljar_web.session_output import SHORT_POLICY, Told, compact_result
from belljar_web.session_tools import CONTENT_POLICY
from tests import test_tool_synth as fx
from tests.test_compact import call, client_for

harness = fx.harness
SCROLL = [{"type": "scroll", "direction": "down"}]
LIMITS = ShelfLife()
FULL = {"requests": 1990, "wire_bytes": 119_000_000, "connections": 395, "actions": 119, "typed_chars": 2000, "secrets": 6,
        "navigations": NAVIGATE_LIMIT, "wall_s": 590, "idle_s": 300}


@pytest.fixture
def compact(use_settings, harness):
    """A service as the Optimized profile sets it, with site tools."""
    def build(**kwargs):
        use_settings(BELLJAR_COMPACT="1", BELLJAR_SESSIONS="1", BELLJAR_SITE_NAVIGATE="1")
        service, container = harness(**kwargs)
        service.site_tools_flag = True
        return service, container
    return build


def relabelled(first, second):
    """The search form with the names of its first two fields given in this order, on the same page."""
    page = fx.session_page()
    for ident, name in (("e2", first), ("e3", second)):
        next(n for n in page["nodes"] if n["id"] == ident)["name"] = name
    return page


def without_evidence(reply):
    reply = deepcopy(reply)
    reply.get("snapshot", {}).pop("text", None)
    return len(json.dumps(reply, ensure_ascii=False))


async def test_the_first_reply_is_complete_and_later_ones_only_repeat_what_changed(compact):
    service, _ = compact(opened=fx.session_page(), script=[{}, {}, {}], wall_s=600, idle_s=300)
    async with client_for(service) as client:
        opened = await call(client, "browse_open", url=fx.FLIGHT_URL)
        assert opened["content_policy"] == CONTENT_POLICY and opened["available_site_tools"]
        assert set(opened["remaining"]) >= {"requests", "actions", "wall_s", "idle_s", "navigations"}
        sid = opened["session_id"]
        scrolled = await call(client, "browse_act", session_id=sid, actions=SCROLL)
        read = await call(client, "browse_extract", session_id=sid, extract={"fields": ["text"]})
        for later in (scrolled, read):
            assert later["content_policy"] == SHORT_POLICY and later["session_id"] == sid
            assert later["site_tool_names"] == [t["name"] for t in opened["available_site_tools"]]
            assert not {"available_site_tools", "remaining"} & set(later)
            assert later["snapshot"]["text"].endswith(CLOSE_TAG) and later["catalog_version"] and later["url"]
            assert without_evidence(later) < 700 and without_evidence(opened) > 2000
        assert len(scrolled["results"]) == 1 and scrolled["results"][0]["outcome"] == "done"
        whole = await call(client, "browse_act", session_id=sid, actions=SCROLL, snapshot="full")
        assert whole["content_policy"] == CONTENT_POLICY and whole["remaining"] and whole["available_site_tools"]
        closed = await call(client, "browse_close", session_id=sid)
        assert closed["status"] == "closed" and closed["content_policy"] == SHORT_POLICY


async def test_every_schema_comes_back_on_request_without_touching_the_page(compact):
    service, container = compact(opened=fx.session_page())
    async with client_for(service) as client:
        opened = await call(client, "browse_open", url=fx.FLIGHT_URL)
        query = {"session_id": opened["session_id"], "extract": {"fields": ["headings"], "limit": 1}}
        assert "available_site_tools" not in await call(client, "browse_extract", **query)
        again = await call(client, "browse_extract", **query, catalog_version="refresh")
        assert again["available_site_tools"] == opened["available_site_tools"] and not container.acts()
        for query in ({}, {"query": "flight"}):   # without extract the reply is brief, and still does what was asked
            again = await call(client, "browse_extract", session_id=opened["session_id"], **query, catalog_version="refresh")
            assert again["available_site_tools"] == opened["available_site_tools"]


@pytest.mark.parametrize("field,value", [
    ("decision", {"kind": "commit"}), ("stopped_reason", "payment"), ("handoff", {"state": "done"}), ("payment", {"ended_host_category": "x"}),
    ("guard_state", {"login": "complete"}),
])
def test_a_reply_that_stops_or_follows_a_human_step_is_never_shortened(field, value):
    told = Told(basics=True)
    out = {"status": "ok", "content_policy": CONTENT_POLICY, "remaining": dict(FULL), "network": {"requests": 4}, field: value}
    assert compact_result(deepcopy(out), told=told, limits=LIMITS) == out


def test_a_refusal_is_returned_as_it_is():
    out = {"status": "needs_user_decision", "content_policy": CONTENT_POLICY, "remaining": dict(FULL), "decision": {"kind": "commit"},
           "available_site_tools": []}
    assert compact_result(deepcopy(out), told=Told(basics=True), limits=LIMITS) == out


def test_warnings_failures_and_unknown_fields_stay_in_later_replies():
    out = {"status": "ok", "content_policy": CONTENT_POLICY, "remaining": {**FULL, "new_budget": 9}, "plan": {"next_batch_max": 3},
           "network": {"requests": 4, "failed_requests": 2, "content_may_be_incomplete": True, "new_counter": 1},
           "content_warning": "w", "background_policy": "b", "dropped_state_changes": 1, "dropped_state_changes_hint": "h", "new": "x"}
    small = compact_result(deepcopy(out), told=Told(basics=True), limits=LIMITS)
    assert small == {**out, "content_policy": SHORT_POLICY, "remaining": {"new_budget": 9},
                     "network": {k: v for k, v in out["network"].items() if k != "requests"}}


def test_a_session_whose_first_reply_was_a_decision_still_gets_everything_once():
    told = Told()
    compact_result({"status": "needs_user_decision", "content_policy": CONTENT_POLICY}, told=told, limits=LIMITS)
    out = {"status": "ok", "content_policy": CONTENT_POLICY, "remaining": dict(FULL)}
    assert compact_result(deepcopy(out), told=told, limits=LIMITS) == out
    assert "remaining" not in compact_result(deepcopy(out), told=told, limits=LIMITS)


@pytest.mark.parametrize("key,low,fine", [
    ("requests", 400, 1000), ("wire_bytes", 24_000_000, 100_000_000), ("connections", 80, 81), ("actions", 16, 17),
    ("typed_chars", 1999, 2000), ("navigations", 6, 7), ("secrets", 1, 2), ("wall_s", 180, 181),
])
def test_a_budget_is_shown_again_once_it_is_low(key, low, fine):
    used = {"navigations": NAVIGATE_LIMIT - 30}     # thirty pages so far, so one page costs little
    assert low_budgets({**FULL, **used, key: low}, LIMITS) == {key: low}
    assert low_budgets({**FULL, **used, key: fine}, LIMITS) == {}


def test_heavy_pages_show_the_request_budget_before_it_is_too_late():
    """Four pages that cost 400 requests each leave room for two and a half more."""
    four_pages = {**FULL, "navigations": NAVIGATE_LIMIT - 3}
    assert low_budgets({**four_pages, "requests": 1000}, ShelfLife(requests=2600)) == {"requests": 1000}
    assert low_budgets({**four_pages, "requests": 1000}, ShelfLife(requests=1400)) == {}


def test_what_one_call_can_use_up_is_shown_before_it_is_gone():
    # A raised typing limit: one call types at most 2,048 characters.
    assert low_budgets({**FULL, "typed_chars": 2048}, ShelfLife(typed_chars=4000)) == {"typed_chars": 2048}
    assert low_budgets({**FULL, "typed_chars": 2049}, ShelfLife(typed_chars=4000)) == {}
    # One page took 150 of the 400 connections, so 250 are not enough for two more.
    assert low_budgets({**FULL, "connections": 250}, LIMITS) == {"connections": 250}


def test_a_short_idle_limit_is_always_shown():
    assert low_budgets(dict(FULL, idle_s=60), ShelfLife(idle_s=60)) == {"idle_s": 60}


async def test_an_old_schema_never_fills_another_field(compact):
    """The page swaps the meaning of field_1. A brief reply names the tool only, so a call written from the old schema would type the
    departure city into the destination."""
    service, container = compact(opened=relabelled("Leaving from", "Going to"),
                                 script=[{"snapshot": relabelled("Going to", "Leaving from")}, {}])
    async with client_for(service) as client:
        opened = await call(client, "browse_open", url=fx.FLIGHT_URL)
        sid = opened["session_id"]
        changed = await call(client, "browse_act", session_id=sid, actions=SCROLL, extract={"fields": ["headings"], "brief": True})
        assert "flights.search_form" in changed["site_tool_names"]
        old = {"session_id": sid, "tool_name": "flights.search_form", "arguments": {"field_1": "Munich"}}
        refused = await call(client, "browse_site_tool", **old, catalog_version=changed["catalog_version"])
        assert refused["status"] == "site_tool_stale" and refused["reason"] == "schema_not_shown"
        form = next(t for t in refused["available_site_tools"] if t["name"] == "flights.search_form")
        assert form["input_schema"]["properties"]["field_1"]["title"] == "Going to"
        assert len(container.acts()) == 1, "nothing of the call reached the page"
        ran = await call(client, "browse_site_tool", **old)
        assert ran["status"] == "ok" and len(container.acts()) == 2, "shown now, so the next call runs"


async def test_a_batch_never_counts_as_having_shown_a_schema(compact):
    service, container = compact(opened=relabelled("Leaving from", "Going to"),
                                 script=[{"snapshot": relabelled("Going to", "Leaving from")}])
    async with client_for(service) as client:
        sid = (await call(client, "browse_open", url=fx.FLIGHT_URL))["session_id"]
        batch = await call(client, "browse_batch", session_id=sid, urls=[fx.FLIGHT_URL], extract={"fields": ["headings"]})
        assert batch["status"] == "ok" and batch["content_policy"] == SHORT_POLICY and batch["pages"][0]["remaining"]["requests"]
        refused = await call(client, "browse_site_tool", session_id=sid, tool_name="flights.search_form", arguments={"field_1": "Munich"})
        assert refused["reason"] == "schema_not_shown" and len(container.acts()) == 1


async def test_a_changed_form_is_sent_in_full_and_the_same_form_with_new_refs_is_not(compact):
    same = fx.session_page()
    for item in same["nodes"]:
        item["id"] = item["id"][0] + str(500 + int(item["id"][1:]))
    service, _ = compact(opened=fx.session_page(), script=[{"snapshot": same}, {"snapshot": relabelled("From", "To")}])
    async with client_for(service) as client:
        opened = await call(client, "browse_open", url=fx.FLIGHT_URL)
        reloaded = await call(client, "browse_act", session_id=opened["session_id"], actions=SCROLL)
        assert reloaded["catalog_version"] != opened["catalog_version"] and "available_site_tools" not in reloaded
        changed = await call(client, "browse_act", session_id=opened["session_id"], actions=SCROLL)
        assert "From" in json.dumps(changed["available_site_tools"]) and "site_tool_names" not in changed


async def test_reading_results_needs_no_schema(compact):
    service, container = compact(opened=fx.session_page())
    async with client_for(service) as client:
        opened = await call(client, "browse_open", url=fx.FLIGHT_URL, extract={"fields": ["headings"], "brief": True})
        rows = await call(client, "browse_site_tool", session_id=opened["session_id"], tool_name="page.read_results", arguments={})
        assert rows["status"] == "ok" and not container.acts()


async def test_after_a_human_step_everything_is_said_again(compact):
    service, _ = compact(opened=fx.session_page(), script=[{}])
    async with client_for(service) as client:
        sid = (await call(client, "browse_open", url=fx.FLIGHT_URL))["session_id"]
        assert service._states[sid].told.basics
        service._states[sid].wipe_page_history()
        assert service._states[sid].told == Told()


async def test_plain_sessions_keep_their_complete_replies(use_settings, harness):
    use_settings(BELLJAR_SESSIONS="1")
    service, _ = harness(opened=fx.session_page(), script=[{}])
    async with client_for(service) as client:
        sid = (await call(client, "browse_open", url=fx.FLIGHT_URL))["session_id"]
        later = await call(client, "browse_act", session_id=sid, actions=SCROLL)
        closed = await call(client, "browse_close", session_id=sid)
        assert later["content_policy"] == closed["content_policy"] == CONTENT_POLICY and later["remaining"]["requests"]
