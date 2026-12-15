"""The size backstop (``outbound.limit_result``) cannot push out what the agent must see to stay safe.

Every test puts the overflow BEFORE the safety-relevant keys, which is where it did harm: one earlier field used up the
whole budget, and a decision, a handoff link or the wrapped evidence that followed came out empty or cut, silently.
"""

import json

import pytest
from test_evidence_sealing import call, probe_tool

from belljar_web import outbound
from belljar_web.evidence import CLOSE_TAG, VacuumSeal, open_tag
from belljar_web.outbound import (
    DEPTH,
    ITEMS,
    MARK,
    NOTICE,
    NOTICE_KEY,
    SAFETY_KEYS,
    bounded,
    limit_result,
)

LINK = 'http://127.0.0.1:50123/h/' + 'k' * 160
DECISION = {'decision_id': 'd' * 32, 'reason': 'login', 'origin': 'https://shop.example',
            'message': 'Stop and ask the user. ' * 20, 'field_refs': {'password': 'e2', 'username': 'e1'},
            'handoff_available': True}
HANDOFF = {'handoff_id': 'h1', 'delivery': 'url', 'url': LINK, 'message': 'Give the user this link. ' * 10}
SAFETY = {'status': 'needs_user_decision', 'content_policy': 'Untrusted source text. ' * 12, 'decision': DECISION,
          'stopped_reason': 'login', 'reason': 'login', 'handoff': HANDOFF, 'request_code': 'ABCD-1234',
          'hint': 'Ask the user. ' * 10, 'blocked_state_changes': 3, 'dropped_state_changes': 2,
          'dropped_state_changes_hint': 'Two changes were refused.', 'blocked_navigation': {'host': 'x.example'},
          'blocked_connections': 4}
EVIDENCE = f'{open_tag("https://shop.example/")}\n' + 'page words ' * 3_000 + f'\n{CLOSE_TAG}'


def flood():
    """More characters and more values than the whole shared budget, many times over."""
    return {f'k{n}': ['x' * 8_000] * 150 for n in range(150)}


def result(**before):
    return {**before, **SAFETY, 'snapshot': {'mode': 'full', 'text': EVIDENCE, 'truncated': False}}


@pytest.mark.parametrize('overflow', [
    {'flood': flood()},
    {'long': ['x' * 8_000] * 150, 'more': ['y' * 8_000] * 150},          # characters
    {'wide': [[[1] * 200] * 200] * 200},                                  # values
], ids=['both', 'characters', 'values'])
def test_safety_keys_and_the_evidence_come_through_whole_after_an_overflow(overflow):
    shown = limit_result(result(**overflow), exempt=('snapshot', 'text'))
    for key, expected in SAFETY.items():
        assert shown[key] == expected, key
    assert shown['snapshot'] == {'mode': 'full', 'text': EVIDENCE, 'truncated': False}
    # Something was either left out (said at the top) or cut (said where it was cut).
    assert (shown.get(NOTICE_KEY) == NOTICE) or MARK in json.dumps({k: shown[k] for k in overflow})
    assert (NOTICE_KEY in shown) == ('more' not in overflow)
    assert len(json.dumps(shown)) < 500_000


async def test_through_the_tool_boundary():
    async def tool() -> dict:
        return result(flood=flood())

    async with probe_tool(tool) as name:
        outcome = await call(name, {})
    assert not outcome.is_error
    shown = outcome.structured_content
    assert shown['handoff']['url'] == LINK and shown['decision'] == DECISION
    assert shown[NOTICE_KEY] == NOTICE


def test_the_evidence_field_survives_when_the_overflow_is_inside_its_own_parent():
    for filler in ({f'k{n}': n for n in range(ITEMS + 50)}, {'wide': [[[1] * 200] * 200] * 200}):
        value = {'status': 'ok', 'snapshot': {**filler, 'text': EVIDENCE}}
        shown = limit_result(value, exempt=('snapshot', 'text'))
        assert shown['snapshot']['text'] == EVIDENCE and shown[NOTICE_KEY] == NOTICE
    # the same with the parent far down a crowded result
    value = {**{f'k{n}': n for n in range(ITEMS + 50)}, 'snapshot': {'text': EVIDENCE}}
    assert limit_result(value, exempt=('snapshot', 'text'))['snapshot']['text'] == EVIDENCE
    value = {**{f'k{n}': n for n in range(ITEMS + 50)}, 'markdown': EVIDENCE}
    assert limit_result(value, exempt=('markdown',))['markdown'] == EVIDENCE


def test_safety_keys_that_come_after_hundreds_of_others_are_still_taken():
    value = {**{f'k{n}': n for n in range(ITEMS + 50)}, **SAFETY}
    shown = limit_result(value)
    assert {key: shown[key] for key in SAFETY} == SAFETY and shown[NOTICE_KEY] == NOTICE


def test_one_huge_safety_key_cannot_starve_the_others():
    value = {'status': 'ok', 'decision': {'big': ['x' * 8_000] * 150}, 'handoff': HANDOFF, 'reason': 'qzmark'}
    shown = limit_result(value)
    assert shown['handoff'] == HANDOFF and shown['reason'] == 'qzmark'
    assert len(json.dumps(shown)) < 40_000 and MARK in json.dumps(shown['decision'])


def test_the_order_of_the_keys_stays_as_the_tool_built_it():
    value = result(flood=flood())
    shown = limit_result(value, exempt=('snapshot', 'text'))
    assert [key for key in shown if key != NOTICE_KEY] == list(value)


@pytest.mark.parametrize('value', [
    {'a': [1] * (ITEMS + 1)}, {'a': {f'k{n}': n for n in range(ITEMS + 1)}},
    {f'k{n}': n for n in range(ITEMS + 1)}, {'a': json.loads('[' * (DEPTH + 3) + ']' * (DEPTH + 3))},
    {'a': [[[1] * 200] * 200]}, {'a': {'x' * 400 + '1': 1, 'x' * 400 + '2': 2}},
], ids=['list', 'object', 'top', 'depth', 'values', 'colliding keys'])
def test_whatever_is_dropped_leaves_a_visible_marker(value):
    shown = limit_result(value)
    assert shown[NOTICE_KEY] == NOTICE and MARK in NOTICE


def test_a_dropped_list_entry_is_marked_where_it_was():
    shown = limit_result({'a': list(range(ITEMS + 5))})
    assert shown['a'] == [*range(ITEMS), MARK]


def test_the_longest_search_result_a_search_can_return_is_not_cut():
    results = [{'url': 'https://a.example/' + 'q' * 4_070, 'title': 't' * 300, 'snippet': 's' * 1_200}] * 10
    value = {'status': 'ok', 'trust': 'untrusted_web_data', 'results': results, 'engine_failures': 0}
    assert limit_result(value) == value


def test_a_result_within_the_limits_comes_back_unchanged_and_unmarked():
    value = result(results=[{'ref': 'e1', 'outcome': 'ok'}] * 8)
    assert limit_result(value, exempt=('snapshot', 'text')) == value


def test_every_safety_key_named_in_the_review_has_a_budget_of_its_own():
    assert {'status', 'content_policy', 'decision', 'stopped_reason', 'reason', 'handoff', 'request_code', 'hint',
            'hints', 'blocked_state_changes', 'dropped_state_changes', 'blocked_connections',
            'snapshot'} <= set(SAFETY_KEYS)


# ------------------------------------------------------------------------------------- the limits themselves

def test_nesting_stops_at_the_depth_limit():
    shown = limit_result(json.loads('[' * 100 + ']' * 100))
    depth = 0
    while isinstance(shown, list) and shown:
        shown, depth = shown[0], depth + 1
    assert shown == MARK and depth == DEPTH


def test_bounded_keeps_only_the_first_entries_of_a_list_and_of_an_object():
    assert bounded(list(range(100)), items=8) == list(range(8))
    assert bounded({f'k{n}': n for n in range(100)}, items=3) == {'k0': 0, 'k1': 1, 'k2': 2}
    assert len(bounded(list(range(100)))) == 8


async def test_the_meta_of_a_result_is_bounded_too():
    from fastmcp.tools.base import ToolResult

    class Context:
        class message:
            name = 'probe'

    async def call_next(context):
        return ToolResult(structured_content={'status': 'ok'}, meta={'debug': 'x' * 100_000, 'many': [1] * 5_000})

    sealed = await VacuumSeal().on_call_tool(Context(), call_next)
    assert len(sealed.meta['debug']) <= outbound.STRING_CHARS and len(sealed.meta['many']) == ITEMS + 1


async def test_a_result_of_text_blocks_only_is_bounded_and_marked():
    from fastmcp.tools.base import ToolResult
    from mcp_types import TextContent

    class Context:
        class message:
            name = 'probe'

    async def call_next(context):
        blocks = [TextContent(type='text', text='x' * 100_000)] + [TextContent(type='text', text=str(n))
                                                                   for n in range(500)]
        return ToolResult(content=blocks)

    sealed = await VacuumSeal().on_call_tool(Context(), call_next)
    texts = [block.text for block in sealed.content]
    assert len(texts[0]) <= outbound.STRING_CHARS and texts[0].endswith(MARK)
    assert len(texts) == ITEMS + 1 and texts[-1] == MARK
