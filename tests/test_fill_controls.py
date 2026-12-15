"""fill_controls: several form fields in one browse_act action. The host expands it into the existing `type` (cleared,
never submitted) and `select` primitives, one per field, each judged by the guards; nothing new reaches the container.
Every field is judged before anything is typed: if one would be refused, that field gets its standard answer and no field
of the fill is typed."""

import pytest

from belljar_web import guards
from belljar_web.session_tools import MAX_ACTIONS, InvalidRequest, validate_actions
from tests import test_session_tools as base
from tests.test_session_tools import URL, node, snap, text

harness = base.harness

FORM = snap([node('e1', 'input', 'textbox', 'City', form=1), node('e2', 'input', 'textbox', 'Guests', form=1),
             node('e3', 'select', 'combobox', 'Cabin', form=1),
             node('e6', 'button', 'button', 'Search', input_type='submit', form=1, submit=True),
             text('t7', 'Find a flight')], url=URL + 'search')


def fill(*pairs):
    return {'type': 'fill_controls', 'fields': [{'ref': r, 'value': v} for r, v in pairs]}


def sent(container):
    return [f['action'] for f in container.acts()]


@pytest.mark.parametrize('fields', [
    [], 'x', [{'ref': 'e1'}], [{'ref': 'e1', 'value': ''}], [{'ref': 'e1', 'value': 'a\nb'}], [{'ref': 'e1', 'value': 'a\tb'}],
    [{'ref': 'e1', 'value': 'x' * 257}], [{'ref': 'x1', 'value': 'a'}], [{'ref': 'e1', 'value': 'a', 'submit': True}],
    [{'ref': 'e1', 'value': 'a'}, {'ref': 'e1', 'value': 'b'}], [{'ref': f'e{k}', 'value': 'a'} for k in range(1, MAX_ACTIONS + 2)],
])
def test_the_fields_are_validated_whole(fields):
    with pytest.raises(InvalidRequest):
        validate_actions([{'type': 'fill_controls', 'fields': fields}])


async def test_each_field_becomes_a_cleared_never_submitted_type_or_a_select_and_results_name_their_field(harness):
    service, container = harness(opened=FORM)
    opened = await service.open(URL)
    result = await service.act(opened['session_id'], [fill(('e1', 'Munich'), ('e3', 'Economy'), ('e2', '2'))])
    assert result['status'] == 'ok'
    assert sent(container) == [
        {'type': 'type', 'ref': 'e1', 'text': 'Munich', 'clear': True, 'submit': False, 'keys': False},
        {'type': 'select', 'ref': 'e3', 'option': 'Economy'},
        {'type': 'type', 'ref': 'e2', 'text': '2', 'clear': True, 'submit': False, 'keys': False}]
    assert [(r['outcome'], r['fill']) for r in result['results']] == [
        ('done', {'action': 0, 'field': 0}), ('done', {'action': 0, 'field': 1}), ('done', {'action': 0, 'field': 2})]
    assert result['remaining']['actions'] == opened['remaining']['actions'] - 3, 'one action of the budget per field'


@pytest.mark.parametrize('bad,expect', [
    (('e6', 'x'), 'action_failed'),                 # a button is not a field
    (('e99', 'x'), 'action_failed'),                # never issued
])
async def test_one_refused_field_means_nothing_of_the_fill_is_typed(harness, bad, expect):
    service, container = harness(opened=FORM)
    opened = await service.open(URL)
    result = await service.act(opened['session_id'], [fill(('e1', 'Munich'), bad, ('e2', '2'))])
    assert result['status'] == expect, result
    assert sent(container) == [], 'not even the fields before it'
    first = result['results'][0]
    assert first['ref'] == bad[0] and first['fill'] == {'action': 0, 'field': 1}
    assert [r['outcome'] for r in result['results'][1:]] == ['skipped', 'skipped']
    assert sorted(r['fill']['field'] for r in result['results']) == [0, 1, 2], 'every field is accounted for'


async def test_fill_mixes_with_other_actions_and_counts_against_the_batch_limit(harness):
    service, container = harness(opened=FORM)
    opened = await service.open(URL)
    sid = opened['session_id']
    result = await service.act(sid, [fill(('e1', 'Munich'), ('e2', '2')), {'type': 'click', 'ref': 'e6'}])
    assert [a['type'] for a in sent(container)][:2] == ['type', 'type']
    assert result['results'][2]['type'] == 'click' and 'fill' not in result['results'][2]
    too_many = [fill(*[(f'e{k}', 'a') for k in (1, 2, 3)]), *[{'type': 'scroll', 'direction': 'down'}] * (MAX_ACTIONS - 2)]
    assert (await service.act(sid, too_many))['status'] == 'invalid_request'


async def test_fill_follows_read_only_like_any_typing(harness):
    service, container = harness(opened=FORM)
    opened = await service.open(URL)
    state = service._states[opened['session_id']]
    state.login = guards.LOGIN_COMPLETE
    state.adopt(state.snapshot, transition=False)
    result = await service.act(opened['session_id'], [fill(('e1', 'Munich'))])
    assert result['status'] != 'ok' and sent(container) == []


def test_fill_controls_is_in_the_schema_with_its_field_shape():
    from belljar_web.session_tools import actions_json_schema

    variant = next(v for v in actions_json_schema()['items']['oneOf'] if v['properties']['type']['const'] == 'fill_controls')
    fields = variant['properties']['fields']
    assert fields['maxItems'] == MAX_ACTIONS and fields['items']['required'] == ['ref', 'value']
    assert fields['items']['additionalProperties'] is False


async def test_a_card_field_makes_the_page_a_payment_page_and_nothing_is_typed(harness):
    card = snap([node('e1', 'input', 'textbox', 'Name on card', form=1),
                 node('e5', 'input', 'textbox', 'Card number', form=1, autocomplete='cc-number', name_matches_payment=True)],
                url=URL + 'pay')
    service, container = harness(opened=card)
    opened = await service.open(URL)
    result = await service.act(opened['session_id'], [fill(('e1', 'Alice'), ('e5', '4242424242424242'))])
    assert result['status'] == 'needs_user_decision' and result['decision']['reason'] == 'payment'
    assert sent(container) == []


async def test_a_password_field_in_a_fill_is_the_login_decision_and_nothing_is_typed(harness):
    login = snap([node('e1', 'input', 'textbox', 'Email', form=2, autocomplete='username'),
                  node('e4', 'input', 'textbox', 'Password', input_type='password', form=2, autocomplete='current-password',
                       sensitive_prefilter=True)], url=URL + 'login')
    service, container = harness(opened=login)
    opened = await service.open(URL)
    result = await service.act(opened['session_id'], [fill(('e1', 'alice@example.com'), ('e4', 'hunter2'))])
    assert result['status'] == 'needs_user_decision' and result['decision']['reason'] == 'login'
    assert result['results'][0]['ref'] == 'e4' and sent(container) == [], 'the agent never types a password, nor the email before it'


async def test_with_a_fill_in_the_call_every_result_names_the_agents_own_action(harness):
    service, _container = harness(opened=FORM)
    opened = await service.open(URL)
    result = await service.act(opened['session_id'], [fill(('e1', 'Munich'), ('e2', '2')), {'type': 'scroll', 'direction': 'down'}])
    assert [r.get('fill', {}).get('action', r.get('action')) for r in result['results']] == [0, 0, 1]
    plain = await service.act(opened['session_id'], [{'type': 'scroll', 'direction': 'down'}])
    assert 'action' not in plain['results'][0], 'without a fill the results are unchanged'


async def test_a_select_option_longer_than_select_allows_is_an_invalid_request(harness):
    service, container = harness(opened=FORM)
    opened = await service.open(URL)
    result = await service.act(opened['session_id'], [fill(('e3', 'x' * 201))])
    assert result['status'] == 'invalid_request' and container.acts() == []
