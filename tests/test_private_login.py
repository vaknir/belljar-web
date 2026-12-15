"""Private login channel: no credential value is part of a model-facing API."""
import json

import pytest
from handoff_fakes import ORIGIN, FakeClock, FakeEngine, FakeServer, FakeSink

from belljar_web.handoff import ApprovalGate, HandoffManager, ViewerPolicy
from belljar_web.private_login import (
    credential_offer,
    credential_values,
)

REQUEST = 'c_' + 'A' * 32
OFFER = {'request_id': REQUEST, 'origin': ORIGIN, 'fields': ['username', 'password']}


def test_contract_is_opt_in_and_rejects_unknown_fields_and_invalid_destinations():
    assert credential_offer(OFFER) == OFFER
    for change in ({'origin': 'http://example.com'}, {'origin': 'https://example.com/path'},
                   {'origin': 'https://127.0.0.1'}, {'fields': ['password', 'password']},
                   {'fields': ['code']}, {'request_id': 'short'}, {'value': 'secret'}):
        assert credential_offer({**OFFER, **change}) is None
    assert credential_values({'username': ' person ', 'password': ' p@ss '}, OFFER['fields'])
    for values in ({'password': 'x'}, {'username': 'u', 'password': ''},
                   {'username': 'u', 'password': 'x' * 1025}, {'username': 'u', 'password': '\ud800'},
                   {'username': 'u', 'password': 'x', 'selector': '#other'}):
        assert not credential_values(values, OFFER['fields'])


class Engine(FakeEngine):
    def __init__(self):
        super().__init__()
        self.requests, self.fills = [], []

    async def request_credentials(self, hid):
        self.requests.append(hid)

    async def fill_credentials(self, hid, request_id, values):
        self.fills.append((hid, request_id, dict(values)))


@pytest.fixture
async def login():
    engine, clock, sink = Engine(), FakeClock(), FakeSink()
    manager = HandoffManager(engine, reason='login', decision_origin=ORIGIN, clock=clock,
                             policy=ViewerPolicy(tick_s=0), server_factory=FakeServer, private_credentials=True)
    await manager.start()
    nonce, cookie = manager.open_page(None)
    assert manager.claim_viewer(sink, cookie)
    await manager.on_viewer_message(sink, json.dumps({'t': 'hello', 'nonce': nonce}))
    clock.advance(2)
    await manager.tick()
    yield manager, engine, clock, sink
    await manager.end('agent_closed')


async def send(manager, sink, **message):
    await manager.on_viewer_message(sink, json.dumps(message))


async def test_credentials_are_bound_to_one_offer_and_never_echoed(login, caplog):
    manager, engine, _, sink = login
    await send(manager, sink, t='credentials_request')
    assert engine.requests == [manager.hid]
    await manager._dispatch({'op': 'hv_credentials', 'status': 'offer', **OFFER})
    assert sink.last('credentials')['fields'] == OFFER['fields']
    values = {'username': 'private-user', 'password': 'synthetic-private-password'}
    await send(manager, sink, t='credentials_fill', request_id=REQUEST, values=values)
    await send(manager, sink, t='credentials_fill', request_id=REQUEST, values=values)
    assert engine.fills == [(manager.hid, REQUEST, values)], 'a replay never fills twice'
    evidence = json.dumps(sink.json) + repr(manager.status()) + caplog.text
    assert all(value not in evidence for value in values.values())


async def test_changed_origin_expiry_and_unrequested_offers_are_refused(login):
    manager, engine, clock, sink = login
    await manager._dispatch({'op': 'hv_credentials', 'status': 'offer', **OFFER})
    assert sink.last('credentials') is None
    await send(manager, sink, t='credentials_request')
    await manager._dispatch({'op': 'hv_credentials', 'status': 'offer', **OFFER, 'origin': 'https://evil.test'})
    assert sink.last('credentials')['status'] == 'refused'
    clock.advance(2)
    await send(manager, sink, t='credentials_request')
    await manager._dispatch({'op': 'hv_credentials', 'status': 'offer', **OFFER})
    clock.advance(61)
    await send(manager, sink, t='credentials_fill', request_id=REQUEST, values={'username': 'u', 'password': 'p'})
    assert engine.fills == []


async def test_navigation_or_disconnection_burns_the_private_offer(login):
    manager, engine, _, sink = login
    await send(manager, sink, t='credentials_request')
    await manager._dispatch({'op': 'hv_credentials', 'status': 'offer', **OFFER})
    await manager._dispatch({'op': 'hv_event', 'kind': 'nav', 'origin': ORIGIN})
    await send(manager, sink, t='credentials_fill', request_id=REQUEST, values={'username': 'u', 'password': 'p'})
    assert engine.fills == []
    await manager.release_viewer(sink)
    await send(manager, sink, t='credentials_request')
    assert len(engine.requests) == 1


async def test_sso_approval_and_feature_flag_are_enforced_before_requesting_fields(login):
    manager, engine, _, sink = login
    manager.approval = ApprovalGate('google', 'accounts.google.com')
    await send(manager, sink, t='credentials_request')
    assert engine.requests == []
    await send(manager, sink, t='sso', allow=True)
    await send(manager, sink, t='credentials_request')
    assert engine.requests == [manager.hid]
    for reason in ('captcha', 'otp'):
        unsupported = HandoffManager(engine, reason=reason, decision_origin=ORIGIN, private_credentials=True)
        assert not unsupported.private_credentials
        assert 'private_credentials' not in unsupported.boot_info()


async def test_credential_errors_never_echo_exception_text(login, caplog):
    manager, engine, _, sink = login
    secret = 'synthetic-exception-secret'

    async def broken_fill(*args):
        raise RuntimeError(secret)

    engine.fill_credentials = broken_fill
    await send(manager, sink, t='credentials_request')
    await manager._dispatch({'op': 'hv_credentials', 'status': 'offer', **OFFER})
    await send(manager, sink, t='credentials_fill', request_id=REQUEST, values={'username': 'u', 'password': secret})
    result = await manager.wait(2)
    assert result.fault == 'engine_error'
    assert secret not in caplog.text + repr(result) + json.dumps(sink.json)


def test_the_private_form_is_off_unless_the_setting_turns_it_on(use_settings):
    def manager(reason='login'):
        return HandoffManager(FakeEngine(), reason=reason, decision_origin=ORIGIN)

    assert manager().private_credentials is False
    use_settings(BELLJAR_SESSIONS='1', BELLJAR_LOGIN='handoff', BELLJAR_HANDOFF_CREDENTIALS='1')
    assert manager().private_credentials is True and manager('sso').private_credentials is True
    assert manager('captcha').private_credentials is False and manager('otp').private_credentials is False
