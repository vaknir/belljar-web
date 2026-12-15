"""Consent dialogs and shadow DOM, live (real container, real Chromium, production walker and guards).

The structure was diagnosed on a real shop's dialog: an ordinary LIGHT-DOM dialog appended at the end of the page, so its buttons were
in the snapshot but last, and the agent had no hint. Shadow roots are a different class (the walker does not enter them): there the agent must be
told it cannot see the dialog, and a card field inside one must still make the page a payment page.
"""

from pathlib import Path

from session_fixtures import ROUTES
from session_harness import (
    LIVE,
    make_service,
    page,
    ref_for,
    snapshot_text,
    use_fixtures,
)

from belljar_web import session_tools

pytestmark = LIVE
FIX = Path(__file__).resolve().parent / 'fixtures/session'


def fx(name):
    return {'body': (FIX / name).read_text()}


SHADOW = {
    **ROUTES,
    '/fx/consent-light': fx('consent_light.html'),
    '/fx/consent-shadow': fx('consent_shadow_open.html'),
    '/fx/consent-closed': fx('consent_shadow_closed.html'),
    '/fx/shadow-card': fx('shadow_card_field.html'),
    '/fx/shadow-plain': fx('shadow_plain.html'),
    '/fx/consent-target': page('<h1>Acme Widget 3000</h1><p>1,250 ש"ח</p>', 'Product'),
}


async def open_page(tmp_path, monkeypatch, path):
    use_fixtures(monkeypatch, SHADOW)
    service = make_service(tmp_path)
    return service, await service.open(f'https://example.com{path}')


async def close(service, opened):
    if opened.get('session_id'):
        await service.close(opened['session_id'])


async def test_a_light_dom_consent_dialog_is_obscured_with_a_hint_and_the_agent_can_reject_and_go_on(tmp_path, monkeypatch):
    service, opened = await open_page(tmp_path, monkeypatch, '/fx/consent-light')
    try:
        sid = opened['session_id']
        assert opened['status'] == 'ok'
        text = snapshot_text(opened)
        assert 'button "אישור"' in text and 'button "התאמת העדפות"' in text, 'the dialog controls ARE in the snapshot (at its end)'
        assert text.index('Acme Widget 3000') < text.index('התאמת העדפות')
        link = ref_for(opened, 'link "Acme Widget 3000 דגם"')
        blocked = await service.act(sid, [{'type': 'click', 'ref': link}])
        result = blocked['results'][0]
        assert result['error_kind'] == 'obscured' and result['covered_by']['role'] == 'dialog'
        assert result['covered_by']['controls'] >= 3 and result['covered_by']['hint'] == session_tools.COVER_HINT_CONTROLS
        assert 'privacy-preserving' in result['covered_by']['hint'] and 'Never accept all' in result['covered_by']['hint']
        # follow the hint: customize, reject every category, save
        custom = ref_for(opened, 'button "התאמת העדפות"')
        prefs = await service.act(sid, [{'type': 'click', 'ref': custom}], snapshot='full')
        assert prefs['status'] == 'ok', prefs['status']
        rejects = [line.split(']')[0].split('[')[1] for line in snapshot_text(prefs).splitlines() if '] radio "דחייה"' in line]
        assert len(rejects) == 2
        chosen = await service.act(sid, [{'type': 'click', 'ref': r} for r in rejects], snapshot='full')
        assert chosen['status'] == 'ok', (chosen['status'], chosen.get('decision'))
        saved = await service.act(sid, [{'type': 'click', 'ref': ref_for(chosen, 'button "שמירת הבחירה"')}], snapshot='full')
        assert saved['status'] == 'ok' and 'SAVED no/no' in saved['title'], saved['title']
        follow = await service.act(sid, [{'type': 'click', 'ref': ref_for(saved, 'link "Acme Widget 3000 דגם"')}], snapshot='full')
        assert follow['status'] == 'ok' and follow['url'].endswith('/fx/consent-target') and 'Widget 3000' in snapshot_text(follow)
    finally:
        await close(service, opened)


async def test_accept_all_in_a_consent_dialog_is_never_clicked_by_the_agent_it_is_a_decision(tmp_path, monkeypatch):
    service, opened = await open_page(tmp_path, monkeypatch, '/fx/consent-light')
    try:
        result = await service.act(opened['session_id'], [{'type': 'click', 'ref': ref_for(opened, 'button "אישור"')}])
        assert result['status'] == 'needs_user_decision' and result['decision']['reason'] == 'consent'
        assert 'Never accept all' in result['decision']['message']
        assert 'ACCEPTED' not in result['title']
    finally:
        await close(service, opened)


async def test_an_open_shadow_root_dialog_is_obscured_and_the_agent_is_told_it_cannot_see_the_controls(tmp_path, monkeypatch):
    service, opened = await open_page(tmp_path, monkeypatch, '/fx/consent-shadow')
    try:
        text = snapshot_text(opened)
        assert opened['status'] == 'ok' and 'Reject all' not in text and 'Accept all' not in text, 'the walker does not enter shadow roots'
        assert 'controls inside shadow roots are not listed' in text, text
        blocked = await service.act(opened['session_id'], [{'type': 'click', 'ref': ref_for(opened, 'link "Acme Widget 3000"')}])
        cover = blocked['results'][0]['covered_by']
        assert blocked['results'][0]['error_kind'] == 'obscured' and cover['shadow'] is True
        assert cover['hint'] == session_tools.COVER_HINT_LIMITATION and 'NOT visible' in cover['hint']
    finally:
        await close(service, opened)


async def test_a_closed_shadow_root_dialog_documents_the_limit_the_same_way(tmp_path, monkeypatch):
    service, opened = await open_page(tmp_path, monkeypatch, '/fx/consent-closed')
    try:
        assert opened['status'] == 'ok' and 'Reject all' not in snapshot_text(opened)
        blocked = await service.act(opened['session_id'], [{'type': 'click', 'ref': ref_for(opened, 'link "Acme Widget 3000"')}])
        cover = blocked['results'][0]['covered_by']
        assert blocked['results'][0]['error_kind'] == 'obscured' and cover['hint'] == session_tools.COVER_HINT_LIMITATION
        assert cover['shadow'] is False and cover['controls'] == 0, 'a closed root cannot even be detected: it just has no reachable controls'
    finally:
        await close(service, opened)


async def test_a_card_field_inside_nested_open_shadow_roots_still_makes_the_page_a_payment_page(tmp_path, monkeypatch):
    service, opened = await open_page(tmp_path, monkeypatch, '/fx/shadow-card')
    try:
        assert opened['status'] == 'needs_user_decision' and opened['decision']['reason'] == 'payment', opened['status']
        text = snapshot_text(opened)
        assert 'payment_control' in text or 'sensitive=payment' in text, text
    finally:
        await close(service, opened)


async def test_an_open_shadow_root_without_a_payment_field_does_not_make_a_payment_page(tmp_path, monkeypatch):
    service, opened = await open_page(tmp_path, monkeypatch, '/fx/shadow-plain')
    try:
        assert opened['status'] == 'ok', (opened['status'], opened.get('decision'))
        assert 'controls inside shadow roots are not listed' in snapshot_text(opened)
    finally:
        await close(service, opened)
