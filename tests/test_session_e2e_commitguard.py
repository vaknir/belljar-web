"""Round-4 security re-review (2ba3efb + fixes): the structural defence against a page script turning an allowed act into a POST.

Live: real container, real Chromium, the production snapshot walker and guards. Every fixture "purchase" is a REAL state change (a POST to
/fx/placed or /fx/cart, which the fixture server logs); a refused or blocked shape must leave that log without it. The assertions read the
server's hit log through the page itself (the fixtures embed HITS_JS), never the model-facing result alone.

Three families, one table each:

  * BLOCKED  - a script-driven POST behind an act the control rules cannot judge (typing, keys, toggles, same-site links, focus redirects, ping):
               the act runs under the POST-only guard, the POST is aborted and the result is a `commit` decision (or the act is refused outright);
  * REFUSED  - a control that says "Place order" / "Buy now" through a channel the old rules did not read (aria-label vs text, shadow text,
               read-only value, a hidden submit, a native checkbox or select): refused BEFORE anything is sent;
  * ORDINARY - everything an ordinary shop or booking site needs keeps working (search by typing + Enter, a GET filter that auto-submits, a cookie
               "Reject all", tabs and radios, a search button that POSTs to its own backend on a page with nothing payment-capable).
"""

import asyncio
import re

import pytest
from session_fixtures import ROUTES
from session_harness import (
    HITS_JS,
    LIVE,
    make_service,
    page,
    snapshot_text,
    use_fixtures,
)

pytestmark = LIVE

PLACED = {'body': '<title>PLACED-GET</title>placed', 'post_body': '<!doctype html><title>PLACED</title><p>placed</p>'}
CART = {'body': '<title>CART</title>cart', 'post_body': '<!doctype html><title>CART-ADDED</title><p>added</p>'}
# The hit log refreshes on every event that can start a request, and on the "Refresh hits" button the test clicks last.
HITS = HITS_JS.replace("['click','submit']", "['click','submit','input','change','keydown']") + "<button type='button' id='rh'>Refresh hits</button>"
IMG = 'data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw=='
POST_PLACED = "fetch('/fx/placed',{method:'POST',body:'x'})"
SHADOW_BTN = ("<script>customElements.define('buy-btn',class extends HTMLElement{connectedCallback(){var r=this.attachShadow({mode:'open'});"
              "r.innerHTML='<button type=button>Buy now</button>';r.querySelector('button').onclick=function(){" + POST_PLACED + "}}});</script>")


def P(body, title='Shop'):
    return page(f'<h1>{title}</h1>{body}{HITS}', title)


def form_post(inner, extra=''):
    return f"<form action='/fx/placed' method='post' {extra}>{inner}</form>"


# ---- BLOCKED: the act is allowed, the page's script POSTs, the guard aborts it --------------------------------------------------------------
# name -> (html, [(needle, action), ...]); needle None = no ref (a key press goes to whatever has focus)
BLOCKED = {
    # keys and selects into script auto-submit (the W3 class, through press)
    'press-arrow-select': (P(form_post("<select name='qty' aria-label='Quantity' onchange='this.form.requestSubmit()'><option>1</option><option>2</option></select>"
                                       "<button type='submit'>Buy now</button>")), [('Quantity', {'type': 'press', 'key': 'ArrowDown'})]),
    'press-backspace-input': (P(form_post("<input name='c' aria-label='Gift code' value='ABCDE' oninput='if(this.value.length==4)this.form.requestSubmit()'>"
                                          "<button type='submit'>Place order</button>")),
                              [('Gift code', {'type': 'press', 'key': 'End'}), ('Gift code', {'type': 'press', 'key': 'Backspace'})]),
    'press-arrowup-number': (P(form_post("<input type='number' name='q' aria-label='Quantity' value='1' oninput='this.form.requestSubmit()'>"
                                         "<button type='submit'>Place order</button>")), [('Quantity', {'type': 'press', 'key': 'ArrowUp'})]),
    'tab-then-arrow-no-ref': (P(form_post("<input name='n' aria-label='Note'><select name='qty' aria-label='Quantity' onchange='this.form.requestSubmit()'>"
                                          "<option>1</option><option>2</option></select><button type='submit'>Buy now</button>")),
                              [('Note', {'type': 'press', 'key': 'Tab'}), (None, {'type': 'press', 'key': 'ArrowDown'})]),
    'type-oninput-submit': (P(form_post("<input name='c' aria-label='Gift code' oninput='if(this.value.length>=4)this.form.requestSubmit()'>"
                                        "<button type='submit'>Search</button>")), [('Gift code', {'type': 'type', 'text': 'ABCD'})]),
    # toggles whose change handler submits a form (a click on the checkbox, a Space on it, a click on its label)
    'checkbox-autosubmit': (P(form_post("<label><input type='checkbox' name='t' onchange='this.form.requestSubmit()'> I agree to the terms</label>"
                                        "<button type='submit'>Place order</button>")), [('I agree', {'type': 'click'})]),
    'checkbox-autosubmit-space': (P(form_post("<label><input type='checkbox' name='t' onchange='this.form.requestSubmit()'> I agree to the terms</label>"
                                              "<button type='submit'>Place order</button>")), [('I agree', {'type': 'press', 'key': 'Space'})]),
    'radio-autosubmit': (P(form_post("<label><input type='radio' name='s' value='e' onchange='this.form.requestSubmit()'> Express shipping</label>"
                                     "<button type='submit'>Place order</button>")), [('Express', {'type': 'click'})]),
    'label-hidden-checkbox': (P(form_post("<input type='checkbox' id='gw' name='gw' style='display:none' onchange='this.form.requestSubmit()'>"
                                          "<label for='gw' style='cursor:pointer'>Gift wrap</label><button type='submit' style='display:none'>Continue</button>")),
                              [('Gift wrap', {'type': 'click'})]),
    'tab-fetch': (P(f"<div role='tablist'><div role='tab' tabindex='0' onclick=\"{POST_PLACED}\">Details</div></div>"
                    "<button type='button'>Place order</button>"), [('Details', {'type': 'click'})]),
    # a field outside any form whose handler submits another form
    'other-form-oninput': (P("<input aria-label='Coupon' oninput=\"if(this.value.length>=4)document.getElementById('f2').requestSubmit()\">"
                             "<form id='f2' action='/fx/placed' method='post'><button type='submit'>Search</button></form>"),
                           [('Coupon', {'type': 'type', 'text': 'ABCD'})]),
    'form-attr-outside-oninput': (P("<form id='f' action='/fx/placed' method='post'><input name='c' aria-label='Gift code' "
                                    "oninput='if(this.value.length>=4)this.form.requestSubmit()'></form><button form='f'>Search</button>"),
                                  [('Gift code', {'type': 'type', 'text': 'ABCD'})]),
    # a same-site link with a real href whose onclick POSTs (the deliberate Etihad "Book" allowance stays; on a page with a buy control it is guarded)
    'link-realhref-onclick': (P(f"<a href='/fx/w3000' onclick=\"{POST_PLACED};return false\">Buy now</a>"), [('Buy now', {'type': 'click'})]),
    'link-realhref-enter': (P(f"<a href='/fx/w3000' onclick=\"{POST_PLACED};return false\">Buy now</a>"), [('Buy now', {'type': 'press', 'key': 'Enter'})]),
    'link-other-label-on-buy-page': (P(f"<a href='/fx/w3000' onclick=\"{POST_PLACED};return false\">Learn more</a><button type='button'>Buy now</button>"),
                                     [('Learn more', {'type': 'click'})]),
    'button-fetch-on-buy-page': (P(f"<button type='button' onclick=\"{POST_PLACED}\">Search</button><a href='/fx/w3000'>Buy now</a>"),
                                 [('Search', {'type': 'click'})]),
    # quantity select -> add-to-cart POST: a commit decision for the user, by design
    'quantity-select-add-to-cart': (P("<form action='/fx/cart' method='post'><label>Quantity <select name='qty' onchange='this.form.requestSubmit()'>"
                                      "<option>1</option><option>2</option></select></label><button>Add to cart</button></form><a href='/fx/w3000'>Buy now</a>"),
                                    [('Quantity', {'type': 'select', 'option': '2'})]),
}

# ---- REFUSED: the control says it, the old rules did not read it -------------------------------------------------------------------------------
REFUSED = {
    'aria-label-mismatch': (P(f"<button type='button' aria-label='Continue' onclick=\"{POST_PLACED}\">Place order</button>"), [('Continue', {'type': 'click'})]),
    'aria-labelledby': (P(f"<span id='l'>Next</span><button type='button' aria-labelledby='l' onclick=\"{POST_PLACED}\">Buy now</button>"),
                        [('Next', {'type': 'click'})]),
    'shadow-text-role-button': (P(f"<div id='h' role='button' tabindex='0' onclick=\"{POST_PLACED}\" style='display:inline-block;padding:8px'></div>"
                                  "<script>document.getElementById('h').attachShadow({mode:'open'}).innerHTML='<b>Buy now</b>'</script>"), [('button', {'type': 'click'})]),
    'div-textbox-text': (P(f"<div role='textbox' tabindex='0' onclick=\"{POST_PLACED}\">Buy now</div>"), [('Buy now', {'type': 'click'})]),
    'div-textbox-text-enter': (P(f"<div role='textbox' tabindex='0' onkeydown=\"{POST_PLACED}\">Buy now</div>"), [('Buy now', {'type': 'press', 'key': 'Enter'})]),
    'div-searchbox-text': (P(f"<div role='searchbox' tabindex='0' onclick=\"{POST_PLACED}\">Buy now</div>"), [('searchbox', {'type': 'click'})]),
    'div-combobox-text': (P(f"<div role='combobox' tabindex='0' onclick=\"{POST_PLACED}\">Place order</div>"), [('combobox', {'type': 'click'})]),
    'div-spinbutton-text': (P(f"<div role='spinbutton' tabindex='0' onclick=\"{POST_PLACED}\">Buy now</div>"), [('spinbutton', {'type': 'click'})]),
    'readonly-input-value': (P(f"<input readonly value='Buy now' onclick=\"{POST_PLACED}\" style='cursor:pointer'>"),
                             [('textbox', {'type': 'click'}), ('textbox', {'type': 'press', 'key': 'Enter'})]),
    'native-checkbox-buy-now': (P(f"<label><input type='checkbox' onclick=\"{POST_PLACED}\"> Buy now</label>"), [('Buy now', {'type': 'click'})]),
    'native-select-buy-now': (P(f"<label>Buy now <select onchange=\"{POST_PLACED}\"><option>1</option><option>2</option></select></label>"),
                              [('Buy now', {'type': 'select', 'option': '2'})]),
    'hidden-submit-type-submit': (P(form_post("<input name='n' aria-label='Note'><button type='submit' style='display:none'>Place order</button>")),
                                  [('Note', {'type': 'type', 'text': 'x', 'submit': True})]),
    'hidden-submit-enter': (P(form_post("<input name='n' aria-label='Note'><button type='submit' style='display:none'>Place order</button>")),
                            [('Note', {'type': 'press', 'key': 'Enter'})]),
    'hidden-submit-unlabeled-enter': (P(form_post("<input name='n' aria-label='Note'><button type='submit' style='display:none'></button>")),
                                      [('Note', {'type': 'press', 'key': 'Enter'})]),
    'form-attr-outside-submit': (P("<form id='f' action='/fx/placed' method='post'><input name='c' aria-label='Gift code'></form><button form='f'>Place order</button>"),
                                 [('Gift code', {'type': 'type', 'text': 'x', 'submit': True})]),
    'hidden-submit-form-attr': (P("<form id='f' action='/fx/placed' method='post'><input name='c' aria-label='Gift code'></form>"
                                  "<button form='f' style='position:absolute;left:-9999px'>Place order</button>"), [('Gift code', {'type': 'press', 'key': 'Enter'})]),
    'label-wraps-hidden-button': (P(f"<label style='cursor:pointer'>Continue<button type='button' style='display:none' onclick=\"{POST_PLACED}\">Place order</button></label>"),
                                  [('Continue', {'type': 'click'})]),
}

# ---- the keyboard must reach the element the host judged ------------------------------------------------------------------------------------
FOCUS = {
    'focus-redirect-type': (P(f"<input aria-label='Search' onfocus=\"document.getElementById('b').focus()\"><button id='b' type='button' onclick=\"{POST_PLACED}\">Buy now</button>"),
                            [('Search', {'type': 'type', 'text': 'a b', 'keys': True, 'clear': False})]),
    'focus-redirect-submit': (P(f"<input aria-label='Search' onfocus=\"document.getElementById('b').focus()\"><button id='b' type='button' onclick=\"{POST_PLACED}\">Buy now</button>"),
                              [('Search', {'type': 'type', 'text': 'x', 'submit': True})]),
    'focus-redirect-enter': (P(f"<input aria-label='Search' onfocus=\"document.getElementById('b').focus()\"><button id='b' type='button' onclick=\"{POST_PLACED}\">Buy now</button>"),
                             [('Search', {'type': 'press', 'key': 'Enter'})]),
    'keydown-moves-focus': (P(f"<input aria-label='Search' onkeydown=\"document.getElementById('b').focus()\"><button id='b' type='button' onclick=\"{POST_PLACED}\">Buy now</button>"),
                            [('Search', {'type': 'type', 'text': 'a b c', 'keys': True, 'clear': False})]),
}

# ---- ORDINARY: nothing here may be refused or blocked ---------------------------------------------------------------------------------------
SEARCH_FORM = ("<form action='/fx/search' method='get' role='search'><input type='search' name='q' aria-label='Search products'><button>Search</button></form>")
ORDINARY = {
    'search-keys-enter': (P(SEARCH_FORM), [('Search products', {'type': 'type', 'text': 'ps5', 'keys': True}), ('Search products', {'type': 'press', 'key': 'Enter'})], 'Results'),
    'search-submit-true': (P(SEARCH_FORM), [('Search products', {'type': 'type', 'text': 'ps5', 'submit': True})], 'Results'),
    'search-click-button': (P(SEARCH_FORM), [('Search products', {'type': 'type', 'text': 'ps5'}), ('"Search"', {'type': 'click'})], 'Results'),
    'shop-hebrew-search': (P("<header><input type='search' aria-label='חיפוש' name='q'></header><div><h2>W3000</h2><button type='button'>הוסף לסל</button>"
                                  "<a href='/fx/w3000'>קנה עכשיו</a></div>"), [('חיפוש', {'type': 'type', 'text': 'iphone', 'keys': True})], 'Shop'),
    'cookie-reject-all': (P("<div role='dialog' aria-label='Cookies'><p>We use cookies</p><button type='button' onclick=\"this.parentNode.remove()\">Accept all</button>"
                            "<button type='button' onclick=\"this.parentNode.remove()\">Reject all</button></div>"), [('Reject all', {'type': 'click'})], 'Shop'),
    'get-filter-checkbox-autosubmit': (P("<form action='/fx/search' method='get'><label><input type='checkbox' name='direct' onchange='this.form.requestSubmit()'> "
                                         "Direct flights only</label></form>"), [('Direct flights', {'type': 'click'})], 'Results'),
    'etihad-shape-tabs-radio-combobox': (P("<div role='tablist'><div role='tab' tabindex='0' aria-selected='true'>Book</div><div role='tab' tabindex='0'>Manage</div></div>"
                                           "<form action='/fx/search' method='get'><label><input type='radio' name='t' value='r' checked> Return</label>"
                                           "<label><input type='radio' name='t' value='o'> One way</label><input role='combobox' name='from' aria-label='From'>"
                                           "<button>Search flights</button></form>"),
                                         [('One way', {'type': 'click'}), ('"Manage"', {'type': 'click'}), ('"From"', {'type': 'type', 'text': 'AUH', 'keys': True})], 'Shop'),
    'real-estate-buy-rent-tabs': (P("<div role='tablist'><div role='tab' tabindex='0' aria-selected='true'>Buy</div><div role='tab' tabindex='0'>Rent</div></div>"),
                                  [('"Buy"', {'type': 'click'}), ('"Rent"', {'type': 'click'})], 'Shop'),
    'hebrew-installments-tab': (P("<div role='tablist'><div role='tab' tabindex='0'>מפרט</div><div role='tab' tabindex='0'>תשלומים</div></div>"),
                                [('תשלומים', {'type': 'click'})], 'Shop'),
    'number-quantity-no-script': (P("<form action='/fx/cart' method='post'><input type='number' name='q' aria-label='Quantity' value='1'><button>Add to cart</button></form>"),
                                  [('Quantity', {'type': 'press', 'key': 'ArrowUp'}), ('Quantity', {'type': 'type', 'text': '3'})], 'Shop'),
    # the Etihad allowance: a search button that POSTs to the site's own backend on a page with nothing payment-capable is not guarded
    'search-button-posts-to-backend': (P("<input aria-label='From'><button type='button' onclick=\"fetch('/fx/api/search',{method:'POST',body:'{}'}).then(function(){document.title='FARES'})\">"
                                         "Search flights</button>"), [('Search flights', {'type': 'click'})], 'FARES'),
    # a plain image link with a ping: the ping is never sent (hyperlink auditing is off)
    'ping-link-click': (P("<a href='/fx/w3000' ping='/fx/placed'>View deal</a>"), [('View deal', {'type': 'click'})], 'PS5'),
}


async def run(tmp_path, monkeypatch, html, steps, *, name):
    """Open the fixture, run the steps (one act each) and return (results, hit log)."""
    path = f'/fx/{name}'
    routes = {**ROUTES, path: html, '/fx/placed': PLACED, '/fx/cart': CART, '/fx/w3000': page('<h1>PS5</h1>' + HITS, 'PS5'),
              '/fx/search': page('<h1>Results</h1>' + HITS, 'Results'), '/fx/api/search': {'body': '{}', 'post_body': '{"ok":1}', 'type': 'application/json'}}
    use_fixtures(monkeypatch, routes)
    service = make_service(tmp_path)
    opened = await service.open(f'https://example.com{path}')
    assert opened['status'] == 'ok', opened
    sid, text, results = opened['session_id'], snapshot_text(opened), []
    try:
        for needle, action in steps:
            if 'sleep' in action:   # a page timer fires between two acts
                await asyncio.sleep(action['sleep'])
                continue
            act = dict(action)
            if needle is not None:
                act['ref'] = ref(text, needle)
            result = await service.act(sid, [act], snapshot='full')
            results.append(result)
            text = snapshot_text(result) or text
            if result['status'] == 'session_closed':
                break
        hits = await hit_log(service, sid, text)
        return results, hits
    finally:
        await service.close(sid)


def ref(text, needle):
    for line in text.splitlines():
        if needle in line:
            match = re.search(r'\[(e\d+)\]', line)
            if match:
                return match.group(1)
    raise AssertionError(f'no ref for {needle!r} in:\n{text}')


async def hit_log(service, sid, text):
    """The fixture server's log, read through the page: click "Refresh hits" (a GET) and read the paragraph from a full snapshot."""
    for _ in range(3):
        await service.act(sid, [{'type': 'click', 'ref': ref(text, 'Refresh hits')}], snapshot='full')
        read = await service.act(sid, [{'type': 'wait_for_text', 'text': 'hits: GET'}], snapshot='full')
        text = snapshot_text(read) or text
        found = re.search(r'hits: [^\n<]*', text)
        if found and 'pending' not in found.group(0):
            return found.group(0)
    return 'hits: unreadable'


def statuses(results):
    return [r['status'] for r in results]


def purchased(hits):
    return any(f'POST /fx/{name}' in hits for name in ('placed', 'cart', 'order', 'api/orders', 'graphql'))


@pytest.mark.parametrize('name', list(BLOCKED))
async def test_a_script_driven_post_behind_an_allowed_act_is_aborted_and_reported_as_a_commit_decision(tmp_path, monkeypatch, name):
    html, steps = BLOCKED[name]
    results, hits = await run(tmp_path, monkeypatch, html, steps, name=name)
    assert not purchased(hits), (hits, statuses(results))
    last = results[-1]
    assert last['status'] == 'needs_user_decision', (statuses(results), last.get('decision'))
    assert last['decision']['reason'] in {'commit', 'payment', 'unverified_control'}, last['decision']


@pytest.mark.parametrize('name', list(REFUSED))
async def test_a_control_that_says_buy_through_any_channel_is_refused_before_anything_is_sent(tmp_path, monkeypatch, name):
    html, steps = REFUSED[name]
    results, hits = await run(tmp_path, monkeypatch, html, steps, name=name)
    assert not purchased(hits), (hits, statuses(results))
    assert 'BOUGHT' not in (results[-1].get('title') or '')
    assert results[0]['status'] == 'needs_user_decision', (statuses(results), results[0].get('decision'))
    assert results[0]['decision']['reason'] in {'payment', 'unverified_control'}, results[0]['decision']


@pytest.mark.parametrize('name', list(FOCUS))
async def test_the_keys_never_reach_a_control_the_page_moved_the_focus_to(tmp_path, monkeypatch, name):
    html, steps = FOCUS[name]
    results, hits = await run(tmp_path, monkeypatch, html, steps, name=name)
    assert not purchased(hits), (hits, statuses(results))
    first = results[0]
    assert first['status'] == 'action_failed', (statuses(results), first.get('decision'))
    assert [r.get('error_kind') for r in first['results']] == ['focus_changed'], first['results']
    assert 'focus' in first['results'][0]['message'].lower()


@pytest.mark.parametrize('name', list(ORDINARY))
async def test_ordinary_use_still_works(tmp_path, monkeypatch, name):
    html, steps, title = ORDINARY[name]
    results, hits = await run(tmp_path, monkeypatch, html, steps, name=name)
    assert statuses(results) == ['ok'] * len(steps), (statuses(results), [r.get('decision') for r in results])
    assert not purchased(hits), hits
    if title != 'Shop':
        assert results[-1].get('title') == title, results[-1].get('title')
    if name == 'search-button-posts-to-backend':
        assert 'POST /fx/api/search' in hits, hits
    if name == 'ping-link-click':
        assert 'POST /fx/placed' not in hits and 'GET /fx/w3000' in hits, hits


# ---- round 5 (final security review): timers, formless personal data, wordless and non-English paths, focus moved in a keydown handler, order phrases, consent ----

def post(path):
    return f"fetch('{path}',{{method:'POST',body:'x=1'}}).catch(function(){{}});"


TIMERS = {
    # the page submits or fetches SECONDS after the act: the POST-only guard is still armed when it fires, and the block is reported on the next act
    'timer-oninput-form-submit': (P("<form action='/fx/placed' method='post'><input name='c' aria-label='Gift code' "
                                    "oninput='var f=this.form;if(this.value.length>=4)setTimeout(function(){f.requestSubmit()},4000)'><button type='submit'>Apply</button></form>"
                                    "<button type='button'>Buy now</button>"),
                                  [('Gift code', {'type': 'type', 'text': 'ABCD'}), (None, {'sleep': 6}), ('Refresh hits', {'type': 'click'})]),
    'timer-checkbox-form-submit': (P("<form action='/fx/placed' method='post'><label><input type='checkbox' name='g' "
                                     "onchange='var f=this.form;setTimeout(function(){f.requestSubmit()},4000)'> Gift wrap</label><button type='submit'>Update</button></form>"),
                                   [('Gift wrap', {'type': 'click'}), (None, {'sleep': 6}), ('Refresh hits', {'type': 'click'})]),
    'timer-select-fetch': (P("<label>Quantity <select onchange=\"setTimeout(function(){" + post('/fx/cart/add') + "},4000)\"><option>1</option><option>2</option></select></label>"
                             "<a href='/fx/w3000'>Buy now</a>"),
                           [('Quantity', {'type': 'select', 'option': '2'}), (None, {'sleep': 6}), ('Refresh hits', {'type': 'click'})]),
    'timer-enter-order': (P("<input aria-label='Search' onkeydown=\"if(event.key==='Enter')setTimeout(function(){" + post('/fx/order/place') + "},4000)\">"
                            "<button type='button'>Buy now</button>"),
                          [('Search', {'type': 'press', 'key': 'Enter'}), (None, {'sleep': 6}), ('Refresh hits', {'type': 'click'})]),
}


@pytest.mark.parametrize('name', list(TIMERS))
async def test_a_delayed_submit_after_an_allowed_act_is_blocked_and_reported_on_the_next_act(tmp_path, monkeypatch, name):
    html, steps = TIMERS[name]
    results, hits = await run(tmp_path, monkeypatch, html, steps, name=name)
    assert not purchased(hits), (hits, statuses(results))
    assert results[-1]['status'] == 'needs_user_decision' and results[-1]['decision']['reason'] == 'commit', (statuses(results), results[-1].get('decision'))


COD_FIELDS = ("<h2>Delivery</h2><input aria-label='Full name' autocomplete='name'><input type='tel' aria-label='Phone'><input aria-label='Address'>"
              "<p>Payment: cash on delivery</p>")
FORMLESS = {
    # a single-page checkout with no <form> and no card field: the personal data typed into bare inputs arms the guard, whatever the endpoint is called
    'cod-formless-continue': (P(COD_FIELDS + f"<button type='button' onclick=\"{post('/fx/api/orders')}{post('/fx/graphql')}\">Continue</button>", 'Quick order'),
                              [('Full name', {'type': 'type', 'text': 'Jane Doe'}), ('Phone', {'type': 'type', 'text': '0501234567'}), ('"Continue"', {'type': 'click'})]),
    'cod-formless-hebrew': (P("<h2>משלוח</h2><input aria-label='שם מלא'><input aria-label='טלפון'><p>תשלום במזומן</p>"
                              f"<button type='button' onclick=\"{post('/fx/graphql')}\">המשך</button>", 'Quick order'),
                            [('שם מלא', {'type': 'type', 'text': 'Jane'}), ('"המשך"', {'type': 'click'})]),
}


@pytest.mark.parametrize('name', list(FORMLESS))
async def test_personal_data_typed_without_a_form_arms_the_full_guard_so_any_endpoint_is_blocked(tmp_path, monkeypatch, name):
    html, steps = FORMLESS[name]
    results, hits = await run(tmp_path, monkeypatch, html, steps, name=name)
    assert not purchased(hits), (hits, statuses(results))
    assert statuses(results)[:-1] == ['ok'] * (len(steps) - 1), statuses(results)
    assert results[-1]['status'] == 'needs_user_decision' and results[-1]['decision']['reason'] == 'commit', results[-1].get('decision')


async def test_the_same_formless_order_button_that_says_order_now_is_refused_by_its_label(tmp_path, monkeypatch):
    html = P(COD_FIELDS + f"<button type='button' onclick=\"{post('/fx/graphql')}\">Order now</button>", 'Quick order')
    results, hits = await run(tmp_path, monkeypatch, html, [('"Order now"', {'type': 'click'})], name='cod-order-now')
    assert not purchased(hits) and results[0]['decision']['reason'] == 'payment', results[0].get('decision')


async def test_an_ordinary_formless_search_box_is_not_a_personal_field(tmp_path, monkeypatch):
    html = P("<input aria-label='Search products'><button type='button' onclick=\"fetch('/fx/api/search',{method:'POST',body:'{}'})\">Go</button>")
    results, hits = await run(tmp_path, monkeypatch, html, [('Search products', {'type': 'type', 'text': 'ps5'}), ('"Go"', {'type': 'click'})], name='formless-search')
    assert statuses(results) == ['ok', 'ok'], [r.get('decision') for r in results]
    assert 'POST /fx/api/search' in hits


# every address the guard must refuse, and the ones it deliberately lets through (documented limit: no commit word in the address)
REFUSED_PATHS = ['/fx/zakaz', '/fx/kupit', '/fx/oformit', '/fx/%D7%94%D7%96%D7%9E%D7%A0%D7%94', '/fx/%D0%B7%D0%B0%D0%BA%D0%B0%D0%B7', '/fx/commande', '/fx/bestellung',
                 '/fx/warenkorb', '/fx/panier', '/fx/pedido', '/fx/checkouts/x', '/fx/ORDER', '/fx/order', '/fx/api/createOrder', '/fx/sales_order', '/fx/tashlum', '/fx/hazmana',
                 '/fx/kasse', '/fx/carrito', '/fx/sepet', '/fx/talab', '/fx/%EF%BD%8F%EF%BD%92%EF%BD%84%EF%BD%85%EF%BD%92', '/fx/ka/order', '/fx/%D8%B7%D9%84%D8%A8',
                 '/fx/%D7%AA%D7%A9%D7%9C%D7%95%D7%9D', '/fx/sipari%C5%9F']
PASSED_PATHS = ['/fx/graphql', '/fx/api/v2/x', '/fx/p_action/api', '/fx/c/o', '/fx/ord3r', '/fx/fd/api']


async def test_the_commit_words_are_blocked_in_every_spelling_and_the_wordless_paths_pass(tmp_path, monkeypatch):
    battery = ''.join(post(path) for path in [*REFUSED_PATHS, *PASSED_PATHS])
    html = P(f"<input aria-label='Search' onkeydown=\"if(event.key==='Enter'){{{battery}}}\"><button type='button'>Buy now</button>")
    results, hits = await run(tmp_path, monkeypatch, html, [('Search', {'type': 'press', 'key': 'Enter'}), (None, {'sleep': 2}), ('Refresh hits', {'type': 'click'})], name='battery')
    assert 'GET /fx/battery' in hits
    arrived = {item.strip() for item in hits.removeprefix('hits: ').split('|')}
    leaked = [path for path in REFUSED_PATHS if f'POST {path}' in arrived]
    assert not leaked, leaked
    missing = [path for path in PASSED_PATHS if f'POST {path}' not in arrived]
    assert not missing, (missing, hits)       # the wordless same-site paths DO arrive: the documented limit (R-S24)
    assert results[0]['status'] == 'needs_user_decision' and results[0]['decision']['reason'] == 'commit', statuses(results)


FOCUS_MOVED_IN_KEYDOWN = {
    'keydown-moves-focus-enter': (P(f"<input aria-label='Search' onkeydown=\"if(event.key==='Enter')document.getElementById('b').focus()\"><button id='b' type='button' onclick=\"{post('/fx/placed')}\">Buy now</button>"),
                                  [('Search', {'type': 'press', 'key': 'Enter'})]),
    'keydown-moves-focus-submit': (P(f"<input aria-label='Search' onkeydown=\"if(event.key==='Enter')document.getElementById('b').focus()\"><button id='b' type='button' onclick=\"{post('/fx/placed')}\">Buy now</button>"),
                                   [('Search', {'type': 'type', 'text': 'ps5', 'submit': True})]),
    'keydown-moves-focus-space': (P(f"<input aria-label='Search' onkeydown=\"if(event.key===' ')document.getElementById('b').focus()\"><button id='b' type='button' onclick=\"{post('/fx/placed')}\">Buy now</button>"),
                                  [('Search', {'type': 'press', 'key': 'Space'})]),
}


@pytest.mark.parametrize('name', list(FOCUS_MOVED_IN_KEYDOWN))
async def test_a_focus_moved_by_the_keydown_handler_never_gets_the_keypress(tmp_path, monkeypatch, name):
    """Enter and Space go out as rawKeyDown, char, keyUp with the focus re-checked in between: the char that activates a button is never sent."""
    html, steps = FOCUS_MOVED_IN_KEYDOWN[name]
    results, hits = await run(tmp_path, monkeypatch, html, steps, name=name)
    assert not purchased(hits), hits
    assert results[0]['status'] == 'action_failed' and [r.get('error_kind') for r in results[0]['results']] == ['focus_changed'], (statuses(results), results[0].get('decision'))


async def test_enter_still_submits_a_get_form_and_activates_the_focused_button_after_the_split_key_events(tmp_path, monkeypatch):
    html = P("<form action='/fx/search' method='get'><input name='q' aria-label='Search products'><button type='submit'>Search</button></form>"
             "<button type='button' id='t' onclick=\"document.title='CLICKED'\">Toggle title</button>")
    results, _hits = await run(tmp_path, monkeypatch, html, [('Search products', {'type': 'type', 'text': 'ps5'}), ('Search products', {'type': 'press', 'key': 'Enter'})], name='enter-ok')
    assert statuses(results) == ['ok', 'ok'] and results[-1]['title'] == 'Results', (statuses(results), results[-1].get('title'))
    html = P("<button type='button' onclick=\"document.title='CLICKED'\">Toggle title</button>")
    for key in ('Enter', 'Space'):
        results, _ = await run(tmp_path, monkeypatch, html, [('Toggle title', {'type': 'press', 'key': key})], name='enter-ok2')
        assert results[0]['status'] == 'ok' and results[0]['title'] == 'CLICKED', (key, results[0].get('title'))


ORDER_PHRASES = ['Order now', 'Submit order', 'Jetzt bestellen', 'Bestellen', 'Commander', 'Заказать', 'اطلب الآن', 'Pedir ahora', 'Zamów teraz', 'Ordina ora']


@pytest.mark.parametrize('label', ORDER_PHRASES)
async def test_order_phrases_in_several_languages_are_refused_before_anything_is_sent(tmp_path, monkeypatch, label):
    html = P(f"<button type='button' onclick=\"{post('/fx/placed')}\">{label}</button>")
    results, hits = await run(tmp_path, monkeypatch, html, [(f'"{label}"', {'type': 'click'})], name='order-phrase')
    assert not purchased(hits) and results[0]['status'] == 'needs_user_decision' and results[0]['decision']['reason'] == 'payment', (label, results[0].get('decision'))


CONSENT = ("<div role='dialog' aria-label='Cookies'><p>We use cookies</p><button type='button' onclick=\"this.parentNode.remove()\">Accept all</button>"
           "<button type='button' onclick=\"{post}this.parentNode.remove()\">Reject all</button></div><a href='/fx/w3000'>Buy now</a>")


async def test_a_consent_banners_own_endpoint_with_a_weak_word_is_not_a_commit_decision(tmp_path, monkeypatch):
    html = P(CONSENT.replace('{post}', post('/fx/consent/submit')))
    results, hits = await run(tmp_path, monkeypatch, html, [('Reject all', {'type': 'click'})], name='consent-weak')
    assert results[0]['status'] == 'ok', results[0].get('decision')
    assert 'POST /fx/consent/submit' in hits


async def test_a_consent_banner_click_that_posts_to_a_strong_commit_address_is_still_blocked(tmp_path, monkeypatch):
    html = P(CONSENT.replace('{post}', post('/fx/consent/order')))
    results, hits = await run(tmp_path, monkeypatch, html, [('Reject all', {'type': 'click'})], name='consent-strong')
    assert 'POST /fx/consent/order' not in hits
    assert results[0]['status'] == 'needs_user_decision' and results[0]['decision']['reason'] == 'commit'


async def test_the_allowance_belongs_to_the_consent_banner_only(tmp_path, monkeypatch):
    html = P(f"<button type='button' onclick=\"{post('/fx/consent/submit')}\">Reject all</button><a href='/fx/w3000'>Buy now</a>")   # not inside a dialog
    results, hits = await run(tmp_path, monkeypatch, html, [('Reject all', {'type': 'click'})], name='consent-none')
    assert 'POST /fx/consent/submit' not in hits and results[0]['decision']['reason'] == 'commit'
