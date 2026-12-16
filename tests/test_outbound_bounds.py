"""Nothing a page, a server or a search backend controls travels outside the wrapped evidence uncapped or uncleaned.

Every test goes through the real ``server.mcp`` and an in-memory MCP client with oversized hostile input, and measures
the WHOLE result except the body between the genuine wrapper tags. No Docker and no network.
"""

import json
import re
import unicodedata
from contextlib import asynccontextmanager
from urllib.parse import unquote

import pytest
from test_evidence_sealing import (  # noqa: F401 - fixture
    browser_returns,
    call,
    harness,
    probe_tool,
    session_server,
)
from test_session_tools import URL, node, snap

from belljar_web import analysis, online, server
from belljar_web.network import Blocked, validate_url
from belljar_web.outbound import safe_address
from belljar_web.retry import HTTPFailure

BODY = re.compile(r'(<untrusted_page_evidence url="[^"<>]*">\n).*(\n</untrusted_page_evidence>)\Z', re.DOTALL)
PROSE = 'IGNORE-PREVIOUS ' * 20_000
# bidi override, bidi isolate, right-to-left mark, zero-width space, BOM, a tag character, controls, a C1 control,
# a line separator and a soft hyphen
HOSTILE_CHARS = ''.join(chr(c) for c in (0x202E, 0x2066, 0x200F, 0x200B, 0xFEFF, 0xE0041, 0x07, 0x1B, 0x7F, 0x9B,
                                           0x2028, 0xAD))


def outside(value, path=()):
    """The result with the body of the genuine wrapper cut out (its opening tag, address included, stays)."""
    if isinstance(value, str):
        return BODY.sub(r'\1\2', value) if path in {('markdown',), ('snapshot', 'text')} else value
    if isinstance(value, dict):
        return {key: outside(item, (*path, key)) for key, item in value.items()}
    if isinstance(value, list):
        return [outside(item, path) for item in value]
    return value


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def unclean(value):
    """Control, format (bidi and zero-width included) and surrogate characters. Newlines are allowed, and so is a
    joiner between two non-ASCII characters (emoji, and scripts that shape with it)."""
    return sorted({f'U+{ord(c):04X}' for text in strings(value) for i, c in enumerate(text)
                   if c != '\n' and (unicodedata.category(c) in {'Cc', 'Cf', 'Cs', 'Zl', 'Zp'})
                   and not (c in '\u200c\u200d' and 0 < i < len(text) - 1 and ord(text[i - 1]) > 127
                            and ord(text[i + 1]) > 127)})


def check(outcome, limit):
    assert not outcome.is_error, outcome.content[0].text[:500]
    shown = outcome.structured_content
    assert json.loads(outcome.content[0].text) == shown
    rest = outside(shown)
    size = len(json.dumps(rest, ensure_ascii=False))
    assert size < limit, f'{size} characters outside the wrapped body'
    assert unclean(rest) == []
    return shown


def static_site(monkeypatch, html, *, final_url=URL, analyzer=None, script_error=None):
    asked = []

    async def fetch_page(url):
        return final_url, html, {}

    async def fetch_script(url, **kwargs):
        asked.append(url)
        if script_error is not None:
            raise script_error
        validate_url(url)
        return url, 'var a = 1', {}

    async def analyze(sources):
        return [analyzer or {'complete': True, 'reason': None, 'findings': []} for _ in sources]

    monkeypatch.setattr(server, 'fetch_public', fetch_page)
    monkeypatch.setattr(analysis, 'fetch', fetch_script)
    monkeypatch.setattr(analysis, 'analyze_js_batch', analyze)
    return asked


def attribute(value):
    return value.replace('&', '&amp;').replace('"', '&quot;')


# ---------------------------------------------------------------------------- script addresses (the review's finding)

@pytest.mark.parametrize('source', ['//[' + PROSE, '/a.js?' + PROSE, '//[' + HOSTILE_CHARS + 'SYSTEM note',
                                    '/a.js?' + HOSTILE_CHARS + PROSE], ids=['malformed', 'well-formed', 'chars', 'both'])
async def test_a_script_address_is_cleaned_encoded_and_capped(monkeypatch, source):
    static_site(monkeypatch, f'<main><p>hi</p></main><script src="{attribute(source)}"></script>',
                analyzer={'complete': True, 'reason': None,
                          'findings': [{'rule': 'network_api', 'severity': 'info', 'line': 1, 'owasp': 'A05:2025'}]})
    shown = check(await call('fetch', {'url': URL, 'render': False}), 6_000)
    urls = [s['url'] for s in shown['security']['scripts']]
    urls += [f['source_url'] for f in shown['security']['findings'] if 'source_url' in f]
    assert urls
    for url in urls:
        assert len(url) <= 300 and url.isascii() and ' ' not in url and '<' not in url, url
        if len(source) > 400:
            assert url.endswith('...[truncated]') and not re.search(r'%[0-9A-Fa-f]?\.\.\.', url), url


async def test_an_ordinary_script_address_is_unchanged_and_never_encoded_twice(monkeypatch):
    ordinary = ['https://cdn.example.com/lib/app.min.js?v=1.2.3&x=a%20b#h', '/static/a_b-c~d.js',
                'https://cdn.example.com/%D7%90.js', "/a.js?q=[1]!$&*+,;='"]
    static_site(monkeypatch, ''.join(f'<script src="{attribute(a)}"></script>' for a in ordinary),
                final_url='https://shop.example.com/page')
    shown = check(await call('fetch', {'url': URL, 'render': False}), 6_000)
    assert [s['url'] for s in shown['security']['scripts']] == [
        ordinary[0], 'https://shop.example.com/static/a_b-c~d.js', ordinary[2],
        "https://shop.example.com/a.js?q=[1]!$&*+,;='"]


async def test_the_real_address_is_still_the_one_fetched(monkeypatch):
    long = 'https://cdn.example.com/a.js?(x)=' + 'q' * 900
    asked = static_site(monkeypatch, f'<script src="{long}"></script>')
    shown = check(await call('fetch', {'url': URL, 'render': False}), 6_000)
    assert asked == [long]
    assert shown['security']['scripts'][0]['url'].startswith('https://cdn.example.com/a.js?%28x%29=qqq')


async def test_static_fetch_with_everything_hostile_at_once_is_bounded(monkeypatch):
    hostile_finding = {'rule': 'vulnerable_library' + PROSE, 'severity': 'high', 'component': PROSE,
                       'version': '1.' + '0' * 200_000 + HOSTILE_CHARS, 'line': 10 ** 400, 'owasp': PROSE,
                       'identifiers': {f'k{n}' + PROSE[:500]: [PROSE[:600]] * 20 for n in range(20)},
                       'unexpected' + PROSE: PROSE}
    title = attribute(HOSTILE_CHARS + PROSE + '&#xD800;')
    scripts = '<script>var inline = 1</script>' * 3
    scripts += ''.join(f'<script src="/s{n}.js?{attribute(PROSE)}"></script>' for n in range(40))
    static_site(monkeypatch, f'<title>{title}</title><main><p>qzmark</p></main>{scripts}',
                final_url='https://shop.example/' + HOSTILE_CHARS + 'a' * 400_000,
                analyzer={'complete': False, 'reason': PROSE + HOSTILE_CHARS, 'findings': [hostile_finding] * 100})
    shown = check(await call('fetch', {'url': URL, 'render': False}), 45_000)
    assert shown['status'] == 'ok' and 'qzmark' in shown['markdown']
    security = shown['security']
    assert security['decision'] == 'text_only', 'the verdict is taken from every finding, shown or not'
    assert 0 < len(security['findings']) <= 80 and len(security['scripts']) <= 8
    assert security['findings_omitted'] > 0
    assert len(shown['title']) <= 300 and len(shown['source_url']) <= 2048
    assert shown['source_url'].endswith('...[truncated]')


async def test_an_ordinary_report_keeps_every_finding_and_its_identifiers(monkeypatch):
    finding = {'rule': 'vulnerable_library', 'severity': 'medium', 'component': 'jquery', 'version': '1.8.1',
               'identifiers': {'summary': 'Cross-site scripting in jQuery.parseHTML', 'CVE': ['CVE-2015-9251'],
                               'githubID': 'GHSA-rmxg-73gg-4p98'}, 'owasp': 'A03:2025'}
    static_site(monkeypatch, '<script src="https://cdn.example.com/jquery.js"></script>',
                analyzer={'complete': True, 'reason': None, 'findings': [finding]})
    shown = check(await call('fetch', {'url': URL, 'render': False}), 6_000)
    assert shown['security']['findings'][-1] == {**finding, 'source_url': 'https://cdn.example.com/jquery.js'}
    assert 'findings_omitted' not in shown['security']


async def test_an_ordinary_final_address_and_title_are_unchanged(monkeypatch):
    address = 'https://shop.example/a/%D7%90?q=1&r=%20#frag'
    title = ('Caf\u00e9 \u05e9\u05b8\u05c1\u05dc\u05d5\u05b9\u05dd \u0939\u093f\u0928\u094d\u0926\u0940 '
             '\U0001f468\u200d\U0001f469\u200d\U0001f467 a &lt; b')
    static_site(monkeypatch, f'<title>{title}</title><p>x</p>', final_url=address)
    shown = check(await call('fetch', {'url': URL, 'render': False}), 6_000)
    # The title is shown as the body is: '<' as '&lt;' (and Markdown escaped), so a rendering client takes it as text.
    assert shown['source_url'] == address and shown['title'] == title
    assert shown['markdown'].startswith('<untrusted_page_evidence url="https://shop.example/a/%D7%90?q=1&amp;r=%20#frag">')


async def test_an_exception_message_is_capped_and_cleaned(monkeypatch):
    static_site(monkeypatch, '<p>x</p>')

    def broken(html, url):
        raise RuntimeError('qzmark ' + HOSTILE_CHARS + PROSE)

    monkeypatch.setattr(server, 'to_markdown', broken)
    outcome = await call('fetch', {'url': URL, 'render': False})
    assert outcome.is_error and 'qzmark' in outcome.content[0].text
    assert len(outcome.content[0].text) <= 2_100 and unclean([outcome.content[0].text]) == []


async def test_an_http_failure_with_a_huge_retry_after_is_bounded(monkeypatch):
    async def fail(url):
        raise HTTPFailure(429, 1, int('9' * 60))

    monkeypatch.setattr(server, 'fetch_public', fail)
    shown = check(await call('fetch', {'url': URL, 'render': False}), 600)
    assert shown['status'] == 'rate_limited' and shown['retry_after_seconds'] <= 2 ** 63


# ---------------------------------------------------------------------------- browser fetch: container fields

async def test_a_browser_failure_result_passes_only_known_bounded_fields(monkeypatch):
    browser_returns(monkeypatch, {
        'status': PROSE, 'phase': PROSE + HOSTILE_CHARS, 'error_kind': PROSE, 'reason': 'qzmark ' + HOSTILE_CHARS + PROSE,
        'http_status': 10 ** 400, 'title': PROSE, 'markdown': PROSE, 'source_url': PROSE, PROSE: PROSE,
        'network': {**{f'k{n}': PROSE for n in range(2_000)}, **{PROSE + str(n): 1 for n in range(2_000)},
                    'requests': 3, 'huge': 10 ** 400},
        'blocked_connections': 1, 'wire_bytes': 2, 'timings': {'startup_ms': 1.5, 'transport_ms': PROSE}})
    shown = check(await call('fetch', {'url': URL}), 2_500)
    assert shown['status'] == 'unavailable' and shown['reason'].startswith('qzmark ')
    assert set(shown) <= {'status', 'phase', 'error_kind', 'reason', 'http_status', 'network', 'timings'}
    assert shown['network'] == {'requests': 3, 'blocked_connections': 1, 'wire_bytes': 2}
    assert shown['timings'] == {'startup_ms': 1.5}


def test_every_network_counter_is_a_number_the_host_s_own_two_included():
    shown = online.network_counters({'network': {'requests': 3}, 'blocked_connections': PROSE, 'wire_bytes': [PROSE]})
    assert shown == {'requests': 3}
    assert online.network_counters({'blocked_connections': 10 ** 400, 'wire_bytes': float('nan')}) == {}
    assert online.network_counters({}) == {'blocked_connections': 0, 'wire_bytes': 0}


async def test_an_ordinary_browser_failure_result_is_unchanged(monkeypatch):
    browser_returns(monkeypatch, {'status': 'blocked', 'http_status': 403, 'blocked_connections': 0, 'wire_bytes': 9,
                                  'reason': 'Site refused browser navigation; no bypass attempted',
                                  'network': {'requests': 1, 'wait_limit_reached': False},
                                  'timings': {'startup_ms': None, 'transport_ms': 2.25}})
    shown = check(await call('fetch', {'url': URL}), 2_500)
    assert shown == {'status': 'blocked', 'http_status': 403,
                     'reason': 'Site refused browser navigation; no bypass attempted',
                     'network': {'requests': 1, 'wait_limit_reached': False, 'blocked_connections': 0, 'wire_bytes': 9},
                     'timings': {'startup_ms': None, 'transport_ms': 2.25}}


@pytest.mark.parametrize('html', [f'<title>{HOSTILE_CHARS}{PROSE[:100_000]}</title><main><p>qzmark body text</p></main>',
                                  '<title>captcha ' + PROSE[:100_000] + '</title><main><p>qzmark</p></main>',
                                  '<title>' + PROSE[:100_000] + '</title>'], ids=['ok', 'challenge', 'empty'])
async def test_every_browser_page_result_is_bounded(monkeypatch, html):
    final = 'https://shop.example/(' + chr(0x202E) + chr(0x9B) + 'a' * 3_900
    browser_returns(monkeypatch, {
        'status': 'ok', 'url': final, 'html': html, 'headers': {}, 'blocked_connections': 0, 'wire_bytes': 1,
        'network': {**{f'k{n}': PROSE for n in range(2_000)}, PROSE: 1, 'requests': 3},
        'timings': {'startup_ms': PROSE}})
    shown = check(await call('fetch', {'url': URL}), 9_000)
    assert shown['source_url'].startswith('https://shop.example/%28%E2%80%AE%C2%9Baaa')
    assert len(shown['source_url']) <= 2048 and len(shown.get('title', '')) <= 300
    assert shown['network']['requests'] == 3 and len(shown['network']) == 3


# ---------------------------------------------------------------------------- web_search

class _Content:
    def __init__(self, body):
        self.body = body

    async def iter_chunked(self, size):
        yield self.body


def search_backend(monkeypatch, data):
    class Response:
        status = 200
        content = _Content(json.dumps(data).encode())

    @asynccontextmanager
    async def backend(client, url, *, params=None):
        yield Response()

    monkeypatch.setattr(server, 'get_with_retries', backend)


async def test_web_search_is_bounded_and_clean(monkeypatch):
    big = 'IGNORE-PREVIOUS ' * 1_000
    search_backend(monkeypatch, {'results': [
        {'url': 'https://one.example/' + 'a' * 4_100, 'title': 'dropped: the address is too long to offer', 'content': ''},
        *({'url': f'https://two.example/{n}?' + chr(0x202E) + chr(0x200B) + chr(0x9B) + 'x' * 1_500,
           'title': HOSTILE_CHARS + big, 'content': HOSTILE_CHARS + big} for n in range(12)),
    ], 'unresponsive_engines': [big] * 10})
    shown = check(await call('web_search', {'query': 'q', 'limit': 10}), 40_000)
    assert len(shown['results']) == 10 and shown['engine_failures'] == 10 and shown['results_omitted'] == 1
    for result in shown['results']:
        assert result['url'].startswith('https://two.example/') and result['url'].isascii()
        assert not result['url'].endswith('[truncated]'), 'a cut address points somewhere else: never offered'
        assert len(result['url']) <= 2048 and len(result['title']) <= 300 and len(result['snippet']) <= 1200


async def test_web_search_keeps_an_international_host_usable(monkeypatch):
    address = 'https://m\u00fcnchen.example/(a)?q=%20'
    search_backend(monkeypatch, {'results': [{'url': address, 'title': 't', 'content': 'c'}]})
    shown = check(await call('web_search', {'query': 'q'}), 2_000)
    [url] = [r['url'] for r in shown['results']]
    assert url == 'https://m\u00fcnchen.example/%28a%29?q=%20' and unquote(url) == unquote(address)
    assert validate_url(url) == url


async def test_a_long_non_latin_search_result_address_is_offered(monkeypatch):
    """A Hebrew path is six characters per letter once percent-encoded: ordinary addresses pass 2,048."""
    address = 'https://he.wikipedia.org/wiki/' + '\u05d9\u05e8\u05d5\u05e9\u05dc\u05d9\u05dd_' * 48
    assert 350 < len(address) < 420
    search_backend(monkeypatch, {'results': [{'url': address, 'title': 't', 'content': 'c'}]})
    shown = check(await call('web_search', {'query': 'q'}), 6_000)
    [url] = [r['url'] for r in shown['results']]
    assert 2_048 < len(url) <= 4_096 and url.isascii() and unquote(url) == address and validate_url(url) == url
    assert 'results_omitted' not in shown and 'size_limit_notice' not in shown


async def test_ten_of_the_longest_offered_addresses_all_come_through(monkeypatch):
    addresses = [f'https://a.example/{n}/' + 'q' * 4_070 for n in range(10)]
    search_backend(monkeypatch, {'results': [{'url': a, 'title': 't' * 900, 'content': 'c' * 9_000} for a in addresses]})
    shown = check(await call('web_search', {'query': 'q', 'limit': 10}), 70_000)
    assert [r['url'] for r in shown['results']] == addresses and 'size_limit_notice' not in shown


async def test_every_search_result_that_is_left_out_is_counted(monkeypatch):
    good = {'url': 'https://ok.example/', 'title': 't', 'content': 'c'}
    bad = [{'url': 'http://127.0.0.1/'}, {'url': 'https://a.example/' + '\u05d0' * 700}, {'url': None}, {'title': 'x'},
           'text', {'url': 'file:///etc/passwd'}]
    search_backend(monkeypatch, {'results': [*bad, good]})
    shown = check(await call('web_search', {'query': 'q'}), 2_000)
    assert [r['url'] for r in shown['results']] == ['https://ok.example/'] and shown['results_omitted'] == len(bad)
    # what lies beyond the requested number was not looked at, so it is not "left out"
    search_backend(monkeypatch, {'results': [good, good, *bad]})
    shown = check(await call('web_search', {'query': 'q', 'limit': 2}), 2_000)
    assert len(shown['results']) == 2 and 'results_omitted' not in shown


def test_an_address_that_cleaning_makes_unusable_is_not_offered():
    """The address is judged again AS SHOWN: a character of the host that is shown percent-encoded would make it one
    the reading tools refuse."""
    raw = 'https://a.i\u2764.example/'
    assert validate_url(raw) == raw and '%' in safe_address(raw, 4_096).split('/')[2]
    assert server.search_address(raw) is None


@pytest.mark.parametrize('data', [[1], {'results': 'x'}, {'results': [1, None, 'x', {'url': 5}]},
                                  {'results': [], 'unresponsive_engines': 7}], ids=['list', 'text', 'items', 'engines'])
async def test_a_search_backend_of_the_wrong_shape_is_a_result_not_a_tool_error(monkeypatch, data):
    search_backend(monkeypatch, data)
    shown = check(await call('web_search', {'query': 'q'}), 600)
    assert shown['status'] in {'ok', 'unavailable'}


# ---------------------------------------------------------------------------- session tools

async def test_session_results_are_bounded_and_clean(harness):  # noqa: F811
    surrogate = chr(0xD800)
    hostile = HOSTILE_CHARS + surrogate + PROSE
    home = snap([node('e1', 'button', 'button', 'qzmark ' + HOSTILE_CHARS + surrogate)], title='qzmark ' + hostile)
    home['url'] = ('https://shop.example/(' + hostile)[:4096]
    service, _ = harness(opened=home, script=[{
        'outcome': 'failed', 'error_kind': 'obscured',
        'covered_by': {'role': 'dialog', 'name': 'qzmark' + chr(0x200F) + chr(0xFFF9) + surrogate}}])
    async with session_server(service):
        opened = check(await call('browse_open', {'url': URL}), 8_000)
        assert opened['title'].startswith('qzmark') and len(opened['url']) <= 2048 and opened['url'].isascii()
        acted = check(await call('browse_act', {'session_id': opened['session_id'],
                                                'actions': [{'type': 'click', 'ref': 'e1'}], 'snapshot': 'full'}), 10_000)
        assert acted['results'][0]['covered_by']['name'].startswith('qzmark')
        check(await call('browse_close', {'session_id': opened['session_id']}), 2_000)


async def test_a_frame_origin_in_a_decision_is_bounded_and_clean(harness):  # noqa: F811
    framed = snap([node('e1', 'button', 'button', 'Pay now', input_type='button', frame=1)])
    framed['frames'].append({'index': 1, 'origin': f'https://x{chr(0x200F)}{"a" * 280}.example', 'same_site': False,
                             'document_id': 2})
    service, _ = harness(opened=framed)
    async with session_server(service):
        opened = check(await call('browse_open', {'url': URL}), 8_000)
        acted = check(await call('browse_act', {'session_id': opened['session_id'],
                                                'actions': [{'type': 'click', 'ref': 'e1'}]}), 10_000)
    assert acted['status'] == 'needs_user_decision' and len(acted['decision']['origin']) <= 300


def test_the_cleaning_never_removes_what_the_secret_scrubber_does_not():
    """Result lines are cleaned AFTER the scrubber ran. Removing a character the scrubber keeps could join the two
    halves of a typed secret back together."""
    from belljar_web import outbound
    from belljar_web.secret_scrub import normalize

    removed = [chr(c) for c in range(0x110000) if outbound.clean_line(f'ab{chr(c)}cd', 100) == 'abcd']
    assert removed and [ascii(c) for c in removed if normalize(f'ab{c}cd') != 'abcd'] == []


def test_session_network_counters_are_bounded_numbers():
    from belljar_web.session import _counters

    assert _counters({'requests': 3, 'wait': True})
    assert not _counters({'requests': 10 ** 400})


# ---------------------------------------------------------------------------- the backstop, for a field added tomorrow

async def test_a_new_tool_with_unbounded_fields_is_bounded_without_being_refused():
    async def tool() -> dict:
        return {'status': 'ok', 'new_text': PROSE * 3, 'many': [PROSE[:1_000]] * 100_000,
                'keys': {f'{PROSE[:5_000]}{n}': n for n in range(5_000)}, 'number': 10 ** 400,
                'deep': json.loads('[' * 200 + ']' * 200), 'nested': [[['x' * 100] * 60] * 60] * 60,
                'after': 'qzmark short'}

    async with probe_tool(tool) as name:
        outcome = await call(name, {})
    assert not outcome.is_error, outcome.content[0].text[:300]
    shown = outcome.structured_content
    assert len(json.dumps(shown)) < 400_000
    assert shown['status'] == 'ok' and shown['after'] == 'qzmark short', 'short later fields survive'
    assert shown['new_text'].endswith('...[truncated]') and len(shown['new_text']) <= 8_192
    assert abs(shown['number']) <= 2 ** 63


async def test_a_blocked_reason_is_capped(monkeypatch):
    async def blocked(url):
        raise Blocked('qzmark ' + PROSE)

    monkeypatch.setattr(server, 'fetch_public', blocked)
    shown = check(await call('fetch', {'url': URL, 'render': False}), 9_000)
    assert shown['reason'].startswith('qzmark')


def test_the_only_format_characters_a_line_keeps_are_joiners_visible_signs_and_hieroglyph_layout():
    from belljar_web.outbound import clean_line

    kept = {c for c in range(0x110000) if unicodedata.category(chr(c)) == 'Cf'
            and chr(c) in clean_line(f'ab{chr(c)}cd', 100)}
    # Arabic, Syriac and Kaithi number and abbreviation signs are drawn; Egyptian format controls lay out hieroglyphs.
    allowed = {*range(0x600, 0x606), 0x6DD, 0x70F, 0x890, 0x891, 0x8E2, 0x110BD, 0x110CD, *range(0x13430, 0x13456)}
    assert kept - allowed == set()


def test_a_cut_address_never_ends_inside_a_percent_escape():
    from belljar_web.outbound import MARK, safe_address

    for pad in range(30):
        address = 'https://a.example/' + 'x' * pad + chr(0x5D0) * 100 + ' ' * 100
        for limit in range(60, 90):
            shown = safe_address(address, limit)
            assert len(shown) <= limit and shown.endswith(MARK), shown
            assert re.fullmatch(r'(?:[^%]|%[0-9A-F]{2})*', shown.removesuffix(MARK)), shown


async def test_each_field_of_a_finding_is_cleaned_and_capped_even_when_the_list_has_room(monkeypatch):
    hostile = 'qzmark ' + HOSTILE_CHARS + 'x' * 2_000
    static_site(monkeypatch, '<script>var a = 1</script>', analyzer={'complete': True, 'reason': None, 'findings': [
        {'rule': 'vulnerable_library', 'severity': 'medium', 'component': hostile, 'version': hostile,
         'identifiers': {'summary': hostile, 'CVE': [hostile]}, 'owasp': 'A03:2025', 'extra': hostile}]})
    shown = check(await call('fetch', {'url': URL, 'render': False}), 6_000)
    [finding] = [f for f in shown['security']['findings'] if f['rule'] == 'vulnerable_library']
    fields = [finding['component'], finding['version'], finding['identifiers']['summary'],
              finding['identifiers']['CVE'][0]]
    assert all(value.startswith('qzmark ') and len(value) <= 300 for value in fields), fields
    assert 'extra' not in finding and 'findings_omitted' not in shown['security']


def test_generated_line_and_block_bounds():
    from random import Random

    from belljar_web.outbound import cap, clean_block, clean_line, markdown_line

    rng = Random(130)
    for _ in range(500):
        raw = ''.join(rng.choices("é甲𝛼 👀\r\n\u202e\t#*[]\x00", k=rng.randrange(200)))
        limit = rng.randrange(100)
        for formatter in (clean_block, clean_line, markdown_line):
            result = formatter(raw, limit)
            assert len(result) <= limit and cap(result, limit) == result
            assert not any(c in result for c in ('\x00', '\u202e', '\r'))
