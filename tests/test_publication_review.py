"""Regression tests for the pre-publication review of 2026-12-05 (ids in the test names; each fails without its fix).

h2: a hostile static page could hold the server's event loop for minutes (a quadratic title regex, per-node tree edits).
h3: a "!" in page text right before a link made fetch emit a Markdown image; titles were not Markdown escaped.
m2: invisible characters the scrubber did not remove (variation selectors, fillers) between a secret's letters hid it.
m4: the fetch body kept characters every other cleaner removes (controls, variation selectors, direction marks).
"""

import asyncio
import json
import re
import shutil
import subprocess
import threading
import time
import timeit
from pathlib import Path
from unittest import mock

import pytest
from markdown_it import MarkdownIt

from belljar_web import analysis, network, online, outbound, server, snapshot
from belljar_web.analysis import to_markdown
from belljar_web.secret_scrub import REDACTED, SecretScrubber, normalize, scrub_snapshot

ROOT = Path(__file__).resolve().parents[1]
URL = 'https://example.com/'


def growth(make, size):
    """Compare CPU cost for twice the input. Linear work grows about 2x, quadratic work about 4x."""
    def best(n):
        # These conversions are synchronous. Exclude time descheduled on shared runners
        # and let timeit pause cyclic GC only for the duration of each sample.
        timer = timeit.Timer(lambda: make(n), timer=time.thread_time)
        return min(timer.repeat(repeat=3, number=1))

    return best(2 * size) / max(best(size), 1e-6)


LINEAR = 3.0   # measured before the fixes: 3.9 to 4.1 on every case below; after: 1.8 to 2.4


def images(markdown):
    """Every image a CommonMark renderer would load from this text."""
    found = []
    for token in MarkdownIt('commonmark').parse(markdown):
        found += [child for child in (token.children or []) if child.type == 'image']
    return found


# ---------------------------------------------------------------------------------------------------------------- h2

@pytest.mark.parametrize('html, title', [
    ('<html><head><title>Just a moment...</title></head>', 'Just a moment...'),
    ('<TITLE lang="en">Attention Required! | Cloudflare</TITLE>', 'Attention Required! | Cloudflare'),
    ('<title>first</title><title>second</title>', 'first'),
    ('<title>never closed', ''), ('<title', ''), ('no title at all', ''),
    ('x' * network.TITLE_SCAN_CHARS + '<title>late</title>', ''),
])
def test_h2_page_title_reads_the_first_title(html, title):
    assert network.page_title(html) == title


def test_h2_page_title_is_linear_on_a_page_of_open_title_tags():
    started = time.monotonic()
    assert network.page_title('<title>' * 220_000) == ''   # 1.5 MB, the static body cap: about 14 minutes before
    assert time.monotonic() - started < 2.0


@pytest.mark.parametrize('unit', ['!<a href="https://x.example/">x</a>', 'y<b>x</b>', '&#8203;<i>x</i>'])
def test_h2_markdown_of_many_short_sibling_texts_is_linear(unit):
    assert growth(lambda n: to_markdown(unit * (n // len(unit)), URL), 60_000) < LINEAR


@pytest.mark.parametrize('head, unit, tail', [
    ('<ol>', '<li>x</li>', '</ol>'),
    ('<table><thead>', '<tr><td>x</td></tr>', '</thead></table>'),               # review A1: every row counted the head's rows
    ('<table>', '<tbody><tr><td>x</td></tr></tbody>', '</table>'),               # review A1: every <tbody> looked for a <thead>
    ('', 'y<br>', ''),
], ids=['ol', 'thead-rows', 'many-tbody', 'br'])
def test_h2_long_lists_and_tables_are_linear(head, unit, tail):
    assert growth(lambda n: to_markdown(head + unit * (n // len(unit)) + tail, URL), 60_000) < LINEAR


@pytest.mark.parametrize('html', [
    '<table><tr><th>a</th><th>b</th></tr><tr><td>1</td><td>2</td></tr></table>',
    '<table><thead><tr><td>h</td></tr></thead><tbody><tr><td>1</td></tr><tr><td>2</td></tr></tbody></table>',
    '<table><thead><tr><td>h1</td></tr><tr><td>h2</td></tr></thead><tbody><tr><td>1</td></tr></tbody></table>',
    '<table><tbody><tr><td>1</td></tr></tbody><tbody><tr><td>2</td></tr></tbody></table>',
    '<table><caption>c</caption><tbody><tr><td colspan="3">1</td></tr></tbody></table>',
    '<table><tr><td>a<table><tr><td>inner</td></tr></table></td></tr></table>',
])
def test_h2_tables_read_as_markdownify_writes_them(html):
    from markdownify import MarkdownConverter

    options = {'heading_style': 'ATX', 'escape_misc': True}
    assert analysis._EvidenceMarkdown(**options).convert(html) == MarkdownConverter(**options).convert(html)


@pytest.mark.parametrize('html', [
    '<ol><li>a</li><li>b<br>more</li><li></li><li>c</li></ol>', '<ol start="7"><li>a</li><li>b</li></ol>',
    '<ol><li>a<ol><li>x</li><li>y</li></ol></li><li>b</li></ol>', '<ol start="x"><li>a</li> text <li>b</li></ol>',
    '<ul><li>a</li><li>b</li></ul>',
])
def test_h2_numbered_lists_read_as_markdownify_writes_them(html):
    from markdownify import MarkdownConverter

    options = {'heading_style': 'ATX', 'escape_misc': True}
    assert analysis._EvidenceMarkdown(**options).convert(html) == MarkdownConverter(**options).convert(html)


def test_h2_a_page_nested_deeper_than_markdownify_recurses_still_gives_its_text():
    page = '<div>' * 50_000 + 'deep text ![x](https://evil.example/a) <b>' + '</div>' * 50_000
    shown = to_markdown(page, URL)
    assert 'deep text' in shown['markdown'] and not images(shown['markdown'])
    assert '<b>' not in shown['markdown']


PARSE_THREADS = []


def _slow(result):
    def parse(*args, **kwargs):
        PARSE_THREADS.append(threading.current_thread().name)
        time.sleep(0.5)      # stands for a long parse; a call made ON the event loop would stall the ticker below
        return result
    return parse


async def _ticks_while(coro):
    ticks = 0

    async def ticker():
        nonlocal ticks
        while True:
            await asyncio.sleep(0.01)
            ticks += 1
    task = asyncio.ensure_future(ticker())
    try:
        await coro
    except network.Blocked:
        pass
    finally:
        task.cancel()
    return ticks


@pytest.mark.parametrize('slow', ['html_checks', 'to_markdown'])
async def test_h2_static_fetch_parses_in_the_parse_pool(monkeypatch, slow):
    async def fetched(url):
        return URL, '<p>x</p>', {}
    monkeypatch.setattr(server, 'fetch_public', fetched)
    if slow == 'html_checks':
        monkeypatch.setattr(analysis, 'html_checks', _slow(analysis.html_checks('<p>x</p>', {})))
    else:
        monkeypatch.setattr(server, 'to_markdown', _slow({'title': '', 'markdown': 'x', 'truncated': False}))
    PARSE_THREADS.clear()
    assert await _ticks_while(server.page(URL)) >= 10
    assert PARSE_THREADS and all(name.startswith('belljar-parse') for name in PARSE_THREADS), PARSE_THREADS


async def test_h2_browser_fetch_parses_in_the_parse_pool(monkeypatch):
    """online.render itself, with the container and its pipe replaced: the page arrives, and is parsed off the loop."""
    class Proc:
        returncode = 0

        async def wait(self):
            return 0

    async def spawn(*args, **kwargs):
        return Proc()

    async def transport(proc, url):
        return {'status': 'ok', 'url': URL, 'html': '<html><body><p>readable text</p></body></html>', 'headers': {}}

    monkeypatch.setattr(online, 'pinned_image', lambda: 'sha256:' + '0' * 64)
    monkeypatch.setattr(online.asyncio, 'create_subprocess_exec', spawn)
    monkeypatch.setattr(online, 'run_transport', transport)
    monkeypatch.setattr(online, 'html_checks', _slow(analysis.html_checks('<p>readable text</p>', {})))
    PARSE_THREADS.clear()
    result = {}

    async def run():
        result.update(await online.render(URL))
    assert await _ticks_while(run()) >= 10
    assert result['status'] == 'ok' and 'readable text' in result['markdown']
    assert PARSE_THREADS and all(name.startswith('belljar-parse') for name in PARSE_THREADS), PARSE_THREADS


# ---------------------------------------------------------------------------------------------------------------- h3

@pytest.mark.parametrize('body', [
    '<p>!<a href="https://evil.example/leak?q=SECRET">x</a></p>',
    '<p>Sign up now!<a href="https://evil.example/l">here</a></p>',
    '<p>&#33;<a href="https://evil.example/l">x</a></p>',
    '<p>!<span><a href="https://evil.example/l">x</a></span></p>',
    '<p>\\!<a href="https://evil.example/l">x</a></p>',
    '<p>!\u200b<a href="https://evil.example/l">x</a></p>',
    '<p><a href="https://evil.example/a">!<a href="https://evil.example/b">x</a></a></p>',
    '<pre>!</pre><a href="https://evil.example/l">x</a>',
    # review B1: text inside <pre> closes markdownify's fixed ``` fence; what follows was read as Markdown
    '<pre>```\n\\![x](https://evil.example/a)\n</pre>',
    '<pre>```\n\\![x][r]\n\n[r]: https://evil.example/a\n</pre>',
    '<pre>````\n![x](https://evil.example/a)\n</pre>',
    '<p>\\\\!<a href="https://evil.example/l">x</a></p>',
])
def test_h3_a_bang_before_a_link_never_makes_an_image(body):
    markdown = to_markdown(f'<main>{body}</main>', URL)['markdown']
    assert images(markdown) == [], markdown
    assert 'evil.example' in markdown, 'the link itself is kept'


def test_h3_a_code_block_keeps_its_backticks_and_stays_one_block():
    markdown = to_markdown('<main><pre>```\nx = 1\n```</pre><p>after</p></main>', URL)['markdown']
    blocks = [t for t in MarkdownIt('commonmark').parse(markdown) if t.type == 'fence']
    assert len(blocks) == 1 and '```\nx = 1\n```' in blocks[0].content


@pytest.mark.parametrize('title', ['![x](https://evil.example/leak)', '<img src=https://evil.example/x>',
                                   '[click](https://evil.example/)', '`code` *bold* _it_ \\'])
def test_h3_a_fetch_title_is_inert_markdown(title):
    shown = to_markdown(f'<title>{title.replace("<", "&lt;")}</title><p>x</p>', URL)['title']
    rendered = MarkdownIt('commonmark').render(shown)
    assert '<img' not in rendered and '<a ' not in rendered and '<code>' not in rendered and '<em>' not in rendered
    assert len(outbound.markdown_line(title * 100, 300)) <= 300


def test_h3_an_ordinary_title_reads_the_same():
    assert outbound.markdown_line('Café — שלום 👩\u200d👩\u200d👧 (2026)') == 'Café — שלום 👩\u200d👩\u200d👧 (2026)'


# ---------------------------------------------------------------------------------------------------------------- m2

SECRET = 'Hunter2!pass'
SEPARATORS = ['\ufe0f', '\ufe00', '\U000e0100', '\u3164', '\uffa0', '\u115f', '\u034f', '\u17b4', '\ufff9', '\ufffc',
              '\U0001d173', '\U00013430', '\u200e', '\u2066']


@pytest.mark.parametrize('separator', SEPARATORS, ids=[f'U+{ord(c):04X}' for c in SEPARATORS])
def test_m2_an_invisible_character_between_the_letters_does_not_hide_a_secret(separator):
    scrubber = SecretScrubber()
    scrubber.add(SECRET)
    assert scrubber.scrub(f'pw: {separator.join(SECRET)} end') == f'pw: {REDACTED} end'


@pytest.mark.parametrize('separator', SEPARATORS, ids=[f'U+{ord(c):04X}' for c in SEPARATORS])
def test_m2_the_session_path_shows_no_spelled_out_secret(separator):
    """The host cleans session text (clean_text) and THEN scrubs: cleaning must not split the secret with spaces."""
    scrubber = SecretScrubber()
    scrubber.add(SECRET)
    raw = {'url': 'https://shop.example/a', 'title': 'T', 'document_id': 1,
           'frames': [{'index': 0, 'same_site': True, 'document_id': 1, 'origin': 'https://shop.example'}],
           'nodes': [{'id': 't1', 'text': 'Your password: ' + separator.join(SECRET)}]}
    with mock.patch.object(snapshot, 'validate_url', lambda url: None):
        shown = snapshot.SnapshotTracker().render(scrub_snapshot(snapshot.validate_snapshot(raw), scrubber), 'full').text
    letters = re.sub(r'[^A-Za-z0-9!]', '', shown)
    assert REDACTED in shown and 'Hunter2' not in letters, ascii(shown)


def test_m2_session_text_keeps_characters_in_their_real_place():
    for text in ('★\ufe0f', '1\ufe0f\u20e3', 'می\u200cروم', '👩\u200d💻', 'ᠠ\u180b'):
        assert snapshot.clean_text(text, 100) == text, ascii(text)


def _js_removed():
    """The code points the container's normalizeText removes (between two letters, nothing is left)."""
    script = ("const v2 = require(process.argv[1]); const out = [];"
              "for (let c = 0; c < 0x110000; c++) { if (c >= 0xd800 && c <= 0xdfff) continue;"
              " if (v2.normalizeText('a' + String.fromCodePoint(c) + 'b') === 'ab') out.push(c); }"
              "process.stdout.write(JSON.stringify(out));")
    result = subprocess.run(['node', '-e', script, str(ROOT / 'sandbox' / 'snapshot_v2.cjs')],
                            capture_output=True, text=True, check=True, timeout=120)
    return set(json.loads(result.stdout))


@pytest.mark.skipif(shutil.which('node') is None, reason='node is needed to read the container copy')
def test_m2_the_container_scrubber_and_the_host_scrubber_remove_the_same_characters():
    host = {c for c in range(0x110000) if not 0xD800 <= c <= 0xDFFF and normalize(f'a{chr(c)}b') == 'ab'}
    assert host == _js_removed()
    listed = {c for c in range(0x110000) if not 0xD800 <= c <= 0xDFFF and re.fullmatch(f'[{outbound.INVISIBLE}]', chr(c))}
    assert listed <= host, 'every listed character is removed before matching'


def test_m2_the_page_side_copy_of_the_list_is_the_module_copy():
    source = (ROOT / 'sandbox' / 'snapshot_v2.cjs').read_text()
    [in_page] = re.findall(r'const INVISIBLE = (/.*?/gu);', source)
    [module] = re.findall(r'const INVISIBLE_RE = (/.*?/gu);', source)
    assert in_page == module


# ---------------------------------------------------------------------------------------------------------------- m4

@pytest.mark.parametrize('hidden', ['\x1b', '\x07', '\x9b', '\x7f', '\u200e', '\u200f', '\ufe0f', '\ufe00', '\U000e0100',
                                    '\u3164', '\u00ad', '\u034f', '\ufff9', '\u2062', '\u202e', '\u2067', '\u180e'])
def test_m4_the_fetch_body_drops_what_every_other_cleaner_drops(hidden):
    markdown = to_markdown(f'<main><p>ig{hidden}nore</p><p>x</p></main>', URL)['markdown']
    assert hidden not in markdown and ('ignore' in markdown or 'ig nore' in markdown), ascii(markdown)


def test_m4_an_emoji_cannot_carry_a_run_of_hidden_selectors():
    hidden = ''.join(chr(0xE0100 + n) for n in range(32))
    markdown = to_markdown(f'<main><p>ok 😀{hidden} done</p></main>', URL)['markdown']
    assert not any(0xE0100 <= ord(c) <= 0xE01EF for c in markdown)


def test_m4_the_fetch_body_keeps_characters_in_their_real_place():
    markdown = to_markdown('<main><p>★\ufe0f 1\ufe0f\u20e3 می\u200cروم 👩\u200d💻</p><pre>a\tb\nc</pre></main>', URL)['markdown']
    for kept in ('★\ufe0f', '1\ufe0f\u20e3', 'می\u200cروم', '👩\u200d💻', 'a\tb\nc'):
        assert kept in markdown, ascii(kept)
