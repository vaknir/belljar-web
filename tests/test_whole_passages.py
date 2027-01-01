"""Reading a page in a browser session: whole paragraphs with the words of their links, and never a silent cut. What guards, deltas and
refs read stays as it was. The container's half is in snapshot_v2.test.cjs and, in real Chromium, test_snapshot_v3.py. Every text here
is invented."""

import json
import re
from dataclasses import replace
from pathlib import Path

import pytest

from belljar_web.secret_scrub import _TEXT_FIELDS, SecretScrubber, scrub_snapshot
from belljar_web.session_output import BATCH_CHARS, Extract, extract_snapshot
from belljar_web.session_tools import plain_text
from belljar_web.snapshot import (
    PASSAGE_CHARS,
    TEXT_CHARS,
    SnapshotError,
    SnapshotTracker,
    signature,
    validate_snapshot,
)
from tests import test_session_tools as fixtures
from tests.test_compact import call, client_for
from tests.test_session_tools import URL, node, snap, text

harness = fixtures.harness
ROOT = Path(__file__).resolve().parents[1]
CREW = ('The station joins two older plans: the American Lantern Freedom and the Soviet Mira-2. ' + 'Parts arrived on many flights. ' * 8
        + 'People have lived there since the Expedition 1 crew arrived on 2 November 2000.')


def para(ident, passage, *, kept=None, **extra):
    """A paragraph as the container sends it: `text` without the words of links and cut, the passage whole."""
    plain = kept if kept is not None else passage
    return {**text(ident, plain[:TEXT_CHARS]), **({'text_cut': True} if len(plain) > TEXT_CHARS else {}), 'passage': passage, **extra}


def link(ident, name, within=None, **extra):
    return node(ident, 'a', 'link', name, href=f'/{ident}', **({'within': within} if within else {}), **extra)


def heading(ident, value, level=2, **extra):
    return {**text(ident, value), 'role': 'heading', 'state': {'level': level}, **extra}


def station():
    kept = CREW.replace('Lantern Freedom', '').replace('Expedition 1', '')
    return validate_snapshot(snap([
        heading('t1', 'Station', 1), para('t2', CREW, kept=kept), link('e3', 'Lantern Freedom', 't2'), link('e4', 'Expedition 1', 't2'),
        {**text('t5', 'run()'), 'tag': 'code', 'within': 't2'}, text('t6', 'Orbital period'), text('t7', '92.9 minutes'), link('e8', 'Contact')]))


def read(snapshot, **query):
    return extract_snapshot(snapshot, Extract(**query))


def lines(result):
    return result['text'].split('\n')[1:-1]


def test_a_paragraph_reads_whole_with_the_words_of_its_links_and_nothing_twice():
    page = station()
    assert lines(read(page, fields=['article'])) == ['# Station', CREW, 'Orbital period', '92.9 minutes']
    assert lines(read(page, fields=['text'])) == ['[t1] heading(1) Station', f'[t2] {CREW}', '[t6] Orbital period', '[t7] 92.9 minutes']
    # Links that were asked for are listed, in the paragraph or not.
    assert [line.split(' href')[0] for line in lines(read(page, fields=['links']))] == [
        '[e3] link "Lantern Freedom"', '[e4] link "Expedition 1"', '[e8] link "Contact"']
    assert lines(read(page, fields=['text'], refs=['t2', 't5'])) == [f'[t2] {CREW}', '[t5] run()']
    assert json.loads(lines(read(page, fields=['text'], refs=['t2'], records=True))[0])['text'] == f'[t2] {CREW}'


def test_searching_finds_what_was_cut_off_before_and_does_not_list_the_links_of_the_passage_again():
    page = station()
    for query in ({'terms': ['2 november 2000']}, {'contains': '2 November 2000'}, {'contains': 'station', 'any_of': ['Expedition 1']}):
        assert f'[t2] {CREW}' in lines(read(page, fields=['text'], limit=5, **query)), query
    found = read(page, fields=['text'], terms=['Expedition 1', 'orbital period'], limit=20)
    assert 'missing_term_indexes' not in found
    assert '[e3]' not in found['text'] and '[e4]' not in found['text']
    assert '[t7] 92.9 minutes' in lines(found), 'what stands beside a short label still comes along'


def test_a_link_whose_name_says_more_than_the_page_shows_is_still_found():
    page = validate_snapshot(snap([para('t1', 'Read more about it', kept='about it'), link('e2', 'Read more: harbour prices 2031', 't1')]))
    assert '[e2] link "Read more: harbour prices 2031"' in read(page, fields=['text'], terms=['harbour prices'])['text']


def test_twelve_terms_in_twelve_long_paragraphs_all_come_back_around_the_words():
    terms = [f'marker{i:02}' for i in range(12)]
    filler = 'Nothing of interest happens in this sentence. ' * 40
    page = validate_snapshot(snap([para(f't{i + 1}', f'{filler}Here is {term} itself. {filler}') for i, term in enumerate(terms)]))
    out = read(page, fields=['text'], terms=terms, limit=30)
    assert 'missing_term_indexes' not in out and 'omitted_term_indexes' not in out
    assert all(f'Here is {term} itself.' in out['text'] for term in terms)
    assert all(re.match(r'\[t\d+\] … .* …$', line) for line in lines(out)), 'each says that text is left out on both sides'
    whole = read(page, fields=['text'], refs=['t3'])
    assert lines(whole) == [f'[t3] {(filler + "Here is marker02 itself. " + filler).strip()}'], 'its ref returns all of it'


@pytest.mark.parametrize('before', ['Straße ', 'İstanbul ', 'ﬁnal ', 'ŉ '])
def test_a_letter_that_folds_to_two_does_not_hide_or_shift_what_was_searched_for(before):
    words = (before * 300).strip() + ' The Straße in İstanbul opens on 3 May 2031. ' + 'Nothing else. ' * 200
    page = validate_snapshot(snap([para('t1', words)]))
    for term in ('Straße in İstanbul', 'STRASSE IN', '3 may 2031'):
        for query in ({'terms': [term]}, {'contains': term}):
            out = read(page, fields=['text'], **query)
            assert 'The Straße in İstanbul opens on 3 May 2031.' in out['text'] and len(lines(out)[0]) < 1600, (term, query)
            assert not out.get('omitted_term_indexes') and not out.get('missing_term_indexes')


def test_many_terms_in_one_long_paragraph_are_all_shown():
    terms = [f'marker{i:02}' for i in range(12)]
    page = validate_snapshot(snap([para('t1', ' '.join(f'{"Nothing of interest. " * 20}Here is {term} itself.' for term in terms))]))
    out = read(page, fields=['text'], terms=terms)
    assert all(f'Here is {term} itself.' in out['text'] for term in terms) and 'omitted_term_indexes' not in out
    assert len(out['text']) < 4_000, 'around the words, not all of it'
    some = read(page, fields=['text'], contains='marker00', any_of=terms[1:6])
    assert all(f'Here is {term} itself.' in some['text'] for term in terms[:6])


def test_a_term_that_is_on_the_page_and_not_in_the_reply_is_reported():
    page = validate_snapshot(snap([text('t1', 'alpha here'), text('t2', 'x'), text('t3', 'y'), text('t4', 'z'), text('t5', 'beta here')]))
    assert read(page, fields=['text'], terms=['alpha', 'beta', 'gamma'], limit=1) | {'text': ''} == {
        'mode': 'extract', 'truncated': True, 'omitted': 0, 'missing_term_indexes': [2], 'omitted_term_indexes': [1], 'rows': 1, 'text': ''}
    # A phrase found as the neighbour of another one is shown to 300 characters. What lies behind that is not in the reply.
    far = validate_snapshot(snap([text('t1', 'alpha'), para('t2', 'word ' * 80 + 'beta')]))
    out = read(far, fields=['text'], terms=['alpha', 'beta'], limit=5)
    assert 'beta' in out['text'] and 'omitted_term_indexes' not in out


def test_a_filter_never_shortens_the_line_of_a_link_or_control():
    address = '/buy?item=' + 'a' * 1_700
    page = validate_snapshot(snap([{**link('e1', 'Order the lantern now'), 'href': address, 'href_query_keys': ['item']},
                                   para('t2', 'lantern ' + 'word ' * 700)]))
    plain = lines(read(page, fields=['links']))[0]
    assert len(plain) > 1_500 and plain.endswith(lines(read(page, fields=['links'], contains='lantern'))[0][-60:])
    assert lines(read(page, fields=['links'], contains='lantern')) == [plain]
    assert len(lines(read(page, fields=['text'], contains='lantern'))[0]) <= 1_510, 'a paragraph is shown around the word'


@pytest.mark.parametrize('records', [False, True])
def test_extra_links_never_take_the_room_of_the_row_that_was_asked_for(records):
    extra = ['Next', 'Previous', 'All fares', 'Basket']
    page = validate_snapshot(snap([*({**link(f'e{i}', name), 'href': f'/{i}?u=' + 'a' * 1_900, 'href_query_keys': ['u']} for i, name in enumerate(extra, 1)),
                                   {**link('e9', 'Book flight now'), 'href': '/book?o=' + 'b' * 400, 'href_query_keys': ['o']}]))
    page = replace(page, nodes=tuple(replace(n, control='commit_like') if n.id == 'e9' else n for n in page.nodes))   # the host's own mark
    query = {'fields': ['links'], 'contains': 'book', 'records': records}
    alone = lines(extract_snapshot(page, Extract(**query).for_batch()))
    out = extract_snapshot(page, Extract(**query, include_links=extra).for_batch())
    assert 'commit_like' in alone[0] and lines(out)[0] == alone[0] and out['rows'] == 1 and out['truncated']
    assert len(out['text']) <= BATCH_CHARS and [line.split('"')[1] for line in lines(out)[1:]] == extra[:len(lines(out)) - 1] != []


def test_a_record_longer_than_a_reply_is_shortened_and_the_next_one_can_be_reached():
    page = validate_snapshot(snap([*(para(f't{i}', '"' * PASSAGE_CHARS) for i in (1, 2)), text('t3', 'Last')]))
    for size, query in ((12_000, lambda offset: Extract(fields=['text'], records=True, offset=offset)),
                        (BATCH_CHARS, lambda offset: Extract(fields=['text'], records=True, offset=offset).for_batch())):
        seen, offset = [], 0
        while offset is not None and len(seen) < 9:
            out = extract_snapshot(page, query(offset))
            assert len(out['text']) <= size
            seen += [json.loads(line) for line in lines(out)]
            offset = out.get('next_offset')
        assert [r['ref'] for r in seen] == ['t1', 't2', 't3'] and seen[2]['text'] == '[t3] Last'
        assert all(r['text'].endswith('…') and len(r['text']) > 1_500 for r in seen[:2])


def test_an_article_starts_at_its_own_title_and_not_at_the_logo():
    logo, menu, body = link('e1', 'Lantern News', title_level=1), text('t2', 'Menu'), text('t4', 'It opened today.')
    title = heading('t3', 'New harbour', 1)
    assert lines(read(validate_snapshot(snap([logo, menu, title, body])), fields=['article'])) == ['# New harbour', 'It opened today.']
    assert lines(read(validate_snapshot(snap([menu, logo, body])), fields=['article'])) == ['# Lantern News', 'It opened today.']
    blank = link('e1', '', title_level=1)
    assert lines(read(validate_snapshot(snap([menu, blank, body])), fields=['article'])) == ['Menu', 'It opened today.']


def test_the_headings_of_a_page_include_the_ones_that_are_links():
    page = validate_snapshot(snap([heading('t1', 'Guide', 1), link('e2', 'First steps', title_level=2), link('e3', 'Contact'), text('t4', 'x')]))
    found = lines(read(page, fields=['headings']))
    assert len(found) == 2 and found[0] == '[t1] heading(1) Guide' and found[1].startswith('[e2] link "First steps"')
    assert lines(read(page, fields=['headings', 'text']))[1].startswith('[e2]')


def test_a_term_said_in_several_places_shows_the_later_ones_too():
    page = validate_snapshot(snap([text('t1', 'Contents: launch'), *(text(f't{i}', f'Filler {i}') for i in range(2, 9)),
                                   para('t9', 'The launch was on 3 May 2031. ' * 9)]))
    out = read(page, fields=['text'], terms=['launch'], limit=10)
    assert '[t1]' in out['text'] and '3 May 2031' in out['text']


@pytest.mark.parametrize('fields', [['text'], ['article']])
def test_a_line_longer_than_a_reply_is_cut_and_marked_and_the_next_one_can_be_reached(fields):
    """It used to come back as no rows at all, with no way to go on."""
    page = validate_snapshot(snap([text('t1', 'First'), para('t2', '<' * PASSAGE_CHARS), text('t3', 'Last')]))
    seen, offset = [], 0
    for _ in range(5):
        out = read(page, fields=fields, offset=offset)
        seen += lines(out)
        offset = out.get('next_offset')
        if offset is None:
            break
    assert len(seen) == 3 and seen[0].endswith('First') and seen[2].endswith('Last')
    assert len(seen[1]) > 10_000 and seen[1].endswith('…')


@pytest.mark.parametrize('fields', [['text'], ['article']])
def test_a_reply_that_had_to_cut_a_line_is_marked_truncated(fields):
    """Else a reader takes the … for the end of what the page holds."""
    assert read(validate_snapshot(snap([para('t1', '<' * PASSAGE_CHARS)])), fields=fields)['truncated'] is True
    assert read(validate_snapshot(snap([{**para('t1', 'b' * 900), 'passage_cut': True}])), fields=fields)['truncated'] is False


def test_code_in_a_paragraph_that_is_itself_cut_is_not_read_twice():
    page = validate_snapshot(snap([{**para('t1', 'See run() ' + 'word ' * 1100, kept='See word'), 'passage_cut': True},
                                   {**text('t2', 'run()'), 'tag': 'code', 'within': 't1'}, text('t3', 'Last')]))
    assert [line[:6] for line in lines(read(page, fields=['text']))] == ['[t1] S', '[t3] L']


def test_every_cut_text_says_so():
    page = validate_snapshot(snap([{**text('t1', 'a' * TEXT_CHARS), 'text_cut': True}, {**para('t2', 'b' * 900), 'passage_cut': True},
                                   text('t3', 'whole')]))
    assert lines(read(page, fields=['text'])) == [f'[t1] {"a" * TEXT_CHARS}…', f'[t2] {"b" * 900}…', '[t3] whole']
    assert lines(read(page, fields=['article'])) == ['a' * TEXT_CHARS + '…', 'b' * 900 + '…', 'whole']
    view = SnapshotTracker().render(page, 'full').text
    assert f'[t1] {"a" * TEXT_CHARS}…' in view and '[t3] whole\n' in view


def test_an_article_gives_more_than_ten_lines_unless_told_otherwise():
    page = validate_snapshot(snap([text(f't{i}', f'Paragraph {i}') for i in range(1, 80)]))
    assert read(page, fields=['article'])['rows'] == 50
    assert read(page, fields=['article'], limit=10)['rows'] == 10
    assert read(page, fields=['text'])['rows'] == 10


def test_headings_that_are_links_or_hold_one_can_be_read_and_started_from():
    page = validate_snapshot(snap([
        heading('t1', 'Guide', 1), link('e2', 'First steps', title_level=2), text('t3', 'Install it.'),
        para('t4', 'The run() call #', kept='The call', role='heading', state={'level': 3}), text('t5', 'Call it.'), heading('t6', 'History[edit]')]))
    assert lines(read(page, fields=['article'])) == ['# Guide', '## First steps', 'Install it.', '### The run() call #', 'Call it.', '## History[edit]']
    for name, first in (('first steps', '## First steps'), ('The run() call', '### The run() call #'), ('The call', '### The run() call #'),
                        ('History', '## History[edit]')):
        assert lines(read(page, fields=['article'], from_heading=name))[0] == first
    for fields in (['article'], ['text'], ['table']):
        missing = read(page, fields=fields, from_heading='Steps')
        assert missing['rows'] == 0 and 'fields=["headings"]' in missing['hint']


def test_from_heading_prefers_the_heading_that_says_exactly_this():
    page = validate_snapshot(snap([heading('t1', 'Languages'), heading('t2', 'C#'), text('t3', 'Managed.'), heading('t4', 'C'), text('t5', 'Procedural.'),
                                   heading('t6', 'Setup #'), text('t7', 'Run it.')]))
    assert lines(read(page, fields=['article'], from_heading='C', limit=2)) == ['## C', 'Procedural.']
    assert lines(read(page, fields=['article'], from_heading='c#', limit=2)) == ['## C#', 'Managed.']
    assert lines(read(page, fields=['article'], from_heading='Setup')) == ['## Setup #', 'Run it.']


@pytest.mark.parametrize('first,kept,second,wanted', [
    ('string[]', 'string[]', 'string', 'string'), ('string[] Copy link', 'string[]', 'string Copy link', 'string'), ('§ 5 Copy link', '§ 5', '5 Copy link', '5'), ('#1 rule', '#1 rule', '1 rule', '1 rule'),
    ('C#', 'C', 'C##', 'C#')])   # the last one: "C" and "C#", each with a link "#" behind it, as the Node.js documentation has them
def test_from_heading_tells_headings_apart_that_differ_by_a_sign(first, kept, second, wanted):
    page = validate_snapshot(snap([para('t1', first, kept=kept, role='heading', state={'level': 2}), text('t2', 'First.'),
                                   para('t3', second, kept=wanted, role='heading', state={'level': 2}), text('t4', 'Second.')]))
    assert lines(read(page, fields=['article'], from_heading=wanted))[1] == 'Second.'


@pytest.mark.parametrize('sign', ['editar', 'Bearbeiten', '編集', 'source'])
def test_from_heading_finds_a_heading_with_an_edit_link_in_another_language(sign):
    page = validate_snapshot(snap([para('t1', f'Historia[{sign}]', kept='Historia [ ]', role='heading', state={'level': 2}), text('t2', 'Long ago.')]))
    assert lines(read(page, fields=['article'], from_heading='Historia')) == [f'## Historia[{sign}]', 'Long ago.']


def test_an_edit_link_is_taken_off_and_empty_brackets_are_not():
    page = validate_snapshot(snap([heading('t1', 'string[]'), text('t2', 'A list.')]))
    assert read(page, fields=['article'], from_heading='string')['rows'] == 0


def test_from_heading_prefers_a_whole_heading_to_a_part_of_an_earlier_one():
    """Only "Python" of the first heading is its own text, "2.7" is a link or code."""
    page = validate_snapshot(snap([para('t1', 'Python 2.7', kept='Python', role='heading', state={'level': 2}), text('t2', 'Support ended in 2020.'),
                                   heading('t3', 'Python'), text('t4', 'Use version 3.13.')]))
    assert lines(read(page, fields=['article'], from_heading='Python')) == ['## Python', 'Use version 3.13.']
    assert lines(read(page, fields=['article'], from_heading='Python 2.7', limit=2)) == ['## Python 2.7', 'Support ended in 2020.']


@pytest.mark.parametrize('shown', ['Support #', 'Support¶', '# Support', 'Support Permalink', 'Support [edit]', 'Support [ edit ]'])
def test_from_heading_does_not_skip_a_heading_for_the_link_beside_its_name(shown):
    """Documentation puts such a link in every heading. The ordinary view shows both headings with the same words."""
    kept = 'Support [ ]' if '[ edit' in shown else 'Support'
    page = validate_snapshot(snap([para('t1', shown, kept=kept, role='heading', state={'level': 2}), text('t2', 'Write to the crew.'),
                                   heading('t3', 'Support', 4), text('t4', 'Status page')]))
    assert lines(read(page, fields=['article'], from_heading='Support')) == [f'## {shown}', 'Write to the crew.', '#### Support', 'Status page']


def test_a_table_cell_says_its_sentence_once():
    row = {'cg': [0, 0], 'tag': 'td'}
    raw = {**snap([{**para('t1', 'Opened by the Lantern crew', kept='Opened by the crew'), **row, 'cell': 0},
                   {**link('e2', 'Lantern', 't1'), 'cg': [0, 0], 'cell': 0}, {**text('t3', '2031'), **row, 'cell': 1}]),
           'layout': {'engine': 'v3', 'overlay': None, 'pruned': 0, 'degraded': None, 'groups': [{'id': 0, 'items': 3, 'table': True}]}}
    assert lines(read(validate_snapshot(raw), fields=['table'])) == ['Opened by the Lantern crew | 2031']


def table_of(*cells):
    return validate_snapshot({**snap([{**cell, 'tag': 'td', 'cg': [0, 0], 'cell': i} for i, cell in enumerate(cells)]),
                              'layout': {'engine': 'v3', 'overlay': None, 'pruned': 0, 'degraded': None,
                                         'groups': [{'id': 0, 'items': 3, 'table': True}]}})


def test_a_cut_table_cell_says_so():
    page = table_of({**text('t1', 'a' * TEXT_CHARS), 'text_cut': True}, {**para('t2', 'b' * 900), 'passage_cut': True}, text('t3', 'whole'))
    assert lines(read(page, fields=['table'])) == [f'{"a" * TEXT_CHARS}… | {"b" * 900}… | whole']


def grid(rows, headers):
    """A table as the container sends it: `rows` are lists of nodes, each with its own column or none."""
    return validate_snapshot({**snap([{**cell, 'cg': [0, i]} for i, row in enumerate(rows) for cell in row]),
                              'layout': {'engine': 'v3', 'overlay': None, 'pruned': 0, 'degraded': None,
                                         'groups': [{'id': 0, 'items': len(rows), 'table': True, 'headers': headers}]}})


def test_a_link_cell_stays_in_its_column_when_the_row_itself_holds_the_words():
    """<div role=row> with <span role=cell>: the words of the spans belong to the row, which has no column. Its links and buttons do."""
    page = grid([[para(f't{k}0', f'Lamp{k} $1{k}', kept=f'$1{k}'), {**link(f'e{k}1', f'Lamp{k}', f't{k}0'), 'cell': 0},
                  {**node(f'e{k}2', 'button', 'button', 'Details'), 'cell': 2}] for k in range(1, 5)], ['Name', 'Price', 'Action'])
    assert lines(read(page, fields=['table']))[1:] == [f'Lamp{k} |  | Details | Lamp{k} $1{k}' for k in range(1, 5)], 'the price is never left out'
    assert lines(read(page, fields=['table'], contains='$13'))[1:] == ['Lamp3 |  | Details | Lamp3 $13']
    names = read(page, fields=['table'], columns=['Name'])
    assert lines(names) == ['Name', *(f'Lamp{k}' for k in range(1, 5))] and names['captured_rows'] == names['total_rows'] == 4
    assert read(page, fields=['table'], columns=['Price'])['captured_rows'] == 0, 'a cell without a column of its own is never called read'
    # Outside the table view the words of a link are still not repeated.
    assert lines(read(page, fields=['article'])) == [f'Lamp{k} $1{k}' for k in range(1, 5)]


def test_a_row_whose_own_words_say_every_cell_is_shown_in_those_words():
    page = grid([[para(f't{k}0', f'role{k} the role {k} element', kept=f'the role {k} element'), {**link(f'e{k}1', f'role{k}', f't{k}0'), 'cell': 0}]
                 for k in range(1, 4)], ['Role', 'Meaning'])
    assert lines(read(page, fields=['table']))[1:] == [f'role{k} the role {k} element' for k in range(1, 4)]
    roles = read(page, fields=['table'], columns=['Role'])
    assert lines(roles) == ['Role', 'role1', 'role2', 'role3'] and roles['coverage'] == 'complete'


def test_a_cell_is_never_left_out_because_its_words_stand_inside_another_word():
    """A button "$50" in the last column, and "$500" in the text of the row."""
    page = grid([[text(f't{k}1', f'{city} {before}'), {**node(f'e{k}2', 'button', 'button', now), 'cell': 2}]
                 for k, (city, before, now) in enumerate([('Lisbon', '$500', '$50'), ('Madrid', '$480', '$48'), ('Porto', '$420', '$42')], 1)],
                ['City', 'Before', 'Now'])
    assert lines(read(page, fields=['table']))[1:] == [' |  | $50 | Lisbon $500', ' |  | $48 | Madrid $480', ' |  | $42 | Porto $420']
    assert lines(read(page, fields=['table'], columns=['Now'])) == ['Now', '$50', '$48', '$42']


def test_words_without_a_column_never_stand_where_an_empty_cell_is():
    """role=cell for two of three items, no header row reported, and no score for the third player."""
    page = grid([[{**text(f't{k}0', f'Player {k}'), 'cell': 0}, *([] if k == 3 else [{**text(f't{k}1', f'4{k}'), 'cell': 1}]), text(f't{k}2', f'{k}0 games')]
                 for k in range(1, 5)], [])
    assert lines(read(page, fields=['table'])) == ['Player 1 | 41 | 10 games', 'Player 2 | 42 | 20 games', 'Player 3 |  | 30 games', 'Player 4 | 44 | 40 games']


def test_a_link_with_a_struck_price_is_not_repeated_after_its_sentence():
    page = grid([[{**para(f't{k}0', f'From ~~$ 7{k}0~~ $ 5{k}0 per night', kept='From per night'), 'cell': 1},
                  {**link(f'e{k}1', f'$ 7{k}0 $ 5{k}0', f't{k}0'), 'cell': 1}, {**text(f't{k}2', f'Hotel {k}'), 'cell': 0}] for k in range(1, 4)], ['Hotel', 'Price'])
    assert lines(read(page, fields=['table']))[1:] == [f'Hotel {k} | From ~~$ 7{k}0~~ $ 5{k}0 per night' for k in range(1, 4)]


def test_the_label_of_a_link_is_not_taken_for_said_because_its_letters_run_across_two_words():
    """The page shows ↗, and the label says "Map". "from April" and "maps" do not say it."""
    page = grid([[{**text(f't{k}0', f'Tower {k}'), 'cell': 0}, {**para(f't{k}1', f'Open from April {k} ↗', kept=f'Open from April {k}'), 'cell': 1},
                  {**link(f'e{k}2', 'Map', f't{k}1'), 'cell': 1}] for k in range(1, 4)], ['Name', 'Hours'])
    assert lines(read(page, fields=['table']))[1:] == [f'Tower {k} | Open from April {k} ↗ · Map' for k in range(1, 4)]
    assert read(page, fields=['table'], contains='map')['rows'] == 3
    page = validate_snapshot(snap([para('t1', 'Anna created it, see maps ↗', kept='Anna created it, see maps'), link('e2', 'Edit', 't1')]))
    out = read(page, fields=['text'], terms=['edit'])
    assert any('"Edit"' in line for line in lines(out)) and 'missing_term_indexes' not in out


@pytest.mark.parametrize('name,sentence', [('港', '新しい港の開館時間'), ('Lantern', 'The Lantern’s crew'), ('$ 70 $ 50', 'From ~~$ 70~~ $ 50 a night'), ('1', 'the crew[1] left')])
def test_a_link_whose_words_stand_in_the_sentence_is_not_repeated(name, sentence):
    page = validate_snapshot(snap([para('t1', sentence, kept='short'), link('e2', name, 't1')]))
    assert lines(read(page, fields=['text'], terms=[sentence[:6]])) == [f'[t1] {sentence}']


def test_a_table_is_searched_as_the_ordinary_view_shows_it_too():
    page = grid([[{**text(f't{k}0', f'Inn {k}'), 'cell': 0}, {**para(f't{k}1', f'Breakfast costs $ {k} per person', kept='Breakfast costs per person'), 'cell': 1},
                  {**link(f'e{k}2', f'$ {k}', f't{k}1'), 'cell': 1}] for k in range(1, 4)], ['Name', 'Meals'])
    assert lines(read(page, fields=['table'], contains='costs per person'))[1:] == [f'Inn {k} | Breakfast costs $ {k} per person' for k in range(1, 4)]
    ships = grid([[para(f't{k}', 'Ships to France, never to Spain', kept='Ships to , never to'), link(f'e{k}1', 'France', f't{k}'), link(f'e{k}2', 'Spain', f't{k}')]
                  for k in range(1, 4)], [])
    assert [read(ships, fields=['table'], contains=phrase)['rows'] for phrase in ('never to France', 'never to Spain', 'never to', 'France')] == [0, 3, 3, 3]
    rows = grid([[para(f't{k}', f'Lost to Harbour {k} in the final', kept='Lost to in the final')] for k in range(1, 4)], [])
    assert read(rows, fields=['table'], contains='lost to in')['rows'] == 3


def test_a_row_is_shown_once_when_its_link_has_a_label_in_other_letters():
    page = grid([[para(f't{k}0', f'Lamp {name} $1{k}', kept=f'$1{k}'), {**link(f'e{k}1', f'Lamp {name.lower()}', f't{k}0'), 'cell': 0}]
                 for k, name in enumerate(['One', 'Two', 'Three'], 1)], ['Name', 'Price'])
    assert lines(read(page, fields=['table']))[1:] == ['Lamp One $11', 'Lamp Two $12', 'Lamp Three $13']
    assert lines(read(page, fields=['table'], contains='$12'))[1:] == ['Lamp Two $12']


def test_an_ellipsis_of_the_page_is_not_taken_for_a_cut_mark():
    page = grid([[{**text(f't{k}1', f'{name}…'), 'cell': 0}, {**node(f'e{k}2', 'button', 'button', 'Show all'), 'cell': 0}, {**text(f't{k}3', 'Ready'), 'cell': 1}]
                 for k, name in enumerate(['notes', 'plan', 'draft'], 1)], ['Name', 'State'])
    assert lines(read(page, fields=['table'], contains='notes… Show all'))[1:] == ['notes… · Show all | Ready']


def test_a_cut_mark_does_not_split_a_name_that_is_searched_for():
    """The layout check took the words of a small icon link out of this cell, so the text of the cell counts as cut."""
    page = grid([[{**text(f't{k}0', 'Boeing'), 'text_cut': True, 'cell': 0}, {**link(f'e{k}1', f'737-{k}'), 'cell': 0}, {**text(f't{k}2', f'n{k}'), 'cell': 1}]
                 for k in range(1, 5)], ['Type', 'Number'])
    found = read(page, fields=['table'], contains='Boeing 737-3')
    assert lines(found)[1:] == ['Boeing… · 737-3 | n3'] and found['rows'] == 1


@pytest.mark.parametrize('query', [{'contains': 'fee is 50'}, {'terms': ['fee is 50']}])
@pytest.mark.parametrize('before,after', [(160, 160), (160, 2), (2, 160)])
def test_an_excerpt_from_deleted_text_still_says_that_it_is_deleted(query, before, after):
    words = ' '.join(f'word{k}' for k in range(400))
    gone = f'{words[:before * 7]} The entry fee is 50 euros per visitor. {words[:after * 7]}'
    page = validate_snapshot(snap([para('t1', f'Section 4. ~~{gone}~~ Entry is free since 2031. {words[:1400]}')]))
    line, = lines(read(page, fields=['text'], **query))
    assert 'fee is 50' in line and line.count('~~') == 2, line
    assert line.index('~~') < line.index('fee is 50') < line.rindex('~~')
    assert 'free since' not in line or line.rindex('~~') < line.index('free since')


@pytest.mark.parametrize('fields', [['article'], ['text']])
def test_an_excerpt_after_deleted_text_is_not_marked_deleted(fields):
    words = ' '.join(f'word{k}' for k in range(200))
    page = validate_snapshot(snap([para('t1', f'~~{words}~~ The new fee is 40 euros. {words}')]))
    line, = lines(read(page, fields=fields, contains='fee is 40'))
    shown = line.index('fee is 40')
    assert line.count('~~', 0, shown) % 2 == 0 and line.count('~~') % 2 == 0, line


HOURS = 'The harbour office answers letters on weekdays. ' * 30


def test_the_page_s_own_tildes_are_not_marks_of_deleted_text():
    """Opening hours are often written "10:00~~18:00"."""
    open_daily = f'Open daily 10:00~~18:00. {HOURS}'
    page = validate_snapshot(snap([
        para('t1', f'{open_daily}The entry fee is 50 euros. {HOURS}'),
        para('t2', f'{open_daily}~~{HOURS}The old fee is 60 euros. {HOURS.strip()}~~ Entry is free now. {HOURS}')]))
    valid, = lines(read(page, fields=['text'], contains='fee is 50'))
    assert '~~' not in valid
    gone, = lines(read(page, fields=['text'], contains='fee is 60'))
    assert gone.startswith('[t2] … ~~') and gone.endswith('~~ …') and gone.count('~~') == 2
    after, = lines(read(page, fields=['text'], contains='free now'))
    assert after.startswith('[t2] … ~~The') and after.count('~~') == 2 and '~~ Entry is free now. The' in after


@pytest.mark.parametrize('shift', range(-4, 5))
def test_an_excerpt_never_begins_or_ends_inside_a_mark(shift):
    """Without spaces to end at, as in Japanese, a window can begin between the two signs."""
    page = validate_snapshot(snap([para('t1', f'~~{"旧" * (246 + shift)}fee is 50{"旧" * (486 + shift)}~~ {"新" * 2000}')]))
    line, = lines(read(page, fields=['text'], contains='fee is 50'))
    body = line.removeprefix('[t1] ').strip('… ')
    assert body.startswith('~~旧') and body.count('~~') == 2 and '~' not in body.replace('~~', ''), line
    assert '新' not in body or body.index('~~', 2) < body.index('新')


@pytest.mark.parametrize('query', [{'contains': 'fee is 50'}, {'terms': ['fee is 50']}])
def test_deleted_text_that_the_paragraph_was_cut_in_stays_marked(query):
    """The closing mark stood in the part that the snapshot does not hold."""
    page = validate_snapshot(snap([{**para('t1', f'Section 4. ~~{HOURS}The entry fee is 50 euros. {HOURS}'), 'passage_cut': True}]))
    line, = lines(read(page, fields=['text'], **query))
    assert line.startswith('[t1] … ~~') and line.endswith('~~ …')


def test_a_tilde_of_the_page_beside_a_mark_does_not_hide_it():
    page = validate_snapshot(snap([para('t1', f'Lamps. ~~{HOURS}The fee is 50 euros. {HOURS}From $ 3,000~~~ Lamps are free now. {HOURS}')]))
    line, = lines(read(page, fields=['text'], contains='fee is 50'))
    assert line.startswith('[t1] … ~~') and line.endswith('~~ …')
    line, = lines(read(page, fields=['text'], contains='free now'))
    assert line.startswith('[t1] … ~~') and 'From $ 3,000~~~ Lamps are free now.' in line


def test_a_phrase_of_the_ordinary_view_is_shown_where_it_stands_or_reported():
    """It can stand far from the beginning, because the whole paragraph also has the words of its links."""
    names = ' '.join(f'Lantern-keeper-{k:03}' for k in range(60))
    kept = 'Present were and others. It was the tallest in the world until the spire was finished.'
    whole = f'Present were {names} and others. It was the tallest lighthouse in the world until the spire was finished. {HOURS}Solar panels came later. {HOURS}'
    page = validate_snapshot(snap([para('t1', whole, kept=kept), link('e2', 'lighthouse', 't1')]))
    for query in ({'contains': 'tallest in the world'}, {'terms': ['tallest in the world', 'solar panels']}, {'any_of': ['tallest in the world']}):
        out = read(page, fields=['text'], **query)
        assert 'the tallest lighthouse in the world' in lines(out)[0] and 'omitted_term_indexes' not in out, query
    far = validate_snapshot(snap([para('t1', f'It was the tallest {names} in the world. {HOURS}', kept='It was the tallest in the world.')]))
    out = read(far, fields=['text'], terms=['tallest in the world'])
    assert 'in the world' in lines(out)[0] or out['omitted_term_indexes'] == [0]


SHAPES = {   # label as the page view lists it, and the sentence or cell as the whole paragraph says it
    '$50': 'Rooms from $ 50 a night.', 'C++': 'Written in C ++ by the crew.', '$30 $25': 'Now ~~$30~~ $25 at the door.', '-20%': 'Save - 20 % today.',
    'Reviews(12)': 'See Reviews (12) below.', '#1234': 'Fixed in # 1234 last week.', 'open ( p )': 'Call open(p) first.'}


@pytest.mark.parametrize('label', SHAPES)
def test_everything_the_page_view_shows_is_found(label):
    """Spaces, and the marks of struck-out text, can differ between the name of a link and the paragraph it stands in."""
    whole = SHAPES[label]
    page = validate_snapshot(snap([para('t1', f'{whole} {HOURS}{HOURS}', kept='The rest.'), link('e2', label, 't1'), text('t3', 'Another line.')]))
    for query in ({'terms': [label]}, {'contains': label}, {'any_of': [label]}, {'contains': label, 'records': True}):
        out = read(page, fields=['text'], **query)
        assert whole in json.loads(lines(out)[0])['text'] if 'records' in query else whole in lines(out)[0], (query, out)
        assert not {'missing_term_indexes', 'omitted_term_indexes'} & set(out), (query, out)
    assert whole in lines(read(page, fields=['article'], contains=label))[0]
    rows = grid([[{**text(f't{k}0', f'Inn {k}'), 'cell': 0}, {**para(f't{k}1', whole, kept='The rest.'), 'cell': 1}, {**link(f'e{k}2', label, f't{k}1'), 'cell': 1}]
                 for k in range(1, 4)], ['Name', 'Text'])
    assert read(rows, fields=['table'], contains=label)['rows'] == 3


@pytest.mark.parametrize('phrase,right,tail', [
    ('returns the list', 'returns the sorted list', 'Calling refresh() returns the cached list again.'),
    ('of the class', 'of the list class', 'Then call close().'), ('not able', 'not at this time able', 'It is a notable lighthouse.'), ('in cinemas in May', 'in Norwegian cinemas in May', 'It won "two" prizes.')])
def test_a_phrase_behind_a_link_in_brackets_is_shown_where_it_stands(phrase, right, tail):
    """The page view shows only "()" or "" of such a link."""
    page = validate_snapshot(snap([para('t1', f'The method (new in version 3.8) and "The Keepers" {right}. {HOURS}{tail} {HOURS}',
                                        kept=f'The method () and "" {phrase}. {HOURS}'[:TEXT_CHARS])]))
    for query in ({'contains': phrase}, {'terms': [phrase]}):
        out = read(page, fields=['text'], **query)
        assert right in lines(out)[0] and 'omitted_term_indexes' not in out, out


def test_words_read_in_the_ordinary_view_are_found_although_a_link_stands_between_them():
    """That view shows "Breakfast costs per person." and the link on a line of its own."""
    page = validate_snapshot(snap([
        para('t1', 'Breakfast costs $ 20 per person.', kept='Breakfast costs per person.'), link('e2', '$ 20', 't1'),
        para('t3', f'The lantern was built in 1891 by the board. {HOURS}{HOURS}The tower is closed.',
             kept=f'The was built in by the board. {HOURS}'[:TEXT_CHARS]), link('e4', 'lantern', 't3'), link('e5', '1891', 't3')]))
    for phrase, ident, whole in (('breakfast costs per person', 't1', 'Breakfast costs $ 20 per person.'), ('was built in by', 't3', 'The lantern was built in 1891 by the board.')):
        for query in ({'contains': phrase}, {'any_of': [phrase]}, {'terms': [phrase]}, {'contains': phrase, 'records': True}):
            out = read(page, fields=['text'], **query)
            assert ident in lines(out)[0] and whole in lines(out)[0], (query, out)
            assert not {'missing_term_indexes', 'omitted_term_indexes'} & set(out)
        assert whole in lines(read(page, fields=['article'], contains=phrase))[0]
    both = read(page, fields=['text'], terms=['tower is closed', 'was built in by', 'costs $ 20', 'never said'])
    assert both['rows'] == 2 and both['missing_term_indexes'] == [3] and 'omitted_term_indexes' not in both
    assert 'built in 1891' in lines(both)[1] and 'tower is closed' in lines(both)[1]


@pytest.mark.parametrize('query', [{'contains': 'Room Lantern'}, {'terms': ['Room Lantern']}])
def test_an_excerpt_keeps_the_state_of_its_paragraph(query):
    page = validate_snapshot(snap([{**para('t1', f'Room Lantern with sea view. {HOURS}{HOURS}'), 'cls_state': ['sold-out']}]))
    line, = lines(read(page, fields=['text'], **query))
    assert len(line) < 1_000 and line.endswith(' … {state: sold-out}')


@pytest.mark.parametrize('fields', [['table'], ['article']])
def test_records_of_a_table_or_article_longer_than_a_reply_are_cut_like_their_ordinary_lines(fields):
    """These two keep their own lines with records=true. A long one ended the call in an error, and browse_open never told its session id."""
    page = table_of(*(para(f't{i}', ('{"ref":' + '<' * PASSAGE_CHARS)[:PASSAGE_CHARS]) for i in range(1, 5)))
    out = read(page, fields=fields, records=True)
    assert out['rows'] >= 1 and out['truncated'] is True and len(out['text']) <= 12_000 and lines(out)[0].endswith('…')


def test_the_text_beside_results_has_the_words_of_its_links_too():
    """Its links are not listed in this view, so without them a sentence had gaps that nothing showed."""
    rows = [{**link(f'e{i}', f'Harbour hotel {i}'), 'cg': [0, i - 1], 'text': f'Harbour hotel {i}'} for i in (1, 2, 3)]
    beside = [para('t4', CREW, kept=CREW.replace('Lantern Freedom', '')), link('e5', 'Lantern Freedom', 't4'), heading('t6', 'History')]
    page = validate_snapshot({**snap([*rows, *beside]), 'layout': {'engine': 'v3', 'overlay': None, 'pruned': 0, 'degraded': None,
                                                                   'groups': [{'id': 0, 'items': 3}]}})
    out = extract_snapshot(page, Extract(fields=['results', 'text']), groups=(0,))
    assert out['rows'] == 5 and sum('Harbour hotel' in line for line in lines(out)) == 3
    assert lines(out)[3:] == [f'[t4] {CREW}', '[t6] heading(2) History']
    seen = [extract_snapshot(page, Extract(fields=['results', 'text'], limit=1, offset=i), groups=(0,)) for i in range(5)]
    assert [lines(one)[0] for one in seen] == lines(out)


def test_refs_of_another_kind_than_the_field_say_what_to_ask_for():
    page = station()
    for fields, ref in ((['text'], 'e3'), (['controls'], 't2'), (['text'], 't99')):
        out = read(page, fields=fields, refs=[ref])
        assert out['rows'] == 0 and 'fields=["text"] for a t ref and ["controls"] for an e ref' in out['hint']
    assert 'hint' not in read(page, fields=['text'], refs=['t2'], contains='zzz'), 'here the filter left nothing'
    assert 'hint' not in read(page, fields=['text'], refs=['t2']) and 'hint' not in read(page, fields=['controls'], refs=['e3'])


def test_guards_deltas_and_signatures_do_not_see_passages():
    with_passages = station()
    plain = replace(with_passages, nodes=tuple(replace(n, passage='', within=None) for n in with_passages.nodes))
    assert [signature(n) for n in with_passages.nodes] == [signature(n) for n in plain.nodes]
    assert with_passages.guard_page() == plain.guard_page()
    assert plain_text(with_passages) == plain_text(plain)
    for mode in ('full', 'delta'):
        assert SnapshotTracker().render(with_passages, mode).text == SnapshotTracker().render(plain, mode).text


def test_both_sides_scrub_secrets_from_passages():
    source = (ROOT / 'sandbox/snapshot_v2.cjs').read_text()
    container = set(re.findall(r"'(\w+)'", re.search(r'const TEXT_FIELDS = \[(.*?)\]', source).group(1)))
    assert 'passage' in container and set(_TEXT_FIELDS) <= container
    limits = {name: int(value.replace('_', '')) for name, value in re.findall(r'const (MAX_TEXT|MAX_PASSAGE) = ([\d_]+);', source)}
    assert limits == {'MAX_TEXT': TEXT_CHARS, 'MAX_PASSAGE': PASSAGE_CHARS}
    scrubber = SecretScrubber()
    scrubber.add('tangerine-41')
    clean = scrub_snapshot(validate_snapshot(snap([para('t1', 'Your code is tangerine-41 today', kept='Your code is today')])), scrubber)
    assert clean.nodes[0].passage == 'Your code is [redacted] today'


@pytest.mark.parametrize('bad', [{'within': 'e1'}, {'within': 7}, {'within': 't0'}, {'passage': 5}, {'passage_cut': 'yes'}, {'text_cut': 1}])
def test_a_malformed_passage_ends_the_session_like_any_malformed_node(bad):
    with pytest.raises(SnapshotError):
        validate_snapshot(snap([{**text('t1', 'x'), **bad}]))


async def test_every_page_of_a_batch_keeps_its_text_whole_to_the_closing_tag(use_settings, harness):
    """Strings nested in a result are cut at 8,192 characters on the way out, closing tag included."""
    use_settings(BELLJAR_COMPACT='1', BELLJAR_SESSIONS='1', BELLJAR_SITE_NAVIGATE='1')
    page = [para(f't{i}', f'Paragraph {i}. ' + 'Words go here. ' * 120) for i in range(1, 12)]
    service, _ = harness(opened=snap(page), script=[{'snapshot': snap(page, url=URL + 'two', doc=2)}])
    async with client_for(service) as client:
        opened = await call(client, 'browse_open', url=URL, read_only=True, extract={'fields': ['text']})
        assert len(opened['snapshot']['text']) > BATCH_CHARS
        batch = await call(client, 'browse_batch', session_id=opened['session_id'], urls=[URL + 'two'], extract={'fields': ['text']})
        body = batch['pages'][0]['snapshot']
        assert body['text'].endswith('</untrusted_page_evidence>') and body['next_offset'] == body['rows'] and len(body['text']) <= BATCH_CHARS
