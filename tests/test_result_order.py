"""The first rows of a list read are the page's results: both readers (the `results` extract and page.read_results) put content
lists before menus, filters and link strips, in one shared order, and lose no row. Every name and number here is invented."""

import re

import pytest

from belljar_web.session_output import Extract, extract_snapshot
from belljar_web.snapshot import SnapshotTracker
from belljar_web.tool_synth import read_result_page
from tests import test_tool_synth as fx

harness = fx.harness
LIST_URL = 'https://code.example/lantern/issues'
REF = re.compile(r'\[([et]\d+)\]')


def a(name, **extra):
    return fx.node('e0', 'a', 'link', name, href='/go', **extra)


def button(name, **extra):
    return fx.node('e0', 'button', 'button', name, **extra)


def words(value):
    return fx.text('t0', value)


def title(value, level=3):
    return fx.heading('t0', value, level)


def page(*lists, url=LIST_URL, between=None):
    """A page of repeated lists in the order the page shows them. Like the container, ids rank the lists by how many nodes they hold."""
    by_size = sorted(range(len(lists)), key=lambda k: -sum(len(row) for row in lists[k]))
    nodes, number = [], 0
    for k, rows in enumerate(lists):
        for item, row in enumerate([[words(between)], *rows] if between else rows):
            for piece in row:
                number += 1
                card = {} if between and item == 0 else {'cg': [by_size.index(k), item - bool(between)]}
                nodes.append({**piece, 'id': f"{piece['id'][0]}{number}", **card})
    return fx.v3(nodes, url, groups=[{'id': rank, 'items': len(lists[k])} for rank, k in enumerate(by_size)])


def issue_page():
    menu = [[button(name, state={'expanded': False}), *map(a, links)] for name, links in (
        ('Product', ('Pipelines', 'Registry', 'Review')), ('Solutions', ('Startups', 'Teams', 'Schools')),
        ('Resources', ('Guides', 'Events', 'Partners')))]
    tabs = [[a(name), words(count)] for name, count in (('Code', '7'), ('Issues', '1.2k'), ('Changes', '(318)'), ('Wiki', '12'))]
    filters = [[button(f'Filter by {name}', own_text=name)] for name in ('Author', 'Label', 'Project', 'Milestone')]
    issues = [[a(name), button(f'Filter by label {label}', own_text=label), words(f'lantern#{400 + k} opened by'), a(author), words(str(90 - k))]
              for k, (name, label, author) in enumerate((('Wick burns unevenly', 'bug', 'mirelle-o'), ('Oil gauge', 'idea', 'tobrin'),
                                                         ('Glass cracks below -20', 'bug', 'ysolde7'), ('Typo', 'docs', 'tobrin')))]
    pager = [[a(f'Page {k}', own_text=str(k))] for k in range(1, 7)]
    return page(menu, tabs, filters, issues, pager)


def lamp_page():
    departments = [[a(name)] for name in ('Lighting', 'Garden', 'Gift cards', "Today's offers", 'Help')]
    prices = [[a(name)] for name in ('Under $25', '$25 to $50', '$50 & above')]
    cards = [[a(name), words(price), words('In stock'), button('Add to basket')] for name, price in (
        ('Brass lamp', '$41.90'), ('Reed lamp', '$18.00'), ('Storm lamp', '$77.50'))]
    footer = [[title(name), *map(a, links)] for name, links in (
        ('Company', ('About', 'Careers', 'Press', 'Stores')), ('Support', ('Returns', 'Delivery', 'Contact', 'Warranty')),
        ('Follow', ('Newsletter', 'Forum', 'Video', 'Podcast')))]
    return page(departments, prices, cards, footer, url='https://lamps.example/s?k=lamp')


def title_page():
    return page([[a(name)] for name in ('Home', 'World', 'Sport', 'Culture')],
                [[a(name)] for name in ('Harbour town rebuilds its wooden pier after the storm', 'A quiet year for the glass makers of Ostrel',
                                        'Why the night train to Velm runs half empty', 'Orchards')],
                [[a(name)] for name in ('Terms', 'Privacy', 'Contact')], url='https://news.example/')


def showtimes_page():
    return page([[a(name)] for name in ('Home', 'Cinemas', 'Offers', 'Gift cards')],
                [[title(name), *map(a, times)] for name, times in (
                    ('Brine', ('17:05', '19:40', '22:10')), ('Low Tide', ('16:30', '18:50', '21:20')), ('Salt', ('15:15', '20:00', '22:45')))],
                url='https://cinema.example/')


def filter_page():
    """Filters and menus whose links carry numbers, before the products."""
    filters = [[title(name), *map(a, links)] for name, links in (
        ('Brand', ('Nova (120)', 'Ostrel (85)', 'Tarn (40)')), ('Color', ('Brass (31)', 'Black (64)', 'White (12)')),
        ('Price', ('Under $25', '$25 to $50', 'Over $50')))]
    models = [[title(name), *map(a, links)] for name, links in (
        ('Phones', ('Nova 17', 'Nova 16', 'Nova 15', 'Cases')), ('Tablets', ('Slate 11', 'Slate 9', 'Slate 7')), ('Watches', ('Tick 4', 'Tick 3', 'Bands')))]
    cards = [[a(name), words(price), words('In stock')] for name, price in (('Brass lamp', '$41.90'), ('Reed lamp', '$18.00'), ('Storm lamp', '$77.50'))]
    return page(models, filters, cards, url='https://lamps.example/s?k=lamp')


def size_page():
    return page([[a(name)] for name in ('Home', 'Women', 'Men')],
                [[title(name), *map(a, sizes)] for name, sizes in (
                    ('Trail boot', ('EU 41', 'EU 42', 'EU 43')), ('Canvas shoe', ('EU 39', 'EU 40', 'EU 44')), ('Clog', ('EU 37', 'EU 38', 'EU 45')))],
                url='https://shoes.example/')


def timetable_page():
    return page([[a(name)] for name in ('Home', 'Cinemas', 'Offers', 'Gift cards')],
                [[title(name), *map(a, times)] for name, times in (
                    ('Brine', ('17:05 IMAX', '19:40 Uhr', '22:10 OmU')), ('Low Tide', ('16h30 VOST', '18h50 VOST', '21h20 VOST')),
                    ('Salt', ('בשעה 17:15', 'בשעה 20:00', 'בשעה 22:45')))], url='https://cinema.example/')


def two_list_page():
    return page([[a(name)] for name in ('Flights', 'Hotels', 'Cars')],
                [[a('Top: Aerolin 204'), words('06:10-09:25'), words('€120')], [a('Top: Norvik 81'), words('07:00-10:05'), words('€131')],
                 [a('Top: Calder 9'), words('11:40-14:50'), words('€99')]],
                [[a(f'Other: Norvik {k}'), words(f'1{k}:15 nonstop'), words(f'€{200 + k}'), button('Select')] for k in range(6)],
                url='https://air.example/search')


def rtl_page():
    return page([[a(name)] for name in ('ראשי', 'מבצעים', 'צור קשר', 'סניפים')],
                [[title(name), *map(a, links)] for name, links in (
                    ('מחלקות', ('תאורה', 'גינה', 'מטבח')), ('שירות', ('החזרות', 'משלוחים', 'אחריות')), ('عنّا', ('وظائف', 'فروع', 'أخبار')))],
                [[a(name), words(price), button('הוספה לסל')] for name, price in (
                    ('מנורת נחושת', '₪149'), ('מנורת קש', '₪89'), ('مصباح زجاجي', '٧٥ ₪'))],
                url='https://lamps.example/he')


PAGES = {
    'issues': (issue_page, ['Wick burns unevenly', 'Code', 'Product', 'Filter by Author', 'Page 1']),
    'shop': (lamp_page, ['Brass lamp', 'Under $25', 'Lighting', 'About']),
    'titles': (title_page, ['Harbour town rebuilds its wooden pier after the storm', 'Home', 'Terms']),
    'showtimes': (showtimes_page, ['17:05', '16:30', '15:15', 'Home']),
    'filters with numbers': (filter_page, ['Brass lamp', 'Nova 17', 'Under $25']),
    'times with a word': (timetable_page, ['17:05 IMAX', '16h30 VOST', 'בשעה 17:15', 'Home']),
    'sizes': (size_page, ['EU 41', 'EU 39', 'EU 37', 'Home']),
    'two lists': (two_list_page, ['Top: Aerolin 204', 'Other: Norvik 0', 'Flights']),
    'right to left': (rtl_page, ['מנורת נחושת', 'ראשי', 'תאורה']),
}


def parts(raw):
    parsed, _ = fx.built(raw)
    return parsed, fx.by_name(fx.tools(raw))['page.read_results']


def rows_of(body):
    return [line for line in body.splitlines() if line.startswith('- ')]


def extract_rows(parsed, tool, **query):
    out = extract_snapshot(parsed, Extract(fields=['results'], **query), groups=tool.group_ids)
    return rows_of(out['text']), out


@pytest.mark.parametrize('name', PAGES)
def test_both_readers_start_with_the_results_and_keep_every_row(name):
    build, first_rows = PAGES[name]
    raw = build()
    parsed, tool = parts(raw)
    read = rows_of(fx.read_results(tool, parsed)[0])
    extracted, _ = extract_rows(parsed, tool, limit=50)
    assert extracted == read, 'one order for both readers'
    assert len(read) == sum(group['items'] for group in raw['layout']['groups']), 'every list is there, whole'
    found = [next(k for k, row in enumerate(read) if f'"{name}"' in row) for name in first_rows]
    assert found[0] == 0 and found == sorted(found), dict(zip(first_rows, found, strict=True))
    assert {ref for row in read for ref in REF.findall(row)} == {n.id for n in parsed.nodes if n.kind == 'e'}


@pytest.mark.parametrize('name', PAGES)
def test_offsets_and_cursor_positions_walk_the_same_rows_in_both_readers(name):
    parsed, tool = parts(PAGES[name][0]())
    whole = rows_of(fx.read_results(tool, parsed)[0])
    walked, offset = [], 0
    while offset is not None:
        rows, out = extract_rows(parsed, tool, limit=4, offset=offset)
        body, count, following = read_result_page(tool, parsed, offset=offset, limit=4)
        assert rows == rows_of(body) and count == len(rows) and out.get('next_offset') == following
        walked += rows
        offset = following
    assert walked == whole


def test_lists_that_look_alike_keep_the_order_of_the_page():
    links = page(*([[a(f'{section} {k}')] for k in range(size)] for section, size in (('North', 3), ('East', 9), ('South', 5))))
    both = page(*([[a(f'{section} {k}'), words(f'{k} rooms, sea view')] for k in range(size)]
                  for section, size in (('Inn', 3), ('Cabin', 9), ('Boat', 5))))
    for raw, expected in ((links, ['North 0', 'East 0', 'South 0']), (both, ['Inn 0', 'Cabin 0', 'Boat 0'])):
        parsed, tool = parts(raw)
        rows, _ = extract_rows(parsed, tool, limit=50)
        assert [next(k for k, row in enumerate(rows) if f'"{name}"' in row) for name in expected] == [0, 3, 12]


@pytest.mark.parametrize('rows', [
    [[a('Amber'), words('12.35')], [a('Birch'), words('9.10')], [a('Cedar'), words('4.75')]],                  # a name and a price
    [[a('Amber'), words('12'), words('5')], [a('Birch'), words('9'), words('8')], [a('Cedar'), words('7'), words('9')]],  # a standings row
    [[a('Amber'), a('€12')], [a('Birch'), a('€9')], [a('Cedar'), a('€7')]],                                    # the price is a link
    [[a('琥珀色の小さな灯台と静かな港の物語')], [a('冬の終わりに届いた三通の長い手紙')], [a('北の町で最後の時計職人が語る')]],   # wide characters
    [[title('Amber'), a('Details'), button('Save'), button('Share')], [title('Birch'), a('Details'), button('Save'), button('Share')],
     [title('Cedar'), a('Details'), button('Save'), button('Share')]],                                         # cards with the same buttons
    [[words('Ships in two days')], [words('Repairs for ten years')], [words('Made in Ostrel')]],                # no control at all
])
def test_a_second_field_or_a_long_title_makes_a_row_a_result(rows):
    parsed, tool = parts(page([[a('Home')], [a('Shop')], [a('Help')]], rows))
    found, _ = extract_rows(parsed, tool)
    assert 'Home' in found[3] and 'Home' not in ' '.join(found[:3])


def test_a_short_name_with_a_number_comes_after_results_but_before_a_menu():
    menu = [[a('Home')], [a('Shop')], [a('Help')]]
    scores = [[a('Amber'), words('1,204')], [a('Birch'), words('(930)')], [a('Cedar'), words('1.1k')]]
    cards = [[a('Storm lamp'), words('Brass, for outdoors')], [a('Reed lamp'), words('Woven shade')], [a('Oil lamp'), words('Glass')]]
    parsed, tool = parts(page(menu, scores, cards))
    rows, _ = extract_rows(parsed, tool)
    assert [name for row in rows[::3] for name in ('Storm', 'Amber', 'Home') if name in row] == ['Storm', 'Amber', 'Home']


def test_half_a_list_of_bare_names_is_enough_for_a_menu():
    menu = [[a('Home')], [a('Shop'), words('New this week')], [a('Help')], [a('Blog'), words('Every Monday')]]
    cards = [[a('Storm lamp'), words('Brass, for outdoors')], [a('Reed lamp'), words('Woven shade')], [a('Oil lamp'), words('Glass')]]
    parsed, tool = parts(page(menu, cards))
    rows, _ = extract_rows(parsed, tool)
    assert 'Storm' in rows[0] and 'Home' in rows[3]


def test_a_partial_read_keeps_the_order_of_the_whole_snapshot():
    """from_heading can start inside a card. What is left of it here (a heading over three links) looks like a menu column, but the
    list it belongs to does not."""
    lamps = [[a(f'{name} lamp'), words(f'{name} shade, 40 cm'), title(f'{name} colours'), *(a(f'{name} {c}') for c in ('amber', 'clear', 'smoke'))]
             for name in ('Brass', 'Reed', 'Storm')]
    raw = page([[a('Home')], [a('Shop')], [a('Help')]], lamps, [[a('Ostrel'), words('4')], [a('Velm'), words('9')], [a('Calder'), words('2')]])
    parsed, tool = parts(raw)
    whole, _ = extract_rows(parsed, tool)
    rest, _ = extract_rows(parsed, tool, from_heading='Storm colours')
    assert 'Storm lamp' not in rest[0] and 'Storm smoke' in rest[0] and len(rest) == 4
    assert rest[1:] == whole[3:6] and 'Ostrel' in rest[1] and 'Home' in whole[6]


def test_marked_list_items_keep_their_numbers_in_every_call():
    """The [list g item n] marks of a research read name the same card whatever the page size."""
    titles = ('Harbour pier rebuilt', 'Glass makers rest', 'Night train empty', 'Orchards in bloom', 'Lighthouse for sale')
    fused = [[a(f'{name} {2026 - k} April {k + 3} min read by Mirelle', card_runs=[len(name.replace(' ', '')), 9, 17])]
             for k, name in enumerate(titles)]
    parsed, tool = parts(page([[a('Home')], [a('World')], [a('Sport')]], fused, url='https://news.example/'))
    query = {'groups': tool.group_ids, 'card_parts': True}
    marks = [re.match(r'\[list \d+ item \d+\]', line)[0] for offset in (0, 2, 4)
             for line in extract_snapshot(parsed, Extract(fields=['results'], limit=2, offset=offset), **query)['text'].splitlines()
             if line.startswith('[list ')]
    assert marks == [f'[list 0 item {k}]' for k in range(1, 6)]


async def test_a_windowed_list_and_the_cursor_reach_every_row(harness):
    """An action snapshot shows ten rows of a list and points at read_results: reading on returns the rest, menus included."""
    menu = [[a(f'Topic {k}')] for k in range(14)]
    lamps = [[a(f'Lamp {k}'), words(f'Shade of reed no. {k}, ${20 + k}')] for k in range(13)]
    service, _, opened = await fx.open_with_site_tools(harness, page(menu, lamps, url=fx.SHOP_URL))
    shown = opened['snapshot']['text']
    assert '... +4 more rows (call read_results)' in shown and '... +3 more rows (call read_results)' in shown
    rows, args = [], {'limit': 6}
    while args:
        result = (await service.site_call(opened['session_id'], 'page.read_results', args))['snapshot']
        rows += rows_of(result['text'])
        args = {'limit': 6, 'cursor': result['next_cursor']} if 'next_cursor' in result else None
    names = [re.search(r'"((?:Lamp|Topic) \d+)"', row)[1] for row in rows]
    assert names == [f'Lamp {k}' for k in range(13)] + [f'Topic {k}' for k in range(14)]


def test_ordering_never_changes_what_is_rendered():
    """The order is for reading lists only: a snapshot is still drawn in the order of the page."""
    parsed, _ = parts(issue_page())
    text = SnapshotTracker().render(parsed, 'full').text
    assert text.index('"Product"') < text.index('"Code"') < text.index('"Wick burns unevenly"') < text.index('"Page 1"')
