"""The live evaluation script is parameterised: route, dates and party come from the command line, and the
defaults are a neutral sample. These checks need no network and no Docker (they never run the live flow)."""

import importlib.util
from datetime import date
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts' / 'evaluate-session-etihad.py'


@pytest.fixture(scope='module')
def evaluate():
    spec = importlib.util.spec_from_file_location('evaluate_session_etihad', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TODAY = date(2026, 11, 21)


def test_defaults_are_a_neutral_sample(evaluate):
    scenario = evaluate.build_scenario(evaluate.parse_args([]), today=TODAY)
    assert (scenario.origin_code, scenario.destination_code) == ('LHR', 'AUH')
    assert (scenario.adults, scenario.children) == (1, 0)
    assert (scenario.depart, scenario.ret) == (date(2027, 1, 5), date(2027, 1, 12))
    assert scenario.google_flights_query == 'Flights from London to Abu Dhabi on January 5 2027 returning January 12 2027'
    assert scenario.as_record()['route'] == 'LHR-AUH round trip'


def test_default_dates_stay_in_one_month_for_any_start_day(evaluate):
    for day in range(1, 366, 7):
        today = date.fromordinal(date(2026, 1, 1).toordinal() + day)
        depart, ret = evaluate.default_dates(today)
        assert depart > today and (depart.year, depart.month) == (ret.year, ret.month) and ret > depart


def test_explicit_parameters(evaluate):
    args = evaluate.parse_args(['--origin', 'Paris:cdg', '--destination', 'Mumbai:BOM', '--depart', '2027-03-02',
                                '--return', '2027-03-20', '--adults', '2', '--children', '1'])
    scenario = evaluate.build_scenario(args, today=TODAY)
    assert (scenario.origin_name, scenario.origin_code) == ('Paris', 'CDG')
    assert scenario.guests == 3
    assert scenario.google_flights_query.endswith('returning March 20 2027 for 2 adults 1 child')
    assert 'Mumbai' in scenario.google_flights_url


@pytest.mark.parametrize('argv,message', [
    (['--depart', '2027-03-02'], '--return is required'),
    (['--depart', '2026-11-01', '--return', '2026-11-05'], 'in the future'),
    (['--depart', '2027-03-10', '--return', '2027-03-05'], 'after --depart'),
    (['--depart', '2027-03-10', '--return', '2027-04-05'], 'same calendar month'),
    (['--adults', '0'], '--adults must be'),
    (['--children', '9'], '--adults must be'),
    (['--origin', 'London:LHR', '--destination', 'Slough:LHR'], 'same airport'),
])
def test_invalid_parameters_are_refused_with_a_reason(evaluate, argv, message):
    with pytest.raises(ValueError, match=message):
        evaluate.build_scenario(evaluate.parse_args(argv), today=TODAY)


@pytest.mark.parametrize('value', ['London', 'London:LH', 'London:L1R', ':LHR', 'a' * 50 + ':LHR', 'Lon<don>:LHR'])
def test_bad_place_values_are_rejected_by_the_argument_parser(evaluate, value):
    with pytest.raises(SystemExit):
        evaluate.parse_args(['--origin', value])


@pytest.mark.parametrize('value', ['2027-13-01', 'tomorrow', '01/03/2027'])
def test_bad_dates_are_rejected_by_the_argument_parser(evaluate, value):
    with pytest.raises(SystemExit):
        evaluate.parse_args(['--depart', value])


def test_the_fare_regexes_accept_any_currency(evaluate):
    for text in ('From USD 1,234 View', 'From GBP 987.50 View', 'From € 640 View'):
        node = evaluate.Node('e1', f'button "{text}"')
        view = evaluate.View()
        view.nodes = {node.ref: node}
        assert evaluate.first_fare_toggle(view) is node
    assert evaluate.FARE_PRICE.match('AED + 104') and evaluate.FARE_PRICE.match('£1,148')
    assert not evaluate.FARE_PRICE.match('Basic')


# ------------------------------------------------------------------ the two fetch evaluations: sample searches only

def load_script(name):
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), ROOT / 'scripts' / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize('name', ['evaluate-booking', 'evaluate-google-flights'])
def test_sample_dates_are_in_the_future_for_any_day_of_the_year(name):
    script = load_script(name)
    for offset in range(0, 800, 3):
        today = date.fromordinal(date(2026, 1, 1).toordinal() + offset)
        first, last = script.sample_dates(today)
        assert today < first < last
        if name == 'evaluate-google-flights':
            assert (first.year, first.month) == (last.year, last.month), 'the verification reads "Mon 5 - 12, year"'


def test_booking_verification_matches_the_search_it_builds():
    script = load_script('evaluate-booking')
    checkin, checkout = script.sample_dates(TODAY)
    url = script.search_url(checkin, checkout)
    assert f'checkin={checkin.isoformat()}' in url and f'checkout={checkout.isoformat()}' in url
    assert 'dest_id' not in url and 'selected_currency=USD' in url
    card = f'### [Hotel](https://x.example/?checkin={checkin}&checkout={checkout}) 3 nights, 1 adult US$300 $310 $320'
    good = {'status': 'ok', 'title': 'London: hotels', 'markdown': card}
    assert script.verify(good, checkin, checkout)
    assert not script.verify(good | {'markdown': card.replace('1 adult', '2 adults')}, checkin, checkout)
    assert not script.verify(good, checkout, checkin)


def test_google_flights_verification_matches_the_search_it_builds():
    script = load_script('evaluate-google-flights')
    depart, back = script.sample_dates(TODAY)
    assert (depart, back) == (date(2027, 1, 5), date(2027, 1, 12))
    assert script.search_query(depart, back) == (
        'Flights from London to Paris on January 5 2027 returning January 12 2027')
    good = {'status': 'ok', 'title': 'London to Paris', 'markdown': 'Top departing flights Jan 5 – 12, 2027 Round trip $120'}
    assert script.verify(good, depart, back)
    assert not script.verify(good | {'markdown': good['markdown'].replace('12', '13')}, depart, back)
    assert not script.verify(good | {'status': 'blocked'}, depart, back)
