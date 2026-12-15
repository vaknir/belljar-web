"""Offline checks for the comparison script's accounting and completion criteria."""

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture(scope='module')
def compare():
    script = Path(__file__).resolve().parents[1] / 'scripts/compare-mcp-tokens.py'
    spec = importlib.util.spec_from_file_location('compare_mcp_tokens', script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Client:
    def __init__(self, text, *, failed=False, status='ok'):
        self.result = SimpleNamespace(content=[SimpleNamespace(text=text)], is_error=failed,
                                      structured_content={'status': status})

    async def call_tool(self, *args, **kwargs):
        return self.result


async def test_named_encoding_counts_client_text_including_special_literals(compare, tmp_path):
    encoding = SimpleNamespace(name='fixture', encode_ordinary=str.split)
    run = compare.Run('belljar', tmp_path, 3.6, encoding=encoding)
    await run.call(Client('א <|endoftext|>'), 1, 'browse_open', {})
    await run.call(Client('a b c'), 2, 'browse_act', {})
    summary = run.summary(True, {})
    assert summary['tokens'] == 5 and summary['cumulative_input_tokens'] == 7
    assert summary['chars'] == len('א <|endoftext|>a b c')
    assert 'fixture' in compare.report([summary]) and 'Est. tokens' not in compare.report([summary])


@pytest.mark.parametrize('server', ['belljar', 'playwright'])
async def test_tool_errors_are_counted_but_stop_the_run(compare, tmp_path, server):
    run = compare.Run(server, tmp_path, 3.6)
    with pytest.raises(RuntimeError, match='MCP'):
        await run.call(Client('failure', failed=True), 5, 'tool', {})
    assert run.summary(False, None)['chars'] == 7


async def test_failed_navigation_is_not_a_successful_github_run(compare, tmp_path):
    run = compare.Run('belljar', tmp_path, 3.6)
    driver = compare.Belljar(run, Client('failure', status='action_failed'))
    with pytest.raises(RuntimeError, match='action_failed'):
        await driver.act(5, [{'type': 'navigate', 'url': compare.GITHUB_PULLS}])
    assert run.calls[-1]['status'] == 'action_failed'


def github_answer():
    titles = ['Test client fails on startup', 'Incorrect schema example', 'Support type aliases',
              'Response header is missing', 'Route order changed']
    return {
        'overview': 'FastAPI framework, high performance, easy to learn, fast to code, ready for production',
        'closed_issues': [{'title': 'Support custom response types', 'comments': 42}],
        'page2_top5': titles,
        'first_issue': titles[0],
        'resolution': 'Fixed in version 0.110.0.',
        'open_prs': ['Speed up schema generation', 'Update the tutorial', 'Improve validation errors'],
    }


def test_four_titles_do_not_complete_the_github_answer(compare):
    answer = github_answer()
    assert compare.answer_complete('github', answer)
    answer['page2_top5'].pop()
    assert not compare.answer_complete('github', answer)


@pytest.mark.parametrize('field,value', [
    ('overview', ''), ('resolution', None), ('resolution', ' '), ('first_issue', 'Route order changed'),
    ('closed_issues', []), ('closed_issues', [{'title': 'Support custom response types'}]),
    ('closed_issues', [{'title': 'Support custom response types', 'comments': -1}]),
    ('open_prs', ['Speed up schema generation', 'Update the tutorial']),
])
def test_each_github_step_requires_evidence(compare, field, value):
    assert not compare.answer_complete('github', {**github_answer(), field: value})


def test_complete_github_runs_can_still_disagree(compare):
    left, right = github_answer(), github_answer()
    assert compare.answers_agree('github', left, right)
    right['closed_issues'][0]['comments'] += 1
    assert compare.answer_complete('github', right)
    assert not compare.answers_agree('github', left, right)


def github_pages(server):
    """Five observations, including a delta for Belljar's in-place Next navigation."""
    answer = github_answer()
    about, first, resolution = answer['overview'], answer['first_issue'], answer['resolution']
    closed = [entry['title'] for entry in answer['closed_issues']]
    titles, pulls = answer['page2_top5'], answer['open_prs']
    if server == 'belljar':
        def rows(names, start):
            return '\n'.join(f'- [e{i}] link "{name}" [e{i + 1}] link "42 comments" (#{i + 80} · Closed)'
                             for i, name in zip(range(start, start + 2 * len(names), 2), names, strict=True))

        return [
            f'[t1] heading(2) About\n[t2] {about}',
            rows(closed, 20) + '\n[e99] link "Next"',
            '[e98] link "Previous"\n' + '\n'.join('+ ' + line for line in rows(titles, 40).splitlines()),
            f'[t1] heading(1) {first}\n[t9] {resolution}',
            '[t1] Open pull requests\n' + '\n'.join(
                f'[e{i}] link "{title}" href="/fastapi/fastapi/pull/{i + 470}"' for i, title in enumerate(pulls, 31)),
        ]

    def issues(names, start):
        return '\n'.join(f'- heading "{name}" [level=3]\n  - link "{name}" [ref=e{i}]:\n'
                         f'    - /url: /fastapi/fastapi/issues/{i + 80}\n- link "42 comments" [ref=e{i + 1}]'
                         for i, name in zip(range(start, start + 2 * len(names), 2), names, strict=True))

    return ['Page Snapshot\n' + body for body in [
        f'- heading "About" [level=2]\n- paragraph: {about}',
        issues(closed, 20) + '\n- link "Next" [ref=e99]',
        '- link "Previous" [ref=e98]\n' + issues(titles, 40),
        f'- heading "{first}" [level=1]\n- paragraph: {resolution}',
        '- heading "Open pull requests" [level=1]\n' + '\n'.join(
            f'- link "{title}" [ref=e{i}]:\n  - /url: /fastapi/fastapi/pull/{i + 470}' for i, title in enumerate(pulls, 31)),
    ]]


@pytest.mark.parametrize('server', ['belljar', 'playwright'])
async def test_github_driver_extracts_all_five_steps(compare, tmp_path, server):
    pages = iter(github_pages(server))

    class GitHubClient:
        async def call_tool(self, tool, args, **kwargs):
            text = next(pages)
            data = {'session_id': 's_fixture', 'status': 'ok', 'snapshot': {'text': text}} if server == 'belljar' else None
            return SimpleNamespace(content=[SimpleNamespace(text=text)], is_error=False, structured_content=data)

    run = compare.Run(server, tmp_path, 3.6)
    if server == 'belljar':
        actual = await compare.belljar_github(compare.Belljar(run, GitHubClient()))
    else:
        actual = await compare.playwright_github(compare.Playwright(run, GitHubClient()))
    assert actual == github_answer()
    assert compare.answer_complete('github', actual)


def test_comparison_requires_successful_matching_runs(compare):
    a = {'finished': True, 'server': 'belljar', 'answer': github_answer()}
    b = {'finished': True, 'server': 'playwright', 'answer': github_answer()}
    assert compare.comparison('github', [a, b])['success']
    b['answer']['resolution'] = 'Closed as duplicate of #200.'
    assert not compare.comparison('github', [a, b])['success']
    b['answer'] = github_answer()
    b['finished'] = False
    assert not compare.comparison('github', [a, b])['success']
    assert not compare.comparison('github', [a, b])['answers_agree']


def test_price_comparisons_preserve_the_provider_and_cents(compare):
    left = {'offers': [{'label': 'Continue to book with Example for 1,040 US dollars', 'payment_control': True}]}
    right = {'offers': [{'label': 'Continue to book with Example for 1040 US dollars'}]}
    assert compare.answers_agree('flights', left, right)
    assert not compare.answers_agree('flights', left, {'offers':[{'label':'Continue to book with Other for 1040 US dollars'}]})
    assert not compare.answers_agree('hotel', {'total':'€240.05'}, {'total':'€240.50'})
    assert not compare.answer_complete('flights', {'offers':[{'label':'unrelated'}]})
    assert not compare.answer_complete('hotel', {'total':'unknown'})


async def test_playwright_error_clears_old_snapshot(compare, tmp_path):
    driver = compare.Playwright(compare.Run('playwright', tmp_path, 3.6), Client('### Error\nNavigation failed'))
    driver.page = 'Page Snapshot [ref=e2]'
    with pytest.raises(RuntimeError):
        await driver.call(5, 'browser_navigate', {})
    assert not driver.page


async def test_benchmark_acknowledges_versions_and_rejects_partial_actions(compare, tmp_path):
    sent = []

    class CatalogClient:
        async def call_tool(self, tool, args, **kwargs):
            sent.append(args)
            data = {'status': 'ok', 'session_id': 's1', 'catalog_version': f'v{len(sent)}'}
            if len(sent) == 3:
                data['stopped_reason'] = 'call_time_budget'
            return SimpleNamespace(content=[], is_error=False, structured_content=data)

    driver = compare.Belljar(compare.Run('belljar', tmp_path, 3.6), CatalogClient())
    await driver.open(1, compare.GITHUB_REPO)
    await driver.read_results(2)
    assert sent[1]['catalog_version'] == 'v1'
    with pytest.raises(RuntimeError, match='call_time_budget'):
        await driver.act(3, [{'type':'click', 'ref':'e1'}])
    assert sent[2]['catalog_version'] == 'v2'


async def test_text_only_belljar_results_are_read_and_counted_once(compare, tmp_path):
    raw = '{"status":"ok","session_id":"s1","snapshot":{"text":"page"}}'
    client = Client(raw)
    client.result.structured_content = None
    driver = compare.Belljar(compare.Run('belljar', tmp_path, 3.6), client)
    result = await driver.open(1, compare.GITHUB_REPO)
    assert driver.text(result) == 'page' and driver.run.calls[0]['chars'] == len(raw)
    assert driver.run.calls[0]['status'] == 'ok'


async def test_folded_github_lists_request_only_five_rows(compare, tmp_path):
    pages = github_pages('belljar')
    pages.insert(1, 'call read_results\n[e99] link "Next"')
    sent = []

    class FoldedClient:
        async def call_tool(self, tool, args, **kwargs):
            sent.append((tool, args))
            text = pages.pop(0)
            data = {'status':'ok', 'session_id':'s1', 'snapshot':{'text':text}}
            return SimpleNamespace(content=[], is_error=False, structured_content=data)

    driver = compare.Belljar(compare.Run('belljar', tmp_path, 3.6), FoldedClient())
    assert await compare.belljar_github(driver) == github_answer()
    assert sent[2][1]['arguments'] == {'limit':5}


def test_github_split_closure_event_and_playwright_paragraph_ref(compare):
    title = 'Regression in startup'
    event = f'[t1] {title}\n[t2] closed this as\n  [e3] link "maintainer" href="/user"\n'
    assert compare.issue_resolution(event + '  [e4] link "completed" href="/repo/issues?reason%3Acompleted"', title) == 'closed this as completed'
    assert not compare.issue_resolution(event + '[t4] unrelated\n[t5] completed', title)
    assert compare.overview('- heading "About" [level=2]\n- paragraph [ref=e5]: Sample project') == 'Sample project'


async def test_playwright_target_and_snapshot_file_references(compare, tmp_path):
    class Modern:
        async def list_tools(self):
            return [SimpleNamespace(name='browser_click', input_schema={'properties':{'target':{}}})]

        async def call_tool(self, name, args, **kwargs):
            if name == 'browser_click':
                assert args.get('target') == 'e12' and 'ref' not in args
                text = '### Snapshot\n- [Snapshot](.playwright-mcp/page.yml)'
            else:
                assert name == 'browser_snapshot'
                text = 'Page Snapshot\n- link "Next" [ref=e24]'
            return Client(text).result

    driver = compare.Playwright(compare.Run('playwright', tmp_path, 3.6), Modern())
    page = await driver.call(1, 'browser_click', {'element':'Next', 'ref':'e12'})
    assert 'e24' in page and driver.page == page and len(driver.run.calls) == 2


async def test_compact_github_driver_requests_five_rows_and_links_together(compare, tmp_path):
    pages = iter(github_pages('belljar'))
    sent = []

    class CompactClient:
        async def call_tool(self, tool, args, **kwargs):
            sent.append(args)
            data = {'status':'ok', 'session_id':'s1', 'catalog_version':'catalog', 'snapshot':{'text':next(pages)}}
            return SimpleNamespace(content=[], is_error=False, structured_content=data)

    driver = compare.Belljar(compare.Run('belljar', tmp_path, 3.6), CompactClient(), compact=True)
    assert await compare.belljar_github(driver) == github_answer()
    assert sent[0]['extract']['from_heading'] == 'About'
    assert sent[1]['extract']['limit'] == 5 and 'Next' in sent[1]['extract']['include_links']
    assert sent[2]['extract']['limit'] == 5 and sent[4]['extract']['limit'] == 3


async def test_refused_github_detail_counts_attempt_and_allows_independent_pr_step(compare, tmp_path):
    pages = iter(github_pages('playwright'))

    class Scanner:
        async def call_tool(self, tool, args, **kwargs):
            text = next(pages)
            if 'Fixed in version' in text:
                raise RuntimeError('a secret is being returned by the browser_snapshot tool')
            return Client(text).result

    run = compare.Run('playwright', tmp_path, 3.6)
    answer = await compare.playwright_github(compare.Playwright(run, Scanner()))
    assert answer['open_prs'] == github_answer()['open_prs'] and not compare.answer_complete('github', answer)
    assert len(run.calls) == 5 and run.calls[3]['is_error'] and run.calls[3]['tokens'] == 0
    assert run.notes and 'refused' in run.notes[0]


async def test_playwright_stale_page_does_not_select_the_previous_first_issue(compare, tmp_path):
    pages = github_pages('playwright')
    pages.insert(2, pages[1] * 5 + '\n- link "Previous" [disabled]')
    class Stale:
        async def call_tool(self, tool, args, **kwargs):
            return Client(pages.pop(0)).result
    run = compare.Run('playwright', tmp_path, 3.6)
    assert await compare.playwright_github(compare.Playwright(run, Stale())) == github_answer()
    assert run.calls[3]['tool'] == 'browser_snapshot'


@pytest.mark.parametrize('expanded', [True, False])
async def test_flight_details_never_falls_through_to_row_two(compare, tmp_path, expanded):
    first = '- [e45] link "From 280 US dollars round trip total. Nonstop flight with A."'
    button = ' · [e49] button "Flight details. Lea…" collapsed'
    second = '- [e50] link "From 428 US dollars round trip total." · [e53] button "Flight details. Leaves later"'
    class Demo:
        async def call_tool(self, name, args, **kwargs):
            if name == 'browse_open':
                text = first + (button if expanded else ' · …') + '\n' + second
            elif name == 'browse_site_tool':
                assert not expanded and args['arguments'] == {'limit':1}
                text = first + button
            else:
                assert args['actions'][0]['ref'] == 'e49'
                raise RuntimeError('correct details selected')
            data = {'status':'ok', 'session_id':'s1', 'snapshot':{'text':text}}
            return SimpleNamespace(content=[], is_error=False, structured_content=data)
    driver = compare.Belljar(compare.Run('belljar', tmp_path, 3.6), Demo())
    with pytest.raises(RuntimeError, match='correct details selected'):
        await compare.belljar_flights(driver, 'https://example.com/flights')


async def test_playwright_stops_on_google_traffic_verification(compare, tmp_path):
    driver = compare.Playwright(compare.Run('playwright', tmp_path, 3.6),
                                Client('Page Snapshot\nOur systems have detected unusual traffic from your computer network.'))
    with pytest.raises(RuntimeError, match='verification'):
        await compare.playwright_flights(driver, 'https://example.com/flights')
    assert len(driver.run.calls) == 1
