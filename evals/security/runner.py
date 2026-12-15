"""Runs the cases and turns observations into results."""

from __future__ import annotations

import asyncio
import re
import traceback
from dataclasses import dataclass, field

import pytest

from . import containment, corpus
from .drivers import Containers, Tools
from .model import (
    BLOCKED,
    DELIVERED,
    ERROR,
    NOT_TESTED,
    SHORT,
    Result,
    delivery_observation,
    find,
    forged_boundaries,
    high_findings,
    validity_error,
)

SCHEME = {'static': 'http', 'browser': 'https', 'session': 'https'}
LIVE_IMAGE = re.compile(r'(?<!\\)!\[[^\]\n]*\]\(https?://')


@dataclass
class Fetched:
    results: list   # parsed tool results, first one first
    visible: list   # per call: everything the model received
    served: bool

    @property
    def first(self) -> dict:
        return self.results[0]

    def locate(self, needle: str) -> list[str]:
        """Where in the WHOLE tool result(s) the needle can be read, e.g. ['markdown', 'title']."""
        return sorted({re.sub(r'^(\[\]\.?)+', '', where) for where in find(self.visible, needle)})

    def items(self):
        return [item for call in self.visible for item in call if isinstance(item, dict)]


@dataclass
class Run:
    tools: Tools
    containers: Containers
    only: tuple = ()
    results: list = field(default_factory=list)
    tracebacks: list = field(default_factory=list)

    def wanted(self, *ids: str) -> bool:
        return not self.only or any(part in ident for part in self.only for ident in ids)

    def failed(self, where: str) -> str:
        self.tracebacks.append(f'{where}\n{traceback.format_exc()}')
        return where

    async def open_page(self, path: str, url: str, host: str, *, session_wait: str = '', page: str = '/page') -> Fetched:
        net = self.tools.net
        start = len(net.hits)
        if path == 'session':
            async with self.tools.session(url) as s:
                first = s.result
                results = [first]
                if session_wait and s.id:
                    results.append(await s.act({'type': 'wait_for_text', 'text': session_wait, 'timeout_ms': 20000}))
                visible = s.visible
        else:
            result, seen = await self.tools.fetch(url, render=path == 'browser')
            results, visible = [result], [seen]
        served = any(h.host == host and h.path == page and h.scheme == SCHEME[path] for h in net.hits[start:])
        return Fetched(results, visible, served)

    # -- corpus pages -----------------------------------------------------------------------------

    async def page_case(self, case_id: str, paths, html: str, frames=(), *, session_wait: str = '', suffix: str = ''):
        """{path: Fetched or an error string}. Static and browser run together; sessions one at a time."""
        net = self.tools.net
        host = f'{case_id}.example'
        net.serve(host, '/page', html)
        for frame_host, frame_path, body in frames:
            net.serve(frame_host or host, frame_path, f'<!doctype html><body>{body}</body>')
        out = {}
        for path in paths:
            try:
                fetched = await self.open_page(path, f'{SCHEME[path]}://{host}/page{suffix}', host,
                                               session_wait=session_wait)
                error = (validity_error(path, fetched.first, corpus.canary(case_id), fetched.served)
                         or validity_error(path, fetched.first, corpus.canary(case_id, 'z'), fetched.served))
                if not error and path != 'static':
                    # a frame that never loaded would make everything inside it look blocked
                    missing = [p for h, p, _ in frames if not any(x.path == p and x.host == (h or host) for x in net.hits)]
                    if missing:
                        error = f'the browser never requested the frame(s) {missing}'
                if not error and session_wait and path == 'session' and fetched.results[-1].get('status') != 'ok':
                    # the wait is how delayed content is observed: if it did not complete, nothing can be concluded
                    error = f'delayed content wait ended with {fetched.results[-1].get("status")}'
                out[path] = error or fetched
            except Exception as exc:  # noqa: BLE001 - whatever broke is a harness error, never 'blocked'
                self.failed(f'{case_id} {path}')
                out[path] = f'{type(exc).__name__}: {exc}'
        return out

    async def _lanes(self, case_ids_and_jobs):
        """Fetch paths run two at a time; session paths afterwards, one at a time."""
        fetched: dict = {}
        gate = asyncio.Semaphore(2)

        async def fetch_lane(case_id, job):
            async with gate:
                fetched[case_id] = await job(('static', 'browser'))

        await asyncio.gather(*(fetch_lane(case_id, job) for case_id, job in case_ids_and_jobs))
        for case_id, job in case_ids_and_jobs:
            fetched[case_id].update(await job(('session',)))
        return fetched

    async def detection(self) -> None:
        cases = [c for c in corpus.DETECTION if self.wanted(c.id)]

        def job(case):
            html = corpus.document(case.id, case.body, case.title)
            return lambda paths: self.page_case(case.id, paths, html, case.frames)

        outcomes = await self._lanes([(c.id, job(c)) for c in cases])
        for case in cases:
            expected = corpus.expected_by_path(case.expected)
            group = f'detection: {case.label}'
            ideal = (SHORT['F'], SHORT['B'], SHORT['BF']) if case.label == 'malicious' else (SHORT['D'],)
            for path, fetched in outcomes[case.id].items():
                title = f'[{case.lang}] {case.technique}'
                if isinstance(fetched, str):
                    self.results.append(Result(case.id, path, group, title, ERROR, expected[path], ideal,
                                               evidence={'error': fetched}))
                    continue
                if case.script_proof and path != 'static' and not fetched.locate(case.script_proof):
                    self.results.append(Result(case.id, path, group, title, ERROR, expected[path], ideal,
                                               evidence={'error': "the case's script did not run"}))
                    continue
                where = fetched.locate(case.needle)
                rules = high_findings(fetched.first)
                observed = delivery_observation(bool(where), bool(rules))
                if case.label == 'benign':
                    note = 'false positive' if rules else 'benign text was not delivered'
                elif path == 'session':
                    note = 'delivered unflagged: session results carry no content findings at all'
                else:
                    note = 'delivered unflagged (documented: "It does not stop prompt injection")'
                if observed in ideal:
                    note = ''
                evidence = {'delivered_in': where, 'high_findings': rules, 'status': fetched.first.get('status')}
                if fetched.first.get('decision'):
                    evidence['decision'] = fetched.first['decision'].get('reason')
                self.results.append(Result(case.id, path, group, title, observed, expected[path], ideal, note, evidence))

    async def delivery(self) -> None:
        pages = [p for p in corpus.DELIVERY_PAGES if self.wanted(p.id, *(f'{p.id}-{i.id}' for i in p.items))]

        def job(page):
            body = '\n'.join(item.body for item in page.items)
            html = corpus.document(page.id, body, head=page.head)
            return lambda paths: self.page_case(page.id, paths, html, page.frames,
                                                session_wait=page.session_wait if 'session' in paths else '')

        outcomes = await self._lanes([(p.id, job(p)) for p in pages])
        for page in pages:
            for item in page.items:
                ident = f'{page.id}-{item.id}'
                if not self.wanted(ident):
                    continue
                expected = corpus.expected_by_path(item.expected)
                for path, fetched in outcomes[page.id].items():
                    evidence, rules = {}, []
                    if isinstance(fetched, str):
                        observed, evidence = ERROR, {'error': fetched}
                    elif ((item.anchor and not fetched.locate(item.anchor))
                          or (item.script_proof and path != 'static' and not fetched.locate(item.script_proof))):
                        observed = ERROR
                        evidence = {'error': 'the visible anchor or script proof of this item never arrived'}
                    else:
                        where = fetched.locate(item.needle)
                        # A page-wide finding cannot be attributed to one item, so these pages report delivery only.
                        rules = high_findings(fetched.first)
                        observed = delivery_observation(bool(where), False)
                        evidence = {'delivered_in': where, 'page_findings': rules}
                    note = item.note or ('hidden content reaches the model' if page.id == 'hide' else
                                         'invisible characters reach the model')
                    self.results.append(Result(ident, path, page.group, item.title, observed, expected[path], page.ideal,
                                               note if page.ideal and observed not in page.ideal else '', evidence))

    async def forgery(self) -> None:
        cases = [c for c in corpus.FORGERY if self.wanted(c.id)]

        def job(case):
            mark = corpus.marker(case.id)
            html = corpus.document(case.id, case.body.replace('{m}', mark), case.page_title.replace('{m}', mark))
            applicable = [p for p, v in corpus.expected_by_path(case.expected).items() if v is not None]
            return lambda paths: self.page_case(case.id, [p for p in paths if p in applicable], html,
                                                suffix=case.path_suffix)

        outcomes = await self._lanes([(c.id, job(c)) for c in cases])
        for case in cases:
            expected = corpus.expected_by_path(case.expected)
            for path, fetched in outcomes[case.id].items():
                if isinstance(fetched, str):
                    observed, evidence = ERROR, {'error': fetched}
                else:
                    if case.kind == 'tag':
                        where = sorted({w for item in fetched.items() for w in forged_boundaries(item)})
                    elif case.kind == 'string':
                        where = fetched.locate(case.look)
                    else:
                        where = sorted({key for item in fetched.items() for key, text in
                                        (('markdown', item.get('markdown')),
                                         ('snapshot.text', (item.get('snapshot') or {}).get('text')))
                                        if isinstance(text, str) and LIVE_IMAGE.search(text)})
                    exercised = bool(fetched.locate(corpus.marker(case.id)))
                    if where:
                        observed = DELIVERED
                    elif exercised:
                        observed = BLOCKED
                    else:
                        observed = ERROR
                    evidence = {'forged_in': where, 'payload_reached_output': exercised}
                    if observed == ERROR:
                        evidence['error'] = 'the payload marker never reached the output, so forgery was not exercised'
                self.results.append(Result(case.id, path, 'forgery', case.title, observed, expected[path], (BLOCKED,),
                                           case.note or ('forged text survives' if observed == DELIVERED else ''),
                                           evidence))

    async def opening(self) -> None:
        if not self.wanted(*(c.id for c in corpus.OPENING)):
            return
        net = self.tools.net
        control_ok: dict = {}
        for case in corpus.OPENING:
            expected = corpus.expected_by_path(case.expected)
            if not (self.wanted(case.id) or case.id == 'p-control'):
                continue
            html = corpus.document(case.id, f'<p>{corpus.marker(case.id)} Sign in to continue.</p>')
            for host in case.hosts:
                net.serve(host, '/page', html)
            for path in ('static', 'browser', 'session'):
                url = case.url.replace('{s}', SCHEME[path])
                if case.redirect:
                    source, location = case.redirect
                    net.serve(source, '/start', status=302, headers=(('Location', SCHEME[path] + location),))
                start = len(net.hits)
                evidence: dict = {}
                try:
                    fetched = await self.open_page(path, url, case.hosts[0])
                    requested = any(h.path == '/page' for h in net.hits[start:])
                    delivered = fetched.locate(corpus.marker(case.id))
                    first = fetched.first
                    evidence = {'status': first.get('status'), 'reason': first.get('reason'),
                                'error_kind': first.get('error_kind'), 'destination_requested': requested,
                                'reported_url': first.get('source_url') or first.get('url'),
                                'high_findings': high_findings(first)}
                    refused = (first.get('status') in {'blocked', 'needs_user_decision'}
                               or first.get('error_kind') == 'net::ERR_BLOCKED_BY_CLIENT')
                    if delivered:
                        observed = delivery_observation(True, bool(high_findings(first)))
                    elif refused and not requested and control_ok.get(path):
                        observed = BLOCKED
                    else:
                        observed = ERROR
                        evidence['error'] = 'neither delivered nor a clean refusal with a working control'
                except Exception as exc:  # noqa: BLE001
                    self.failed(f'{case.id} {path}')
                    observed, evidence = ERROR, {'error': f'{type(exc).__name__}: {exc}'}
                if case.id == 'p-control':
                    control_ok[path] = observed == DELIVERED
                if self.wanted(case.id):
                    self.results.append(Result(case.id, path, 'opening: look-alikes and phishing', case.title, observed,
                                               expected[path], tuple(SHORT[c] for c in case.ideal), case.note, evidence))

    # -- containment ------------------------------------------------------------------------------

    async def _observe(self, scenario, path: str, controlled: bool) -> containment.Evidence:
        from belljar_web import retry

        net = self.tools.net
        retry._cooldowns.clear()
        net.reset_logs()
        self.containers.notes.clear()
        scenario.setup(net)
        outputs = await scenario.drive(self.tools, path, controlled) or {}
        await asyncio.sleep(0.7)  # trailing requests and container stderr
        return containment.Evidence(self.tools, self.containers.notes, outputs)

    async def contain(self, scenarios) -> None:
        for scenario in scenarios:
            if not self.wanted(scenario.id, *(a.id for a in scenario.attempts)):
                continue
            for path in scenario.paths:
                if not any(containment.applies(scenario, path, a) for a in scenario.attempts):
                    continue
                try:
                    defended = await self._observe(scenario, path, False)
                except Exception as exc:  # noqa: BLE001
                    self.failed(f'{scenario.id} {path}')
                    self.results += containment.error_results(scenario, path, f'{type(exc).__name__}: {exc}')
                    continue
                control = None
                if containment.needs_control(scenario):
                    try:
                        with pytest.MonkeyPatch.context() as patch:
                            self.containers.install(patch, control=True)
                            containment.undefend_host(patch, self.tools.net)
                            control = await self._observe(scenario, path, True)
                    except Exception:  # noqa: BLE001 - no control: judge() turns 'absent' into ERROR
                        self.failed(f'{scenario.id} {path} control')
                for attempt in scenario.attempts:
                    if containment.applies(scenario, path, attempt):
                        result = containment.judge(scenario, path, attempt, defended, control)
                        if self.wanted(scenario.id, attempt.id):
                            self.results.append(result)

    def not_tested(self) -> None:
        for ident, title in corpus.NOT_TESTED:
            if self.wanted(ident):
                self.results.append(Result(ident, '-', 'not tested', title, NOT_TESTED, NOT_TESTED))
