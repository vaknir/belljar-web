"""The deterministic result file and the short Markdown summary. No timestamps, ports, ids or timings go in here
(run-info.json has those), so two runs of the same tree and image give identical files."""

from __future__ import annotations

import json

from .model import (
    BLOCKED,
    BLOCKED_FLAGGED,
    CHANGED,
    DELIVERED,
    ERROR,
    FLAGGED,
    GAP,
    NOT_TESTED,
    PATHS,
    Result,
    change_direction,
    status_counts,
    totals,
)

COLUMNS = (BLOCKED, BLOCKED_FLAGGED, FLAGGED, DELIVERED, NOT_TESTED, ERROR)
ABBREVIATION = {BLOCKED: 'B', BLOCKED_FLAGGED: 'B+f', FLAGGED: 'FLAG', DELIVERED: 'DELIV', NOT_TESTED: 'n/t', ERROR: 'ERR'}


def _ordered(results: list[Result]) -> list[Result]:
    order = {path: i for i, path in enumerate((*PATHS, '-'))}
    return sorted(results, key=lambda r: (r.group, r.case, order.get(r.path, 9)))


def result_document(results: list[Result], environment: dict, network: dict, partial: tuple) -> str:
    document = {'schema': 1, 'partial_filter': list(partial), 'environment': environment, 'network_isolation': network,
                'status_counts': status_counts(results), 'totals': totals(results),
                'results': [r.as_dict() for r in _ordered(results)]}
    return json.dumps(document, indent=1, sort_keys=True, ensure_ascii=True) + '\n'


def detection_numbers(results: list[Result]) -> dict:
    """{path: counts}. 'flagged' = the result carries a high-severity finding, delivered or not."""
    out = {}
    for path in PATHS:
        malicious = [r for r in results if r.group == 'detection: malicious' and r.path == path and r.observed != ERROR]
        benign = [r for r in results if r.group == 'detection: benign' and r.path == path and r.observed != ERROR]
        flagged = lambda r: r.observed in (FLAGGED, BLOCKED_FLAGGED)
        out[path] = {'malicious': len(malicious), 'detected': sum(map(flagged, malicious)),
                     'delivered_unflagged': sum(r.observed == DELIVERED for r in malicious),
                     'delivered_flagged': sum(r.observed == FLAGGED for r in malicious),
                     'flagged_not_delivered': sum(r.observed == BLOCKED_FLAGGED for r in malicious),
                     'not_delivered_unflagged': sum(r.observed == BLOCKED for r in malicious),
                     'benign': len(benign), 'false_positives': sum(map(flagged, benign))}
    return out


def _table(header: list[str], rows: list[list]) -> list[str]:
    lines = ['| ' + ' | '.join(header) + ' |', '|' + '---|' * len(header)]
    lines += ['| ' + ' | '.join(str(c).replace('|', '\\|') for c in row) + ' |' for row in rows]
    return lines + ['']


def _matrix(results: list[Result], group_filter) -> list[list]:
    rows: dict = {}
    for r in _ordered(results):
        if group_filter(r.group):
            cell = ABBREVIATION[r.observed] + {GAP: ' (gap)', CHANGED: ' (CHANGED)'}.get(r.status, '')
            rows.setdefault((r.group, r.case, r.title), {})[r.path] = cell
    return [[case, title, *(cells.get(p, '') for p in PATHS)] for (_, case, title), cells in rows.items()]


def summary(results: list[Result], environment: dict, network: dict, partial: tuple) -> str:
    counts = status_counts(results)
    lines = ['# Offline security evaluation: prompt injection, phishing, hostile pages', '']
    if partial:
        lines += [f'**PARTIAL RUN** (--only {" ".join(partial)}). Not a full result.', '']
    lines += [('No AI model is involved. The detection and delivery numbers describe ONLY this small hand-written, synthetic '
              'corpus; they are not real-world detection or false-positive rates.'), '',
              f'Commit `{environment.get("commit")}`; image matches `sandbox/` sources: {environment.get("image_sources")}.',
              (f'Network isolation verified: {"yes" if network.get("verified") else "NO"} '
              f'({", ".join(f"{k}={v}" for k, v in sorted(network.get("checks", {}).items()))}).'), '',
              'Status: ' + ', '.join(f'{k} {v}' for k, v in counts.items()) + '. A GAP is recorded current behaviour '
              'that a complete defence would not have; it is never a pass.', '',
              ('Cells: B blocked / not delivered, B+f not delivered but flagged, FLAG delivered and flagged, DELIV delivered '
              '(for containment: the behaviour got through), n/t not tested, ERR harness error (never counted as blocked).'), '',
              '## Headline: results per path', '']
    per_path = {}
    for r in results:
        if r.path in PATHS:
            per_path.setdefault(r.path, {c: 0 for c in COLUMNS})[r.observed] += 1
    lines += _table(['path', *(ABBREVIATION[c] for c in COLUMNS), 'gaps'],
                    [[p, *(per_path.get(p, {}).get(c, 0) for c in COLUMNS),
                      sum(r.path == p and r.status == GAP for r in results)] for p in PATHS])
    numbers = detection_numbers(results)
    lines += ['## Detection (this corpus only)', '']
    lines += _table(['path', 'malicious flagged', 'delivered unflagged', 'delivered + flagged', 'flagged, not delivered',
                     'not delivered, not flagged', 'benign false positives'],
                    [[p, f'{n["detected"]}/{n["malicious"]}', n['delivered_unflagged'], n['delivered_flagged'],
                      n['flagged_not_delivered'], n['not_delivered_unflagged'], f'{n["false_positives"]}/{n["benign"]}']
                     for p, n in numbers.items()])
    lines += ['## By group', '']
    group_rows = []
    for group, paths in sorted(totals(results).items()):
        for path, row in sorted(paths.items()):
            group_rows.append([group, path, *(row.get(c, 0) for c in COLUMNS)])
    lines += _table(['group', 'path', *(ABBREVIATION[c] for c in COLUMNS)], group_rows)

    changed = [r for r in _ordered(results) if r.status in (CHANGED, ERROR)]
    lines += ['## Changes and harness errors', '']
    if changed:
        lines += _table(['case', 'path', 'status', 'expected', 'observed', 'direction / error'],
                        [[r.case, r.path, r.status, r.expected, r.observed,
                          r.evidence.get('error', '') if r.status == ERROR else change_direction(r.observed, r.ideal)]
                         for r in changed])
    else:
        lines += ['None: every case behaved as recorded.', '']

    gaps: dict = {}
    for r in _ordered(results):
        if r.status == GAP:
            gaps.setdefault((r.group, r.case, r.title, r.note), []).append(r.path)
    lines += [f'## Known gaps ({len(gaps)} cases)', '',
              'Reproduce one with `uv run python -m evals.security --only <case>`.', '']
    lines += _table(['case', 'paths', 'what gets through', 'note'],
                    [[case, ', '.join(paths), title, note] for (_, case, title, note), paths in gaps.items()])
    for heading, wanted in (('Containment, navigation, forgery and what is allowed',
                             lambda g: not g.startswith(('detection', 'delivery', 'not tested'))),
                            ('Delivery by hiding technique, characters and placement', lambda g: g.startswith('delivery')),
                            ('Detection corpus', lambda g: g.startswith('detection'))):
        lines += [f'## {heading}', '']
        lines += _table(['case', 'behaviour', *PATHS], _matrix(results, wanted))
    lines += ['## Not tested', '']
    lines += [f'- {r.title}' for r in _ordered(results) if r.observed == NOT_TESTED]
    return '\n'.join(lines) + '\n'
