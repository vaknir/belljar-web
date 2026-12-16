"""Offline property checks for text truncation and single-line formatting."""

import sys

import atheris

with atheris.instrument_imports():
    from belljar_web.outbound import MARK, cap, clean_line, markdown_line


@atheris.instrument_func
def check(data):
    if not data:
        return
    limit = data[0]
    text = data[1:].decode('utf-8', errors='replace')
    short = cap(text, limit)
    assert len(short) == min(limit, len(text))
    if len(text) <= limit:
        assert short == text
    else:
        assert short.endswith(MARK[:limit])
    for format_line in (clean_line, markdown_line):
        line = format_line(text, limit)
        assert len(line) <= limit
        assert '\n' not in line and '\r' not in line
        assert line.encode('utf-8').decode('utf-8') == line


if __name__ == '__main__':
    atheris.Setup(sys.argv, check)
    atheris.Fuzz()
