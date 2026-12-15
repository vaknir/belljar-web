"""Private viewer-only credential contracts. No secret values in errors or return payloads."""
import re

from . import guards

REQUEST_ID = re.compile(r'c_[A-Za-z0-9_-]{32}\Z')
CREDENTIAL_TTL_S = 60


def credential_offer(value):
    if not isinstance(value, dict) or set(value) != {'request_id', 'origin', 'fields'}:
        return None
    request, origin, fields = value['request_id'], value['origin'], value['fields']
    if (not isinstance(request, str) or not REQUEST_ID.fullmatch(request) or not isinstance(origin, str)
            or guards.origin_of(origin) != origin or guards.origin_host(origin) is None
            or not isinstance(fields, list) or not 1 <= len(fields) <= 2
            or any(f not in ('username', 'password') for f in fields) or len(set(fields)) != len(fields)):
        return None
    return {'request_id': request, 'origin': origin, 'fields': list(fields)}


def credential_values(values, fields):
    if not isinstance(values, dict) or set(values) != set(fields):
        return False
    for value in values.values():
        if not isinstance(value, str) or not 1 <= len(value) <= 1024:
            return False
        if any(ord(ch) < 32 or 0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            return False
        if len(value.encode('utf-16-le')) > 2048:
            return False
    return True
