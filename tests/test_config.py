"""The one place the BELLJAR_* environment is parsed (`belljar_web.config`): what is accepted, what each setting needs,
and that every old, removed or unknown name stops the start without echoing a value."""

import json
import re
import subprocess
from pathlib import Path

import pytest

from belljar_web import config
from belljar_web.config import ConfigError, Settings, load

ROOT = Path(__file__).resolve().parents[1]
PHONE = '100.100.0.7'
PHONE6 = 'fd7a:115c:a1e0::7'
SESSIONS = {'BELLJAR_SESSIONS': '1'}
HANDOFF = {**SESSIONS, 'BELLJAR_LOGIN': 'handoff'}


def mac(env):
    return load(env, platform='darwin')


def linux(env):
    return load(env, platform='linux')


def problems(env, platform='darwin') -> dict:
    with pytest.raises(ConfigError) as caught:
        load(env, platform=platform)
    return dict(caught.value.problems)


# ---------------------------------------------------------------------------------------------------
# Defaults and the main settings
# ---------------------------------------------------------------------------------------------------

def test_an_empty_environment_is_everything_off():
    settings = mac({})
    assert settings == Settings()
    assert (settings.sessions, settings.login_prompt, settings.login_handoff, settings.secret_dir,
            settings.tailscale_phone) == (False, False, False, None, None)
    assert (settings.session_slots, settings.auth_mode) == (2, 'readonly')
    assert not (settings.prefer_elicitation or settings.handoff_credentials or settings.connections)
    assert settings.connection_dir is None and settings.connection_key_file is None


def test_other_peoples_variables_and_test_gates_are_ignored():
    env = {'PATH': '/bin', 'HOME': '/h', 'BELLJARIS': 'x', 'XBELLJAR_SESSIONS': '1', 'BELLJAR_TEST_ONLINE': '1',
           'BELLJAR_TEST_DOCKER': '1', 'BELLJAR_TEST_ANYTHING_NEW': 'whatever'}
    assert mac(env) == Settings()


@pytest.mark.parametrize('value', ['', '0'])
def test_sessions_off_values(value):
    assert mac({'BELLJAR_SESSIONS': value}).sessions is False


def test_sessions_on():
    assert mac(SESSIONS).sessions is True


@pytest.mark.parametrize('value', ['true', 'yes', 'on', ' 1', '1 ', '2', '01', 'off', 'false', ' ', ' 0'])
def test_any_other_sessions_value_is_a_startup_error(value):
    assert list(problems({'BELLJAR_SESSIONS': value})) == ['BELLJAR_SESSIONS']


@pytest.mark.parametrize('value,prompt,handoff', [
    ('', False, False), ('   ', False, False), ('prompt', True, False), ('handoff', False, True),
    ('prompt,handoff', True, True), (' handoff , prompt ', True, True), ('\thandoff\n', False, True),
    ('handoff,handoff', False, True),
])
def test_login_is_a_comma_list(value, prompt, handoff):
    settings = mac({**SESSIONS, 'BELLJAR_LOGIN': value})
    assert (settings.login_prompt, settings.login_handoff) == (prompt, handoff)


@pytest.mark.parametrize('value', ['native', 'Handoff', 'PROMPT', '1', '0', 'handoff,', ',prompt', 'handoff,,prompt',
                                   'handoff prompt', 'handoff;prompt', 'handoff,sms'])
def test_an_unknown_login_token_is_an_error(value):
    assert list(problems({**SESSIONS, 'BELLJAR_LOGIN': value})) == ['BELLJAR_LOGIN']


def test_the_prompt_exists_on_macos_only():
    found = problems({**SESSIONS, 'BELLJAR_LOGIN': 'prompt'}, 'linux')
    assert list(found) == ['BELLJAR_LOGIN'] and 'macOS' in found['BELLJAR_LOGIN']
    assert linux(HANDOFF).login_handoff is True, 'the handoff works everywhere'


@pytest.mark.parametrize('sessions', [None, '', '0'])
@pytest.mark.parametrize('login', ['handoff', 'prompt', 'prompt,handoff'])
def test_login_requires_sessions(sessions, login):
    env = {'BELLJAR_LOGIN': login} | ({} if sessions is None else {'BELLJAR_SESSIONS': sessions})
    found = problems(env)
    assert list(found) == ['BELLJAR_LOGIN'] and 'BELLJAR_SESSIONS=1' in found['BELLJAR_LOGIN']


def test_the_secret_dir_requires_sessions_and_an_absolute_path():
    assert mac({**SESSIONS, 'BELLJAR_SECRET_DIR': '/private/secrets'}).secret_dir == '/private/secrets'
    assert mac({'BELLJAR_SECRET_DIR': ''}).secret_dir is None
    found = problems({'BELLJAR_SECRET_DIR': '/private/secrets'})
    assert list(found) == ['BELLJAR_SECRET_DIR'] and 'BELLJAR_SESSIONS=1' in found['BELLJAR_SECRET_DIR']
    assert list(problems({**SESSIONS, 'BELLJAR_SECRET_DIR': 'relative/dir'})) == ['BELLJAR_SECRET_DIR']


# ---------------------------------------------------------------------------------------------------
# Surrounding whitespace: ignored in every setting that holds a value (a switch must be exactly 1 or 0)
# ---------------------------------------------------------------------------------------------------

PATH_SETTINGS = [('BELLJAR_SECRET_DIR', 'secret_dir', SESSIONS),
                 ('BELLJAR_CONNECTION_DIR', 'connection_dir', {**SESSIONS, 'BELLJAR_CONNECTIONS': '1'}),
                 ('BELLJAR_CONNECTION_KEY_FILE', 'connection_key_file', {**SESSIONS, 'BELLJAR_CONNECTIONS': '1'})]


@pytest.mark.parametrize('name,attribute,base', PATH_SETTINGS)
@pytest.mark.parametrize('raw', [' /abs/place', '/abs/place ', '\t/abs/place\n', '  /abs/place\r\n'])
def test_a_path_is_trimmed_like_the_other_values(name, attribute, base, raw):
    assert getattr(mac({**base, name: raw}), attribute) == '/abs/place'


@pytest.mark.parametrize('name,attribute,base', PATH_SETTINGS)
def test_spaces_inside_a_path_are_part_of_it(name, attribute, base):
    value = '/Users/x/Library/Application Support/a  b'
    assert getattr(mac({**base, name: f' {value} '}), attribute) == value


@pytest.mark.parametrize('name,attribute,base', PATH_SETTINGS)
@pytest.mark.parametrize('raw', ['   ', '\n', '\t '])
def test_a_blank_path_is_unset_and_requires_nothing(name, attribute, base, raw):
    assert getattr(mac({**base, name: raw}), attribute) is None
    assert mac({name: raw}) == Settings()


@pytest.mark.parametrize('name,attribute,base', PATH_SETTINGS)
def test_a_trimmed_path_must_still_be_absolute(name, attribute, base):
    assert list(problems({**base, name: '  relative/place  '})) == [name]


# ---------------------------------------------------------------------------------------------------
# The phone: exactly one Tailscale address, and only with the handoff
# ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('value,expected', [(PHONE, PHONE), (f'  {PHONE} ', PHONE), (PHONE6, PHONE6),
                                            ('FD7A:115C:A1E0:0:0:0:0:7', PHONE6)])
def test_the_phone_is_one_tailscale_address_in_canonical_form(value, expected):
    assert mac({**HANDOFF, 'BELLJAR_TAILSCALE_PHONE': value}).tailscale_phone == expected


@pytest.mark.parametrize('value', [None, '', '  '])
def test_no_phone_means_no_remote_access(value):
    env = dict(HANDOFF) | ({} if value is None else {'BELLJAR_TAILSCALE_PHONE': value})
    assert mac(env).tailscale_phone is None


@pytest.mark.parametrize('value', [
    f'{PHONE},100.100.0.8', f'{PHONE},', f',{PHONE}', f'{PHONE} 100.100.0.8', 'phone.tailnet.ts.net', 'myphone',
    '10.0.0.5', '192.168.1.5', '127.0.0.1', '0.0.0.0', '::', '::1', '8.8.8.8', '100.128.0.1', f'{PHONE}:8080',
    f'{PHONE}/32', f'[{PHONE6}]', f'{PHONE6}%utun4', 'tailscale', '1', '*',
    '100.100.100.100', 'fd7a:115c:a1e0::53', '100.64.0.0', 'fd7a:115c:a1e0::',
])
def test_anything_but_one_tailscale_address_is_an_error(value):
    found = problems({**HANDOFF, 'BELLJAR_TAILSCALE_PHONE': value})
    assert list(found) == ['BELLJAR_TAILSCALE_PHONE']


@pytest.mark.parametrize('login', [None, 'prompt'])
def test_the_phone_requires_the_handoff(login):
    env = {**SESSIONS, 'BELLJAR_TAILSCALE_PHONE': PHONE} | ({} if login is None else {'BELLJAR_LOGIN': login})
    found = problems(env)
    assert list(found) == ['BELLJAR_TAILSCALE_PHONE'] and 'handoff' in found['BELLJAR_TAILSCALE_PHONE']


# ---------------------------------------------------------------------------------------------------
# Advanced and experimental
# ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('value,expected', [(None, 2), ('', 2), ('1', 1), ('2', 2), (' 1 ', 1)])
def test_session_slots(value, expected):
    env = SESSIONS | ({} if value is None else {'BELLJAR_SESSION_SLOTS': value})
    assert mac(env).session_slots == expected


@pytest.mark.parametrize('value', ['0', '3', '-1', '99', 'two', '1.5', '2,2'])
def test_an_invalid_slot_count_is_an_error_not_a_clamp(value):
    assert list(problems({**SESSIONS, 'BELLJAR_SESSION_SLOTS': value})) == ['BELLJAR_SESSION_SLOTS']


@pytest.mark.parametrize('value,expected', [(None, 300), ('', 300), ('300', 300), ('1', 1), ('120', 120), (' 450 ', 450),
                                            ('600', 600), ('0600', 600)])
def test_session_idle_s(value, expected):
    env = SESSIONS | ({} if value is None else {'BELLJAR_SESSION_IDLE_S': value})
    assert mac(env).session_idle_s == expected


@pytest.mark.parametrize('value', ['0', '-1', '-300', '601', '1500', '99999', 'abc', '1.5', '3e2', '+5', '1 0', '300s',
                                   '\u0663', '0x10', 'true'])
def test_an_invalid_idle_time_is_an_error_not_a_clamp(value):
    found = problems({**SESSIONS, 'BELLJAR_SESSION_IDLE_S': value})
    assert list(found) == ['BELLJAR_SESSION_IDLE_S'] and 'whole number of seconds from 1 to 600' in found['BELLJAR_SESSION_IDLE_S']


def test_the_idle_time_reaches_the_session_limits_and_nothing_else_moves(monkeypatch):
    from belljar_web.session_limits import ShelfLife

    monkeypatch.setenv('BELLJAR_SESSIONS', '1')
    monkeypatch.setenv('BELLJAR_SESSION_IDLE_S', '450')
    config.reset()
    assert config.session_limits() == ShelfLife(idle_s=450)
    monkeypatch.delenv('BELLJAR_SESSION_IDLE_S')
    config.reset()
    assert config.session_limits() == ShelfLife() and config.session_limits().idle_s == 300


@pytest.mark.parametrize('name,value,expected', [
    ('BELLJAR_SESSION_MAX_S', None, 600), ('BELLJAR_SESSION_MAX_S', '1800', 1800), ('BELLJAR_SESSION_MAX_S', ' 3600 ', 3600),
    ('BELLJAR_SESSION_MAX_REQUESTS', None, 2000), ('BELLJAR_SESSION_MAX_REQUESTS', '2000', 2000),
    ('BELLJAR_SESSION_MAX_REQUESTS', '6000', 6000), ('BELLJAR_SESSION_MAX_REQUESTS', ' 4500 ', 4500)])
def test_the_ceiling_and_the_request_budget_reach_the_session_limits_and_nothing_else_moves(monkeypatch, name, value, expected):
    from belljar_web.session_limits import ShelfLife

    monkeypatch.setenv('BELLJAR_SESSIONS', '1')
    if value is not None:
        monkeypatch.setenv(name, value)
    config.reset()
    field = 'wall_s' if name.endswith('MAX_S') else 'requests'
    assert config.session_limits() == ShelfLife(**{field: expected})
    config.reset()


@pytest.mark.parametrize('name,value', [('BELLJAR_SESSION_MAX_S', v) for v in ('599', '3601', '0', 'abc', '1.5', '\u0663')] +
                         [('BELLJAR_SESSION_MAX_REQUESTS', v) for v in ('1999', '6001', '0', '-1', '5e3', '2,000', '\u0663', 'max')])
def test_an_invalid_ceiling_or_request_budget_is_an_error_not_a_clamp(name, value):
    assert list(problems({**SESSIONS, name: value})) == [name]
    assert list(problems({name: '2000' if 'REQUESTS' in name else '1800'})) == [name], 'needs BELLJAR_SESSIONS=1'


@pytest.mark.parametrize('value,expected', [(None, 1_500_000), ('', 1_500_000), ('1500000', 1_500_000), (' 5000000 ', 5_000_000)])
def test_the_page_limit_needs_no_sessions(value, expected):
    from belljar_web import network

    assert mac({} if value is None else {'BELLJAR_MAX_PAGE_BYTES': value}).max_page_bytes == expected
    assert network.MAX_BYTES == config.MAX_PAGE_BYTES_DEFAULT, 'scripts and feeds keep the default'


@pytest.mark.parametrize('value', ['1499999', '5000001', '0', '-1', '3e6', '3MB', '\u0663'])
def test_an_invalid_page_limit_is_an_error_not_a_clamp(value):
    assert list(problems({'BELLJAR_MAX_PAGE_BYTES': value})) == ['BELLJAR_MAX_PAGE_BYTES']


def test_the_request_ceiling_covers_the_largest_setting_and_the_container_mirrors_it():
    import json
    import subprocess

    from belljar_web import session_limits as sl

    assert sl.ShelfLife().requests == sl.SESSION_MAX_REQUESTS_DEFAULT == 2_000, 'the default budget is unchanged'
    assert sl.CEILINGS.requests == sl.SESSION_MAX_REQUESTS_RANGE[1] == 6_000
    out = subprocess.run(['node', '-e', "console.log(JSON.stringify(require(process.argv[1]).CEILINGS))",
                          str(ROOT / 'sandbox/session.cjs')], capture_output=True, text=True, check=True).stdout
    assert json.loads(out)['requests'] == sl.CEILINGS.requests


def test_the_idle_ceiling_covers_the_largest_setting_and_the_runaway_ceiling_is_its_own():
    """Idle (at most 600 s) and the runaway ceiling (600 s by default, up to 3,600 s) are separate limits."""
    from belljar_web import session_limits as sl

    assert sl.CEILINGS.idle_s >= sl.IDLE_MAX_S == 600
    assert sl.ShelfLife().wall_s == sl.SESSION_MAX_S_DEFAULT == 600, 'the default ceiling is unchanged'
    assert sl.CEILINGS.wall_s == sl.SESSION_MAX_S_RANGE[1] == 3_600
    assert sl.HANDOFF_TOTAL_WALL_CEILING_S == max(sl.CEILINGS.wall_s, sl.HANDOFF_WALL_FLOOR_S) == 3_600


@pytest.mark.parametrize('value,expected', [(None, 'readonly'), ('', 'readonly'), ('readonly', 'readonly'),
                                            ('standard', 'standard'), (' Standard ', 'standard')])
def test_auth_mode(value, expected):
    env = SESSIONS | ({} if value is None else {'BELLJAR_SESSION_AUTH_MODE': value})
    assert mac(env).auth_mode == expected


@pytest.mark.parametrize('value', ['admin', 'read-only', 'STANDARD1', 'off', '1'])
def test_an_invalid_auth_mode_is_an_error(value):
    assert list(problems({**SESSIONS, 'BELLJAR_SESSION_AUTH_MODE': value})) == ['BELLJAR_SESSION_AUTH_MODE']


@pytest.mark.parametrize('sessions', [None, '', '0'])
@pytest.mark.parametrize('name,value', [('BELLJAR_SESSION_SLOTS', '1'), ('BELLJAR_SESSION_SLOTS', '2'),
                                        ('BELLJAR_SESSION_IDLE_S', '300'),
                                        ('BELLJAR_SESSION_AUTH_MODE', 'readonly'),
                                        ('BELLJAR_SESSION_AUTH_MODE', 'standard')])
def test_the_session_settings_require_sessions_even_at_their_default(sessions, name, value):
    env = {name: value} | ({} if sessions is None else {'BELLJAR_SESSIONS': sessions})
    found = problems(env)
    assert list(found) == [name] and 'BELLJAR_SESSIONS=1' in found[name]


@pytest.mark.parametrize('name', ['BELLJAR_SESSION_SLOTS', 'BELLJAR_SESSION_IDLE_S', 'BELLJAR_SESSION_AUTH_MODE'])
@pytest.mark.parametrize('value', ['', '   '])
def test_an_empty_session_setting_is_unset_and_requires_nothing(name, value):
    assert mac({name: value}) == Settings()


@pytest.mark.parametrize('name,attribute', [('BELLJAR_HANDOFF_PREFER_ELICITATION', 'prefer_elicitation'),
                                            ('BELLJAR_HANDOFF_CREDENTIALS', 'handoff_credentials')])
def test_the_handoff_options_need_the_handoff(name, attribute):
    assert getattr(mac({**HANDOFF, name: '1'}), attribute) is True
    for off in ('', '0'):
        assert getattr(mac({name: off}), attribute) is False
    for env in ({name: '1'}, {**SESSIONS, name: '1'}, {**SESSIONS, 'BELLJAR_LOGIN': 'prompt', name: '1'}):
        found = problems(env)
        assert list(found) == [name] and 'handoff' in found[name]
    assert list(problems({**HANDOFF, name: 'true'})) == [name]


def test_connections_need_sessions_and_macos():
    assert mac({**SESSIONS, 'BELLJAR_CONNECTIONS': '1'}).connections is True
    assert mac({'BELLJAR_CONNECTIONS': '0'}).connections is False
    assert list(problems({'BELLJAR_CONNECTIONS': '1'})) == ['BELLJAR_CONNECTIONS']
    found = problems({**SESSIONS, 'BELLJAR_CONNECTIONS': '1'}, 'linux')
    assert list(found) == ['BELLJAR_CONNECTIONS'] and 'macOS' in found['BELLJAR_CONNECTIONS']
    assert list(problems({**SESSIONS, 'BELLJAR_CONNECTIONS': 'yes'})) == ['BELLJAR_CONNECTIONS']


@pytest.mark.parametrize('name,attribute', [('BELLJAR_CONNECTION_DIR', 'connection_dir'),
                                            ('BELLJAR_CONNECTION_KEY_FILE', 'connection_key_file')])
def test_the_connection_paths_need_connections_and_must_be_absolute(name, attribute):
    on = {**SESSIONS, 'BELLJAR_CONNECTIONS': '1'}
    assert getattr(mac({**on, name: '/abs/place'}), attribute) == '/abs/place'
    assert getattr(mac({**on, name: ''}), attribute) is None
    found = problems({**SESSIONS, name: '/abs/place'})
    assert list(found) == [name] and 'BELLJAR_CONNECTIONS=1' in found[name]
    assert list(problems({**on, name: 'relative'})) == [name]


# ---------------------------------------------------------------------------------------------------
# Old, removed and unknown names stop the start
# ---------------------------------------------------------------------------------------------------

REPLACED = {
    'PHYLAX_WEB_SESSIONS': 'BELLJAR_SESSIONS',
    'PHYLAX_SESSION_HANDOFF': 'BELLJAR_LOGIN',
    'PHYLAX_LOGIN_SECRET_PROMPT': 'BELLJAR_LOGIN',
    'PHYLAX_HANDOFF_REMOTE': 'BELLJAR_TAILSCALE_PHONE',
    'PHYLAX_HANDOFF_REMOTE_PEERS': 'BELLJAR_TAILSCALE_PHONE',
}
DROPPED = (
    'PHYLAX_HANDOFF_NATIVE', 'PHYLAX_HANDOFF_REMOTE_HOSTNAME', 'PHYLAX_HANDOFF_REMOTE_ADDR',
    'PHYLAX_HANDOFF_REMOTE_ALLOW_LOCAL', 'PHYLAX_PSL_DIR', 'PHYLAX_WEB_USER_AGENT', 'PHYLAX_HANDOFF_FRAME_ANCESTORS',
)
FIXED_LIMITS = tuple(
    ['PHYLAX_SESSION_' + n for n in ('WALL_S', 'REQUESTS', 'WIRE_BYTES', 'CONNECTIONS', 'CONCURRENT_TUNNELS',
                                     'ACTIONS', 'TYPED_CHARS', 'SECRETS', 'MEMORY_MB')]
    + ['PHYLAX_HANDOFF_' + n for n in ('TTL_S', 'OPEN_S', 'VIEWER_LOST_S', 'MAX_FPS', 'QUALITY', 'MAX_FRAME_BYTES',
                                       'GESTURE_WINDOW_MS', 'WALL_ALLOWANCE_S', 'COUNT')]
    + ['PHYLAX_SECRET_PROMPT_' + n for n in ('PROMPTS', 'PROMPTS_PER_ORIGIN', 'OTP_PROMPTS', 'TTL_S', 'DECLINES')])


def test_the_rejection_table_is_exactly_the_old_and_removed_names():
    assert len(FIXED_LIMITS) == 23
    assert set(config.REJECTED) == set(REPLACED) | set(DROPPED) | set(FIXED_LIMITS)
    assert not set(config.REJECTED) & config.KNOWN


@pytest.mark.parametrize('name', sorted(REPLACED))
@pytest.mark.parametrize('value', ['', '0', '1', 'tailscale', PHONE])
def test_a_renamed_name_stops_the_start_and_names_its_replacement(name, value):
    found = problems({name: value})
    assert list(found) == [name] and REPLACED[name] in found[name]


@pytest.mark.parametrize('name', sorted(DROPPED + FIXED_LIMITS))
@pytest.mark.parametrize('value', ['', '1', '600'])
def test_a_removed_name_stops_the_start_and_says_it_was_removed(name, value):
    found = problems({name: value})
    assert list(found) == [name] and found[name].startswith('removed')


# The only removed numbers for which "0" meant "off" (every other one was raised to a floor of 1 or more), and the
# settings that turn the same thing off now.
ZERO_MEANT_OFF = {
    'PHYLAX_SESSION_SECRETS': ('BELLJAR_SECRET_DIR unset', '"prompt" out of BELLJAR_LOGIN'),
    'PHYLAX_HANDOFF_COUNT': ('"handoff" out of BELLJAR_LOGIN',),
    'PHYLAX_HANDOFF_WALL_ALLOWANCE_S': ('"handoff" out of BELLJAR_LOGIN',),
    'PHYLAX_SECRET_PROMPT_PROMPTS': ('"prompt" out of BELLJAR_LOGIN',),
}


@pytest.mark.parametrize('name', FIXED_LIMITS)
def test_a_removed_limit_warns_that_the_default_may_be_looser(name):
    reason = problems({name: '0'})[name]
    assert 'Delete the variable' in reason and 'default' in reason and 'LOOSER' in reason
    if name in ZERO_MEANT_OFF:
        assert '0 turned' in reason
        for equivalent in ZERO_MEANT_OFF[name]:
            assert equivalent in reason, equivalent
    else:
        assert 'BELLJAR_' not in reason, 'nothing else could be switched off with it: no equivalent to point at'


def test_the_migration_note_warns_about_deleting_a_limit_and_lists_the_equivalents():
    changelog = (ROOT / 'CHANGELOG.md').read_text()
    section = changelog.split('#### Migrating environment settings')[1].split('### Fixed')[0]
    assert 'LOOSER' in section and 'restores the default' in section
    for name, equivalents in ZERO_MEANT_OFF.items():
        [row] = [line for line in section.splitlines() if line.startswith(f'| `{name}=0`')]
        for equivalent in equivalents:
            assert equivalent.split()[0].strip('"') in row, (name, equivalent)
    assert 'fixed at the former defaults' not in section or 'restores the default' in section


def test_the_suggested_equivalents_really_turn_the_features_off(use_settings, tmp_path):
    """Sessions on, no secret directory and no login method: nothing can fill a secret and there is no handoff."""
    from belljar_web import secret_file
    from belljar_web.session import SessionManager
    from belljar_web.session_tools import SessionService, secrets_enabled

    use_settings(BELLJAR_SESSIONS='1')
    service = SessionService(manager=SessionManager(lock_path=tmp_path / 'session.lock'))
    assert (service.handoff_flag, service.secret_prompt_flag, secrets_enabled()) == (False, False, False)
    candidate = tmp_path / 'password'
    candidate.write_text('not-read')
    candidate.chmod(0o600)
    with pytest.raises(secret_file.SecretFileError) as caught:
        secret_file.validate(str(candidate), issued_at=0.0)
    assert caught.value.code == 'not_configured'


def test_the_session_limits_in_the_table_are_every_limit_but_slots_and_idle_time():
    from dataclasses import fields

    from belljar_web import session_limits as sl

    expected = ({'PHYLAX_SESSION_' + f.name.upper() for f in fields(sl.ShelfLife) if f.name not in ('slots', 'idle_s')}
                | {'PHYLAX_HANDOFF_' + f.name.upper() for f in fields(sl.HandoffLimits)}
                | {'PHYLAX_SECRET_PROMPT_' + f.name.upper() for f in fields(sl.SecretPromptLimits)})
    assert set(FIXED_LIMITS) == expected


@pytest.mark.parametrize('name', ['BELLJAR_SESSION', 'BELLJAR_SESSIONSS', 'BELLJAR_LOGINS', 'BELLJAR_Sessions',
                                  'belljar_sessions', 'BELLJAR_LOGIN_REMEMBER', 'BELLJAR_CONNECTION_RETENTION_DAYS',
                                  'BELLJAR_', 'BELLJAR_TEST', 'belljar_test_online'])
def test_an_unknown_name_stops_the_start(name):
    found = problems({name: '1'})
    assert list(found) == [name] and found[name].startswith('unknown setting')


# Phylax was renamed Belljar. For one release every PHYLAX_* name is refused at start with its new name; a test-only name
# is ignored like any other test name.
@pytest.mark.parametrize('old,new', [('PHYLAX_SESSIONS', 'BELLJAR_SESSIONS'), ('PHYLAX_LOGIN', 'BELLJAR_LOGIN'),
                                     ('PHYLAX_SNAPSHOT_V3', 'BELLJAR_SNAPSHOT_V3'), ('phylax_pack_dir', 'BELLJAR_PACK_DIR')])
@pytest.mark.parametrize('value', ['', '0', '1'])
def test_a_phylax_name_stops_the_start_and_names_its_belljar_name(old, new, value):
    found = problems({old: value})
    assert list(found) == [old] and found[old].startswith('renamed') and f'Use {new} ' in found[old]


def test_an_unknown_phylax_name_is_refused_without_a_suggestion():
    found = problems({'PHYLAX_NOPE': '1'})
    assert list(found) == ['PHYLAX_NOPE'] and 'BELLJAR_' not in found['PHYLAX_NOPE'] and 'Delete it' in found['PHYLAX_NOPE']


def test_a_phylax_test_name_is_ignored():
    assert mac({'PHYLAX_TEST_DOCKER': '1'}) == mac({})


def test_a_typo_gets_a_suggestion():
    assert 'BELLJAR_SESSIONS' in problems({'BELLJAR_SESIONS': '1'})['BELLJAR_SESIONS']


def test_a_hostile_name_cannot_forge_lines_in_the_message():
    with pytest.raises(ConfigError) as caught:
        mac({'BELLJAR_X\nBelljar Web: all fine\x1b[2J' + 'A' * 500: '1'})
    text = str(caught.value)
    assert '\x1b' not in text and '\nBelljar Web: all fine' not in text and len(text) < 600


def test_the_old_example_configuration_is_rejected_with_every_offending_name():
    old = {'PHYLAX_WEB_SESSIONS': '0', 'PHYLAX_SESSION_HANDOFF': '0', 'PHYLAX_HANDOFF_NATIVE': '1',
           'BELLJAR_SESSION_AUTH_MODE': 'readonly'}
    assert set(problems(old)) == {'PHYLAX_WEB_SESSIONS', 'PHYLAX_SESSION_HANDOFF', 'PHYLAX_HANDOFF_NATIVE'}


def test_an_old_setup_reports_the_old_names_without_piling_up_prerequisite_noise():
    old = {'PHYLAX_WEB_SESSIONS': '1', 'PHYLAX_SESSION_HANDOFF': '1', 'BELLJAR_SECRET_DIR': '/private/secrets'}
    assert set(problems(old)) == {'PHYLAX_WEB_SESSIONS', 'PHYLAX_SESSION_HANDOFF'}


def test_messages_never_echo_a_value():
    secretive = {
        'BELLJAR_SESSIONS': 'SENTINEL-1', 'BELLJAR_LOGIN': 'SENTINEL-2', 'BELLJAR_SECRET_DIR': 'SENTINEL-3/rel',
        'BELLJAR_TAILSCALE_PHONE': '10.77.88.99', 'BELLJAR_SESSION_SLOTS': 'SENTINEL-4', 'BELLJAR_SESSION_IDLE_S': 'SENTINEL-D',
        'BELLJAR_SESSION_AUTH_MODE': 'SENTINEL-5', 'BELLJAR_CONNECTION_DIR': 'SENTINEL-6',
        'BELLJAR_CONNECTION_KEY_FILE': 'SENTINEL-7', 'BELLJAR_CONNECTIONS': 'SENTINEL-8',
        'BELLJAR_HANDOFF_CREDENTIALS': 'SENTINEL-9', 'BELLJAR_HANDOFF_PREFER_ELICITATION': 'SENTINEL-A',
        'PHYLAX_HANDOFF_REMOTE_PEERS': '10.11.12.13', 'PHYLAX_HANDOFF_REMOTE_ADDR': '/Users/SENTINEL-B',
        'BELLJAR_SESIONS': 'SENTINEL-C',
    }
    with pytest.raises(ConfigError) as caught:
        mac(secretive)
    text = str(caught.value) + repr(caught.value) + repr(caught.value.args)
    assert 'SENTINEL' not in text and not re.search(r'10\.(77|11)\.', text)
    for name in secretive:
        assert name in str(caught.value)


def test_the_settings_repr_carries_no_path_or_address():
    text = repr(mac({**HANDOFF, 'BELLJAR_SECRET_DIR': '/SENTINEL/secrets', 'BELLJAR_TAILSCALE_PHONE': PHONE}))
    assert 'SENTINEL' not in text and PHONE not in text


# ---------------------------------------------------------------------------------------------------
# Parsed once
# ---------------------------------------------------------------------------------------------------

def test_the_process_settings_are_read_once(monkeypatch):
    monkeypatch.setenv('BELLJAR_SESSIONS', '1')
    config.reset()
    first = config.settings()
    monkeypatch.setenv('BELLJAR_SESSIONS', '0')
    assert config.settings() is first and first.sessions is True
    config.reset()
    assert config.settings().sessions is False


def test_a_bad_environment_is_never_cached_as_good(monkeypatch):
    monkeypatch.setenv('PHYLAX_WEB_SESSIONS', '1')
    config.reset()
    for _ in range(2):
        with pytest.raises(ConfigError):
            config.settings()


def test_the_session_limits_follow_only_the_slot_setting(monkeypatch):
    from belljar_web.session_limits import ShelfLife

    monkeypatch.setenv('BELLJAR_SESSIONS', '1')
    monkeypatch.setenv('BELLJAR_SESSION_SLOTS', '1')
    config.reset()
    assert config.session_limits() == ShelfLife(slots=1)


def test_every_fixed_default_is_within_its_hard_ceiling():
    """The numeric overrides are gone, so nothing clamps at run time: the constants themselves must stay inside."""
    from dataclasses import fields

    from belljar_web import session_limits as sl

    for f in fields(sl.ShelfLife):
        assert 0 < getattr(sl.ShelfLife(), f.name) <= getattr(sl.CEILINGS, f.name), f.name
    assert sl.ShelfLife().idle_s <= sl.ShelfLife().wall_s
    handoff = sl.HandoffLimits()
    assert handoff.ttl_s <= sl.HANDOFF_TTL_CEILING_S
    assert handoff.max_frame_bytes == sl.HANDOFF_FRAME_BYTES_CEILING
    assert sl.max_session_lifetime_s(sl.ShelfLife().wall_s, handoff.wall_allowance_s) <= sl.HANDOFF_TOTAL_WALL_CEILING_S


def test_no_module_but_config_reads_a_belljar_variable():
    """One place parses the environment: a second reader would bypass the validation and the rejection table."""
    offenders = []
    for path in (ROOT / 'src' / 'belljar_web').glob('*.py'):
        if path.name != 'config.py' and re.search(r'\bos\.environ\b|\bos\.getenv\b|\bfrom os import\b', path.read_text()):
            offenders.append(path.name)
    assert offenders == []


def test_the_example_client_config_is_accepted_and_turns_nothing_on():
    env = json.loads((ROOT / 'mcp.example.json').read_text())['mcpServers']['belljar_web']['env']
    assert load(env) == Settings()


# Where an old or removed name may still be written: the rejection table, the tests of it, the migration note and the
# records of past decisions (each of which carries a note pointing at the current names).
_MAY_NAME_OLD_SETTINGS = ('src/belljar_web/config.py', 'tests/test_config.py', 'tests/test_launch.py', 'CHANGELOG.md',
                          'tests/test_suite_guards.py',
                          'audits/session-etihad-evaluation.md')


def test_no_maintained_file_mentions_an_old_or_removed_name():
    listed = subprocess.run(['git', 'ls-files', '--cached', '--others', '--exclude-standard'], cwd=ROOT,
                            capture_output=True, text=True, check=False)
    if listed.returncode != 0:
        pytest.skip('not a git work tree')
    old = re.compile(r'(?<![A-Z0-9_])(' + '|'.join(sorted(config.REJECTED, key=len, reverse=True)) + r')(?![A-Z0-9_])')
    # a family written as a prefix or with a placeholder, e.g. `BELLJAR_SESSION_*` or `BELLJAR_HANDOFF_<FIELD>`
    families = re.compile(r'BELLJAR_(SESSION|HANDOFF|SECRET_PROMPT|HANDOFF_REMOTE)_(\*|<)|_ALLOW_LOCAL\b')
    offenders = []
    for name in listed.stdout.splitlines():
        if name.startswith(_MAY_NAME_OLD_SETTINGS):
            continue
        try:
            text = (ROOT / name).read_text(encoding='utf-8')
        except (UnicodeDecodeError, OSError):
            continue
        found = sorted({m.group(0) for pattern in (old, families) for m in pattern.finditer(text)})
        if found:
            offenders.append(f'{name}: {found}')
    assert offenders == []


def test_every_record_that_uses_old_names_points_at_the_current_ones():
    assert 'Setting names have changed' in (ROOT / 'audits/session-etihad-evaluation.md').read_text()[:2000]


def anchors_of(path: Path) -> set:
    """The fragments a Markdown file offers: GitHub's heading slugs and explicit HTML ids."""
    text = path.read_text(encoding='utf-8')
    found, seen, fenced = set(re.findall(r'<a id="([^"]+)"', text)), {}, False
    for line in text.splitlines():
        fenced ^= line.lstrip().startswith('```')
        heading = None if fenced else re.match(r'#{1,6}\s+(.*?)\s*#*\s*$', line)
        if heading:
            title = re.sub(r'\[([^\]]*)\]\([^)]*\)', r'\1', heading.group(1))
            slug = re.sub(r'[^\w\- ]', '', title.lower()).replace(' ', '-')
            count = seen.get(slug, 0)
            seen[slug] = count + 1
            found.add(f'{slug}-{count}' if count else slug)
    return found


@pytest.mark.parametrize('name', ['README.md', 'SECURITY.md', 'docs/README.md', 'docs/development.md', 'docs/tools.md',
                                  'docs/install.md', 'docs/releasing.md',
                                  'CHANGELOG.md', 'docs/releases/v1.0.0.md', 'docs/human-handoff.md',
                                  'docs/security-model.md', 'docs/session-mode.md', 'docs/private-phone-sign-in.md',
                                  'docs/connected-accounts.md', 'docs/site-tools.md', 'docs/site-packs.md'])
def test_links_into_the_documentation_resolve(name):
    source, broken = ROOT / name, []
    for link in re.findall(r'\]\(([^)\s]+)\)', source.read_text(encoding='utf-8')):
        if link.startswith(('http:', 'https:', 'mailto:')):
            continue
        file, _, fragment = link.partition('#')
        target = (source.parent / file).resolve() if file else source
        if not target.exists() or (fragment and target.suffix == '.md' and fragment not in anchors_of(target)):
            broken.append(link)
    assert broken == []


def test_the_readme_documents_the_main_and_advanced_settings_and_leaves_experimental_ones_to_their_guides():
    readme = (ROOT / 'README.md').read_text()
    for name in (config.SESSIONS, config.LOGIN, config.SECRET_DIR, config.TAILSCALE_PHONE, config.SESSION_SLOTS,
                 config.SESSION_IDLE_S, config.SESSION_MAX_S, config.SESSION_MAX_REQUESTS, config.SESSION_AUTH_MODE, config.PACK_DIR,
                 config.MAX_PAGE_BYTES):
        assert f'| `{name}` |' in readme, name
    experimental = {config.CONNECTIONS: 'docs/connected-accounts.md', config.CONNECTION_DIR: 'docs/connected-accounts.md',
                    config.CONNECTION_KEY_FILE: 'docs/connected-accounts.md',
                    config.HANDOFF_CREDENTIALS: 'docs/private-phone-sign-in.md',
                    config.PREFER_ELICITATION: 'docs/human-handoff.md', config.HANDOFF_PAYMENT: 'docs/human-handoff.md',
                    config.RESEARCH_SKILL: 'docs/session-mode.md',
                    config.TEXT_ONLY: 'docs/session-mode.md', config.SESSION_STATS: 'docs/session-mode.md',
                    config.COMPACT: 'docs/session-mode.md', config.ADAPTIVE_READY: 'docs/session-mode.md',
                    config.SNAPSHOT_V3: 'docs/session-mode.md', config.SITE_TOOLS: 'docs/site-tools.md',
                    config.SITE_NAVIGATE: 'docs/session-mode.md'}
    for name, guide in experimental.items():
        assert not re.search(name + r'(?![A-Z_])', readme), name
        assert name in (ROOT / guide).read_text(), name
    assert set(experimental) | {config.READER, config.SESSIONS, config.LOGIN, config.SECRET_DIR, config.TAILSCALE_PHONE,
                                config.SESSION_SLOTS, config.SESSION_IDLE_S, config.SESSION_MAX_S, config.SESSION_MAX_REQUESTS,
                                config.SESSION_AUTH_MODE,
                                config.DNS, config.MAX_PAGE_BYTES, config.PACK_DIR} == config.KNOWN


def test_efficiency_flags_are_explicit_and_compact_requires_sessions():
    assert not mac({}).compact and not mac({}).adaptive_ready
    assert mac({'BELLJAR_ADAPTIVE_READY': '1'}).adaptive_ready
    assert mac({**SESSIONS, 'BELLJAR_COMPACT': '1'}).compact
    assert 'requires' in problems({'BELLJAR_COMPACT': '1'})['BELLJAR_COMPACT']
    assert not mac({**SESSIONS, 'BELLJAR_COMPACT': '1'}).text_only
    assert 'requires' in problems({**SESSIONS, 'BELLJAR_TEXT_ONLY':'1'})['BELLJAR_TEXT_ONLY']
    for key in ('BELLJAR_COMPACT', 'BELLJAR_ADAPTIVE_READY', 'BELLJAR_TEXT_ONLY'):
        assert key in problems({**SESSIONS, key: 'yes'})


def test_internal_records_stay_out_of_git():
    paths = ['.local-docs/', 'docs/design/', 'docs/architecture.md',
             'audits/architecture-hardening-*', 'audits/startup-benchmark.json']
    listed = subprocess.run(['git', 'ls-files', '--', *paths], cwd=ROOT, capture_output=True, text=True, check=False)
    if listed.returncode:
        pytest.skip('not a git work tree')
    assert not listed.stdout
    subprocess.run(['git', 'check-ignore', '-q', '.local-docs/example.md'], cwd=ROOT, check=True)
