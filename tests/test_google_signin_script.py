"""Offline tests for the helpers of scripts/google-signin-check.py (no Docker, no network, no Tailscale)."""

import argparse
import importlib.util
from pathlib import Path

import pytest

from belljar_web import config

SPEC = importlib.util.spec_from_file_location("google_signin_check", Path(__file__).resolve().parents[1] / "scripts/google-signin-check.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)

SNAPSHOT = '''<untrusted_page_evidence url="https://shop.example/">
[e1] button "Reject all"
[e2] button "Accept all"
[e3] link "Sign in" href="/login"
[e4] button "Continue with Google"
[e5] textbox "Search" value="x"
</untrusted_page_evidence>'''


@pytest.mark.parametrize("value", ["100.64.0.77", "100.64.0.1", "100.127.255.254"])
def test_a_tailnet_peer_address_is_accepted_exactly(value):
    assert mod.valid_peer(value) == value


@pytest.mark.parametrize("value", ["", "100.63.255.255", "100.128.0.1", "192.168.1.5", "127.0.0.1", "0.0.0.0", "::1", "fd7a:115c:a1e0::1",
                                   "100.064.0.77", " 100.64.0.77x", "phone", "100.64.0"])
def test_anything_else_is_refused(value):
    with pytest.raises(argparse.ArgumentTypeError):
        mod.valid_peer(value)


def test_controls_are_found_by_name_and_role_only():
    assert mod.find_ref(SNAPSHOT, mod.REJECT) == "e1"            # rejecting a cookie dialog is the privacy-preserving choice
    assert mod.find_ref(SNAPSHOT, mod.SIGN_IN) == "e3"
    assert mod.find_ref(SNAPSHOT, mod.GOOGLE) == "e4"
    assert mod.find_ref(SNAPSHOT, mod.GOOGLE, roles=("textbox",)) is None
    assert mod.find_ref("", mod.GOOGLE) is None and mod.find_ref(None, mod.GOOGLE) is None


def test_accept_all_is_never_matched_as_a_reject_control():
    assert mod.find_ref('[e2] button "Accept all"', mod.REJECT) is None
    assert mod.find_ref('[e2] button "Accept all cookies"', mod.REJECT) is None


def test_origin_drops_path_and_query():
    assert mod.origin("https://shop.example/a/b?token=secret#frag") == "https://shop.example"
    assert mod.origin("") == "(none)" and mod.origin(None) == "(none)"


def test_the_server_is_started_pinned_to_the_phone_with_settings_it_accepts():
    env = mod.server_env({"PATH": "/bin"}, "100.64.0.77")
    settings = config.load(env, platform="darwin")
    assert settings.sessions and settings.login_handoff and not settings.login_prompt
    assert settings.tailscale_phone == "100.64.0.77"


def test_the_script_prints_no_snapshot_text():
    source = Path(mod.__file__).read_text()
    assert "print(snap" not in source and "print(text" not in source and "print(state" not in source


def test_a_bare_google_link_is_not_the_sign_in_button_until_a_dialog_is_open():
    home = '[e1] link "Google" href="/symbols/NASDAQ-GOOGL/"\n[e2] link "Sign in"'
    assert mod.find_ref(home, mod.GOOGLE_EXPLICIT) is None            # a ticker link on a home page
    assert mod.find_ref(home, mod.GOOGLE) == "e1"                       # only allowed once a sign-in dialog is open
    assert mod.find_ref('[e9] button "Continue with Google"', mod.GOOGLE_EXPLICIT) == "e9"
    assert mod.find_ref('[e9] button "Sign in with Google"', mod.GOOGLE_EXPLICIT) == "e9"
    assert mod.find_ref('[e9] button "Google"', mod.GOOGLE_EXPLICIT) is None


def test_only_the_user_or_account_menu_is_opened_to_look_for_a_sign_in_entry():
    names = '[e1] button "Open menu"\n[e2] button "Open language menu"\n[e3] button "Open user menu"'
    assert mod.find_ref(names, mod.MENU) == "e3"
    assert mod.find_ref('[e1] button "Open menu"\n[e2] button "Open language menu"', mod.MENU) is None
    assert mod.find_ref('[e4] button "Account"', mod.MENU) == "e4"


def test_find_google_prefers_the_exact_button_and_skips_other_google_products():
    text = '[e1] link "Google Play"\n[e2] link "Google Pay"\n[e3] button "Google"\n[e4] button "Continue with Google"'
    assert mod.find_google(text, dialog_opened=False) == "e4"           # before a dialog: explicit only
    assert mod.find_google(text, dialog_opened=True) == "e3"            # exact "Google" first
    assert mod.find_google('[e1] link "Google Play"\n[e5] button "Use your Google account"', True) == "e5"
    assert mod.find_google('[e1] link "Google Play"', True) is None
    assert mod.find_google('[e1] link "Google"', False) is None
