"""type_secret file validation (spec 5.4 steps 1-6, criterion 21) and the opaque Secret wrapper."""

import base64
import copy
import json
import os
import pickle
import stat
import time
import traceback

import pytest

from belljar_web import secret_file as sf

SECRET = "S3cr3t-Value"


@pytest.fixture
def sdir(tmp_path, use_settings):
    path = os.path.realpath(tmp_path)
    directory = os.path.join(path, "secrets")
    os.mkdir(directory, 0o700)
    os.chmod(directory, 0o700)
    use_settings(BELLJAR_SESSIONS="1", BELLJAR_SECRET_DIR=directory)
    return directory


def make(directory, content=SECRET + "\n", name="secret", mode=0o600):
    path = os.path.join(directory, name)
    data = content.encode() if isinstance(content, str) else content
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    os.chmod(path, mode)
    return path


def run(path, issued_at=None, **kw):
    return sf.validate(path, issued_at=time.time() - 1 if issued_at is None else issued_at, **kw)


def code_of(path, **kw):
    with pytest.raises(sf.SecretFileError) as info:
        run(path, **kw)
    return info.value.code


def reveal(read):
    return base64.b64decode(read.secret.b64()).decode()


# ---------------------------------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------------------------------

def test_happy_path_reads_strips_one_newline_and_unlinks(sdir):
    path = make(sdir)
    read = run(path)
    assert reveal(read) == SECRET
    assert read.file_retained is False
    assert not os.path.exists(path)


@pytest.mark.parametrize("content,expected", [
    ("pw\r\n", "pw"),
    ("pw\n", "pw"),
    ("pw", "pw"),
    ("pässwörd-密码🔑\n", "pässwörd-密码🔑"),
    ("with space inside \n", "with space inside "),
    ("x" * 512, "x" * 512),
    ("x" * 512 + "\n", "x" * 512),
])
def test_valid_contents(sdir, content, expected):
    assert reveal(run(make(sdir, content))) == expected


def test_secret_is_single_use(sdir):
    path = make(sdir)
    run(path)
    assert code_of(path) == "not_regular"  # the file is gone; nothing is recreated or cached


def test_only_the_named_file_is_touched(sdir):
    other = make(sdir, "other\n", name="other")
    run(make(sdir))
    assert os.path.exists(other)
    assert sorted(os.listdir(sdir)) == ["other"]


def test_dir_comes_from_env_and_parameter(sdir, tmp_path):
    path = make(sdir)
    assert reveal(run(path, secret_dir=sdir)) == SECRET
    other = os.path.join(os.path.realpath(tmp_path), "elsewhere")
    os.mkdir(other, 0o700)
    os.chmod(other, 0o700)
    # the parameter overrides the env var, so a file in the env directory is now outside it
    path2 = make(sdir, name="two")
    assert code_of(path2, secret_dir=other) == "outside_dir"


def test_unlink_failure_is_reported_not_fatal(sdir, monkeypatch):
    path = make(sdir)

    def refuse(*args, **kwargs):
        raise PermissionError("nope")

    monkeypatch.setattr(sf.os, "unlink", refuse)
    read = run(path)
    assert read.file_retained is True and reveal(read) == SECRET
    assert os.path.exists(path)


# ---------------------------------------------------------------------------------------------------
# Criterion 21: every rejection with its exact code
# ---------------------------------------------------------------------------------------------------

def test_unset_or_empty_dir_is_not_configured(tmp_path, use_settings):
    path = make(os.path.realpath(tmp_path))
    assert code_of(path) == "not_configured"
    use_settings(**{sf.SECRET_DIR_ENV: ""})
    assert code_of(path) == "not_configured"
    assert os.path.exists(path)


def test_path_outside_dir(sdir, tmp_path):
    outside = make(os.path.realpath(tmp_path), name="elsewhere")
    assert code_of(outside) == "outside_dir"
    assert os.path.exists(outside)


def test_dotdot_traversal(sdir, tmp_path):
    outside = make(os.path.realpath(tmp_path), name="loot")
    assert code_of(os.path.join(sdir, "..", "loot")) == "outside_dir"
    assert code_of(sdir + "/sub/../../loot") == "outside_dir"
    assert os.path.exists(outside)


def test_ssh_key_style_exfiltration_paths_are_outside(sdir, tmp_path):
    home = os.path.realpath(tmp_path)
    key = make(home, "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "A" * 300 + "\n", name="id_ed25519")
    assert code_of(key) == "outside_dir"
    assert code_of(os.path.expanduser("~/.ssh/id_ed25519")) == "outside_dir"
    assert os.path.exists(key)


@pytest.mark.parametrize("bad", ["secret", "./secret", "", None, 5, b"/x/secret", "/" + "a" * 5000,
                                 "/x/\x00secret"])
def test_malformed_or_relative_paths(sdir, bad):
    assert code_of(bad) == "outside_dir"


def test_path_to_a_subdirectory_or_the_directory_itself(sdir):
    os.mkdir(os.path.join(sdir, "sub"), 0o700)
    make(os.path.join(sdir, "sub"), name="deep")
    assert code_of(os.path.join(sdir, "sub", "deep")) == "outside_dir"
    assert code_of(sdir) == "outside_dir"
    assert code_of(sdir + "/") == "outside_dir"
    assert code_of(sdir + "/.") == "outside_dir"


@pytest.mark.parametrize("name", ["a b", "sec;ret", "sécret", "x" * 129, "a$b", "a\nb"])
def test_basename_charset_and_length(sdir, name):
    assert code_of(os.path.join(sdir, name)) == "outside_dir"


def test_direct_child_via_symlinked_parent_is_outside(sdir, tmp_path):
    link = os.path.join(os.path.realpath(tmp_path), "viadir")
    os.symlink(sdir, link)
    make(sdir)
    assert code_of(os.path.join(link, "secret")) == "outside_dir"


def test_symlink_file(sdir):
    make(sdir, name="real")
    link = os.path.join(sdir, "secret")
    os.symlink(os.path.join(sdir, "real"), link)
    assert code_of(link) == "bad_links"
    assert os.path.exists(os.path.join(sdir, "real"))


def test_symlink_to_file_outside_dir(sdir, tmp_path):
    target = make(os.path.realpath(tmp_path), name="target")
    link = os.path.join(sdir, "secret")
    os.symlink(target, link)
    assert code_of(link) == "bad_links"
    assert os.path.exists(target)


def test_symlink_dir(sdir, tmp_path, use_settings):
    link = os.path.join(os.path.realpath(tmp_path), "linkdir")
    os.symlink(sdir, link)
    make(sdir)
    use_settings(**{sf.SECRET_DIR_ENV: link})
    assert code_of(os.path.join(link, "secret")) == "bad_dir"
    assert os.path.exists(os.path.join(sdir, "secret"))


@pytest.mark.parametrize("mode", [0o755, 0o750, 0o705, 0o777, 0o770])
def test_bad_dir_mode(sdir, mode):
    path = make(sdir)
    os.chmod(sdir, mode)
    try:
        assert code_of(path) == "bad_dir"
    finally:
        os.chmod(sdir, 0o700)
    assert os.path.exists(path)


def test_bad_dir_when_missing_a_file_or_relative(tmp_path, use_settings):
    base = os.path.realpath(tmp_path)
    use_settings(BELLJAR_SESSIONS="1", BELLJAR_SECRET_DIR=os.path.join(base, "missing"))
    assert code_of(os.path.join(base, "missing", "secret")) == "bad_dir"
    plain = make(base, name="plainfile")
    use_settings(**{sf.SECRET_DIR_ENV: plain})
    assert code_of(os.path.join(plain, "secret")) == "bad_dir"
    # a relative setting stops the server (test_config.py); the reader refuses one too
    assert code_of(os.path.join(base, "secret"), secret_dir="relative/dir") == "bad_dir"


def test_dir_owned_by_someone_else(sdir, monkeypatch):
    path = make(sdir)
    monkeypatch.setattr(sf, "_euid", lambda: os.geteuid() + 1)
    assert code_of(path) == "bad_dir"


def test_fifo_does_not_hang_and_is_not_regular(sdir):
    path = os.path.join(sdir, "secret")
    os.mkfifo(path, 0o600)
    started = time.monotonic()
    assert code_of(path) == "not_regular"
    assert time.monotonic() - started < 1


def test_directory_is_not_regular(sdir):
    path = os.path.join(sdir, "secret")
    os.mkdir(path, 0o700)
    assert code_of(path) == "not_regular"


def test_missing_file_is_not_regular(sdir):
    assert code_of(os.path.join(sdir, "nothing")) == "not_regular"


def test_socket_is_not_regular(sdir, monkeypatch):
    import socket

    monkeypatch.chdir(sdir)  # AF_UNIX paths are short; bind relative, validate absolute
    with socket.socket(socket.AF_UNIX) as server:
        server.bind("secret")
        assert code_of(os.path.join(sdir, "secret")) == "not_regular"


def test_file_owned_by_someone_else(sdir, monkeypatch):
    path = make(sdir)
    real = os.geteuid()
    calls = iter([real])  # the directory check sees us; the file check sees someone else

    monkeypatch.setattr(sf, "_euid", lambda: next(calls, real + 1))
    assert code_of(path) == "bad_owner"
    assert os.path.exists(path)


def test_hard_link(sdir):
    path = make(sdir)
    os.link(path, os.path.join(sdir, "alias"))
    assert os.stat(path).st_nlink == 2
    assert code_of(path) == "bad_links"
    assert os.path.exists(path)


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o666, 0o620])
def test_bad_file_mode(sdir, mode):
    path = make(sdir, mode=mode)
    assert code_of(path) == "bad_mode"
    assert os.path.exists(path)


def test_size_limits(sdir):
    assert code_of(make(sdir, b"x" * 1025, name="big")) == "too_large"
    assert code_of(make(sdir, b"x" * 1024, name="edge")) == "too_large"       # 1,024 bytes but > 512 chars
    assert code_of(make(sdir, "x" * 513, name="long")) == "too_large"
    assert reveal(run(make(sdir, "é" * 300, name="wide"))) == "é" * 300  # 600 bytes, 300 chars: fine


def test_empty_file(sdir):
    assert code_of(make(sdir, b"", name="a")) == "empty"
    assert code_of(make(sdir, "\n", name="b")) == "empty"
    assert code_of(make(sdir, "\r\n", name="c")) == "empty"


def test_stale_file_older_than_the_decision(sdir):
    path = make(sdir)
    old = time.time() - 600
    os.utime(path, (old, old))
    assert code_of(path, issued_at=time.time()) == "stale"
    assert os.path.exists(path)


def test_freshness_window_edges(sdir):
    issued = 1_000_000.0
    for offset, ok in ((-4.0, True), (-6.0, False), (0.0, True), (4.0, True)):
        path = make(sdir, name=f"f{abs(offset)}{'m' if offset < 0 else 'p'}")
        os.utime(path, (issued + offset, issued + offset))
        if ok:
            assert reveal(run(path, issued_at=issued, now=issued + 1)) == SECRET
        else:
            assert code_of(path, issued_at=issued, now=issued + 1) == "stale"


def test_file_dated_in_the_future_is_stale(sdir):
    path = make(sdir)
    future = time.time() + 3600
    os.utime(path, (future, future))
    assert code_of(path) == "stale"


@pytest.mark.parametrize("data", [
    b"\xff\xfe\xfd", b"ok\xc3", b"\xed\xa0\x80", b"abc\x80def", b"\xc0\xaf",
])
def test_invalid_utf8(sdir, data):
    assert code_of(make(sdir, data)) == "invalid_encoding"


@pytest.mark.parametrize("content", [
    "pa\x00ss", "pa\tss", "pa\x1bss", "pa\x07ss", "pa\nss", "pa\rss", "pw\r", "pw\n\n",
    chr(0xFEFF) + "pw", "pa" + chr(0x200B) + "ss", "pa" + chr(0x202E) + "ss", "pa\x7fss", "pa\x85ss",
])
def test_embedded_control_or_format_characters(sdir, content):
    assert code_of(make(sdir, content)) == "invalid_encoding"


def test_failed_validation_leaves_the_file_in_place(sdir):
    path = make(sdir, "pa\tss")
    assert code_of(path) == "invalid_encoding"
    assert os.path.exists(path)


def test_file_replaced_before_unlink_is_stale(sdir, monkeypatch):
    path = make(sdir)
    real_stat = os.stat

    def swapped(p, *args, **kwargs):
        result = real_stat(p, *args, **kwargs)
        if kwargs.get("dir_fd") is not None and kwargs.get("follow_symlinks") is False:
            return os.stat_result((result.st_mode, result.st_ino + 1, *tuple(result)[2:]))
        return result

    monkeypatch.setattr(sf.os, "stat", swapped)
    assert code_of(path) == "stale"
    monkeypatch.undo()
    assert os.path.exists(path)


def test_no_file_descriptors_leak_on_any_outcome(sdir):
    def count():
        return len(os.listdir("/dev/fd"))

    before = count()
    for i in range(5):
        run(make(sdir, name=f"ok{i}"))
        for content, mode in (("x" * 600, 0o600), ("pw", 0o644), ("p\tw", 0o600), ("", 0o600)):
            path = make(sdir, content, name=f"bad{i}{mode}{len(content)}", mode=mode)
            with pytest.raises(sf.SecretFileError):
                run(path)
        os.mkfifo(os.path.join(sdir, f"fifo{i}"), 0o600)
        with pytest.raises(sf.SecretFileError):
            run(os.path.join(sdir, f"fifo{i}"))
    assert count() == before


def test_error_codes_are_in_the_fixed_enum():
    assert set(sf.SECRET_ERRORS) == {"not_configured", "outside_dir", "bad_dir", "not_regular", "bad_owner",
                                     "bad_mode", "bad_links", "too_large", "empty", "stale",
                                     "invalid_encoding", "contested"}
    assert sf.SecretFileError("anything-else").code in sf.SECRET_ERRORS


def test_unexpected_internal_error_maps_to_a_fixed_code(sdir, monkeypatch):
    path = make(sdir, "contains-this-" + SECRET)
    def explode():
        raise RuntimeError(SECRET)

    monkeypatch.setattr(sf, "_euid", explode)
    with pytest.raises(sf.SecretFileError) as info:
        run(path)
    assert info.value.code in sf.SECRET_ERRORS
    assert SECRET not in str(info.value) + repr(info.value)
    assert info.value.__context__ is None and info.value.__cause__ is None


# ---------------------------------------------------------------------------------------------------
# The Secret wrapper never reveals the value
# ---------------------------------------------------------------------------------------------------

def test_secret_never_reveals_itself(sdir):
    read = run(make(sdir))
    secret = read.secret
    surfaces = [
        repr(secret), str(secret), f"{secret}", f"{secret!r}", f"{secret:>40}", "%s" % secret,  # noqa: UP031
        "%r" % secret, f"{secret}", format(secret), repr(read), str(read), repr([secret]),  # noqa: UP031
        repr({"k": secret}), repr((secret,)),
    ]
    for text in surfaces:
        assert SECRET not in text and "S3cr3t" not in text
        assert "redacted" in text.lower()
    assert base64.b64encode(SECRET.encode()).decode() not in "".join(surfaces)


def test_secret_cannot_be_pickled_copied_iterated_or_serialized(sdir):
    secret = run(make(sdir)).secret
    for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
        with pytest.raises(TypeError) as info:
            pickle.dumps(secret, protocol)
        assert SECRET not in str(info.value)
    for attempt in (copy.copy, copy.deepcopy, bytes, bytearray, list, iter, len, json.dumps, str.encode,
                    lambda s: s[0], lambda s: s + "x", lambda s: "x" in s):
        with pytest.raises(TypeError) as info:
            attempt(secret)
        assert SECRET not in str(info.value)
    with pytest.raises(AttributeError):
        secret.extra = 1
    with pytest.raises(AttributeError):
        secret._buf = bytearray(b"x")
    assert secret != SECRET and secret != secret.b64()
    assert not hasattr(secret, "__dict__")


def test_secret_is_not_in_exception_messages_or_tracebacks(sdir):
    path = make(sdir, SECRET + "\tsuffix")  # control character after the secret: invalid_encoding
    with pytest.raises(sf.SecretFileError) as info:
        run(path)
    error = info.value
    rendered = "".join(traceback.format_exception(error)) + repr(error) + str(error)
    assert SECRET not in rendered and "S3cr3t" not in rendered
    assert error.__context__ is None and error.__cause__ is None
    tb = error.__traceback__
    while tb is not None:
        assert SECRET not in repr(tb.tb_frame.f_locals)
        tb = tb.tb_next


def test_secret_not_in_exception_for_every_rejection(sdir):
    cases = [
        (SECRET * 100, 0o600),          # too_large
        (SECRET, 0o644),                # bad_mode
        (SECRET + "\x00", 0o600),       # invalid_encoding
    ]
    for i, (content, mode) in enumerate(cases):
        path = make(sdir, content, name=f"c{i}", mode=mode)
        with pytest.raises(sf.SecretFileError) as info:
            run(path)
        text = "".join(traceback.format_exception(info.value)) + repr(info.value.args)
        assert SECRET not in text


def test_clear_zeroes_the_buffer(sdir):
    secret = run(make(sdir)).secret
    assert not secret.cleared
    buf = secret._buf
    secret.clear()
    assert secret.cleared and secret.b64() == "" and bytes(buf) == b""


def test_b64_is_what_the_act_frame_needs(sdir):
    secret = run(make(sdir, "pässwörd\n")).secret
    assert base64.b64decode(secret.b64()) == "pässwörd".encode()
    # the frame is far below the 100,000 byte container line cap even for the maximum secret
    big = run(make(sdir, "é" * 512, name="max")).secret
    assert len(big.b64()) < 2000


def test_secret_dir_mode_constants_match_spec():
    assert sf.MAX_FILE_BYTES == 1024 and sf.MAX_SECRET_CHARS == 512 and sf.MAX_PATH_CHARS == 4096
    assert stat.S_IMODE(0o600) & 0o077 == 0


def test_l6_a_symlinked_ancestor_is_accepted_but_a_symlinked_parent_name_or_file_is_not(tmp_path):
    """L6: macOS hands out /var/... paths for /private/var/... directories. Ancestors are canonicalized;
    the parent's own name and the file itself are never followed."""
    root = tmp_path / "root"
    root.mkdir()
    real = root / "secrets"
    real.mkdir(mode=0o700)
    real.chmod(0o700)
    (tmp_path / "alias").symlink_to(root)  # an ancestor of the secret directory is a symlink (like /var)
    secret = real / "pw"
    secret.write_text("S3cr3t-Value\n")
    secret.chmod(0o600)
    read = sf.validate(str(tmp_path / "alias" / "secrets" / "pw"), issued_at=time.time(), secret_dir=real)
    assert read.secret.b64() and not os.path.exists(secret)
    # the FILE is never followed, even though the ancestors now canonicalize
    target = tmp_path / "target"
    target.write_text("S3cr3t-Value\n")
    target.chmod(0o600)
    (real / "link").symlink_to(target)
    with pytest.raises(sf.SecretFileError) as caught:
        sf.validate(str(tmp_path / "alias" / "secrets" / "link"), issued_at=time.time(), secret_dir=real)
    assert caught.value.code == "bad_links" and target.exists()
    # a symlink named like the directory (the existing rejection) and a different directory stay outside
    (tmp_path / "viadir").symlink_to(real)
    for outside in (tmp_path / "viadir" / "pw", tmp_path / "root" / "other" / ".." / "other" / "pw"):
        with pytest.raises(sf.SecretFileError) as caught:
            sf.validate(str(outside), issued_at=time.time(), secret_dir=real)
        assert caught.value.code == "outside_dir"


# -------------------------------------------------------------------- another server may have been waiting for it

@pytest.mark.parametrize("answer", [False, None, 1, "yes"])
def test_a_file_that_is_not_proven_unclaimed_is_left_untouched(sdir, answer):
    path = make(sdir, SECRET)
    with pytest.raises(sf.SecretFileError) as caught:
        sf.validate(path, issued_at=0.0, secret_dir=sdir, unclaimed=lambda written: answer)
    assert caught.value.code == "contested" and os.path.exists(path)


def test_the_check_gets_the_files_write_time_and_runs_after_the_file_checks(sdir):
    path = make(sdir, SECRET)
    asked = []
    read = sf.validate(path, issued_at=0.0, secret_dir=sdir, unclaimed=lambda written: asked.append(written) or True)
    assert len(asked) == 1 and abs(asked[0] - time.time()) < 10 and not os.path.exists(path)
    read.secret.clear()
    with pytest.raises(sf.SecretFileError):
        sf.validate(path, issued_at=0.0, secret_dir=sdir,  # read and removed above
                    unclaimed=lambda written: asked.append(written) or True)
    assert len(asked) == 1, "a file that cannot be used is never asked about"


def test_a_check_that_raises_refuses(sdir):
    path = make(sdir, SECRET)

    def broken(_written):
        raise RuntimeError("x")

    with pytest.raises(sf.SecretFileError):
        sf.validate(path, issued_at=0.0, secret_dir=sdir, unclaimed=broken)
    assert os.path.exists(path)
