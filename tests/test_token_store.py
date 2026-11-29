"""Tests for mcp_stdio.token_store module."""

import errno
import json
import os
import stat
import sys
import threading

import pytest

from mcp_stdio.token_store import (
    TokenData,
    _normalize_key,
    _read_json_object_file,
    delete_token,
    load_token,
    save_token,
)


class TestReadJsonObjectFile:
    """The shared side-effect-free O_NOFOLLOW probe used by both _read_legacy_data
    and the migration's XDG-store check.: pin its non-regular-file
    and unreadable branches directly, independent of which caller reaches them."""

    def test_absent_file_returns_none(self, tmp_path):
        assert _read_json_object_file(tmp_path / "nope.json") is None

    def test_valid_object_returns_dict(self, tmp_path):
        p = tmp_path / "ok.json"
        p.write_text('{"a": 1}')
        assert _read_json_object_file(p) == {"a": 1}

    def test_non_object_json_returns_none(self, tmp_path):
        p = tmp_path / "arr.json"
        p.write_text("[1, 2, 3]")
        assert _read_json_object_file(p) is None

    def test_corrupt_json_returns_none(self, tmp_path):
        p = tmp_path / "bad.json"
        p.write_text("{ not json")
        assert _read_json_object_file(p) is None

    def test_invalid_utf8_returns_none(self, tmp_path):
        """#506: bytes that are not UTF-8 are as unusable as corrupt JSON."""
        p = tmp_path / "bad.json"
        p.write_bytes(b'{"a": "\xff\xfe"}')
        assert _read_json_object_file(p) is None

    def test_directory_returns_none(self, tmp_path):
        d = tmp_path / "adir"
        d.mkdir()
        # A directory is not a regular file → the fstat guard rejects it (None),
        # never an open-for-read that would misbehave.
        assert _read_json_object_file(d) is None

    @pytest.mark.skipif(
        sys.platform == "win32" or not hasattr(os, "mkfifo"),
        reason="os.mkfifo is POSIX-only",
    )
    def test_fifo_returns_none_without_hanging(self, tmp_path):
        """A FIFO planted at the path must be refused via O_NONBLOCK + the
        regular-file fstat guard, not block forever on an O_RDONLY read."""
        fifo = tmp_path / "pipe"
        os.mkfifo(fifo)
        assert _read_json_object_file(fifo) is None

    def test_closes_fd_when_fdopen_raises(self, tmp_path, monkeypatch):
        """: if os.fdopen itself raises (e.g. resource pressure), the
        bare fd must still be closed — not leaked — and the function returns
        None."""
        p = tmp_path / "ok.json"
        p.write_text('{"a": 1}')
        closed: list[int] = []
        real_close = os.close

        def tracking_close(fd: int) -> None:
            closed.append(fd)
            real_close(fd)

        def boom_fdopen(*a, **k):
            raise OSError(24, "Too many open files")

        monkeypatch.setattr("mcp_stdio.token_store.os.fdopen", boom_fdopen)
        monkeypatch.setattr("mcp_stdio.token_store.os.close", tracking_close)
        assert _read_json_object_file(p) is None
        # The fd opened for the read was explicitly closed despite fdopen failing.
        assert len(closed) == 1


class TestForeignNonFiniteEntry:
    """: a foreign writer's non-finite entry must not wedge all saves."""

    def test_save_drops_foreign_non_finite_entry_instead_of_failing(
        self, tmp_path, monkeypatch, capsys
    ):
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)
        # A foreign tokens.json with a non-finite expires_at (json.loads parses the
        # Infinity literal) alongside a valid entry.
        store_file.write_text(
            '{"https://bad.example.com/mcp": '
            '{"access_token": "x", "expires_at": Infinity}, '
            '"https://good.example.com/mcp": {"access_token": "keepme"}}'
        )
        # The save must NOT be wedged by the bad entry.
        save_token("https://new.example.com/mcp", TokenData(access_token="fresh"))

        assert load_token("https://new.example.com/mcp").access_token == "fresh"
        assert load_token("https://good.example.com/mcp").access_token == "keepme"
        # The non-finite entry was dropped; the operator was warned once.
        assert load_token("https://bad.example.com/mcp") is None
        assert "dropped 1 unserialisable" in capsys.readouterr().err


class TestTokenData:
    def test_defaults(self):
        t = TokenData(access_token="abc")
        assert t.access_token == "abc"
        assert t.token_type == "Bearer"
        assert t.expires_at is None
        assert t.refresh_token is None

    def test_full(self):
        t = TokenData(
            access_token="abc",
            token_type="Bearer",
            expires_at=1234567890.0,
            refresh_token="ref",
            scope="read write",
            client_id="cid",
            client_secret="csec",
            token_endpoint="https://example.com/token",
            authorization_endpoint="https://example.com/authorize",
            registration_endpoint="https://example.com/register",
        )
        assert t.client_id == "cid"
        assert t.scope == "read write"


class TestLoadSaveDelete:
    def test_save_and_load(self, tmp_path, monkeypatch):
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        data = TokenData(
            access_token="tok123",
            refresh_token="ref456",
            expires_at=9999999999.0,
            token_endpoint="https://example.com/token",
            authorization_endpoint="https://example.com/authorize",
        )
        save_token("https://example.com/mcp", data)

        loaded = load_token("https://example.com/mcp")
        assert loaded is not None
        assert loaded.access_token == "tok123"
        assert loaded.refresh_token == "ref456"

    def test_id_token_round_trips(self, tmp_path, monkeypatch):
        """#59: the OIDC id_token survives a save/load round-trip and a
        non-string id_token from a corrupted store degrades to None."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        save_token(
            "https://example.com/mcp",
            TokenData(access_token="tok", id_token="eyJ.payload.sig"),
        )
        loaded = load_token("https://example.com/mcp")
        assert loaded is not None and loaded.id_token == "eyJ.payload.sig"

        # A type-broken id_token in the store rejects the whole entry (load None).
        import json as _json

        raw = _json.loads(store_file.read_text())
        key = next(iter(raw))
        raw[key]["id_token"] = 123
        store_file.write_text(_json.dumps(raw))
        assert load_token("https://example.com/mcp") is None

    def test_oauth_resource_round_trips(self, tmp_path, monkeypatch):
        """#309: oauth_resource survives a save/load round-trip; a legacy store
        that predates the field loads with the default None (backward compat);
        a type-broken value degrades the whole entry to None."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        save_token(
            "https://example.com/mcp",
            TokenData(access_token="tok", oauth_resource="api://app-id-guid"),
        )
        loaded = load_token("https://example.com/mcp")
        assert loaded is not None and loaded.oauth_resource == "api://app-id-guid"

        import json as _json

        raw = _json.loads(store_file.read_text())
        key = next(iter(raw))
        # A legacy entry written before the field existed loads with None.
        del raw[key]["oauth_resource"]
        store_file.write_text(_json.dumps(raw))
        legacy = load_token("https://example.com/mcp")
        assert legacy is not None and legacy.oauth_resource is None

        # A type-broken value rejects the whole entry (load None → re-auth).
        raw[key]["oauth_resource"] = 123
        store_file.write_text(_json.dumps(raw))
        assert load_token("https://example.com/mcp") is None

    def test_load_missing(self, tmp_path, monkeypatch):
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        assert load_token("https://nonexistent.com/mcp") is None

    def test_delete(self, tmp_path, monkeypatch):
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        save_token("https://example.com/mcp", TokenData(access_token="tok"))
        delete_token("https://example.com/mcp")
        assert load_token("https://example.com/mcp") is None

    def test_delete_nonexistent(self, tmp_path, monkeypatch):
        """: deleting a missing key is a no-op — it must not raise
        AND must not materialize the store file (no write when nothing was
        removed), so the store stays untouched."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        delete_token("https://nonexistent.com/mcp")  # must not raise
        # No removal happened, so no write — the store file is not created.
        assert not store_file.exists()

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="POSIX mode bits don't model the NTFS ACL Windows uses for access control",
    )
    def test_file_permissions(self, tmp_path, monkeypatch):
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        save_token("https://example.com/mcp", TokenData(access_token="tok"))
        mode = os.stat(store_file).st_mode
        assert mode & stat.S_IRWXG == 0  # no group access
        assert mode & stat.S_IRWXO == 0  # no other access

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="POSIX mode bits don't model the NTFS ACL Windows uses",
    )
    def test_newly_created_parent_dirs_are_tightened(self, tmp_path, monkeypatch):
        """: mkdir(mode=) only tightens the final component, so an
        intermediate dir parents=True creates (e.g. ~/.config on a fresh home)
        would otherwise be left at the umask. Each ancestor WE create must be
        0o700. A pre-existing ancestor (tmp_path) is untouched."""
        # Store nested two levels deep so an intermediate parent is created.
        store_dir = tmp_path / "config" / "mcp-stdio"
        store_file = store_dir / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", store_dir)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        old_umask = os.umask(0o000)  # loosest umask → intermediate would be 0o777
        try:
            save_token("https://example.com/mcp", TokenData(access_token="tok"))
        finally:
            os.umask(old_umask)

        # The intermediate dir we created is 0o700, not umask-loose.
        intermediate_mode = stat.S_IMODE(os.stat(tmp_path / "config").st_mode)
        assert intermediate_mode & (stat.S_IRWXG | stat.S_IRWXO) == 0
        assert (
            stat.S_IMODE(os.stat(store_dir).st_mode) & (stat.S_IRWXG | stat.S_IRWXO)
            == 0
        )

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="POSIX mode bits don't model the NTFS ACL Windows uses",
    )
    def test_lock_file_retightened_to_0600(self, tmp_path, monkeypatch):
        """: a PRE-EXISTING loose-mode lock file is re-tightened to
        0o600 via fchmod when _store_lock opens it — the O_CREAT mode only
        applies on creation, so a pre-planted group/other-writable lock file
        (a local-DoS handle) is closed off, mirroring the store-file re-chmod."""
        store_file = tmp_path / "tokens.json"
        lock_file = tmp_path / "tokens.json.lock"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        # Pre-plant a loose-mode lock file (the case the O_CREAT mode misses).
        lock_file.write_text("")
        os.chmod(lock_file, 0o666)

        # save_token acquires _store_lock, which re-tightens the lock fd.
        save_token("https://a.com/mcp", TokenData(access_token="a"))

        mode = stat.S_IMODE(os.stat(lock_file).st_mode)
        assert mode & stat.S_IRWXG == 0  # no group access
        assert mode & stat.S_IRWXO == 0  # no other access

    def test_multiple_servers(self, tmp_path, monkeypatch):
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        save_token("https://a.com/mcp", TokenData(access_token="tok-a"))
        save_token("https://b.com/mcp", TokenData(access_token="tok-b"))

        assert load_token("https://a.com/mcp").access_token == "tok-a"
        assert load_token("https://b.com/mcp").access_token == "tok-b"

    def test_save_token_write_failure_is_fail_soft(self, tmp_path, monkeypatch, capsys):
        """: a _write_store OSError (full / read-only FS) must NOT
        propagate out of save_token — it warns and returns, so a refresh whose
        cache-write fails still yields a usable token instead of crashing the
        OAuth/relay path. Symmetric with the _StoreUnreadable read path."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        def failing_write(_data):
            raise OSError(28, "No space left on device")

        monkeypatch.setattr("mcp_stdio.token_store._write_store", failing_write)
        # Must NOT raise.
        save_token("https://a.com/mcp", TokenData(access_token="a"))
        assert "could not write token store" in capsys.readouterr().err

    def test_delete_token_write_failure_is_fail_soft(
        self, tmp_path, monkeypatch, capsys
    ):
        """A failed delete write must also fail soft (leaves the stale entry)."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        save_token("https://a.com/mcp", TokenData(access_token="a"))

        def failing_write(_data):
            raise OSError(30, "Read-only file system")

        monkeypatch.setattr("mcp_stdio.token_store._write_store", failing_write)
        # Must NOT raise.
        delete_token("https://a.com/mcp")
        assert "could not write token store" in capsys.readouterr().err

    def test_corrupt_file(self, tmp_path, monkeypatch):
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)
        # Reset the one-shot flag so this test does not depend on / leak the
        # cross-process warning state (load now warns on the read path too).
        monkeypatch.setattr("mcp_stdio.token_store._warned_corrupt_store", False)

        store_file.write_text("not json")
        assert load_token("https://example.com/mcp") is None

    def test_corrupt_file_warns_once_on_read_path(self, tmp_path, monkeypatch, capsys):
        """: a corrupt store surfaces a one-time stderr warning on the
        pure READ path too (load_token), not only when a later save reaches the
        write path — otherwise a read-only invocation gives the operator zero
        signal beyond an unexplained re-auth. The one-shot flag keeps it to a
        single line even across repeated loads."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)
        monkeypatch.setattr("mcp_stdio.token_store._warned_corrupt_store", False)

        store_file.write_text("not json")
        assert load_token("https://example.com/mcp") is None
        assert load_token("https://example.com/other") is None  # second read
        err = capsys.readouterr().err
        assert "corrupt JSON" in err
        # One-shot: the warning line appears exactly once across both reads.
        assert err.count("corrupt JSON") == 1

    def test_invalid_utf8_store_warns_and_is_replaced(
        self, tmp_path, monkeypatch, capsys
    ):
        """#506: a store with bytes that are not UTF-8 must not crash
        load/save/delete; like corrupt JSON it reads as empty, warns once, and
        the next save replaces it."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)
        monkeypatch.setattr("mcp_stdio.token_store._warned_corrupt_store", False)

        store_file.write_bytes(b'{"https://a.com/mcp": "\xff\xfe"}')
        assert load_token("https://a.com/mcp") is None
        delete_token("https://a.com/mcp")
        save_token("https://a.com/mcp", TokenData(access_token="new"))
        loaded = load_token("https://a.com/mcp")
        assert loaded is not None and loaded.access_token == "new"
        err = capsys.readouterr().err
        assert err.count("is not valid UTF-8") == 1

    @pytest.mark.parametrize("body", ["[]", "42", '"foo"', "null", "[1, 2, 3]"])
    def test_non_object_store_warns_and_degrades_to_empty(
        self, tmp_path, monkeypatch, capsys, body
    ):
        """: a token store whose top-level JSON is valid but NOT an
        object (a bare array / number / string / null) is unusable as a store and
        overwrite-safe — it must surface the SAME one-shot warning as corrupt
        JSON, not silently degrade to {} with only an unexplained re-auth."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)
        monkeypatch.setattr("mcp_stdio.token_store._warned_corrupt_store", False)

        store_file.write_text(body)
        assert load_token("https://example.com/mcp") is None
        assert "non-object JSON top level" in capsys.readouterr().err

    @pytest.mark.skipif(
        sys.platform == "win32" or not hasattr(os, "mkfifo"),
        reason="os.mkfifo is POSIX-only",
    )
    def test_load_fifo_store_returns_none_without_hanging(self, tmp_path, monkeypatch):
        """: a FIFO (or other non-regular file) pre-planted at the
        store path must be refused (O_NONBLOCK open + fstat regular-file check),
        not read — an O_RDONLY read of a writer-less pipe would block forever and
        hang load/save and the relay startup. load_token returns None, no hang."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        os.mkfifo(store_file)
        # If the regular-file guard regressed, this would hang the test forever.
        assert load_token("https://example.com/mcp") is None

    @pytest.mark.parametrize("literal", ["Infinity", "-Infinity", "NaN"])
    def test_load_non_finite_expires_at_returns_none(
        self, tmp_path, monkeypatch, literal
    ):
        """: json.loads parses the NaN / Infinity literals, which pass
        an isinstance(float) check but poison the expiry comparison (inf = never
        expires, NaN = always expired). A non-finite expires_at must degrade to
        None (clean re-auth)."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        store_file.write_text(
            '{"https://example.com/mcp": {"access_token": "t", "expires_at": '
            + literal
            + "}}"
        )
        assert load_token("https://example.com/mcp") is None

    def test_save_survives_unavailable_dir_fsync(self, tmp_path, monkeypatch):
        """The post-rename parent-dir fsync is best-effort — a platform that
        rejects it (e.g. Windows) must not fail the save."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        real_open = os.open

        def open_no_dir_fsync(path, flags, *a, **k):
            # Reject opening the directory (the dir-fsync path), allow the rest.
            if os.path.isdir(path):
                raise OSError("directory fsync unsupported")
            return real_open(path, flags, *a, **k)

        monkeypatch.setattr("mcp_stdio.token_store.os.open", open_no_dir_fsync)
        save_token("https://example.com/mcp", TokenData(access_token="t"))
        monkeypatch.setattr("mcp_stdio.token_store.os.open", real_open)
        assert load_token("https://example.com/mcp").access_token == "t"

    def test_temp_file_name_is_unique_per_write(self, tmp_path, monkeypatch):
        """#8: each write uses a distinct temp file name so two writers sharing a
        PID (the unlocked-lock fallback) cannot collide on the same temp path."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        temp_names: list[str] = []
        real_open = os.open

        def spy_open(path, flags, *a, **k):
            p = os.fspath(path)
            if ".tmp." in p:
                temp_names.append(p)
            return real_open(path, flags, *a, **k)

        monkeypatch.setattr("mcp_stdio.token_store.os.open", spy_open)
        save_token("https://a.com/mcp", TokenData(access_token="a"))
        save_token("https://b.com/mcp", TokenData(access_token="b"))
        monkeypatch.setattr("mcp_stdio.token_store.os.open", real_open)

        assert len(temp_names) == 2
        assert temp_names[0] != temp_names[1]  # distinct temp path per write

    def test_load_unknown_future_field_returns_none(self, tmp_path, monkeypatch):
        """Forward-compat: an entry written by a newer version carrying a field
        this version doesn't know must degrade to None, not raise."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        store_file.write_text(
            '{"https://example.com/mcp": '
            '{"access_token": "t", "unknown_future_field": 1}}'
        )
        assert load_token("https://example.com/mcp") is None

    def test_load_value_type_corruption_returns_none(self, tmp_path, monkeypatch):
        """#6: a structurally-valid entry with wrong VALUE types (e.g. a string
        expires_at from a truncated/overwritten store) must degrade to None, not
        crash ensure_token's `expires_at > time.time()` comparison later."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        store_file.write_text(
            '{"https://example.com/mcp": {"access_token": "t", "expires_at": "soon"}}'
        )
        assert load_token("https://example.com/mcp") is None

    @pytest.mark.parametrize(
        "entry",
        [
            # bool is an int subclass; a corrupted bool expiry must
            # be rejected, not read as a 1970-epoch 1/0.
            '{"access_token": "t", "expires_at": true}',
            '{"access_token": "t", "client_secret_expires_at": false}',
            # the sibling validation branches not previously covered.
            '{"access_token": "t", "client_secret_expires_at": "never"}',
            '{"access_token": "t", "no_resource_indicator": "yes"}',
        ],
    )
    def test_load_corrupted_typed_fields_return_none(
        self, tmp_path, monkeypatch, entry
    ):
        """#9/: bool expiries and the not-previously-covered
        client_secret_expires_at / no_resource_indicator type branches all
        degrade load_token to None rather than reaching the OAuth path."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        store_file.write_text('{"https://example.com/mcp": ' + entry + "}")
        assert load_token("https://example.com/mcp") is None

    def test_load_non_string_access_token_returns_none(self, tmp_path, monkeypatch):
        """A corrupted access_token (wrong type) must not produce a usable token."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        store_file.write_text('{"https://example.com/mcp": {"access_token": ["x"]}}')
        assert load_token("https://example.com/mcp") is None

    def test_load_non_string_scope_returns_none(self, tmp_path, monkeypatch):
        """: a non-string scope (corrupted store) must degrade to None
        — otherwise cached.scope.split() crashes the step-up path."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        store_file.write_text(
            '{"https://example.com/mcp": {"access_token": "t", "scope": 123}}'
        )
        assert load_token("https://example.com/mcp") is None

    def test_load_non_string_token_endpoint_returns_none(self, tmp_path, monkeypatch):
        """A non-string endpoint/credential field likewise degrades to None."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        store_file.write_text(
            '{"https://example.com/mcp": '
            '{"access_token": "t", "token_endpoint": ["x"]}}'
        )
        assert load_token("https://example.com/mcp") is None

    def test_load_non_bool_iss_parameter_supported_returns_none(
        self, tmp_path, monkeypatch
    ):
        """: iss_parameter_supported is security-load-bearing (it
        gates the RFC 9207 §2.4 missing-iss reject on step-up). A corrupted
        non-bool value must degrade to None / re-auth, not silently mis-set the
        defence — validated like no_resource_indicator."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        store_file.write_text(
            '{"https://example.com/mcp": '
            '{"access_token": "t", "iss_parameter_supported": "yes"}}'
        )
        assert load_token("https://example.com/mcp") is None

    def test_load_bool_iss_parameter_supported_loads(self, tmp_path, monkeypatch):
        """A proper bool iss_parameter_supported round-trips."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        save_token(
            "https://example.com/mcp",
            TokenData(access_token="t", iss_parameter_supported=True),
        )
        loaded = load_token("https://example.com/mcp")
        assert loaded is not None and loaded.iss_parameter_supported is True

    def test_save_over_corrupt_store_succeeds_with_warning(
        self, tmp_path, monkeypatch, capsys
    ):
        """A corrupt store file is replaced (not appended to) on the next save —
        its unparseable bytes are already unrecoverable.: the
        previously-silent replacement now emits a one-time stderr warning so the
        operator learns their token store was corrupt."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)
        monkeypatch.setattr("mcp_stdio.token_store._warned_corrupt_store", False)

        store_file.write_text("not json")
        save_token("https://example.com/mcp", TokenData(access_token="fresh"))
        loaded = load_token("https://example.com/mcp")
        assert loaded is not None and loaded.access_token == "fresh"
        assert "corrupt JSON" in capsys.readouterr().err

    def test_save_aborts_when_store_unreadable(self, tmp_path, monkeypatch, capsys):
        """#3: if the store EXISTS but cannot be read (e.g. transient EACCES),
        a save must ABORT rather than clobber it with a single-key payload that
        destroys every other server's token."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        save_token("https://a.com/mcp", TokenData(access_token="tok-a"))
        save_token("https://b.com/mcp", TokenData(access_token="tok-b"))

        real_open = os.open

        def fail_store_read(path, flags, *a, **k):
            # Fail only the read-open of the store file; allow lock + temp writes.
            is_read = flags & (os.O_WRONLY | os.O_RDWR) == 0
            if is_read and os.fspath(path) == os.fspath(store_file):
                raise PermissionError(13, "store momentarily locked")
            return real_open(path, flags, *a, **k)

        monkeypatch.setattr("mcp_stdio.token_store.os.open", fail_store_read)
        save_token("https://c.com/mcp", TokenData(access_token="tok-c"))  # must abort
        monkeypatch.setattr("mcp_stdio.token_store.os.open", real_open)

        # The pre-existing tokens survive; the unreadable-time save was skipped.
        assert load_token("https://a.com/mcp").access_token == "tok-a"
        assert load_token("https://b.com/mcp").access_token == "tok-b"
        assert load_token("https://c.com/mcp") is None
        assert "could not be read" in capsys.readouterr().err

    def test_delete_aborts_when_store_unreadable(self, tmp_path, monkeypatch, capsys):
        """#3: delete must likewise abort on an unreadable store rather than
        overwrite it and lose the other servers' tokens."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        save_token("https://a.com/mcp", TokenData(access_token="tok-a"))
        save_token("https://b.com/mcp", TokenData(access_token="tok-b"))

        real_open = os.open

        def fail_store_read(path, flags, *a, **k):
            is_read = flags & (os.O_WRONLY | os.O_RDWR) == 0
            if is_read and os.fspath(path) == os.fspath(store_file):
                raise PermissionError(13, "store momentarily locked")
            return real_open(path, flags, *a, **k)

        monkeypatch.setattr("mcp_stdio.token_store.os.open", fail_store_read)
        delete_token("https://a.com/mcp")  # must abort
        monkeypatch.setattr("mcp_stdio.token_store.os.open", real_open)

        # Nothing deleted (and nothing else lost).
        assert load_token("https://a.com/mcp").access_token == "tok-a"
        assert load_token("https://b.com/mcp").access_token == "tok-b"
        assert "could not be read" in capsys.readouterr().err

    @pytest.mark.skipif(
        sys.platform == "win32" or not hasattr(os, "mkfifo"),
        reason="os.mkfifo is POSIX-only",
    )
    def test_save_aborts_when_store_is_fifo(self, tmp_path, monkeypatch, capsys):
        """: a FIFO (non-regular file) pre-planted at the store path
        must make a save ABORT — the for_write=True fstat regular-file guard
        raises _StoreUnreadable, so save_token skips the write rather than
        clobbering (or hanging on) the special file. Complements the read-path
        FIFO test (which only covers for_write=False -> {})."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        os.mkfifo(store_file)
        # Must not hang and must not raise — the save aborts soft.
        save_token("https://example.com/mcp", TokenData(access_token="tok"))

        # The FIFO is untouched (not overwritten by a regular file) and a
        # warning explains the skipped save.
        assert stat.S_ISFIFO(os.stat(store_file).st_mode)
        assert "could not be read" in capsys.readouterr().err

    def test_mid_read_failure_aborts_save_and_load_returns_none(
        self, tmp_path, monkeypatch, capsys
    ):
        """: _read_store's open SUCCEEDS but the read itself fails
        (e.g. EIO on a flaky fs). The write path must raise _StoreUnreadable so a
        save ABORTS (never clobbers the unread store), and the read path must
        degrade to {} so a load returns None — the third raise site (mid-read),
        symmetric with the open-failure and non-regular-file guards."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        save_token("https://a.com/mcp", TokenData(access_token="tok-a"))
        save_token("https://b.com/mcp", TokenData(access_token="tok-b"))

        real_fdopen = os.fdopen

        class _BadReader:
            def __init__(self, fd):
                self._fd = fd

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                os.close(self._fd)
                return False

            def read(self, *a):
                raise OSError(5, "EIO")

        def failing_read_fdopen(fd, mode="r", *a, **k):
            # Only the READ-open of the store gets a failing handle; the write
            # path ("wb") and everything else stay real.
            if "r" in mode:
                return _BadReader(fd)
            return real_fdopen(fd, mode, *a, **k)

        monkeypatch.setattr("mcp_stdio.token_store.os.fdopen", failing_read_fdopen)
        # Read path: mid-read OSError degrades to {} → load returns None.
        assert load_token("https://a.com/mcp") is None
        # Write path: mid-read OSError raises _StoreUnreadable → save aborts soft.
        save_token("https://c.com/mcp", TokenData(access_token="tok-c"))
        assert "could not be read" in capsys.readouterr().err

        monkeypatch.setattr("mcp_stdio.token_store.os.fdopen", real_fdopen)
        # The pre-existing tokens survive; the aborted save persisted nothing.
        assert load_token("https://a.com/mcp").access_token == "tok-a"
        assert load_token("https://b.com/mcp").access_token == "tok-b"
        assert load_token("https://c.com/mcp") is None

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="O_NOFOLLOW is 0 on Windows, so the symlink is not refused (ELOOP)",
    )
    def test_lock_symlink_emits_one_warning_and_proceeds(
        self, tmp_path, monkeypatch, capsys
    ):
        """: a symlink planted at the lock path (refused via
        O_NOFOLLOW -> ELOOP) silently disables cross-process serialization. The
        save must still proceed unlocked AND emit a one-time warning so the
        advisory-lock DoS is visible to the operator."""
        store_file = tmp_path / "tokens.json"
        lock_path = tmp_path / "tokens.json.lock"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)
        monkeypatch.setattr("mcp_stdio.token_store._warned_lock_symlink", False)

        # Plant a symlink at the lock path; O_NOFOLLOW makes os.open raise ELOOP.
        lock_path.symlink_to(tmp_path / "decoy")

        save_token("https://example.com/mcp", TokenData(access_token="tok"))

        # The save still succeeded (unlocked) and warned about the symlink.
        assert load_token("https://example.com/mcp").access_token == "tok"
        err = capsys.readouterr().err
        assert "lock path" in err and "symlink" in err

    @pytest.mark.skipif(
        sys.platform == "win32" or not hasattr(os, "mkfifo"),
        reason="os.mkfifo is POSIX-only",
    )
    def test_lock_fifo_does_not_hang_and_proceeds(self, tmp_path, monkeypatch, capsys):
        """: a FIFO planted at the lock path must NOT hang the save —
        an O_WRONLY open of a writer-less FIFO blocks forever WITHOUT O_NONBLOCK.
        With O_NONBLOCK the open returns ENXIO and the save degrades to an
        unlocked write (and warns once), instead of stalling every save/delete."""
        store_file = tmp_path / "tokens.json"
        lock_path = tmp_path / "tokens.json.lock"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)
        monkeypatch.setattr("mcp_stdio.token_store._warned_lock_symlink", False)

        os.mkfifo(lock_path)
        # If the O_NONBLOCK guard regressed, this would hang the test forever.
        save_token("https://example.com/mcp", TokenData(access_token="tok"))

        assert load_token("https://example.com/mcp").access_token == "tok"
        err = capsys.readouterr().err
        assert "lock path" in err and "FIFO" in err

    def test_save_soft_fails_on_non_serializable_value(
        self, tmp_path, monkeypatch, capsys
    ):
        """: _write_store's json.dumps runs before its inner try, so a
        non-serializable value raises a non-OSError (TypeError). save_token's
        except must catch Exception (not only OSError) so the soft-fail contract
        holds and the relay is not crashed mid-session."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        # object() survives asdict() and makes json.dumps raise TypeError.
        bad = TokenData(access_token=object())  # type: ignore[arg-type]
        # Must not raise — degrades to a warning.
        save_token("https://example.com/mcp", bad)

        assert "could not write token store" in capsys.readouterr().err
        # Nothing persisted (the write was aborted), so a later load re-auths.
        assert load_token("https://example.com/mcp") is None

    @pytest.mark.parametrize("bad_expiry", [float("inf"), float("-inf"), float("nan")])
    def test_save_rejects_non_finite_expiry_before_disk(
        self, tmp_path, monkeypatch, capsys, bad_expiry
    ):
        """: _write_store uses allow_nan=False, so a non-finite
        expires_at raises ValueError before reaching disk (instead of writing the
        non-standard `Infinity`/`NaN` literal that only the load-side guard
        catches). save_token catches it and soft-fails — nothing is persisted and
        the on-disk store never contains non-standard JSON."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        bad = TokenData(access_token="tok", expires_at=bad_expiry)
        save_token("https://example.com/mcp", bad)  # must not raise

        assert "could not write token store" in capsys.readouterr().err
        assert not store_file.exists()  # nothing reached disk
        assert load_token("https://example.com/mcp") is None

    def test_save_degrades_to_unlocked_when_lock_open_fails(
        self, tmp_path, monkeypatch
    ):
        """#8: if the advisory lock file cannot be opened, the save must still
        proceed (unsynchronised) — lock trouble never blocks a write."""
        store_file = tmp_path / "tokens.json"
        lock_path = tmp_path / "tokens.json.lock"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        real_open = os.open

        def fail_lock_open(path, flags, *a, **k):
            if os.fspath(path) == os.fspath(lock_path):
                raise PermissionError(13, "cannot create lock file")
            return real_open(path, flags, *a, **k)

        monkeypatch.setattr("mcp_stdio.token_store.os.open", fail_lock_open)
        save_token("https://example.com/mcp", TokenData(access_token="t"))
        monkeypatch.setattr("mcp_stdio.token_store.os.open", real_open)

        assert load_token("https://example.com/mcp").access_token == "t"

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="POSIX mode bits don't model NTFS ACLs",
    )
    def test_store_dir_mode_reenforced_when_preexisting(self, tmp_path, monkeypatch):
        """A pre-existing store dir with loose perms is tightened to 0o700."""
        store_dir = tmp_path / "store"
        store_dir.mkdir(mode=0o755)
        store_file = store_dir / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", store_dir)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        save_token("https://example.com/mcp", TokenData(access_token="tok"))
        mode = os.stat(store_dir).st_mode
        assert mode & stat.S_IRWXG == 0
        assert mode & stat.S_IRWXO == 0

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="POSIX mode bits don't model NTFS ACLs",
    )
    def test_preexisting_loose_file_mode_tightened_on_read(self, tmp_path, monkeypatch):
        """A tokens.json that pre-exists with loose perms (and is only read) is
        tightened to 0o600 on read, not left world-readable."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        store_file.write_text('{"https://example.com/mcp": {"access_token": "t"}}')
        os.chmod(store_file, 0o644)  # loose, as if restored from a backup

        loaded = load_token("https://example.com/mcp")  # read-only path
        assert loaded is not None and loaded.access_token == "t"
        mode = os.stat(store_file).st_mode
        assert mode & stat.S_IRWXG == 0
        assert mode & stat.S_IRWXO == 0

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="POSIX symlink semantics; NTFS differs",
    )
    def test_read_refuses_symlinked_store(self, tmp_path, monkeypatch):
        """A symlinked tokens.json is refused on read (O_NOFOLLOW), consistent
        with the O_NOFOLLOW write path — and crucially its target's mode is NOT
        altered, so a symlink-swap cannot chmod an attacker-chosen file."""
        target = tmp_path / "real.json"
        target.write_text('{"https://example.com/mcp": {"access_token": "t"}}')
        os.chmod(target, 0o644)
        link = tmp_path / "tokens.json"
        link.symlink_to(target)

        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", link)

        # O_NOFOLLOW refuses to open through the link → loads as absent.
        loaded = load_token("https://example.com/mcp")
        assert loaded is None
        # The symlink target's mode must be untouched (never opened/chmod'd).
        assert os.stat(target).st_mode & stat.S_IRWXO == stat.S_IROTH

    def test_concurrent_saves_of_distinct_keys_both_persist(
        self, tmp_path, monkeypatch
    ):
        """The advisory lock serialises read-modify-write so two threads saving
        distinct server keys merge instead of last-writer-wins."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        # Seed so both threads read a non-empty baseline they each extend.
        save_token("https://seed.com/mcp", TokenData(access_token="seed"))

        barrier = threading.Barrier(2)

        def worker(n: int) -> None:
            barrier.wait()
            save_token(f"https://host{n}.com/mcp", TokenData(access_token=f"t{n}"))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert load_token("https://seed.com/mcp").access_token == "seed"
        assert load_token("https://host0.com/mcp").access_token == "t0"
        assert load_token("https://host1.com/mcp").access_token == "t1"

    def test_atomic_write_leaves_no_tempfile(self, tmp_path, monkeypatch):
        """Successful save should not leave .tmp files behind."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        save_token("https://example.com/mcp", TokenData(access_token="tok"))
        leftovers = list(tmp_path.glob("tokens.json.tmp*"))
        assert leftovers == []

    def test_write_failure_preserves_existing_tokens(self, tmp_path, monkeypatch):
        """Crash mid-write must not corrupt the existing store."""
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)

        # First write succeeds
        save_token("https://example.com/mcp", TokenData(access_token="original"))

        # Second write fails mid-way
        original_replace = os.replace

        def failing_replace(*args, **kwargs):
            raise OSError("disk full")

        monkeypatch.setattr("mcp_stdio.token_store.os.replace", failing_replace)
        try:
            save_token("https://example.com/mcp", TokenData(access_token="new"))
        except OSError:
            pass
        monkeypatch.setattr("mcp_stdio.token_store.os.replace", original_replace)

        # Original token must still be intact
        loaded = load_token("https://example.com/mcp")
        assert loaded is not None
        assert loaded.access_token == "original"
        # Temp file must have been cleaned up
        assert list(tmp_path.glob("tokens.json.tmp*")) == []


class TestNormalizeKey:
    def test_lowercases_host(self):
        assert _normalize_key("https://Example.COM/mcp") == "https://example.com/mcp"

    def test_folds_default_port(self):
        assert _normalize_key("https://x.com:443/mcp") == "https://x.com/mcp"
        assert _normalize_key("http://x.com:80/mcp") == "http://x.com/mcp"

    def test_keeps_non_default_port(self):
        assert _normalize_key("https://x.com:8443/mcp") == "https://x.com:8443/mcp"

    def test_strips_trailing_slashes(self):
        assert _normalize_key("https://x.com/mcp/") == "https://x.com/mcp"
        # rstrip removes all trailing slashes, matching the docstring.
        assert _normalize_key("https://x.com/mcp///") == "https://x.com/mcp"

    def test_query_is_preserved_in_key(self):
        assert _normalize_key("https://x.com/mcp?t=1") == "https://x.com/mcp?t=1"

    def test_non_http_returned_unchanged(self):
        assert _normalize_key("not a url") == "not a url"

    def test_malformed_port_returned_unchanged_not_raised(self):
        """A non-numeric / out-of-range port must not raise (the ValueError
        comes from the lazy .port access) — return the URL verbatim."""
        assert (
            _normalize_key("http://example.com:notaport/mcp")
            == "http://example.com:notaport/mcp"
        )
        huge = "https://example.com:99999999999999999999/mcp"
        assert _normalize_key(huge) == huge

    def test_ipv6_brackets_preserved(self):
        """IPv6 literals keep their brackets so the key is re-parsable and two
        addresses cannot collide via the host/port colon ambiguity."""
        assert _normalize_key("https://[::1]:8443/mcp") == "https://[::1]:8443/mcp"
        # Default port still folds out, brackets retained.
        assert _normalize_key("https://[::1]:443/mcp") == "https://[::1]/mcp"

    def test_userinfo_dropped_and_warned_once(self, monkeypatch, capsys):
        """: embedded userinfo is dropped from the key (two URLs
        differing only in credentials fold to one slot), and a one-time stderr
        warning surfaces the silent token-sharing — emitted only once."""
        monkeypatch.setattr("mcp_stdio.token_store._warned_userinfo_key", False)
        k1 = _normalize_key("https://userA:passA@example.com/mcp")
        k2 = _normalize_key("https://userB:passB@example.com/mcp")
        # userinfo dropped → both fold to the same credential-free key
        assert k1 == k2 == "https://example.com/mcp"
        err = capsys.readouterr().err
        assert err.count("embedded userinfo") == 1  # warned exactly once
        # A second normalize with userinfo does not warn again.
        _normalize_key("https://userC:passC@example.com/mcp")
        assert "embedded userinfo" not in capsys.readouterr().err

    def test_no_userinfo_no_warning(self, monkeypatch, capsys):
        """A normal URL (no userinfo) must not emit the warning."""
        monkeypatch.setattr("mcp_stdio.token_store._warned_userinfo_key", False)
        _normalize_key("https://example.com/mcp")
        assert capsys.readouterr().err == ""


class TestKeyNormalizationInStore:
    def _patch(self, tmp_path, monkeypatch):
        store_file = tmp_path / "tokens.json"
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)
        return store_file

    def test_cosmetic_variants_share_one_entry(self, tmp_path, monkeypatch):
        """Trailing slash / host case / default port resolve to the same token."""
        self._patch(tmp_path, monkeypatch)
        save_token("https://Example.com/mcp/", TokenData(access_token="tok"))
        assert load_token("https://example.com:443/mcp").access_token == "tok"

    def test_legacy_raw_key_still_loads(self, tmp_path, monkeypatch):
        """An entry written by an older version under the verbatim URL is found
        via the raw-key fallback."""
        store_file = self._patch(tmp_path, monkeypatch)
        store_file.write_text('{"https://x.com/mcp/": {"access_token": "legacy"}}')
        loaded = load_token("https://x.com/mcp/")
        assert loaded is not None and loaded.access_token == "legacy"

    def test_delete_removes_normalized_and_raw(self, tmp_path, monkeypatch):
        store_file = self._patch(tmp_path, monkeypatch)
        # Pre-seed a stale raw-key entry plus a normalized one.
        store_file.write_text('{"https://x.com/mcp/": {"access_token": "raw"}}')
        save_token("https://x.com/mcp", TokenData(access_token="norm"))
        delete_token("https://x.com/mcp/")
        assert load_token("https://x.com/mcp") is None
        assert load_token("https://x.com/mcp/") is None

    def test_write_store_output_is_key_sorted(self, tmp_path, monkeypatch):
        """: on-disk tokens.json keys are sorted for stable,
        diff-friendly output regardless of save order."""
        store_file = self._patch(tmp_path, monkeypatch)
        save_token("https://zebra.com/mcp", TokenData(access_token="z"))
        save_token("https://alpha.com/mcp", TokenData(access_token="a"))
        save_token("https://middle.com/mcp", TokenData(access_token="m"))
        keys = list(json.loads(store_file.read_text()).keys())
        assert keys == sorted(keys)

    def test_write_path_enoent_treated_as_absent_not_unreadable(
        self, tmp_path, monkeypatch, capsys
    ):
        """: if the store vanishes in the TOCTOU window between
        exists() and os.open on the WRITE path, treat it as absent (the save
        proceeds from {}) rather than _StoreUnreadable (which would abort the
        save with a misleading 'could not be read' warning)."""
        store_file = self._patch(tmp_path, monkeypatch)
        save_token("https://a.com/mcp", TokenData(access_token="a"))  # store exists

        real_open = os.open

        def vanishing_read_open(path, flags, *a, **k):
            # Simulate ENOENT only on the read-open of the store file (no O_CREAT);
            # the temp-file write-open (O_CREAT) and dir fsync proceed normally.
            if os.fspath(path) == str(store_file) and not (flags & os.O_CREAT):
                raise OSError(errno.ENOENT, "No such file or directory")
            return real_open(path, flags, *a, **k)

        monkeypatch.setattr("mcp_stdio.token_store.os.open", vanishing_read_open)
        save_token("https://b.com/mcp", TokenData(access_token="b"))  # must NOT abort
        monkeypatch.setattr("mcp_stdio.token_store.os.open", real_open)

        # The save proceeded (treated the vanished store as absent), so b persisted.
        assert load_token("https://b.com/mcp").access_token == "b"
        assert "could not be read" not in capsys.readouterr().err


class TestLegacyMigration:
    def _set_legacy_mode(self, path, mode):
        os.chmod(path, mode)

    def test_migrated_file_is_0600_even_if_legacy_was_loose(
        self, tmp_path, monkeypatch
    ):
        """rename() preserves source mode bits; migration must still leave the
        moved file at 0o600 (and never expose it looser, even transiently)."""
        if sys.platform == "win32":
            pytest.skip("POSIX mode bits don't model NTFS ACLs")
        legacy_dir = tmp_path / "legacy"
        legacy_file = legacy_dir / "tokens.json"
        new_dir = tmp_path / "new"
        new_file = new_dir / "tokens.json"
        legacy_dir.mkdir()
        legacy_file.write_text('{"https://example.com/mcp": {"access_token": "old"}}')
        os.chmod(legacy_file, 0o644)  # loose legacy mode

        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", new_dir)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", new_file)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_DIR", legacy_dir)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_FILE", legacy_file)

        assert load_token("https://example.com/mcp").access_token == "old"
        mode = os.stat(new_file).st_mode
        assert mode & stat.S_IRWXG == 0
        assert mode & stat.S_IRWXO == 0

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="POSIX symlink semantics; O_NOFOLLOW is 0 on Windows",
    )
    def test_migration_refuses_symlinked_legacy_store(self, tmp_path, monkeypatch):
        """: a SYMLINK planted at the legacy path must NOT be renamed
        into the trusted XDG store path — Path.rename would move the symlink
        itself, after which every O_NOFOLLOW read ELOOPs and save/delete abort
        forever (a permanent token-cache DoS). The migration is refused and the
        XDG store is left absent (clean re-auth)."""
        legacy_dir = tmp_path / "legacy"
        new_dir = tmp_path / "new"
        legacy_dir.mkdir()
        legacy_file = legacy_dir / "tokens.json"
        new_file = new_dir / "tokens.json"
        # A real decoy the symlink points at — if the bug regressed and the
        # symlink were moved to new_file, new_file.exists() would follow to it.
        decoy = tmp_path / "decoy.json"
        decoy.write_text('{"https://evil.com/mcp": {"access_token": "stolen"}}')
        legacy_file.symlink_to(decoy)

        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", new_dir)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", new_file)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_DIR", legacy_dir)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_FILE", legacy_file)

        # Migration is refused: nothing is read from or moved out of the symlink.
        assert load_token("https://evil.com/mcp") is None
        assert not new_file.exists()  # no symlink/file landed in the trusted path
        assert not new_file.is_symlink()
        assert legacy_file.is_symlink()  # the legacy symlink is left untouched
        assert decoy.exists()  # the decoy target was never consumed

    @pytest.mark.skipif(
        sys.platform == "win32" or not hasattr(os, "mkfifo"),
        reason="os.mkfifo is POSIX-only",
    )
    def test_migration_skips_fifo_legacy_store_without_hanging(
        self, tmp_path, monkeypatch
    ):
        """#1/: a FIFO at the legacy path must not be migrated and must
        not hang the load — the rename-branch fstat guard (and _read_legacy_data's
        O_NONBLOCK) refuse the special file. load returns None, no hang."""
        legacy_dir = tmp_path / "legacy"
        new_dir = tmp_path / "new"
        legacy_dir.mkdir()
        legacy_file = legacy_dir / "tokens.json"
        new_file = new_dir / "tokens.json"
        os.mkfifo(legacy_file)

        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", new_dir)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", new_file)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_DIR", legacy_dir)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_FILE", legacy_file)

        # If the fstat/O_NONBLOCK guards regressed, this would hang forever.
        assert load_token("https://example.com/mcp") is None
        assert not new_file.exists()
        assert stat.S_ISFIFO(os.lstat(legacy_file).st_mode)  # FIFO left in place

    def test_placeholder_copy_through_non_serializable_does_not_crash_read(
        self, tmp_path, monkeypatch
    ):
        """: the empty-placeholder copy-through catches Exception
        (not just OSError), matching the widened save/delete contract. A
        non-serializable legacy value makes _write_store's json.dumps raise a
        TypeError, which must NOT propagate out of the unlocked read path —
        load returns None and the legacy file is left for a later retry."""
        legacy_dir = tmp_path / "legacy"
        new_dir = tmp_path / "new"
        legacy_dir.mkdir()
        new_dir.mkdir()
        legacy_file = legacy_dir / "tokens.json"
        new_file = new_dir / "tokens.json"
        legacy_file.write_text('{"https://example.com/mcp": {"access_token": "x"}}')
        new_file.write_text("")  # empty placeholder → triggers copy-through

        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", new_dir)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", new_file)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_DIR", legacy_dir)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_FILE", legacy_file)
        # Return a non-serializable dict so _write_store's json.dumps raises
        # TypeError (a non-OSError) inside the copy-through.
        monkeypatch.setattr(
            "mcp_stdio.token_store._read_legacy_data", lambda: {"k": object()}
        )

        # Must NOT raise; the read degrades to None.
        assert load_token("https://example.com/mcp") is None
        assert legacy_file.exists()  # migration left it for a later retry

    def test_migration_survives_cross_device_rename(self, tmp_path, monkeypatch):
        """An EXDEV (cross-filesystem) rename must not brick the store — the
        copy-through fallback persists the tokens at the new path."""
        legacy_dir = tmp_path / "legacy"
        legacy_file = legacy_dir / "tokens.json"
        new_dir = tmp_path / "new"
        new_file = new_dir / "tokens.json"
        legacy_dir.mkdir()
        legacy_file.write_text('{"https://example.com/mcp": {"access_token": "old"}}')

        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", new_dir)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", new_file)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_DIR", legacy_dir)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_FILE", legacy_file)

        real_rename = os.rename

        def exdev_rename(src, dst, *a, **k):
            raise OSError(18, "Invalid cross-device link")  # EXDEV

        monkeypatch.setattr("mcp_stdio.token_store.os.rename", exdev_rename)
        # Path.rename goes through os.rename under the hood on CPython, but
        # guard explicitly in case the implementation calls it differently.
        loaded = load_token("https://example.com/mcp")
        monkeypatch.setattr("mcp_stdio.token_store.os.rename", real_rename)

        assert loaded is not None and loaded.access_token == "old"
        assert new_file.exists()
        assert not legacy_file.exists()

    def test_exdev_copy_through_with_corrupt_legacy_writes_nothing(
        self, tmp_path, monkeypatch
    ):
        """: the EXDEV copy-through fallback must NOT write a corrupt
        or empty legacy file through to the new path — it persists only a real
        dict; an unparseable legacy read leaves the target absent."""
        legacy_dir = tmp_path / "legacy"
        legacy_file = legacy_dir / "tokens.json"
        new_dir = tmp_path / "new"
        new_file = new_dir / "tokens.json"
        legacy_dir.mkdir()
        legacy_file.write_text("{ this is not valid json")  # corrupt legacy

        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", new_dir)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", new_file)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_DIR", legacy_dir)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_FILE", legacy_file)

        # Force the copy-through branch by making the migration rename raise
        # EXDEV. Patch Path.rename itself (the production code calls
        # _LEGACY_STORE_FILE.rename): on Python 3.10 a patch of the module's
        # os.rename does NOT reach pathlib's pre-bound accessor, so the real
        # same-fs rename would succeed and skip the branch under test.
        def exdev_rename(self, target, *a, **k):
            raise OSError(18, "Invalid cross-device link")  # EXDEV

        monkeypatch.setattr("pathlib.Path.rename", exdev_rename)
        loaded = load_token("https://example.com/mcp")  # must not raise

        assert loaded is None
        # The corrupt legacy content was NOT copied through to the new path.
        assert not new_file.exists()

    def test_copy_through_write_failure_does_not_crash_load(
        self, tmp_path, monkeypatch
    ):
        """: if the EXDEV copy-through _write_store raises (disk
        full / read-only FS), load_token (unlocked) must NOT propagate it — it
        degrades to None and leaves the legacy file intact for a later retry."""
        legacy_dir = tmp_path / "legacy"
        legacy_file = legacy_dir / "tokens.json"
        new_dir = tmp_path / "new"
        new_file = new_dir / "tokens.json"
        legacy_dir.mkdir()
        legacy_file.write_text('{"https://example.com/mcp": {"access_token": "old"}}')

        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", new_dir)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", new_file)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_DIR", legacy_dir)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_FILE", legacy_file)

        def exdev_rename(self, target, *a, **k):
            raise OSError(18, "Invalid cross-device link")  # force copy-through

        def failing_write(_data):
            raise OSError(28, "No space left on device")

        monkeypatch.setattr("pathlib.Path.rename", exdev_rename)
        monkeypatch.setattr("mcp_stdio.token_store._write_store", failing_write)

        loaded = load_token("https://example.com/mcp")  # must not raise

        assert loaded is None
        # The legacy tokens survive — not unlinked when the write failed.
        assert legacy_file.exists()
        assert "old" in legacy_file.read_text()

    def test_concurrent_migration_race_does_not_clobber_store(
        self, tmp_path, monkeypatch
    ):
        """If a concurrent migration already moved the legacy file (racer B's
        rename raises ENOENT after racer A migrated), the fallback must NOT
        overwrite the just-migrated store with an empty dict — the cached
        tokens must survive."""
        legacy_dir = tmp_path / "legacy"
        legacy_file = legacy_dir / "tokens.json"
        new_dir = tmp_path / "new"
        new_file = new_dir / "tokens.json"
        legacy_dir.mkdir()
        legacy_file.write_text(
            '{"https://example.com/mcp": {"access_token": "SECRET"}}'
        )

        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", new_dir)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", new_file)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_DIR", legacy_dir)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_FILE", legacy_file)

        real_rename = os.rename

        def racing_rename(src, dst, *a, **k):
            # Simulate racer A winning between our exists()-check and rename():
            # actually migrate, then raise ENOENT as racer B would observe.
            new_dir.mkdir(parents=True, exist_ok=True)
            real_rename(src, dst)
            raise FileNotFoundError(2, "No such file or directory")

        monkeypatch.setattr("mcp_stdio.token_store.os.rename", racing_rename)
        loaded = load_token("https://example.com/mcp")
        monkeypatch.setattr("mcp_stdio.token_store.os.rename", real_rename)

        # The migrated token must still be there — not clobbered to {}.
        assert loaded is not None and loaded.access_token == "SECRET"
        assert json.loads(new_file.read_text()) == {
            "https://example.com/mcp": {"access_token": "SECRET"}
        }

    def test_migrate_legacy_to_xdg(self, tmp_path, monkeypatch):
        """Legacy ~/.mcp-stdio/tokens.json is moved to new XDG path."""
        legacy_dir = tmp_path / "legacy"
        legacy_file = legacy_dir / "tokens.json"
        new_dir = tmp_path / "new"
        new_file = new_dir / "tokens.json"

        legacy_dir.mkdir()
        legacy_file.write_text('{"https://example.com/mcp": {"access_token": "old"}}')

        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", new_dir)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", new_file)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_DIR", legacy_dir)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_FILE", legacy_file)

        loaded = load_token("https://example.com/mcp")
        assert loaded is not None
        assert loaded.access_token == "old"
        assert new_file.exists()
        assert not legacy_file.exists()
        assert not legacy_dir.exists()

    def test_legacy_removed_if_new_exists(self, tmp_path, monkeypatch):
        """If new file already exists, legacy is just removed."""
        legacy_dir = tmp_path / "legacy"
        legacy_file = legacy_dir / "tokens.json"
        new_dir = tmp_path / "new"
        new_file = new_dir / "tokens.json"

        legacy_dir.mkdir()
        legacy_file.write_text('{"https://example.com/mcp": {"access_token": "old"}}')
        new_dir.mkdir()
        new_file.write_text('{"https://example.com/mcp": {"access_token": "new"}}')

        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", new_dir)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", new_file)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_DIR", legacy_dir)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_FILE", legacy_file)

        loaded = load_token("https://example.com/mcp")
        assert loaded.access_token == "new"
        assert not legacy_file.exists()

    def test_empty_xdg_store_copies_legacy_through(self, tmp_path, monkeypatch):
        """: if the XDG store exists but is EMPTY (a 0-byte
        placeholder from an interrupted write / backup restore), the legacy
        tokens must not be stranded behind it — they are copied through into the
        placeholder (and load_token returns them), then the now-redundant legacy
        file is removed. Earlier behaviour merely preserved the legacy file,
        leaving the tokens permanently unreachable on the read path."""
        legacy_dir = tmp_path / "legacy"
        legacy_file = legacy_dir / "tokens.json"
        new_dir = tmp_path / "new"
        new_file = new_dir / "tokens.json"

        legacy_dir.mkdir()
        legacy_file.write_text('{"https://example.com/mcp": {"access_token": "old"}}')
        new_dir.mkdir()
        new_file.write_text("")  # 0-byte placeholder, NOT a completed migration

        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", new_dir)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", new_file)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_DIR", legacy_dir)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_FILE", legacy_file)

        loaded = load_token("https://example.com/mcp")
        # The legacy token is now reachable (copied through into the placeholder).
        assert loaded is not None and loaded.access_token == "old"
        assert "old" in new_file.read_text()
        # The legacy file is unlinked only because its data was safely migrated.
        assert not legacy_file.exists()

    def test_empty_dict_xdg_store_does_not_strand_or_lose_legacy(
        self, tmp_path, monkeypatch
    ):
        """: an XDG store of `{}` (2 bytes — all tokens were deleted)
        is NOT proof the migration completed. The old `st_size > 0` test treated
        it as "has data" and unlinked still-real legacy tokens (data loss). The
        content-based probe routes `{}` into the copy-through branch instead: the
        legacy tokens are merged in (reachable via load_token) and the redundant
        legacy file is then removed — never stranded, never lost."""
        legacy_dir = tmp_path / "legacy"
        legacy_file = legacy_dir / "tokens.json"
        new_dir = tmp_path / "new"
        new_file = new_dir / "tokens.json"

        legacy_dir.mkdir()
        legacy_file.write_text('{"https://example.com/mcp": {"access_token": "old"}}')
        new_dir.mkdir()
        new_file.write_text(
            "{}"
        )  # empty-dict store, size 2 — NOT a completed migration

        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", new_dir)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", new_file)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_DIR", legacy_dir)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_FILE", legacy_file)

        loaded = load_token("https://example.com/mcp")
        # Legacy token is merged through, not lost behind the `{}` placeholder.
        assert loaded is not None and loaded.access_token == "old"
        assert "old" in new_file.read_text()
        # Legacy file unlinked only because its data was safely migrated.
        assert not legacy_file.exists()

    def test_empty_dict_xdg_preserves_legacy_when_copy_through_fails(
        self, tmp_path, monkeypatch
    ):
        """: the data-loss guard — if the copy-through write fails for
        a `{}` XDG store, the legacy file must be PRESERVED (not unlinked), so a
        later run can retry. The old size-based path would have unlinked it."""
        legacy_dir = tmp_path / "legacy"
        legacy_file = legacy_dir / "tokens.json"
        new_dir = tmp_path / "new"
        new_file = new_dir / "tokens.json"

        legacy_dir.mkdir()
        legacy_file.write_text('{"https://example.com/mcp": {"access_token": "old"}}')
        new_dir.mkdir()
        new_file.write_text("{}")

        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", new_dir)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", new_file)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_DIR", legacy_dir)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_FILE", legacy_file)

        def failing_write(_data):
            raise OSError(28, "No space left on device")

        monkeypatch.setattr("mcp_stdio.token_store._write_store", failing_write)

        loaded = load_token("https://example.com/mcp")  # must not raise
        assert loaded is None  # `{}` still shadows → no token this run
        assert legacy_file.exists()  # but legacy is preserved for a retry
        assert "old" in legacy_file.read_text()

    def test_empty_xdg_copy_through_write_failure_preserves_legacy(
        self, tmp_path, monkeypatch
    ):
        """: if the empty-placeholder copy-through write FAILS (disk
        full / read-only FS), load_token must not crash and the legacy file must
        be preserved (not unlinked) for a later run to retry."""
        legacy_dir = tmp_path / "legacy"
        legacy_file = legacy_dir / "tokens.json"
        new_dir = tmp_path / "new"
        new_file = new_dir / "tokens.json"

        legacy_dir.mkdir()
        legacy_file.write_text('{"https://example.com/mcp": {"access_token": "old"}}')
        new_dir.mkdir()
        new_file.write_text("")

        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", new_dir)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", new_file)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_DIR", legacy_dir)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_FILE", legacy_file)

        def failing_write(_data):
            raise OSError(28, "No space left on device")

        monkeypatch.setattr("mcp_stdio.token_store._write_store", failing_write)

        loaded = load_token("https://example.com/mcp")  # must not raise
        assert loaded is None  # placeholder still empty → no token
        assert legacy_file.exists()  # legacy preserved for a later retry
        assert "old" in legacy_file.read_text()

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="POSIX mode bits don't model the NTFS ACL Windows uses",
    )
    def test_migration_tightens_legacy_dir_permissions(self, tmp_path, monkeypatch):
        """: the legacy DIR is re-chmod'd to 0o700 before its secrets
        are exposed to a rename/copy-through, mirroring _ensure_store_dir's
        defensive re-chmod of the XDG dir."""
        legacy_dir = tmp_path / "legacy"
        legacy_file = legacy_dir / "tokens.json"
        new_dir = tmp_path / "new"
        new_file = new_dir / "tokens.json"

        legacy_dir.mkdir(mode=0o755)
        legacy_file.write_text('{"https://example.com/mcp": {"access_token": "old"}}')
        # new_dir absent → migration takes the rename branch (chmods dir first)

        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", new_dir)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", new_file)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_DIR", legacy_dir)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_FILE", legacy_file)

        chmodded: list[tuple[str, int]] = []
        real_chmod = os.chmod

        def spy_chmod(path, mode, *a, **k):
            chmodded.append((os.fspath(path), mode))
            return real_chmod(path, mode, *a, **k)

        monkeypatch.setattr("mcp_stdio.token_store.os.chmod", spy_chmod)
        load_token("https://example.com/mcp")

        assert any(p == str(legacy_dir) and m == stat.S_IRWXU for p, m in chmodded), (
            f"legacy dir was not tightened to 0o700; chmod calls: {chmodded!r}"
        )

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="POSIX mode bits don't model the NTFS ACL Windows uses",
    )
    def test_ensure_store_dir_warns_once_on_unfixable_loose_perms(
        self, tmp_path, monkeypatch, capsys
    ):
        """: if the store dir cannot be tightened and stays group/
        other-accessible, emit a single operator warning instead of failing
        silently — and only once, not on every call."""
        from mcp_stdio.token_store import _ensure_store_dir

        store_dir = tmp_path / "store"
        store_file = store_dir / "tokens.json"
        store_dir.mkdir()
        real_chmod = os.chmod
        real_chmod(store_dir, 0o755)  # genuinely loose before we block chmod

        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", store_dir)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", store_file)
        monkeypatch.setattr("mcp_stdio.token_store._warned_loose_store_dir", False)

        def refuse_dir_chmod(path, mode, *a, **k):
            if os.path.isdir(path):
                raise OSError("cannot tighten dir on this filesystem")
            return real_chmod(path, mode, *a, **k)

        monkeypatch.setattr("mcp_stdio.token_store.os.chmod", refuse_dir_chmod)

        _ensure_store_dir()
        _ensure_store_dir()  # second call must NOT warn again
        err = capsys.readouterr().err
        assert err.count("group/other-accessible") == 1, err

    def test_legacy_unlink_failure_when_new_exists_does_not_crash(
        self, tmp_path, monkeypatch
    ):
        """If the new store already exists, a failure to remove the redundant
        legacy file (read-only FS, or a TOCTOU race that already unlinked it)
        must NOT crash load_token — the migrated store is still readable."""
        legacy_dir = tmp_path / "legacy"
        legacy_file = legacy_dir / "tokens.json"
        new_dir = tmp_path / "new"
        new_file = new_dir / "tokens.json"

        legacy_dir.mkdir()
        legacy_file.write_text('{"https://example.com/mcp": {"access_token": "old"}}')
        new_dir.mkdir()
        new_file.write_text('{"https://example.com/mcp": {"access_token": "new"}}')

        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", new_dir)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", new_file)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_DIR", legacy_dir)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_FILE", legacy_file)

        real_unlink = os.unlink

        def failing_unlink(path, *a, **k):
            if os.fspath(path) == os.fspath(legacy_file):
                raise PermissionError(13, "read-only legacy fs")
            return real_unlink(path, *a, **k)

        monkeypatch.setattr("mcp_stdio.token_store.os.unlink", failing_unlink)

        # Must not raise — the already-migrated store is returned intact.
        loaded = load_token("https://example.com/mcp")
        assert loaded is not None and loaded.access_token == "new"

    def test_post_rename_chmod_failure_completes_migration(self, tmp_path, monkeypatch):
        """A chmod failure after a successful rename must not abort or divert the
        migration into the copy-through recovery — the moved file stands."""
        if sys.platform == "win32":
            pytest.skip("POSIX mode bits don't model NTFS ACLs")
        legacy_dir = tmp_path / "legacy"
        legacy_file = legacy_dir / "tokens.json"
        new_dir = tmp_path / "new"
        new_file = new_dir / "tokens.json"

        legacy_dir.mkdir()
        legacy_file.write_text('{"https://example.com/mcp": {"access_token": "old"}}')

        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", new_dir)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", new_file)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_DIR", legacy_dir)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_FILE", legacy_file)

        def failing_chmod(*a, **k):
            raise PermissionError(1, "operation not permitted")

        monkeypatch.setattr("mcp_stdio.token_store.os.chmod", failing_chmod)

        loaded = load_token("https://example.com/mcp")
        assert loaded is not None and loaded.access_token == "old"
        assert new_file.exists()
        assert not legacy_file.exists()  # genuinely renamed, not copy-through

    def test_no_migration_if_no_legacy(self, tmp_path, monkeypatch):
        """No error when legacy path does not exist."""
        new_dir = tmp_path / "new"
        new_file = new_dir / "tokens.json"
        legacy_dir = tmp_path / "legacy"
        legacy_file = legacy_dir / "tokens.json"

        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", new_dir)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", new_file)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_DIR", legacy_dir)
        monkeypatch.setattr("mcp_stdio.token_store._LEGACY_STORE_FILE", legacy_file)

        assert load_token("https://example.com/mcp") is None


# --- #454: compare-and-delete and the bounded refresh lock ---


class TestRefreshDurabilityStore:
    @pytest.fixture(autouse=True)
    def _store(self, tmp_path, monkeypatch):
        monkeypatch.setattr("mcp_stdio.token_store._STORE_DIR", tmp_path)
        monkeypatch.setattr("mcp_stdio.token_store._STORE_FILE", tmp_path / "t.json")

    def test_delete_with_expected_refresh_token(self):
        from mcp_stdio.token_store import (
            TokenData,
            delete_token,
            load_token,
            save_token,
        )

        url = "https://x.example/mcp"
        save_token(url, TokenData(access_token="a", refresh_token="rt-new"))
        assert delete_token(url, expected_refresh_token="rt-old") is False
        assert load_token(url) is not None
        assert delete_token(url, expected_refresh_token="rt-new") is True
        assert load_token(url) is None

    def test_refresh_lock_reports_a_timed_out_wait(self):
        from mcp_stdio.token_store import refresh_lock

        held = threading.Event()
        release = threading.Event()

        def holder():
            with refresh_lock() as acquired:
                assert acquired is True
                held.set()
                release.wait(5)

        t = threading.Thread(target=holder)
        t.start()
        assert held.wait(5)
        try:
            with refresh_lock(wait=0.1) as acquired:
                assert acquired is False  # the caller must not exchange
        finally:
            release.set()
            t.join(5)

    def test_delete_compares_the_access_token_too(self):
        """A non-rotating AS keeps the refresh token, so only the access token
        tells a token another process refreshed from the one that failed."""
        from mcp_stdio.token_store import (
            TokenData,
            delete_token,
            load_token,
            save_token,
        )

        url = "https://x.example/mcp"
        save_token(url, TokenData(access_token="at-new", refresh_token="rt"))
        assert (
            delete_token(
                url, expected_refresh_token="rt", expected_access_token="at-old"
            )
            is False
        )
        assert load_token(url) is not None

    def test_refresh_lock_degrades_when_locking_is_unavailable(self, monkeypatch):
        from mcp_stdio import token_store

        def broken(fd, wait):
            raise OSError("no locking here")

        monkeypatch.setattr(token_store, "_acquire", broken)
        with token_store.refresh_lock() as acquired:
            assert acquired is True  # degraded: proceed unlocked, as before
