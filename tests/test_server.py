"""Tests for the reverse gateway (``mcp-stdio serve``) — server.py."""

from __future__ import annotations

import contextlib
import json
import os
import re
import ssl
import stat
import sys
import threading
import time
import types
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from mcp_stdio import oauth as client_oauth
from mcp_stdio import server

_BACKEND = [sys.executable, os.path.join(os.path.dirname(__file__), "_fake_backend.py")]


@pytest.fixture(autouse=True)
def _gui_browser(monkeypatch):
    """Let the flow call the (always monkeypatched) webbrowser.open even on a
    headless CI runner, where _gui_browser_available() is False (#451)."""
    monkeypatch.setenv("DISPLAY", ":0")


@pytest.fixture()
def gateway():
    """Start the gateway on an ephemeral port; yield its base MCP URL."""
    httpd, registry = server.build_server(_BACKEND, host="127.0.0.1", port=0)
    host, port = httpd.server_address[0], httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    url = f"http://{host}:{port}/mcp"
    try:
        yield url, registry
    finally:
        httpd.shutdown()
        registry.shutdown_all()
        httpd.server_close()


def _post(url: str, msg: dict, sid: str | None = None) -> httpx.Response:
    headers = {"Mcp-Session-Id": sid} if sid else {}
    return httpx.post(url, content=json.dumps(msg), headers=headers, timeout=10)


def _init(url: str, headers: dict | None = None) -> tuple[str | None, httpx.Response]:
    """POST ``initialize`` to open a session; return (session_id, response)."""
    resp = httpx.post(
        url,
        content=json.dumps({"jsonrpc": "2.0", "id": "init", "method": "initialize"}),
        headers=headers or {},
        timeout=10,
    )
    return resp.headers.get("mcp-session-id"), resp


def test_request_response(gateway):
    url, _ = gateway
    sid, _ = _init(url)
    resp = _post(
        url, {"jsonrpc": "2.0", "id": 1, "method": "echo", "params": {"a": 1}}, sid
    )
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/json"
    body = resp.json()
    assert body["id"] == 1
    assert body["result"]["echoed"] == {"a": 1}


def test_initialize_returns_protocol_version(gateway):
    url, _ = gateway
    _, resp = _init(url)
    assert resp.status_code == 200
    assert resp.json()["result"]["protocolVersion"] == "2025-06-18"


def test_initialize_assigns_session(gateway):
    url, registry = gateway
    sid, resp = _init(url)
    assert resp.status_code == 200
    assert sid  # the gateway minted an Mcp-Session-Id
    assert registry.count == 1


def test_session_id_per_initialize(gateway):
    # Each initialize starts a NEW session with its own id (was a constant id
    # under the old single-backend model).
    url, registry = gateway
    sid1, _ = _init(url)
    sid2, _ = _init(url)
    assert sid1 and sid2 and sid1 != sid2
    assert registry.count == 2


def test_two_initializes_distinct_children(gateway):
    # Two sessions -> two distinct child processes (process-boundary isolation).
    url, _ = gateway
    sid1, _ = _init(url)
    sid2, _ = _init(url)
    p1 = _post(url, {"jsonrpc": "2.0", "id": 1, "method": "echo"}, sid1).json()[
        "result"
    ]["pid"]
    p2 = _post(url, {"jsonrpc": "2.0", "id": 1, "method": "echo"}, sid2).json()[
        "result"
    ]["pid"]
    assert p1 != p2


def test_no_cross_session_id_leak(gateway):
    # Two sessions both use JSON-RPC id=1; each must get ITS OWN child's
    # response, never the other's (the single-backend model could cross them).
    url, _ = gateway
    sid_a, _ = _init(url)
    sid_b, _ = _init(url)
    ra = _post(
        url,
        {"jsonrpc": "2.0", "id": 1, "method": "echo", "params": {"who": "A"}},
        sid_a,
    ).json()
    rb = _post(
        url,
        {"jsonrpc": "2.0", "id": 1, "method": "echo", "params": {"who": "B"}},
        sid_b,
    ).json()
    assert ra["result"]["echoed"] == {"who": "A"}
    assert rb["result"]["echoed"] == {"who": "B"}
    assert ra["result"]["pid"] != rb["result"]["pid"]


def test_reused_id_sequential_same_session(gateway):
    # A client that reuses JSON-RPC id=1 across SEQUENTIAL requests on ONE
    # session (claude-ai-mcp#539: some clients pin id=1 for every call) must get
    # each request's OWN response. serve correlates responses per session-child
    # by id and pops the pending id on each reply, so sequential reuse (one
    # request outstanding at a time) is unambiguous. NB: two requests with the
    # SAME id in flight AT ONCE are ambiguous by construction — the backend's two
    # replies both carry that id — and send_request resolves _pending[req_id]
    # last-writer-wins, so one caller can receive the other's reply (a real
    # cross-wire, not a safe timeout). This test covers only the well-defined
    # sequential case; ids must be unique per outstanding request.
    url, _ = gateway
    sid, _ = _init(url)
    r1 = _post(
        url, {"jsonrpc": "2.0", "id": 1, "method": "echo", "params": {"n": 1}}, sid
    ).json()
    r2 = _post(
        url, {"jsonrpc": "2.0", "id": 1, "method": "echo", "params": {"n": 2}}, sid
    ).json()
    r3 = _post(
        url, {"jsonrpc": "2.0", "id": 1, "method": "echo", "params": {"n": 3}}, sid
    ).json()
    assert r1["id"] == 1 and r2["id"] == 1 and r3["id"] == 1
    assert r1["result"]["echoed"] == {"n": 1}
    assert r2["result"]["echoed"] == {"n": 2}
    assert r3["result"]["echoed"] == {"n": 3}
    # Same session -> same child throughout (session state persists across the
    # reused id, unlike a client that mints a fresh session per call).
    assert r1["result"]["pid"] == r2["result"]["pid"] == r3["result"]["pid"]


def _wait_in_flight(proc: server.BackendProcess, req_id) -> None:
    """Poll until ``req_id`` is registered in flight on ``proc``."""
    for _ in range(600):
        with proc._lock:
            if req_id in proc._pending:
                return
        time.sleep(0.005)
    pytest.fail(f"request id {req_id!r} never registered in flight")


def test_duplicate_in_flight_id_rejected():
    # Two requests sharing a JSON-RPC id IN FLIGHT at once on one session-child,
    # with DIFFERENT payloads, are ambiguous — both backend replies carry that
    # id. MCP 2025-06-18 forbids reusing a request id within a session, so serve
    # rejects the second rather than overwriting the pending slot, which would
    # cross-wire the first reply to the second waiter (claude-ai-mcp#539). A
    # SAME-payload duplicate is a different case — see
    # test_duplicate_in_flight_id_same_payload_piggybacks below (mcp-stdio#331).
    # The first request (noreply) is given a long timeout so it stays reliably
    # in flight for the whole test (a short timeout could pop _pending before
    # the duplicate runs under heavy CI load and mask the collision);
    # shutdown() then unblocks it.
    proc = server.BackendProcess(_BACKEND)
    try:
        with ThreadPoolExecutor(max_workers=1) as ex:
            first = ex.submit(
                proc.send_request,
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "noreply"}),
                1,
                30.0,
            )
            _wait_in_flight(proc, 1)
            with pytest.raises(server._DuplicateInFlightId) as excinfo:
                proc.send_request(
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "echo"}), 1, 1.0
                )
            # The exception names both colliding calls so the HTTP handler can
            # log which methods shared the id (bare 409s are undiagnosable).
            assert excinfo.value.in_flight_method == "noreply"
            assert excinfo.value.rejected_method == "echo"
            # Unblock the long-timeout first waiter (fail-all wakes it -> None).
            proc.shutdown()
            assert first.result() is None
    finally:
        proc.shutdown()


def test_duplicate_in_flight_id_same_payload_piggybacks():
    # mcp-stdio#331: after a gateway restart / idle-reclaim, a client's
    # reconnect burst can re-fire a request whose id collides with itself
    # while the first copy is still outstanding. Since the payload is IDENTICAL
    # (a retry, not a protocol violation), the second call must piggyback on
    # the first's pending slot and get the SAME backend reply — not 409 — and
    # the backend must see only ONE copy of the request. slow_echo's `calls`
    # counter proves the dispatch count deterministically: the shared reply
    # reports calls=1, and a follow-up request reports calls=2 (a regression
    # to double dispatch would make it 3).
    proc = server.BackendProcess(_BACKEND)
    try:
        line = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "slow_echo", "params": {"n": 1}}
        )
        with ThreadPoolExecutor(max_workers=2) as ex:
            first = ex.submit(proc.send_request, line, 1, 5.0)
            _wait_in_flight(proc, 1)
            second = ex.submit(proc.send_request, line, 1, 5.0)
            r1, r2 = first.result(), second.result()
        assert r1 is not None and r2 is not None
        assert r1 == r2  # both observed the one backend reply
        assert json.loads(r1)["result"]["calls"] == 1
        # The slot must be retired after both callers are done (no leak).
        with proc._lock:
            assert 1 not in proc._pending
        followup = proc.send_request(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "slow_echo",
                    "params": {"delay": 0},
                }
            ),
            2,
            5.0,
        )
        assert json.loads(followup)["result"]["calls"] == 2
    finally:
        proc.shutdown()


def test_duplicate_in_flight_id_reserialized_retry_piggybacks():
    # A retry re-serialized by the client with a different JSON key order is
    # the same message; matching must be semantic (parsed equality), not byte
    # equality, or the 409 churn mcp-stdio#331 removes would persist for any
    # client library that does not preserve key order on retry.
    proc = server.BackendProcess(_BACKEND)
    try:
        line1 = '{"jsonrpc": "2.0", "id": 1, "method": "slow_echo", "params": {"n": 1}}'
        line2 = '{"id": 1, "params": {"n": 1}, "method": "slow_echo", "jsonrpc": "2.0"}'
        with ThreadPoolExecutor(max_workers=2) as ex:
            first = ex.submit(proc.send_request, line1, 1, 5.0)
            _wait_in_flight(proc, 1)
            second = ex.submit(proc.send_request, line2, 1, 5.0)
            r1, r2 = first.result(), second.result()
        assert r1 is not None and r1 == r2
        assert json.loads(r1)["result"]["calls"] == 1
    finally:
        proc.shutdown()


def test_piggybacked_retry_survives_owner_timeout():
    # The FIRST caller's own timeout must not orphan a still-waiting retry:
    # the slot is retired by its LAST waiter, so it stays registered, the late
    # reply reaches the retry (instead of leaking to SSE as an uncorrelated
    # response), and has_pending stays True (keeping the idle reaper away).
    # Each waiter keeps its own deadline: the first caller still times out.
    proc = server.BackendProcess(_BACKEND)
    try:
        line = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "slow_echo", "params": {"delay": 1.0}}
        )
        with ThreadPoolExecutor(max_workers=2) as ex:
            first = ex.submit(proc.send_request, line, 1, 0.3)  # expires at 0.3s
            _wait_in_flight(proc, 1)
            second = ex.submit(proc.send_request, line, 1, 5.0)  # attaches now
            r1, r2 = first.result(), second.result()
        assert r1 is None  # its own deadline passed before the 1.0s reply
        assert r2 is not None  # the retry still received the reply...
        assert json.loads(r2)["result"]["calls"] == 1  # ...from the ONE dispatch
        with proc._lock:
            assert 1 not in proc._pending  # last waiter retired the slot
    finally:
        proc.shutdown()


def test_duplicate_in_flight_id_same_payload_returns_200_over_http(gateway):
    # HTTP-level counterpart of test_duplicate_in_flight_id_same_payload_piggybacks:
    # a client that fires the identical request twice under one id while the
    # first is still outstanding (the mcp-stdio#331 reconnect-burst shape) must
    # get 200 with the SAME result both times, never the 409 a genuinely
    # different duplicate payload still gets. calls=1 in the shared reply
    # proves the backend saw one dispatch (double dispatch would surface as
    # differing bodies or calls=2 here).
    url, registry = gateway
    sid, _ = _init(url)
    backend = registry.get(sid)
    msg = {"jsonrpc": "2.0", "id": 1, "method": "slow_echo", "params": {"n": 1}}
    with ThreadPoolExecutor(max_workers=2) as ex:
        f1 = ex.submit(_post, url, msg, sid)
        # Wait until the first request is registered in flight (a fixed sleep
        # can fire early under CI load and dodge the piggyback path).
        for _ in range(600):
            if backend.has_pending:
                break
            time.sleep(0.005)
        else:  # pragma: no cover - defensive
            pytest.fail("first request never registered in flight")
        f2 = ex.submit(_post, url, msg, sid)
        r1, r2 = f1.result(), f2.result()
    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r1.json() == r2.json()
    assert r1.json()["result"]["calls"] == 1


def test_duplicate_in_flight_id_different_payload_409_and_logged(gateway, capsys):
    # HTTP-level counterpart of test_duplicate_in_flight_id_rejected, plus the
    # diagnostic contract: the access log alone shows a bare 409 and cannot
    # tell which two calls collided (needed live 2026-07-27 to tell "client
    # re-fired a request" from "two gateway-side nodes share an id counter"),
    # so the rejection must log the conflicting id and both methods on ONE
    # line — injection-safe even for a hostile method name.
    url, registry = gateway
    sid, _ = _init(url)
    backend = registry.get(sid)
    first = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "slow_echo",
        "params": {"delay": 1.0},
    }
    hostile = {"jsonrpc": "2.0", "id": 1, "method": "echo\nforged"}
    with ThreadPoolExecutor(max_workers=1) as ex:
        f1 = ex.submit(_post, url, first, sid)
        for _ in range(600):
            if backend.has_pending:
                break
            time.sleep(0.005)
        else:  # pragma: no cover - defensive
            pytest.fail("first request never registered in flight")
        r2 = _post(url, hostile, sid)
        r1 = f1.result()
    assert r2.status_code == 409
    assert r1.status_code == 200  # the in-flight request is unaffected
    err = capsys.readouterr().err
    hits = [ln for ln in err.splitlines() if "duplicate in-flight id" in ln]
    # Exactly one line: the CR/LF in the hostile method must not split it.
    assert len(hits) == 1
    assert "duplicate in-flight id 1 on session" in hits[0]
    assert "in-flight='slow_echo'" in hits[0]
    assert "rejected='echo\\nforged'" in hits[0]
    assert "-> 409" in hits[0]


def test_notification_returns_202(gateway):
    url, _ = gateway
    sid, _ = _init(url)
    resp = _post(url, {"jsonrpc": "2.0", "method": "somenotify"}, sid)
    assert resp.status_code == 202


def test_client_response_returns_202(gateway):
    # A client answering a server-initiated request is a JSON-RPC response
    # (id + result, no method): the gateway forwards it one-way -> 202.
    url, _ = gateway
    sid, _ = _init(url)
    resp = _post(url, {"jsonrpc": "2.0", "id": 99, "result": {"ok": True}}, sid)
    assert resp.status_code == 202


def test_sessionless_non_init_returns_400(gateway):
    # MCP spec: a non-initialize request without an Mcp-Session-Id -> 400.
    url, _ = gateway
    resp = _post(url, {"jsonrpc": "2.0", "id": 1, "method": "echo"})
    assert resp.status_code == 400


def test_unknown_session_returns_404(gateway):
    # MCP spec: an unknown/terminated session id -> 404 (drives re-initialize).
    url, _ = gateway
    resp = _post(url, {"jsonrpc": "2.0", "id": 1, "method": "echo"}, "deadbeef" * 4)
    assert resp.status_code == 404


def test_batch_is_rejected(gateway):
    url, _ = gateway
    resp = httpx.post(
        url,
        content=json.dumps([{"jsonrpc": "2.0", "id": 1, "method": "echo"}]),
        timeout=10,
    )
    assert resp.status_code == 400


def test_invalid_json_returns_400(gateway):
    url, _ = gateway
    resp = httpx.post(url, content="{not json", timeout=10)
    assert resp.status_code == 400


def test_non_scalar_id_returns_400(gateway):
    # A non-scalar (unhashable) JSON-RPC id must not reach the pending-response
    # dict key (TypeError -> handler crash); the gateway rejects it as 400.
    url, _ = gateway
    resp = _post(url, {"jsonrpc": "2.0", "id": [1, 2], "method": "echo"})
    assert resp.status_code == 400


def test_wrong_path_returns_404(gateway):
    url, _ = gateway
    base = url.rsplit("/mcp", 1)[0]
    resp = httpx.post(base + "/nope", content="{}", timeout=10)
    assert resp.status_code == 404


def test_backend_timeout_returns_504(gateway, monkeypatch):
    url, _ = gateway
    sid, _ = _init(url)
    # Patched only after init: init's own spawn+handshake round-trip is exempt
    # from the shortened timeout, so a loaded machine can't make init itself
    # exceed it and evict the session before the test's real request runs.
    monkeypatch.setattr(server, "_BACKEND_RESPONSE_TIMEOUT_SECS", 0.4)
    resp = _post(url, {"jsonrpc": "2.0", "id": 7, "method": "noreply"}, sid)
    assert resp.status_code == 504
    assert resp.json()["id"] == 7
    assert resp.json()["error"]["code"] == -32000


def test_get_sse_delivers_server_initiated(gateway):
    url, _ = gateway
    sid, _ = _init(url)
    received: list[str] = []
    ready = threading.Event()

    def reader():
        with httpx.stream("GET", url, headers={"Mcp-Session-Id": sid}, timeout=10) as r:
            ready.set()
            for line in r.iter_lines():
                if line.startswith("data: "):
                    received.append(line[len("data: ") :])
                    return

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    ready.wait(5)
    time.sleep(0.2)  # let the GET stream attach before we trigger a push
    _post(url, {"jsonrpc": "2.0", "method": "trigger_push"}, sid)
    t.join(5)
    assert received, "no SSE message received"
    msg = json.loads(received[0])
    assert msg["method"] == "notifications/message"
    assert msg["params"] == {"hello": "world"}


def test_get_sse_unknown_session_returns_404(gateway):
    url, _ = gateway
    resp = httpx.get(url, headers={"Mcp-Session-Id": "nope" * 8}, timeout=10)
    assert resp.status_code == 404


def test_get_sse_without_session_returns_400(gateway):
    # MCP spec item 2: a sessionless GET (like a sessionless POST) -> 400.
    url, _ = gateway
    resp = httpx.get(url, timeout=10)
    assert resp.status_code == 400


def test_delete_reaps_session(gateway):
    url, registry = gateway
    sid, _ = _init(url)
    assert registry.count == 1
    resp = httpx.request("DELETE", url, headers={"Mcp-Session-Id": sid}, timeout=10)
    assert resp.status_code == 200
    assert registry.count == 0
    # The terminated session id is now unknown -> 404.
    again = _post(url, {"jsonrpc": "2.0", "id": 1, "method": "echo"}, sid)
    assert again.status_code == 404


def test_delete_without_session_id_returns_400(gateway):
    url, _ = gateway
    resp = httpx.request("DELETE", url, timeout=10)
    assert resp.status_code == 400


def test_delete_unknown_session_returns_404(gateway):
    url, _ = gateway
    resp = httpx.request(
        "DELETE", url, headers={"Mcp-Session-Id": "x" * 32}, timeout=10
    )
    assert resp.status_code == 404


def test_backend_death_then_request_fails(gateway):
    url, registry = gateway
    sid, _ = _init(url)
    backend = registry.get(sid)
    # Tell the backend to exit, then give the reader thread a moment to notice.
    _post(url, {"jsonrpc": "2.0", "method": "exit"}, sid)
    deadline = time.time() + 5
    while not backend.closed and time.time() < deadline:
        time.sleep(0.05)
    assert backend.closed
    resp = _post(url, {"jsonrpc": "2.0", "id": 1, "method": "echo"}, sid)
    assert resp.status_code == 503
    assert resp.json()["id"] == 1
    # The dead session is reaped, so the slot is reclaimed and the next request
    # on that id gets 404 (the client then re-initializes) rather than 503.
    assert registry.count == 0
    again = _post(url, {"jsonrpc": "2.0", "id": 2, "method": "echo"}, sid)
    assert again.status_code == 404


def test_registry_cap_rejects_beyond_max():
    # Unit-level: the registry returns None past the concurrent-session cap.
    reg = server.SessionRegistry(_BACKEND, max_sessions=2)
    try:
        assert reg.create() is not None
        assert reg.create() is not None
        assert reg.create() is None  # cap reached
        assert reg.count == 2
    finally:
        reg.shutdown_all()
    assert reg.count == 0


def test_session_cap_returns_503():
    # HTTP-level: an initialize past the cap gets 503.
    httpd, registry = server.build_server(
        _BACKEND, host="127.0.0.1", port=0, max_sessions=1
    )
    host, port = httpd.server_address[0], httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    url = f"http://{host}:{port}/mcp"
    try:
        sid1, r1 = _init(url)
        assert r1.status_code == 200 and sid1
        _, r2 = _init(url)
        assert r2.status_code == 503
    finally:
        httpd.shutdown()
        registry.shutdown_all()
        httpd.server_close()


def test_reap_idle_evicts_after_ttl():
    # Unit-level with an injected clock: a session idle past the TTL is evicted
    # and its child shut down.
    clock = [1000.0]
    reg = server.SessionRegistry(_BACKEND, idle_ttl=30, now=lambda: clock[0])
    try:
        _, backend = reg.create()
        assert reg.count == 1
        clock[0] += 20  # within TTL
        assert reg.reap_idle() == 0
        assert reg.count == 1
        clock[0] += 20  # 40s since last activity > 30s TTL
        assert reg.reap_idle() == 1
        assert reg.count == 0
        assert backend.closed
    finally:
        reg.shutdown_all()


def test_active_session_survives_reap():
    # get() touches last_active, so an actively-used session is never reaped.
    clock = [1000.0]
    reg = server.SessionRegistry(_BACKEND, idle_ttl=30, now=lambda: clock[0])
    try:
        sid, _ = reg.create()
        clock[0] += 25
        assert reg.get(sid) is not None  # touch -> last_active = 1025
        clock[0] += 10  # only 10s since the touch
        assert reg.reap_idle() == 0
        assert reg.count == 1
    finally:
        reg.shutdown_all()


def test_reap_idle_drops_dead_child_even_without_ttl():
    # A child that has exited is reaped regardless of TTL (slot reclaimed).
    reg = server.SessionRegistry(_BACKEND, idle_ttl=0)
    try:
        _, backend = reg.create()
        backend.shutdown()  # simulate the child dying
        assert backend.closed
        assert reg.reap_idle() == 1
        assert reg.count == 0
    finally:
        reg.shutdown_all()


def test_start_reaper_starts_even_when_ttl_disabled():
    """#385: the reaper thread must run even with --session-idle-ttl unset
    (0, the default) — it still sweeps dead-child sessions unconditionally,
    which used to have no production caller in the default deployment."""
    reg = server.SessionRegistry(_BACKEND, idle_ttl=0)
    reg.start_reaper()
    try:
        assert reg._reaper is not None
    finally:
        reg.shutdown_all()


def test_reaper_thread_reaps_dead_child_even_with_ttl_disabled(monkeypatch):
    """#385: with idle_ttl=0, the background reaper still sweeps a session
    whose child has already exited — the exact gap this issue closed.
    ``_MAX_REAP_INTERVAL_SECS`` is monkeypatched down so the test does not
    have to wait out the real (60 s) fallback interval to observe a tick."""
    monkeypatch.setattr(server, "_MAX_REAP_INTERVAL_SECS", 0.2)
    reg = server.SessionRegistry(_BACKEND, idle_ttl=0)
    reg.start_reaper()
    try:
        sid, backend = reg.create()
        backend.shutdown()  # kills the child; backend.closed becomes True
        deadline = time.time() + 5
        while reg.count > 0 and time.time() < deadline:
            time.sleep(0.05)
        assert reg.count == 0, "dead-child session was never swept"
    finally:
        reg.shutdown_all()


def test_reaper_thread_does_not_evict_idle_alive_session_when_ttl_disabled(monkeypatch):
    """A merely-idle-but-ALIVE session must be left alone when the TTL is
    unset — proves the #385 fix did not silently turn on full idle
    eviction, only the unconditional dead-child sweep.

    A SEPARATE dead-child session is created alongside it and the test
    waits for THAT one to actually be reaped before asserting the alive
    one survived — proof the reaper thread genuinely ran and inspected
    both sessions, not just an absence-of-eviction check that would pass
    just the same if the daemon thread had silently died before ever
    ticking (#385 review R1F2). Both sessions are created and the dead
    one killed BEFORE ``start_reaper()`` runs, so the very first tick has
    something to find — starting the reaper first would race it against
    session creation, on a slow enough runner reaping the dead child (and
    making the ``count == 2`` sanity check below flaky) before either
    session finishes being set up (#385 review R2F1)."""
    monkeypatch.setattr(server, "_MAX_REAP_INTERVAL_SECS", 0.2)
    reg = server.SessionRegistry(_BACKEND, idle_ttl=0)
    try:
        alive_sid, _ = reg.create()
        _, dead_backend = reg.create()
        dead_backend.shutdown()
        assert reg.count == 2
        reg.start_reaper()
        deadline = time.time() + 5
        while reg.count > 1 and time.time() < deadline:
            time.sleep(0.05)
        assert reg.count == 1, "reaper never swept the dead-child session"
        assert reg.get(alive_sid) is not None, (
            "the idle-but-alive session was reaped too"
        )
    finally:
        reg.shutdown_all()


def test_reaper_thread_evicts_idle_session():
    # The background reaper thread evicts an idle session on its own.
    reg = server.SessionRegistry(_BACKEND, idle_ttl=0.5)
    reg.start_reaper()
    try:
        reg.create()
        assert reg.count == 1
        deadline = time.time() + 5
        while reg.count > 0 and time.time() < deadline:
            time.sleep(0.05)
        assert reg.count == 0
    finally:
        reg.shutdown_all()


def test_serve_main_strips_whitespace_around_static_token(monkeypatch, capsys):
    """#492 review: _bearer_token drops whitespace around a presented token,
    so a configured token with a stray space would never match; it is
    stripped once at startup, with a warning."""
    captured = {}
    monkeypatch.setattr(server, "serve", lambda *a, **kw: captured.update(kw))
    monkeypatch.setenv("MCP_STDIO_SERVE_TOKEN", " tok\t")
    server.serve_main(["--", "true"])
    assert captured["auth_token"] == "tok"
    assert "stripped whitespace" in capsys.readouterr().err


def test_serve_main_rejects_whitespace_only_static_token(monkeypatch):
    """A whitespace-only token is a configuration error, never 'no auth'."""
    monkeypatch.setattr(server, "serve", lambda *a, **kw: None)
    monkeypatch.setenv("MCP_STDIO_SERVE_TOKEN", "  ")
    with pytest.raises(SystemExit):
        server.serve_main(["--", "true"])


@pytest.mark.parametrize("source", ["env", "flag"])
def test_serve_main_rejects_token_beyond_latin1(monkeypatch, capsys, source):
    """#498: http.server decodes header values as ISO-8859-1, so a character
    beyond it can never arrive intact; serve refuses such a token at startup
    instead of answering every request with 401."""
    monkeypatch.setattr(server, "serve", lambda *a, **kw: None)
    argv = ["--", "true"]
    if source == "env":
        monkeypatch.setenv("MCP_STDIO_SERVE_TOKEN", "tōken")
    else:
        monkeypatch.delenv("MCP_STDIO_SERVE_TOKEN", raising=False)
        argv = ["--auth-token", "tōken", *argv]
    with pytest.raises(SystemExit):
        server.serve_main(argv)
    assert "beyond ISO-8859-1" in capsys.readouterr().err


@pytest.mark.parametrize("token", ["to\nken", "to\rken", "to\r\n ken"])
def test_serve_main_rejects_cr_or_lf_in_token(monkeypatch, capsys, token):
    """CR or LF that is not at an edge cannot travel inside one field line
    (bare, it ends the line; folded, RFC 9112 Sec. 5.2 forbids it), so it
    can never match."""
    monkeypatch.setattr(server, "serve", lambda *a, **kw: None)
    monkeypatch.setenv("MCP_STDIO_SERVE_TOKEN", token)
    with pytest.raises(SystemExit):
        server.serve_main(["--", "true"])
    assert "must not contain CR or LF" in capsys.readouterr().err


@pytest.mark.parametrize("token", ["to\x01ken", "to\x7fken"])
def test_serve_main_keeps_a_control_character_token_with_a_warning(
    monkeypatch, capsys, token
):
    """#501 review: http.client sends DEL and C0 controls and http.server
    keeps them, so such a token matches today; it keeps starting with a
    warning."""
    captured = {}
    monkeypatch.setattr(server, "serve", lambda *a, **kw: captured.update(kw))
    monkeypatch.setenv("MCP_STDIO_SERVE_TOKEN", token)
    server.serve_main(["--", "true"])
    assert captured["auth_token"] == token
    assert "control characters" in capsys.readouterr().err


def test_serve_main_keeps_a_token_with_an_inner_tab(monkeypatch, capsys):
    """#501 review: RFC 9110 Sec. 5.5 allows HTAB inside a field value, and a
    token with an inner tab matches today, so it keeps starting."""
    captured = {}
    monkeypatch.setattr(server, "serve", lambda *a, **kw: captured.update(kw))
    monkeypatch.setenv("MCP_STDIO_SERVE_TOKEN", "foo\tbar")
    server.serve_main(["--", "true"])
    assert captured["auth_token"] == "foo\tbar"
    assert "control characters" not in capsys.readouterr().err


@pytest.mark.parametrize("token", ["tok\r", "tok\n", "tok\r\n"])
def test_serve_main_strips_crlf_env_file_residue(monkeypatch, capsys, token):
    """A CRLF env file leaves a trailing CR (or LF); it is stripped like a
    space, with the warning on stderr and nothing on stdout."""
    captured = {}
    monkeypatch.setattr(server, "serve", lambda *a, **kw: captured.update(kw))
    monkeypatch.setenv("MCP_STDIO_SERVE_TOKEN", token)
    server.serve_main(["--", "true"])
    assert captured["auth_token"] == "tok"
    out, err = capsys.readouterr()
    assert "stripped whitespace" in err
    assert out == ""


def test_serve_main_keeps_a_latin1_token_with_a_warning(monkeypatch, capsys):
    """#498 review: a Latin-1 token matches for clients that send ISO-8859-1
    bytes, so it must keep starting; it only gets a warning."""
    captured = {}
    monkeypatch.setattr(server, "serve", lambda *a, **kw: captured.update(kw))
    monkeypatch.setenv("MCP_STDIO_SERVE_TOKEN", "café")
    server.serve_main(["--", "true"])
    assert captured["auth_token"] == "café"
    assert "not ASCII" in capsys.readouterr().err


def test_latin1_token_sent_as_latin1_bytes_matches(auth_latin1_gateway):
    """The compatibility being kept: http.client sends a str header as
    ISO-8859-1, and http.server decodes it back to the same str."""
    import http.client
    from urllib.parse import urlsplit

    parts = urlsplit(auth_latin1_gateway)
    conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=10)
    try:
        conn.request(
            "POST",
            parts.path,
            body=json.dumps({"jsonrpc": "2.0", "id": "init", "method": "initialize"}),
            headers={"Authorization": "Bearer café"},
        )
        resp = conn.getresponse()
        resp.read()
    finally:
        conn.close()
    assert resp.status == 200
    assert resp.getheader("mcp-session-id")


def test_serve_main_accepts_ascii_punctuation_in_static_token(monkeypatch, capsys):
    """ASCII outside b64token keeps working."""
    captured = {}
    monkeypatch.setattr(server, "serve", lambda *a, **kw: captured.update(kw))
    monkeypatch.setenv("MCP_STDIO_SERVE_TOKEN", "tok!en#1")
    server.serve_main(["--", "true"])
    assert captured["auth_token"] == "tok!en#1"
    assert "not ASCII" not in capsys.readouterr().err


def test_serve_main_rejects_zero_max_sessions():
    with pytest.raises(SystemExit):
        server.serve_main(["--max-sessions", "0", "--", "true"])


def test_serve_main_rejects_negative_idle_ttl():
    with pytest.raises(SystemExit):
        server.serve_main(["--session-idle-ttl", "-1", "--", "true"])


def test_serve_main_rejects_non_finite_idle_ttl():
    # inf/nan parse as floats but would arm a reaper that never evicts.
    for bad in ("inf", "nan"):
        with pytest.raises(SystemExit):
            server.serve_main(["--session-idle-ttl", bad, "--", "true"])


def test_serve_main_rejects_user_env_without_oauth():
    with pytest.raises(SystemExit):
        server.serve_main(["--user-env", "TEST_USER", "--", "true"])


@pytest.mark.parametrize("bad", ["1bad", "bad-name", "bad name", ""])
def test_serve_main_rejects_malformed_user_env_name(bad):
    with pytest.raises(SystemExit):
        server.serve_main(["--enable-oauth", "--user-env", bad, "--", "true"])


@pytest.mark.parametrize(
    "dangerous",
    [
        "PATH",
        "path",  # case-insensitive: refused regardless of the case an operator types
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "PYTHONPATH",
        "PYTHONHOME",
        "NODE_OPTIONS",
    ],
)
def test_serve_main_rejects_dangerous_user_env_name(dangerous):
    with pytest.raises(SystemExit):
        server.serve_main(["--enable-oauth", "--user-env", dangerous, "--", "true"])


def test_serve_main_rejects_negative_max_sessions_per_owner():
    with pytest.raises(SystemExit):
        server.serve_main(["--max-sessions-per-owner", "-1", "--", "true"])


def test_per_owner_reclaims_prior_session_on_reinit():
    # With a per-owner cap of 1, a fresh create for the same owner evicts that
    # owner's prior session (the ghost a reconnecting client leaves behind) and
    # shuts its child down.
    reg = server.SessionRegistry(_BACKEND, max_sessions_per_owner=1)
    try:
        sid1, backend1 = reg.create(owner="alice")
        sid2, backend2 = reg.create(owner="alice")
        assert sid1 != sid2
        assert reg.count == 1
        assert reg.get(sid1, "alice") is None  # prior session reclaimed
        assert reg.get(sid2, "alice") is not None  # new session live
        assert backend1.closed  # its child was torn down
        assert not backend2.closed
    finally:
        reg.shutdown_all()


def test_per_owner_lru_evicts_least_recently_active():
    # Cap of 2: the third create evicts the LEAST recently active of the owner's
    # sessions, not an arbitrary one.
    clock = [1000.0]
    reg = server.SessionRegistry(
        _BACKEND, max_sessions_per_owner=2, now=lambda: clock[0]
    )
    try:
        sid1, _ = reg.create(owner="alice")  # last_active 1000
        clock[0] += 10
        sid2, _ = reg.create(owner="alice")  # last_active 1010
        clock[0] += 10
        assert reg.get(sid1, "alice") is not None  # touch sid1 -> 1020
        clock[0] += 10
        sid3, _ = reg.create(owner="alice")  # now sid2 (1010) is the LRU
        assert reg.count == 2
        assert reg.get(sid2, "alice") is None  # LRU evicted
        assert reg.get(sid1, "alice") is not None  # recently touched survives
        assert reg.get(sid3, "alice") is not None
    finally:
        reg.shutdown_all()


def test_per_owner_does_not_touch_other_owners():
    # alice re-initializing never disturbs bob's session.
    reg = server.SessionRegistry(_BACKEND, max_sessions_per_owner=1)
    try:
        _, _ = reg.create(owner="alice")
        sid_bob, _ = reg.create(owner="bob")
        reg.create(owner="alice")  # reclaims alice's, not bob's
        assert reg.get(sid_bob, "bob") is not None
        assert reg.count == 2  # one alice + one bob
    finally:
        reg.shutdown_all()


def test_per_owner_exempts_static_and_open_gateway():
    # owner None (open gateway) and the shared static-token principal are NOT
    # capped: many distinct clients legitimately share them.
    reg = server.SessionRegistry(_BACKEND, max_sessions_per_owner=1)
    try:
        reg.create(owner=None)
        reg.create(owner=None)
        reg.create(owner=server._STATIC_PRINCIPAL)
        reg.create(owner=server._STATIC_PRINCIPAL)
        assert reg.count == 4  # none reclaimed
    finally:
        reg.shutdown_all()


def _initialize_and_get_env_value(backend):
    """Send the child a real `initialize` and return `serverInfo.envValue`
    (see _fake_backend.py's `--echo-env`) -- the value that child's Popen
    environment actually carried at spawn, not a live re-read."""
    line = backend.send_request(
        '{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}',
        1,
        5.0,
    )
    assert line is not None, "backend did not answer initialize"
    return json.loads(line)["result"]["serverInfo"]["envValue"]


def test_user_env_injects_owner_into_child_environment():
    # A genuine OAuth owner is injected under --user-env's variable name.
    reg = server.SessionRegistry(
        _BACKEND + ["--echo-env", "TEST_USER"], user_env_var="TEST_USER"
    )
    try:
        _, backend = reg.create(owner="alice")
        assert _initialize_and_get_env_value(backend) == "alice"
    finally:
        reg.shutdown_all()


def test_user_env_exempts_static_and_open_gateway(monkeypatch):
    # Neither the open-gateway (owner=None) nor the shared static-token
    # principal is a real per-caller identity, so --user-env injects
    # nothing for either -- the child's environment is left untouched.
    # Cleared so a TEST_USER already set in the runner's own environment
    # (inherited by the child via Popen's env=None passthrough) cannot be
    # mistaken for an injected value (ai-review #400 R1F2).
    monkeypatch.delenv("TEST_USER", raising=False)
    reg = server.SessionRegistry(
        _BACKEND + ["--echo-env", "TEST_USER"], user_env_var="TEST_USER"
    )
    try:
        _, backend_open = reg.create(owner=None)
        assert _initialize_and_get_env_value(backend_open) is None
        _, backend_static = reg.create(owner=server._STATIC_PRINCIPAL)
        assert _initialize_and_get_env_value(backend_static) is None
    finally:
        reg.shutdown_all()


def test_user_env_off_by_default(monkeypatch):
    # Without user_env_var, behaviour is byte-identical to before the flag
    # existed: the child's environment is never touched. Cleared for the
    # same reason as test_user_env_exempts_static_and_open_gateway.
    monkeypatch.delenv("TEST_USER", raising=False)
    reg = server.SessionRegistry(_BACKEND + ["--echo-env", "TEST_USER"])
    try:
        _, backend = reg.create(owner="alice")
        assert _initialize_and_get_env_value(backend) is None
    finally:
        reg.shutdown_all()


def test_per_owner_reclaims_under_saturated_global_cap():
    # Regression for the ordering bug: per-owner reclamation must run BEFORE the
    # global-cap check, so an owner whose OWN ghost fills the only slot still
    # reconnects instead of getting locked out until the idle reaper fires.
    reg = server.SessionRegistry(_BACKEND, max_sessions=1, max_sessions_per_owner=1)
    try:
        sid1, backend1 = reg.create(owner="alice")  # fills the single slot
        assert reg.count == 1
        created = reg.create(owner="alice")  # global cap saturated...
        assert created is not None  # ...but alice's ghost is
        sid2, _ = created  # reclaimed, so this wins
        assert sid1 != sid2
        assert reg.count == 1
        assert reg.get(sid1, "alice") is None  # old slot reclaimed
        assert reg.get(sid2, "alice") is not None
        assert backend1.closed
    finally:
        reg.shutdown_all()


def test_per_owner_reclaims_under_saturation_with_other_owners():
    # Saturated by two distinct owners: alice re-initializing reclaims her own
    # session (not bob's) and lands the new one, staying within max_sessions.
    reg = server.SessionRegistry(_BACKEND, max_sessions=2, max_sessions_per_owner=1)
    try:
        sid_a1, _ = reg.create(owner="alice")
        sid_b, _ = reg.create(owner="bob")
        assert reg.count == 2  # saturated
        created = reg.create(owner="alice")
        assert created is not None
        sid_a2, _ = created
        assert reg.count == 2
        assert reg.get(sid_a1, "alice") is None  # alice's old one gone
        assert reg.get(sid_b, "bob") is not None  # bob untouched
        assert reg.get(sid_a2, "alice") is not None
    finally:
        reg.shutdown_all()


def test_per_owner_disabled_by_default():
    # Default (0) preserves today's behavior: same-owner sessions coexist.
    reg = server.SessionRegistry(_BACKEND)
    try:
        sid1, _ = reg.create(owner="alice")
        sid2, _ = reg.create(owner="alice")
        assert reg.count == 2
        assert reg.get(sid1, "alice") is not None
        assert reg.get(sid2, "alice") is not None
    finally:
        reg.shutdown_all()


def test_idle_eviction_disabled_keeps_live_session():
    # ttl=0 disables idle eviction: a live, arbitrarily-idle session survives.
    clock = [1000.0]
    reg = server.SessionRegistry(_BACKEND, idle_ttl=0, now=lambda: clock[0])
    try:
        reg.create()
        clock[0] += 10_000
        assert reg.reap_idle() == 0
        assert reg.count == 1
    finally:
        reg.shutdown_all()


def test_in_flight_request_not_reaped():
    # A session with a request in flight is not idle, even past the TTL.
    clock = [1000.0]
    reg = server.SessionRegistry(_BACKEND, idle_ttl=10, now=lambda: clock[0])
    try:
        _, backend = reg.create()
        done = threading.Event()

        def slow():
            backend.send_request(
                '{"jsonrpc": "2.0", "id": 1, "method": "noreply"}', 1, 2.0
            )
            done.set()

        threading.Thread(target=slow, daemon=True).start()
        for _ in range(100):
            if backend.has_pending:
                break
            time.sleep(0.02)
        assert backend.has_pending
        clock[0] += 100  # well past the TTL
        assert reg.reap_idle() == 0  # the in-flight request protects it
        assert reg.count == 1
        assert done.wait(5)  # the request times out -> pending cleared
        assert not backend.has_pending
        clock[0] += 100
        assert reg.reap_idle() == 1  # now genuinely idle
    finally:
        reg.shutdown_all()


def test_build_server_idle_ttl_evicts_http_session():
    # End-to-end: idle_ttl threaded through build_server + start_reaper evicts
    # an idle HTTP session, after which its id 404s.
    httpd, registry = server.build_server(
        _BACKEND, host="127.0.0.1", port=0, idle_ttl=0.5
    )
    host, port = httpd.server_address[0], httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    registry.start_reaper()
    url = f"http://{host}:{port}/mcp"
    try:
        sid, r = _init(url)
        assert r.status_code == 200 and registry.count == 1
        deadline = time.time() + 5
        while registry.count > 0 and time.time() < deadline:
            time.sleep(0.05)
        assert registry.count == 0
        again = _post(url, {"jsonrpc": "2.0", "id": 1, "method": "echo"}, sid)
        assert again.status_code == 404
    finally:
        httpd.shutdown()
        registry.shutdown_all()
        httpd.server_close()


# --- unit-level checks that don't need the HTTP server ---


def test_classify():
    assert server._classify({"method": "m", "id": 1}) == "request"
    assert server._classify({"method": "m"}) == "notification"
    assert server._classify({"id": 1, "result": {}}) == "response"
    assert server._classify({"id": 1, "error": {}}) == "response"
    assert server._classify({"id": 1}) == "invalid"
    assert server._classify([1, 2]) == "invalid"
    assert server._classify("x") == "invalid"


def test_serve_main_requires_command():
    with pytest.raises(SystemExit):
        server.serve_main(["--port", "9"])  # no backend command


def test_serve_main_rejects_bad_path():
    with pytest.raises(SystemExit):
        server.serve_main(["--path", "mcp", "--", "true"])  # path missing leading /


# --- static-bearer-token Resource Server + RFC 9728 metadata ---

_TOKEN = "s3cr3t-token"


@pytest.fixture()
def auth_gateway():
    """A gateway protected by a static bearer token."""
    httpd, registry = server.build_server(
        _BACKEND, host="127.0.0.1", port=0, auth_token=_TOKEN
    )
    host, port = httpd.server_address[0], httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    url = f"http://{host}:{port}/mcp"
    try:
        yield url, registry
    finally:
        httpd.shutdown()
        registry.shutdown_all()
        httpd.server_close()


@pytest.fixture()
def auth_latin1_gateway():
    """A gateway whose static token is a Latin-1 (non-ASCII) string."""
    httpd, registry = server.build_server(
        _BACKEND, host="127.0.0.1", port=0, auth_token="café"
    )
    host, port = httpd.server_address[0], httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://{host}:{port}/mcp"
    finally:
        httpd.shutdown()
        registry.shutdown_all()
        httpd.server_close()


def _base(url: str) -> str:
    return url.rsplit("/mcp", 1)[0]


def test_auth_missing_token_returns_401_with_metadata_hint(auth_gateway):
    url, _ = auth_gateway
    resp = _post(url, {"jsonrpc": "2.0", "id": 1, "method": "echo"})
    assert resp.status_code == 401
    wa = resp.headers.get("www-authenticate", "")
    assert wa.startswith("Bearer ")
    assert "resource_metadata=" in wa
    assert "/.well-known/oauth-protected-resource/mcp" in wa


def test_auth_wrong_token_returns_401(auth_gateway):
    url, _ = auth_gateway
    resp = httpx.post(
        url,
        content=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "echo"}),
        headers={"Authorization": "Bearer nope"},
        timeout=10,
    )
    assert resp.status_code == 401


@pytest.mark.parametrize(
    "value",
    ["bearer {t}", "BEARER {t}", "Bearer  {t}"],
)
def test_auth_bearer_scheme_is_case_insensitive(auth_gateway, value):
    """#492: RFC 7235 Sec. 2.1 auth-scheme is case-insensitive and RFC 6750
    Sec. 2.1 allows 1*SP before the token. Trailing whitespace is covered by
    test_bearer_token_parsing, since httpx will not send it."""
    url, _ = auth_gateway
    sid, _ = _init(url, headers={"Authorization": value.format(t=_TOKEN)})
    assert sid


@pytest.mark.parametrize("value", ["Bearer{t}", "Basic {t}"])
def test_auth_non_bearer_values_stay_rejected(auth_gateway, value):
    url, _ = auth_gateway
    resp = httpx.post(
        url,
        content=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "echo"}),
        headers={"Authorization": value.format(t=_TOKEN)},
        timeout=10,
    )
    assert resp.status_code == 401
    # No bearer token was presented, so the challenge carries no error.
    assert "invalid_token" not in resp.headers["www-authenticate"]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Bearer tok", "tok"),
        ("bearer tok", "tok"),
        ("Bearer   tok", "tok"),
        # The stdlib keeps trailing whitespace; httpx refuses to send it, so
        # this case is checked here rather than over HTTP.
        ("Bearer tok \t", "tok"),
        # 1*SP only: a tab in the separator is not bearer syntax.
        ("Bearer \ttok", "\ttok"),
        ("Bearer\ttok", None),
        ("Bearer ", None),
        ("Bearer", None),
        ("Bearertok", None),
        ("Basic tok", None),
        ("", None),
        (None, None),
    ],
)
def test_bearer_token_parsing(value, expected):
    assert server._bearer_token(value) == expected


def test_auth_lowercase_wrong_token_gets_invalid_token(auth_gateway):
    """The challenge path parses the header the same way as the gate."""
    url, _ = auth_gateway
    resp = httpx.post(
        url,
        content=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "echo"}),
        headers={"Authorization": "bearer nope"},
        timeout=10,
    )
    assert resp.status_code == 401
    assert 'error="invalid_token"' in resp.headers["www-authenticate"]


def test_auth_valid_token_returns_200(auth_gateway):
    url, _ = auth_gateway
    auth = {"Authorization": f"Bearer {_TOKEN}"}
    sid, _ = _init(url, headers=auth)
    resp = httpx.post(
        url,
        content=json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "echo", "params": {"a": 1}}
        ),
        headers={**auth, "Mcp-Session-Id": sid},
        timeout=10,
    )
    assert resp.status_code == 200
    assert resp.json()["result"]["echoed"] == {"a": 1}


def test_get_sse_requires_auth(auth_gateway):
    url, _ = auth_gateway
    resp = httpx.get(url, timeout=10)  # no token on the MCP path
    assert resp.status_code == 401


def test_prm_served_without_token(auth_gateway):
    url, _ = auth_gateway
    base = _base(url)
    # Path-specific form (RFC 9728 Sec. 3.1).
    resp = httpx.get(base + "/.well-known/oauth-protected-resource/mcp", timeout=10)
    assert resp.status_code == 200
    body = resp.json()
    assert body["resource"].endswith("/mcp")
    assert body["bearer_methods_supported"] == ["header"]
    assert "authorization_servers" not in body  # none without the embedded AS
    # Bare form is also served.
    resp2 = httpx.get(base + "/.well-known/oauth-protected-resource", timeout=10)
    assert resp2.status_code == 200


def test_prm_404_when_auth_disabled(gateway):
    url, _ = gateway
    resp = httpx.get(
        _base(url) + "/.well-known/oauth-protected-resource/mcp", timeout=10
    )
    assert resp.status_code == 404


def test_prm_prefix_overmatch_not_served(auth_gateway):
    # A path that merely shares the well-known prefix (".../-resource-evil")
    # must NOT be treated as the metadata endpoint.
    url, _ = auth_gateway
    resp = httpx.get(
        _base(url) + "/.well-known/oauth-protected-resource-evil", timeout=10
    )
    assert resp.status_code == 404
    assert "bearer_methods_supported" not in resp.text


def test_serve_main_rejects_path_with_quote():
    with pytest.raises(SystemExit):
        server.serve_main(["--path", '/m"cp', "--", "true"])


def test_prm_honors_forwarded_headers(auth_gateway):
    url, _ = auth_gateway
    resp = httpx.get(
        _base(url) + "/.well-known/oauth-protected-resource/mcp",
        headers={"X-Forwarded-Proto": "https", "X-Forwarded-Host": "gw.example.org"},
        timeout=10,
    )
    assert resp.json()["resource"] == "https://gw.example.org/mcp"


def test_no_auth_fixture_still_open(gateway):
    # The default fixture has no token: a request without Authorization is 200.
    url, _ = gateway
    _, resp = _init(url)
    assert resp.status_code == 200


def test_sanitize_host():
    assert server._sanitize_host("gw.example.org:8443") == "gw.example.org:8443"
    # quote / CR / LF / space are stripped (header-injection guard)
    assert server._sanitize_host('evil"\r\n host') == "evilhost"


def test_authorized_constant_time_paths():
    # Build a handler instance is heavy; exercise the token compare via a
    # lightweight stand-in object carrying the attributes _authorized reads.
    class Fake:
        auth_token = "tok"
        oauth = None

        def __init__(self, hdr):
            self.headers = {"Authorization": hdr}

    Fake._authorized = server._Handler._authorized
    assert Fake("Bearer tok")._authorized() is True
    assert Fake("Bearer no")._authorized() is False
    assert Fake("")._authorized() is False
    Fake.auth_token = None
    assert Fake("")._authorized() is True


# --- embedded OAuth 2.1 Authorization Server ---

_REDIRECT = "http://127.0.0.1:5555/callback"


@contextlib.contextmanager
def _run(*, auth_token=None, oauth=None):
    """Start a gateway with the given auth config; yield (base_url, registry)."""
    httpd, registry = server.build_server(
        _BACKEND, host="127.0.0.1", port=0, auth_token=auth_token, oauth=oauth
    )
    host, port = httpd.server_address[0], httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://{host}:{port}", registry
    finally:
        httpd.shutdown()
        registry.shutdown_all()
        httpd.server_close()


def _provider(**kw):
    kw.setdefault("public_url", None)
    kw.setdefault("trusted_user_header", None)
    kw.setdefault("dev_user", "alice")
    return server._OAuthProvider(**kw)


@pytest.fixture()
def oauth_gateway():
    """A gateway with the embedded AS enabled and --dev-user=alice."""
    with _run(oauth=_provider()) as (base, registry):
        yield base, registry


def _register(base, redirect=_REDIRECT):
    return httpx.post(
        base + "/register",
        json={
            "client_name": "test",
            "redirect_uris": [redirect],
            "response_types": ["code"],
            "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": "none",
        },
        timeout=10,
    )


def _authorize(
    base,
    client_id,
    challenge,
    *,
    redirect=_REDIRECT,
    state="st-123",
    method="S256",
    response_type="code",
    headers=None,
    drop=None,
    resource=None,
):
    params = {
        "client_id": client_id,
        "response_type": response_type,
        "redirect_uri": redirect,
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": method,
        "resource": resource or base + "/mcp",
    }
    for k in drop or []:
        params.pop(k, None)
    return httpx.get(
        base + "/authorize",
        params=params,
        headers=headers or {},
        follow_redirects=False,
        timeout=10,
    )


def _redirect_params(resp):
    return {
        k: v[0] for k, v in parse_qs(urlsplit(resp.headers["location"]).query).items()
    }


def _token(base, data):
    return httpx.post(base + "/token", data=data, timeout=10)


def _authed_mcp(base, token, mid=1, path="/mcp"):
    """An authenticated MCP call with the given bearer token.

    Uses ``initialize`` so a valid token gets 200 (and opens a session) while
    an invalid one is rejected by the auth gate (401) before session creation —
    exactly the status distinction these tests assert.
    """
    return httpx.post(
        base + path,
        content=json.dumps({"jsonrpc": "2.0", "id": mid, "method": "initialize"}),
        headers={"Authorization": f"Bearer {token}"},
        timeout=10,
    )


def _full_flow(base, redirect=_REDIRECT, headers=None, resource=None):
    cid = _register(base, redirect).json()["client_id"]
    verifier, challenge = client_oauth.generate_pkce()
    az = _authorize(
        base, cid, challenge, redirect=redirect, headers=headers, resource=resource
    )
    assert az.status_code == 302, az.text
    code = _redirect_params(az)["code"]
    tok = _token(
        base,
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect,
            "client_id": cid,
            "code_verifier": verifier,
        },
    )
    return cid, verifier, challenge, code, tok


# -- metadata / registration --


def test_pkce_s256_matches_client():
    # The server transform MUST equal what the client's generate_pkce produced.
    verifier, challenge = client_oauth.generate_pkce()
    assert server._pkce_s256_challenge(verifier) == challenge


def test_as_metadata(oauth_gateway):
    base, _ = oauth_gateway
    md = httpx.get(base + "/.well-known/oauth-authorization-server", timeout=10).json()
    assert md["issuer"].startswith("http://127.0.0.1:")
    assert md["authorization_endpoint"] == md["issuer"] + "/authorize"
    assert md["token_endpoint"] == md["issuer"] + "/token"
    assert md["registration_endpoint"] == md["issuer"] + "/register"
    assert md["response_types_supported"] == ["code"]
    assert md["code_challenge_methods_supported"] == ["S256"]
    assert md["token_endpoint_auth_methods_supported"] == ["none"]


def test_prm_has_authorization_servers_when_oauth(oauth_gateway):
    base, _ = oauth_gateway
    prm = httpx.get(
        base + "/.well-known/oauth-protected-resource/mcp", timeout=10
    ).json()
    assert prm["authorization_servers"] == [prm["resource"].rsplit("/mcp", 1)[0]]


def test_as_metadata_no_iss_flag_for_http_issuer(oauth_gateway):
    """RFC 9207 Sec. 2 requires an https iss; a loopback http issuer must NOT
    advertise iss support (it also never emits iss — see authorize tests)."""
    base, _ = oauth_gateway
    md = httpx.get(base + "/.well-known/oauth-authorization-server", timeout=10).json()
    assert "authorization_response_iss_parameter_supported" not in md


def test_https_issuer_advertises_and_emits_iss():
    """RFC 9207: an https issuer advertises iss support AND echoes iss on the
    authorization redirect (success path), so a multi-AS client can detect
    a mix-up attack."""
    issuer = "https://gw.example.org"
    with _run(oauth=_provider(public_url=issuer)) as (base, _):
        md = httpx.get(
            base + "/.well-known/oauth-authorization-server", timeout=10
        ).json()
        assert md["authorization_response_iss_parameter_supported"] is True
        cid = _register(base).json()["client_id"]
        _, challenge = client_oauth.generate_pkce()
        az = _authorize(base, cid, challenge)
        assert az.status_code == 302, az.text
        params = _redirect_params(az)
        assert params["iss"] == issuer
        assert "code" in params  # success response still carries the code


def test_https_issuer_emits_iss_on_error_redirect():
    """RFC 9207 Sec. 2: iss appears on error authorization responses too."""
    issuer = "https://gw.example.org"
    with _run(oauth=_provider(public_url=issuer)) as (base, _):
        cid = _register(base).json()["client_id"]
        _, challenge = client_oauth.generate_pkce()
        az = _authorize(base, cid, challenge, response_type="token")
        assert az.status_code == 302, az.text
        params = _redirect_params(az)
        assert params["error"] == "unsupported_response_type"
        assert params["iss"] == issuer


def test_register_response_is_no_store(oauth_gateway):
    """RFC 7591 Sec. 3.2.1: the registration response carries no-store."""
    base, _ = oauth_gateway
    r = _register(base)
    assert r.status_code == 201
    assert "no-store" in r.headers.get("cache-control", "")


def test_register_public_client(oauth_gateway):
    base, _ = oauth_gateway
    r = _register(base)
    assert r.status_code == 201
    body = r.json()
    assert isinstance(body["client_id"], str) and body["client_id"]
    assert "client_secret" not in body
    assert body["token_endpoint_auth_method"] == "none"


def test_register_rejects_non_loopback(oauth_gateway):
    base, _ = oauth_gateway
    r = _register(base, redirect="https://evil.example.com/callback")
    assert r.status_code == 400
    # RFC 7591 Sec. 3.2.2: an invalid redirect URI uses the dedicated error code.
    assert r.json()["error"] == "invalid_redirect_uri"


def test_register_missing_redirect_uris_is_client_metadata_error(oauth_gateway):
    """RFC 7591 Sec. 3.2.2: a missing/empty redirect_uris is a STRUCTURAL
    metadata error (invalid_client_metadata), not invalid_redirect_uri."""
    base, _ = oauth_gateway
    r = httpx.post(base + "/register", json={"client_name": "x"}, timeout=10)
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_client_metadata"
    r2 = httpx.post(base + "/register", json={"redirect_uris": []}, timeout=10)
    assert r2.status_code == 400
    assert r2.json()["error"] == "invalid_client_metadata"


def test_register_rejects_non_json(oauth_gateway):
    base, _ = oauth_gateway
    r = httpx.post(base + "/register", content="not json", timeout=10)
    assert r.status_code == 400


# -- full flow + RS --


def test_full_auth_code_flow_and_use_token(oauth_gateway):
    base, _ = oauth_gateway
    cid, verifier, challenge, code, tok = _full_flow(base)
    assert tok.status_code == 200, tok.text
    body = tok.json()
    assert body["token_type"] == "Bearer"
    assert isinstance(body["access_token"], str) and body["access_token"]
    assert body["expires_in"] > 0
    assert body["refresh_token"]
    assert tok.headers.get("cache-control") == "no-store"
    # use the issued token on an MCP request
    auth = {"Authorization": f"Bearer {body['access_token']}"}
    sid, _ = _init(base + "/mcp", headers=auth)
    r = httpx.post(
        base + "/mcp",
        content=json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "echo", "params": {"x": 1}}
        ),
        headers={**auth, "Mcp-Session-Id": sid},
        timeout=10,
    )
    assert r.status_code == 200
    assert r.json()["result"]["echoed"] == {"x": 1}
    # without the token -> 401
    r2 = httpx.post(
        base + "/mcp",
        content=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "echo"}),
        timeout=10,
    )
    assert r2.status_code == 401


def test_redirect_uri_port_agnostic(oauth_gateway):
    # RFC 8252: registered :5555, authorize with :6666 (same scheme/host/path) ok.
    base, _ = oauth_gateway
    cid = _register(base, "http://127.0.0.1:5555/callback").json()["client_id"]
    verifier, challenge = client_oauth.generate_pkce()
    az = _authorize(base, cid, challenge, redirect="http://127.0.0.1:6666/callback")
    assert az.status_code == 302


# -- authorize negatives --


def test_authorize_unknown_client_400_no_redirect(oauth_gateway):
    base, _ = oauth_gateway
    _, challenge = client_oauth.generate_pkce()
    az = _authorize(base, "nope", challenge)
    assert az.status_code == 400  # NOT a redirect (RFC 6749 4.1.2.1)


def test_authorize_bad_redirect_uri_400(oauth_gateway):
    base, _ = oauth_gateway
    cid = _register(base).json()["client_id"]
    _, challenge = client_oauth.generate_pkce()
    az = _authorize(base, cid, challenge, redirect="http://127.0.0.1:5555/evil")
    assert az.status_code == 400


def test_authorize_missing_code_challenge_redirects_error(oauth_gateway):
    base, _ = oauth_gateway
    cid = _register(base).json()["client_id"]
    az = _authorize(base, cid, "x", drop=["code_challenge"])
    assert az.status_code == 302
    p = _redirect_params(az)
    assert p["error"] == "invalid_request"
    assert p["state"] == "st-123"  # state echoed on error


def test_authorize_plain_method_rejected(oauth_gateway):
    base, _ = oauth_gateway
    cid = _register(base).json()["client_id"]
    _, challenge = client_oauth.generate_pkce()
    az = _authorize(base, cid, challenge, method="plain")
    assert az.status_code == 302
    assert _redirect_params(az)["error"] == "invalid_request"


def test_authorize_unsupported_response_type(oauth_gateway):
    base, _ = oauth_gateway
    cid = _register(base).json()["client_id"]
    _, challenge = client_oauth.generate_pkce()
    az = _authorize(base, cid, challenge, response_type="token")
    assert az.status_code == 302
    assert _redirect_params(az)["error"] == "unsupported_response_type"


def test_authorize_fail_closed_without_user():
    # No dev_user, no trusted header: a client-set X-Forwarded-User must NOT
    # authenticate -> access_denied (never mint a code for a spoofed user).
    with _run(oauth=_provider(dev_user=None)) as (base, _):
        cid = _register(base).json()["client_id"]
        _, challenge = client_oauth.generate_pkce()
        az = _authorize(base, cid, challenge, headers={"X-Forwarded-User": "attacker"})
        assert az.status_code == 302
        assert _redirect_params(az)["error"] == "access_denied"


def test_trusted_header_used_when_configured():
    with _run(
        oauth=_provider(dev_user=None, trusted_user_header="X-Forwarded-User")
    ) as (base, _):
        cid = _register(base).json()["client_id"]
        _, challenge = client_oauth.generate_pkce()
        az = _authorize(base, cid, challenge, headers={"X-Forwarded-User": "bob"})
        assert az.status_code == 302
        assert "code" in _redirect_params(az)


# -- token negatives --


def test_token_pkce_mismatch_invalid_grant(oauth_gateway):
    base, _ = oauth_gateway
    cid = _register(base).json()["client_id"]
    _, challenge = client_oauth.generate_pkce()
    az = _authorize(base, cid, challenge)
    code = _redirect_params(az)["code"]
    bad_verifier = "B" * 64
    r = _token(
        base,
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": _REDIRECT,
            "client_id": cid,
            "code_verifier": bad_verifier,
        },
    )
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_grant"


def test_token_code_replay_invalid_grant(oauth_gateway):
    base, _ = oauth_gateway
    cid, verifier, challenge, code, tok = _full_flow(base)
    assert tok.status_code == 200
    # replay the same code
    r = _token(
        base,
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": _REDIRECT,
            "client_id": cid,
            "code_verifier": verifier,
        },
    )
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_grant"


def test_token_redirect_uri_mismatch(oauth_gateway):
    base, _ = oauth_gateway
    cid = _register(base).json()["client_id"]
    verifier, challenge = client_oauth.generate_pkce()
    az = _authorize(base, cid, challenge)
    code = _redirect_params(az)["code"]
    r = _token(
        base,
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://127.0.0.1:9999/callback",
            "client_id": cid,
            "code_verifier": verifier,
        },
    )
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_grant"


def test_token_unsupported_grant(oauth_gateway):
    base, _ = oauth_gateway
    r = _token(base, {"grant_type": "password", "username": "x"})
    assert r.status_code == 400
    assert r.json()["error"] == "unsupported_grant_type"


def test_token_missing_grant(oauth_gateway):
    base, _ = oauth_gateway
    r = _token(base, {"foo": "bar"})
    assert r.status_code == 400


def test_refresh_rotates(oauth_gateway):
    base, _ = oauth_gateway
    cid, verifier, challenge, code, tok = _full_flow(base)
    rt = tok.json()["refresh_token"]
    r = _token(
        base, {"grant_type": "refresh_token", "refresh_token": rt, "client_id": cid}
    )
    assert r.status_code == 200
    assert r.json()["access_token"]
    new_rt = r.json()["refresh_token"]
    assert new_rt and new_rt != rt
    # old refresh token is invalidated (rotation)
    again = _token(
        base, {"grant_type": "refresh_token", "refresh_token": rt, "client_id": cid}
    )
    assert again.status_code == 400


def test_concurrent_token_single_use(oauth_gateway):
    base, _ = oauth_gateway
    cid = _register(base).json()["client_id"]
    verifier, challenge = client_oauth.generate_pkce()
    az = _authorize(base, cid, challenge)
    code = _redirect_params(az)["code"]
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": _REDIRECT,
        "client_id": cid,
        "code_verifier": verifier,
    }
    with ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(lambda _: _token(base, data).status_code, range(8)))
    assert results.count(200) == 1
    assert results.count(400) == 7


def test_issued_token_expires():
    clock = [1000.0]
    prov = _provider(access_ttl=30, now=lambda: clock[0])
    with _run(oauth=prov) as (base, _):
        _, _, _, _, tok = _full_flow(base)
        at = tok.json()["access_token"]
        ok = httpx.post(
            base + "/mcp",
            content=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
            headers={"Authorization": f"Bearer {at}"},
            timeout=10,
        )
        assert ok.status_code == 200
        clock[0] += 100  # advance past TTL
        expired = httpx.post(
            base + "/mcp",
            content=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "echo"}),
            headers={"Authorization": f"Bearer {at}"},
            timeout=10,
        )
        assert expired.status_code == 401


# -- coexistence / disabled --


def test_coexistence_static_and_oauth():
    with _run(auth_token="static-tok", oauth=_provider()) as (base, _):
        # static token authorizes
        r1 = httpx.post(
            base + "/mcp",
            content=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
            headers={"Authorization": "Bearer static-tok"},
            timeout=10,
        )
        assert r1.status_code == 200
        # issued token authorizes
        _, _, _, _, tok = _full_flow(base)
        at = tok.json()["access_token"]
        r2 = httpx.post(
            base + "/mcp",
            content=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "initialize"}),
            headers={"Authorization": f"Bearer {at}"},
            timeout=10,
        )
        assert r2.status_code == 200
        # PRM advertises authorization_servers
        prm = httpx.get(
            base + "/.well-known/oauth-protected-resource/mcp", timeout=10
        ).json()
        assert "authorization_servers" in prm


def _mcp(base, msg, *, token=None, sid=None):
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if sid:
        headers["Mcp-Session-Id"] = sid
    return httpx.post(
        base + "/mcp", content=json.dumps(msg), headers=headers, timeout=10
    )


def test_registry_owner_binding():
    # A session bound to a user is reachable only by that user.
    reg = server.SessionRegistry(_BACKEND)
    try:
        sid, _ = reg.create(owner="alice")
        assert reg.get(sid, "alice") is not None
        assert reg.get(sid, "bob") is None  # bound to alice
        assert reg.get(sid, None) is None  # a static/no-auth request
        assert reg.remove(sid, "bob") is None  # bob cannot tear it down
        assert reg.count == 1
        assert reg.remove(sid, "alice") is not None
        assert reg.count == 0
    finally:
        reg.shutdown_all()


def test_unbound_session_reachable_by_anyone():
    # owner=None (no-auth / static token) -> no per-user binding.
    reg = server.SessionRegistry(_BACKEND)
    try:
        sid, _ = reg.create()
        assert reg.get(sid, None) is not None
        assert reg.get(sid, "anyone") is not None
    finally:
        reg.shutdown_all()


def test_oauth_session_bound_to_owner():
    # End-to-end: a session opened by alice cannot be used or deleted by bob,
    # even though bob holds a valid token (a session id is a capability).
    prov = _provider(trusted_user_header="X-Forwarded-User", dev_user=None)
    with _run(oauth=prov) as (base, _):
        _, _, _, _, tok_a = _full_flow(base, headers={"X-Forwarded-User": "alice"})
        access_a = tok_a.json()["access_token"]
        _, _, _, _, tok_b = _full_flow(base, headers={"X-Forwarded-User": "bob"})
        access_b = tok_b.json()["access_token"]

        r = _mcp(
            base, {"jsonrpc": "2.0", "id": "i", "method": "initialize"}, token=access_a
        )
        assert r.status_code == 200
        sid = r.headers["mcp-session-id"]

        # alice uses her own session
        assert (
            _mcp(
                base,
                {"jsonrpc": "2.0", "id": 1, "method": "echo"},
                token=access_a,
                sid=sid,
            ).status_code
            == 200
        )
        # bob (valid token, different user) presenting alice's sid -> 404
        assert (
            _mcp(
                base,
                {"jsonrpc": "2.0", "id": 2, "method": "echo"},
                token=access_b,
                sid=sid,
            ).status_code
            == 404
        )
        # bob cannot DELETE alice's session either
        assert (
            httpx.request(
                "DELETE",
                base + "/mcp",
                headers={"Authorization": f"Bearer {access_b}", "Mcp-Session-Id": sid},
                timeout=10,
            ).status_code
            == 404
        )
        # alice's session survives bob's probing
        assert (
            _mcp(
                base,
                {"jsonrpc": "2.0", "id": 3, "method": "echo"},
                token=access_a,
                sid=sid,
            ).status_code
            == 200
        )
        # bob's token IS valid (distinct principal): he opens his own session,
        # which pins the 404s above to ownership, not an auth failure.
        rb = _mcp(
            base, {"jsonrpc": "2.0", "id": "ib", "method": "initialize"}, token=access_b
        )
        assert rb.status_code == 200
        assert rb.headers["mcp-session-id"] != sid


def test_oauth_sse_stream_bound_to_owner():
    # The GET SSE path is ownership-checked too: bob cannot open alice's stream.
    prov = _provider(trusted_user_header="X-Forwarded-User", dev_user=None)
    with _run(oauth=prov) as (base, _):
        _, _, _, _, tok_a = _full_flow(base, headers={"X-Forwarded-User": "alice"})
        access_a = tok_a.json()["access_token"]
        _, _, _, _, tok_b = _full_flow(base, headers={"X-Forwarded-User": "bob"})
        access_b = tok_b.json()["access_token"]
        r = _mcp(
            base, {"jsonrpc": "2.0", "id": "i", "method": "initialize"}, token=access_a
        )
        sid = r.headers["mcp-session-id"]
        # bob's GET with alice's sid -> 404 (binding), not a hung stream
        gr = httpx.get(
            base + "/mcp",
            headers={"Authorization": f"Bearer {access_b}", "Mcp-Session-Id": sid},
            timeout=10,
        )
        assert gr.status_code == 404
        # positive control: alice still owns the session
        assert (
            _mcp(
                base,
                {"jsonrpc": "2.0", "id": 1, "method": "echo"},
                token=access_a,
                sid=sid,
            ).status_code
            == 200
        )


def test_refreshed_token_keeps_session_ownership():
    # A rotated (refreshed) access token is the same principal and still owns
    # the session opened with the original token.
    prov = _provider(trusted_user_header="X-Forwarded-User", dev_user=None)
    with _run(oauth=prov) as (base, _):
        cid, _, _, _, tok = _full_flow(base, headers={"X-Forwarded-User": "alice"})
        access1 = tok.json()["access_token"]
        refresh = tok.json()["refresh_token"]
        r = _mcp(
            base, {"jsonrpc": "2.0", "id": "i", "method": "initialize"}, token=access1
        )
        sid = r.headers["mcp-session-id"]
        tok2 = _token(
            base,
            {
                "grant_type": "refresh_token",
                "refresh_token": refresh,
                "client_id": cid,
            },
        )
        access2 = tok2.json()["access_token"]
        assert access2 and access2 != access1
        assert (
            _mcp(
                base,
                {"jsonrpc": "2.0", "id": 1, "method": "echo"},
                token=access2,
                sid=sid,
            ).status_code
            == 200
        )


def test_oauth_user_cannot_ride_static_session():
    # The fixed direction: on a static + OAuth gateway, a static-token session
    # is bound to the static principal — an OAuth user cannot ride or DELETE it.
    prov = _provider(trusted_user_header="X-Forwarded-User", dev_user=None)
    with _run(auth_token="static-tok", oauth=prov) as (base, _):
        r = _mcp(
            base,
            {"jsonrpc": "2.0", "id": "i", "method": "initialize"},
            token="static-tok",
        )
        assert r.status_code == 200
        sid = r.headers["mcp-session-id"]
        _, _, _, _, tok_a = _full_flow(base, headers={"X-Forwarded-User": "alice"})
        access_a = tok_a.json()["access_token"]
        assert (
            _mcp(
                base,
                {"jsonrpc": "2.0", "id": 1, "method": "echo"},
                token=access_a,
                sid=sid,
            ).status_code
            == 404
        )
        assert (
            httpx.request(
                "DELETE",
                base + "/mcp",
                headers={"Authorization": f"Bearer {access_a}", "Mcp-Session-Id": sid},
                timeout=10,
            ).status_code
            == 404
        )
        # the static session itself still works
        assert (
            _mcp(
                base,
                {"jsonrpc": "2.0", "id": 2, "method": "echo"},
                token="static-tok",
                sid=sid,
            ).status_code
            == 200
        )


def test_static_token_cannot_ride_oauth_session():
    # On a static + OAuth gateway, a valid static token is a different (null)
    # principal: it must not route into or DELETE an OAuth-owned session.
    prov = _provider(trusted_user_header="X-Forwarded-User", dev_user=None)
    with _run(auth_token="static-tok", oauth=prov) as (base, _):
        _, _, _, _, tok_a = _full_flow(base, headers={"X-Forwarded-User": "alice"})
        access_a = tok_a.json()["access_token"]
        r = _mcp(
            base, {"jsonrpc": "2.0", "id": "i", "method": "initialize"}, token=access_a
        )
        assert r.status_code == 200
        sid = r.headers["mcp-session-id"]
        # the static token authenticates but is not alice -> 404 on her session
        assert (
            _mcp(
                base,
                {"jsonrpc": "2.0", "id": 1, "method": "echo"},
                token="static-tok",
                sid=sid,
            ).status_code
            == 404
        )
        assert (
            httpx.request(
                "DELETE",
                base + "/mcp",
                headers={"Authorization": "Bearer static-tok", "Mcp-Session-Id": sid},
                timeout=10,
            ).status_code
            == 404
        )
        # alice's session survives
        assert (
            _mcp(
                base,
                {"jsonrpc": "2.0", "id": 2, "method": "echo"},
                token=access_a,
                sid=sid,
            ).status_code
            == 200
        )


def test_as_endpoints_404_when_disabled(gateway):
    url, _ = gateway
    base = _base(url)
    for p in ("/.well-known/oauth-authorization-server", "/authorize"):
        assert httpx.get(base + p, timeout=10).status_code == 404
    for p in ("/register", "/token"):
        assert httpx.post(base + p, content="{}", timeout=10).status_code == 404


# -- issuer pinning --


def test_public_url_pins_issuer():
    with _run(oauth=_provider(public_url="https://gw.example.org")) as (base, _):
        md = httpx.get(
            base + "/.well-known/oauth-authorization-server", timeout=10
        ).json()
        assert md["issuer"] == "https://gw.example.org"
        assert md["authorization_endpoint"] == "https://gw.example.org/authorize"
        prm = httpx.get(
            base + "/.well-known/oauth-protected-resource/mcp", timeout=10
        ).json()
        assert prm["authorization_servers"] == ["https://gw.example.org"]


# -- path-scoped issuer (#245): multiple --enable-oauth backends behind one host --

_PREFIXED = "https://gw.example.org/team-a"


def test_path_scoped_as_metadata_root_inserted():
    """A path-scoped issuer serves AS metadata at the RFC 8414 Sec. 3.1
    root-inserted location, advertising prefixed endpoints; the bare-origin
    location 404s so two backends never collide there."""
    with _run(oauth=_provider(public_url=_PREFIXED)) as (base, _):
        # Root-inserted well-known: /.well-known/oauth-authorization-server/team-a
        md = httpx.get(
            base + "/.well-known/oauth-authorization-server/team-a", timeout=10
        ).json()
        assert md["issuer"] == _PREFIXED
        assert md["authorization_endpoint"] == _PREFIXED + "/authorize"
        assert md["token_endpoint"] == _PREFIXED + "/token"
        assert md["registration_endpoint"] == _PREFIXED + "/register"
        # The bare-origin AS metadata path must NOT serve this backend.
        assert (
            httpx.get(
                base + "/.well-known/oauth-authorization-server", timeout=10
            ).status_code
            == 404
        )


def test_path_scoped_prm_root_inserted():
    """PRM is root-inserted with the full resource path (prefix + mcp_path),
    byte-symmetric with the client's _build_well_known_url."""
    with _run(oauth=_provider(public_url=_PREFIXED)) as (base, _):
        prm = httpx.get(
            base + "/.well-known/oauth-protected-resource/team-a/mcp", timeout=10
        ).json()
        assert prm["resource"] == _PREFIXED + "/mcp"
        assert prm["authorization_servers"] == [_PREFIXED]


def test_path_scoped_bare_as_endpoints_404():
    """With a prefix pinned, the bare-origin AS endpoints 404 (isolation)."""
    with _run(oauth=_provider(public_url=_PREFIXED)) as (base, _):
        assert httpx.get(base + "/authorize", timeout=10).status_code == 404
        assert (
            httpx.post(base + "/register", content="{}", timeout=10).status_code == 404
        )
        assert httpx.post(base + "/token", content="x=1", timeout=10).status_code == 404
        # The MCP endpoint also lives under the prefix now.
        assert httpx.post(base + "/mcp", content="{}", timeout=10).status_code == 404


def test_path_scoped_full_flow():
    """End-to-end under a path prefix: DCR -> PKCE authorize -> token -> MCP."""
    prefix = "/team-a"
    with _run(oauth=_provider(public_url=_PREFIXED)) as (base, _):
        # DCR under the prefix.
        cid = httpx.post(
            base + prefix + "/register",
            json={
                "client_name": "test",
                "redirect_uris": [_REDIRECT],
                "response_types": ["code"],
                "grant_types": ["authorization_code", "refresh_token"],
                "token_endpoint_auth_method": "none",
            },
            timeout=10,
        ).json()["client_id"]
        verifier, challenge = client_oauth.generate_pkce()
        az = httpx.get(
            base + prefix + "/authorize",
            params={
                "client_id": cid,
                "response_type": "code",
                "redirect_uri": _REDIRECT,
                "state": "st-1",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "resource": _PREFIXED + "/mcp",
            },
            follow_redirects=False,
            timeout=10,
        )
        assert az.status_code == 302, az.text
        code = _redirect_params(az)["code"]
        tok = httpx.post(
            base + prefix + "/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": _REDIRECT,
                "client_id": cid,
                "code_verifier": verifier,
            },
            timeout=10,
        ).json()
        access = tok["access_token"]
        # The issued token authorizes a real MCP call at the prefixed path.
        r = httpx.post(
            base + prefix + "/mcp",
            content=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
            headers={"Authorization": f"Bearer {access}"},
            timeout=10,
        )
        assert r.status_code == 200
        # An unauthenticated prefixed MCP call is challenged with the
        # root-inserted PRM hint.
        chal = httpx.post(
            base + prefix + "/mcp",
            content=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "echo"}),
            timeout=10,
        )
        assert chal.status_code == 401
        assert (
            "/.well-known/oauth-protected-resource/team-a/mcp"
            in chal.headers["WWW-Authenticate"]
        )


def test_two_path_scoped_backends_do_not_collide():
    """Two prefixes route to disjoint AS-metadata / endpoint paths."""
    a = "https://gw.example.org/team-a"
    b = "https://gw.example.org/team-b"
    with _run(oauth=_provider(public_url=a)) as (base_a, _):
        with _run(oauth=_provider(public_url=b)) as (base_b, _):
            # Each backend answers only at its own root-inserted metadata path.
            assert (
                httpx.get(
                    base_a + "/.well-known/oauth-authorization-server/team-a",
                    timeout=10,
                ).json()["issuer"]
                == a
            )
            assert (
                httpx.get(
                    base_a + "/.well-known/oauth-authorization-server/team-b",
                    timeout=10,
                ).status_code
                == 404
            )
            assert (
                httpx.get(
                    base_b + "/.well-known/oauth-authorization-server/team-b",
                    timeout=10,
                ).json()["issuer"]
                == b
            )
            assert (
                httpx.get(
                    base_b + "/.well-known/oauth-authorization-server/team-a",
                    timeout=10,
                ).status_code
                == 404
            )


def test_normalize_public_url():
    # A bare origin is unchanged (legacy behavior).
    assert (
        server._normalize_public_url("https://gw.example.org")
        == "https://gw.example.org"
    )
    assert (
        server._normalize_public_url("http://127.0.0.1:8080") == "http://127.0.0.1:8080"
    )
    # A path is RETAINED as the issuer prefix (#245), trailing slash stripped.
    assert (
        server._normalize_public_url("https://gw.example.org/team-a")
        == "https://gw.example.org/team-a"
    )
    assert (
        server._normalize_public_url("https://gw.example.org/team-a/")
        == "https://gw.example.org/team-a"
    )
    assert (
        server._normalize_public_url("https://gw.example.org/a/b")
        == "https://gw.example.org/a/b"
    )
    # A bare host with only a trailing slash collapses to the bare origin.
    assert (
        server._normalize_public_url("https://gw.example.org/")
        == "https://gw.example.org"
    )
    # canonicalization: lowercase host, drop explicit default port, keep path
    assert (
        server._normalize_public_url("https://EXAMPLE.com:443/x")
        == "https://example.com/x"
    )
    assert server._normalize_public_url("http://LOCALHOST:80") == "http://localhost"
    for bad in (
        "ftp://h",
        "https://",
        'https://h"x',
        "https://user@h",
        "http://gw.example.org",  # non-loopback http is rejected
        "https://gw.example.org/a?q=1",  # query forbidden in an issuer
        "https://gw.example.org/a#f",  # fragment forbidden in an issuer
        "https://gw.example.org/../admin",  # traversal segment rejected
        "https://gw.example.org/a/../b",  # interior traversal rejected
        "https://gw.example.org/a//b",  # empty segment rejected
        "https://gw.example.org/a/./b",
    ):  # "." segment rejected
        with pytest.raises(ValueError):
            server._normalize_public_url(bad)


# -- CLI flag validation (error paths return before serve() blocks) --


def test_serve_main_dev_user_requires_oauth():
    with pytest.raises(SystemExit):
        server.serve_main(["--dev-user", "x", "--", "true"])


def test_serve_main_trusted_user_header_requires_oauth(capsys):
    """#504: without --enable-oauth nothing reads the header, so the flag
    must be refused rather than leave the gateway open."""
    with pytest.raises(SystemExit):
        server.serve_main(["--trusted-user-header", "X-Forwarded-User", "--", "true"])
    assert "--trusted-user-header requires --enable-oauth" in capsys.readouterr().err


@pytest.mark.parametrize("name", ["", "X User", "X:User", "X\tUser", "X\u00e9"])
def test_serve_main_trusted_user_header_must_be_a_token(capsys, name):
    """#504: an empty or non-token name is refused (RFC 9110 Sec. 5.1)."""
    with pytest.raises(SystemExit):
        server.serve_main(
            ["--enable-oauth", "--trusted-user-header", name, "--", "true"]
        )
    assert "must be a valid header name" in capsys.readouterr().err


def test_serve_main_bad_public_url():
    with pytest.raises(SystemExit):
        server.serve_main(
            [
                "--enable-oauth",
                "--public-url",
                "ftp://x",
                "--dev-user",
                "a",
                "--",
                "true",
            ]
        )


def test_serve_main_bad_trusted_header():
    with pytest.raises(SystemExit):
        server.serve_main(
            ["--enable-oauth", "--trusted-user-header", "bad header", "--", "true"]
        )


def test_serve_main_allow_redirect_uri_requires_oauth():
    with pytest.raises(SystemExit):
        server.serve_main(["--allow-redirect-uri", _ALLOWED_HTTPS, "--", "true"])


def test_serve_main_bad_allow_redirect_uri():
    with pytest.raises(SystemExit):
        server.serve_main(
            [
                "--enable-oauth",
                "--dev-user",
                "a",
                "--allow-redirect-uri",
                "http://not-https.example/cb",
                "--",
                "true",
            ]
        )


# -- real-client interop: drive mcp_stdio.oauth.ensure_token end to end --


def test_real_client_ensure_token(monkeypatch, tmp_path):
    # Point the client token store at a temp dir (no touching real ~/.config).
    from mcp_stdio import token_store

    monkeypatch.setattr(token_store, "_STORE_DIR", tmp_path)
    monkeypatch.setattr(token_store, "_STORE_FILE", tmp_path / "tokens.json")
    monkeypatch.setattr(token_store, "_LEGACY_STORE_DIR", tmp_path / "legacy")
    monkeypatch.setattr(
        token_store, "_LEGACY_STORE_FILE", tmp_path / "legacy" / "tokens.json"
    )

    with _run(oauth=_provider(dev_user="alice")) as (base, _):
        # The client opens a browser at auth_url then waits for its loopback
        # callback. Simulate the browser in a BACKGROUND thread (a synchronous
        # GET would deadlock: the callback server's serve() thread starts only
        # AFTER webbrowser.open returns).
        def fake_open(auth_url):
            def drive():
                r = httpx.get(auth_url, follow_redirects=False, timeout=10)
                if r.status_code == 302:
                    httpx.get(r.headers["location"], timeout=10)

            threading.Thread(target=drive, daemon=True).start()

        monkeypatch.setattr(client_oauth.webbrowser, "open", fake_open)

        with httpx.Client(timeout=10) as client:
            td = client_oauth.ensure_token(base + "/mcp", client, timeout=15)
        assert td.access_token
        # the obtained token authorizes a real MCP call
        r = httpx.post(
            base + "/mcp",
            content=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
            headers={"Authorization": f"Bearer {td.access_token}"},
            timeout=10,
        )
        assert r.status_code == 200


# --- adversarial-review fixes ---


def test_store_cap_is_a_hard_bound(monkeypatch):
    # GC frees only expired entries; the cap must still bound live tokens.
    monkeypatch.setattr(server, "_STORE_CAP", 5)
    prov = _provider()
    for i in range(30):
        prov._issue(f"u{i}", "c", "", None)
    assert len(prov._access) <= 5
    assert len(prov._refresh) <= 5


def test_evicted_access_token_is_tombstoned(monkeypatch):
    # #433: cap-eviction of `access` must tombstone into `consumed_access` so
    # a genuinely concurrent Firestore writer's stale local view can't
    # resurrect it via the merge's tombstone filter. Safe only because
    # consumed_access has no validation-path reader -- see the next test for
    # why refresh/codes eviction must NOT get the same treatment.
    monkeypatch.setattr(server, "_STORE_CAP", 5)
    prov = _provider()
    for i in range(30):
        prov._issue(f"u{i}", "c", "", None)
    assert len(prov._access) <= 5
    assert len(prov._consumed_access) > 0


def test_access_eviction_tombstone_survives_mixed_consumed_access(monkeypatch):
    # code-review finding on PR #436: consumed_access is itself one of the
    # `stores` capped in the SAME loop that tombstones an access eviction
    # into it. If consumed_access is already holding longer-lived tombstones
    # (e.g. from _revoke_family_locked, whose expires_at is the revoked
    # token's own real expiry, not necessarily soon) and victim selection
    # were by expires_at, the brand-new -- and typically soonest-expiring,
    # since cap eviction picks the soonest-expiring live access token --
    # tombstone could be evicted right back out in the very same _issue()
    # call, defeating the protection before a concurrent writer ever gets a
    # chance to observe it. Victim selection for consumed_access must be by
    # consumed_at (write recency) so the just-written entry, always the
    # newest, is never the minimum.
    monkeypatch.setattr(server, "_STORE_CAP", 3)
    prov = _provider()
    now = prov._now()
    # Pre-fill consumed_access to cap-1 with long-lived, old tombstones, all
    # eviction-origin (isolating this test to the same-pass FIFO ordering
    # question -- see the two tests below for the separate origin-priority
    # question).
    prov._consumed_access = {
        "old-tombstone-1": {
            "family": "f1",
            "consumed_at": now - 1000,
            "expires_at": now + 100_000,
            "origin": "eviction",
        },
        "old-tombstone-2": {
            "family": "f1",
            "consumed_at": now - 900,
            "expires_at": now + 100_000,
            "origin": "eviction",
        },
    }
    # Fill access to cap with soon-expiring tokens so the next _issue() call
    # evicts one -- the eviction's own expires_at is far sooner than the
    # pre-existing tombstones above.
    prov._access = {
        f"soon-expiring-{i}": {
            "user": f"u{i}",
            "client_id": "c",
            "scope": "",
            "resource": None,
            "family": None,
            "expires_at": now + 10 + i,
        }
        for i in range(3)
    }
    prov._refresh = {}

    status, tok = prov._issue("new-user", "c", "", None)
    assert status == 200

    evicted_key = "soon-expiring-0"  # smallest expires_at among the three
    assert evicted_key not in prov._access
    assert evicted_key in prov._consumed_access, (
        "the just-evicted access token's tombstone was itself evicted in "
        "the same _issue() call -- protection defeated same-pass"
    )


def test_consumed_access_eviction_spares_revocation_tombstones(monkeypatch):
    # ai-review R2F1 on PR #436: plain FIFO-by-consumed_at treats a
    # security-critical revocation tombstone (_revoke_family_locked flagged
    # this credential compromised) the same as a merely load-driven eviction
    # tombstone. If the revocation tombstone happens to be older, pure FIFO
    # evicts it first to make room for newer eviction tombstones -- letting
    # a stale concurrent Firestore writer resurrect a token that MUST stay
    # dead. Eviction-origin entries must always be preferred as victims over
    # revocation-origin ones, regardless of relative age.
    monkeypatch.setattr(server, "_STORE_CAP", 4)
    prov = _provider()
    now = prov._now()
    # consumed_access starts at cap-1 (3): the access eviction below adds
    # exactly one more, tipping it to cap and evicting exactly one victim.
    prov._consumed_access = {
        "revoked-token": {
            "family": "compromised-family",
            "consumed_at": now - 1000,  # oldest of the three
            "expires_at": now + 100_000,
            "origin": "revocation",
        },
        "capacity-evicted-1": {
            "family": None,
            "consumed_at": now - 500,
            "expires_at": now + 500,
            "origin": "eviction",
        },
        "capacity-evicted-2": {
            "family": None,
            "consumed_at": now - 400,
            "expires_at": now + 500,
            "origin": "eviction",
        },
    }
    prov._access = {
        f"soon-expiring-{i}": {
            "user": f"u{i}",
            "client_id": "c",
            "scope": "",
            "resource": None,
            "family": None,
            "expires_at": now + 10 + i,
        }
        for i in range(4)
    }
    prov._refresh = {}

    status, tok = prov._issue("new-user", "c", "", None)
    assert status == 200

    assert "revoked-token" in prov._consumed_access, (
        "a security-critical revocation tombstone was evicted ahead of a "
        "merely load-driven eviction tombstone"
    )
    # The oldest eviction-origin entry is the one that made way, not the
    # revocation-origin entry despite being newer.
    assert "capacity-evicted-1" not in prov._consumed_access
    assert "capacity-evicted-2" in prov._consumed_access


def test_legacy_originless_consumed_access_entry_defaults_to_revocation(monkeypatch):
    # ai-review R3F1 on PR #436: before this PR, _revoke_family_locked was
    # the ONLY writer of consumed_access, so any entry loaded from an older
    # deployment's Firestore document with no "origin" key IS a revocation
    # tombstone -- it predates the field, not the security signal. Treating
    # it as eviction-priority (evictable first) would misclassify it as
    # expendable capacity housekeeping and let it be discarded ahead of a
    # genuinely newer, merely load-driven eviction tombstone.
    monkeypatch.setattr(server, "_STORE_CAP", 4)
    prov = _provider()
    now = prov._now()
    prov._consumed_access = {
        "legacy-revocation": {  # no "origin" key -- written by pre-#436 code
            "family": "compromised-family",
            "consumed_at": now - 1000,  # oldest of the three
            "expires_at": now + 100_000,
        },
        "capacity-evicted-1": {
            "family": None,
            "consumed_at": now - 500,
            "expires_at": now + 500,
            "origin": "eviction",
        },
        "capacity-evicted-2": {
            "family": None,
            "consumed_at": now - 400,
            "expires_at": now + 500,
            "origin": "eviction",
        },
    }
    prov._access = {
        f"soon-expiring-{i}": {
            "user": f"u{i}",
            "client_id": "c",
            "scope": "",
            "resource": None,
            "family": None,
            "expires_at": now + 10 + i,
        }
        for i in range(4)
    }
    prov._refresh = {}

    status, tok = prov._issue("new-user", "c", "", None)
    assert status == 200

    assert "legacy-revocation" in prov._consumed_access, (
        "an origin-less legacy revocation tombstone was misclassified as "
        "eviction-priority and evicted ahead of a newer capacity tombstone"
    )
    assert "capacity-evicted-1" not in prov._consumed_access
    assert "capacity-evicted-2" in prov._consumed_access


def test_evicted_refresh_token_is_not_tombstoned(monkeypatch):
    # #433: refresh/codes eviction must stay a bare delete. consumed_refresh
    # doubles as _token_refresh's replay-detection state, so tombstoning an
    # ordinary capacity-driven eviction there would let load be misread as
    # theft and trigger a bogus _revoke_family_locked against an innocent
    # client still holding that (evicted, not compromised) refresh token.
    monkeypatch.setattr(server, "_STORE_CAP", 5)
    prov = _provider()
    for i in range(30):
        prov._issue(f"u{i}", "c", "", None)
    assert len(prov._refresh) <= 5
    assert len(prov._consumed_refresh) == 0


def test_client_cap_recycles_not_bricks(monkeypatch):
    # /register must never permanently lock out: at the cap the oldest client
    # is recycled rather than rejected.
    monkeypatch.setattr(server, "_CLIENT_CAP", 3)
    prov = _provider()
    last = None
    for i in range(8):
        status, body = prov.register(
            json.dumps(
                {"redirect_uris": [f"http://127.0.0.1:{1000 + i}/callback"]}
            ).encode()
        )
        assert status == 201, body
        last = body["client_id"]
    assert len(prov._clients) <= 3
    assert last in prov._clients  # newest registration survives


def test_redirect_key_rejects_query_userinfo_fragment():
    assert server._redirect_key("http://127.0.0.1:5/cb") == ("http", "127.0.0.1", "/cb")
    assert server._redirect_key("http://127.0.0.1:5/cb?next=x") is None
    assert server._redirect_key("http://u:p@127.0.0.1:5/cb") is None
    assert server._redirect_key("http://127.0.0.1:5/cb#frag") is None
    assert server._redirect_key("https://127.0.0.1:5/cb") is None
    assert server._redirect_key("http://evil.example.com/cb") is None


def test_register_rejects_query_bearing_redirect(oauth_gateway):
    base, _ = oauth_gateway
    r = _register(base, redirect="http://127.0.0.1:5555/callback?next=x")
    assert r.status_code == 400
    # RFC 7591 Sec. 3.2.2: an invalid redirect URI uses the dedicated error code.
    assert r.json()["error"] == "invalid_redirect_uri"


# -- --allow-redirect-uri: exact-match remote HTTPS callback --

_ALLOWED_HTTPS = "https://claude.example/api/mcp/auth_callback"


def test_validate_allowed_redirect_uri_accepts_https_rejects_bad():
    assert server._validate_allowed_redirect_uri(_ALLOWED_HTTPS) == _ALLOWED_HTTPS
    for bad in (
        "http://claude.example/api/mcp/auth_callback",  # not https
        "https://u:p@claude.example/cb",  # userinfo
        "https://claude.example/cb#frag",  # fragment
        "https://claude.example/cb?next=x",  # query (see test below for why)
        "https:///cb",  # missing host
        "https://claude.example/cb\r\nX-Injected: 1",  # CR/LF
        "https://[::1/cb",  # malformed IPv6 host -> urlsplit itself raises
    ):
        with pytest.raises(ValueError, match=re.escape(repr(bad))):
            server._validate_allowed_redirect_uri(bad)


def test_validate_allowed_redirect_uri_rejects_query_to_prevent_double_question_mark():
    """A query-bearing allowlisted redirect_uri would make authorize()'s
    `redirect_uri + "?" + urlencode(query)` produce a malformed double-"?"
    Location, silently swallowing `code` into the tail of the existing
    query's last value instead of its own parameter -- the same failure mode
    _redirect_key() already guards against on the loopback path."""
    with pytest.raises(ValueError):
        server._validate_allowed_redirect_uri("https://claude.example/cb?evil=1")


def test_match_key_exact_is_independent_of_loopback():
    allowed = frozenset({_ALLOWED_HTTPS})
    # loopback still resolves through _redirect_key, unaffected by the allowlist
    assert server._match_key("http://127.0.0.1:5/cb", allowed) == (
        "loopback",
        "http",
        "127.0.0.1",
        "/cb",
    )
    # the exact allowlisted URI matches
    assert server._match_key(_ALLOWED_HTTPS, allowed) == ("exact", _ALLOWED_HTTPS)
    # a non-allowlisted https URL does not, even though it "looks" similar
    assert server._match_key("https://claude.example/other", allowed) is None
    assert (
        server._match_key(
            "https://claude.example.evil.com/api/mcp/auth_callback", allowed
        )
        is None
    )
    assert server._match_key(_ALLOWED_HTTPS + ":443", allowed) is None
    assert server._match_key(_ALLOWED_HTTPS + "/", allowed) is None


def test_register_accepts_allowlisted_https_redirect():
    with _run(oauth=_provider(allowed_redirect_uris=frozenset({_ALLOWED_HTTPS}))) as (
        base,
        _,
    ):
        r = _register(base, redirect=_ALLOWED_HTTPS)
        assert r.status_code == 201, r.text


def test_register_still_rejects_non_allowlisted_https_redirect():
    with _run(oauth=_provider(allowed_redirect_uris=frozenset({_ALLOWED_HTTPS}))) as (
        base,
        _,
    ):
        r = _register(base, redirect="https://evil.example.com/callback")
        assert r.status_code == 400
        assert r.json()["error"] == "invalid_redirect_uri"


def test_register_logs_rejected_redirect_uri(capsys):
    """#286: a rejected DCR redirect_uri is logged so an operator can see exactly
    what to allowlist -- the wire response is only an opaque 400."""
    prov = _provider(allowed_redirect_uris=frozenset({_ALLOWED_HTTPS}))
    rejected = "https://evil.example.com/callback"
    status, body = prov.register(json.dumps({"redirect_uris": [rejected]}).encode())
    assert status == 400
    assert body["error"] == "invalid_redirect_uri"
    err = capsys.readouterr().err
    assert "rejected DCR redirect_uri" in err
    assert rejected in err


def test_rejected_redirect_uri_log_is_crlf_safe(capsys):
    """#286: a CR/LF-bearing redirect_uri is escaped (repr), so it cannot forge a
    second log line (log injection)."""
    prov = _provider()
    status, _ = prov.register(
        json.dumps(
            {"redirect_uris": ["https://evil.example/a\r\nINJECTED line"]}
        ).encode()
    )
    assert status == 400
    err = capsys.readouterr().err
    injected_lines = [ln for ln in err.splitlines() if "INJECTED" in ln]
    # The raw newline is escaped, so INJECTED stays on the warning line rather
    # than starting a forged line of its own.
    assert injected_lines
    assert all("rejected DCR redirect_uri" in ln for ln in injected_lines)


def test_authorize_logs_rejected_redirect_uri(capsys):
    """#286: the /authorize path also logs a rejected redirect_uri (registered a
    client, then authorized with a different, non-allowlisted redirect_uri)."""
    prov = _provider()
    status, reg = prov.register(json.dumps({"redirect_uris": [_REDIRECT]}).encode())
    assert status == 201
    capsys.readouterr()  # drop registration output
    mismatched = "https://evil.example.com/callback"
    out = prov.authorize(
        {
            "client_id": reg["client_id"],
            "response_type": "code",
            "redirect_uri": mismatched,
            "code_challenge": "x",
            "code_challenge_method": "S256",
        },
        "alice",
        "https://gw.example",
    )
    assert out["kind"] == "bad_request"
    err = capsys.readouterr().err
    assert "rejected authorize redirect_uri" in err
    assert mismatched in err


def test_authorize_and_token_exchange_succeed_for_allowlisted_https_redirect():
    with _run(oauth=_provider(allowed_redirect_uris=frozenset({_ALLOWED_HTTPS}))) as (
        base,
        _,
    ):
        cid, verifier, challenge, code, tok = _full_flow(base, redirect=_ALLOWED_HTTPS)
        assert tok.status_code == 200, tok.text
        assert tok.json()["access_token"]


def test_authorize_rejects_lookalike_of_allowlisted_https_redirect():
    with _run(oauth=_provider(allowed_redirect_uris=frozenset({_ALLOWED_HTTPS}))) as (
        base,
        _,
    ):
        cid = _register(base, redirect=_ALLOWED_HTTPS).json()["client_id"]
        _, challenge = client_oauth.generate_pkce()
        for lookalike in (
            "https://claude.example.evil.com/api/mcp/auth_callback",  # host lookalike
            _ALLOWED_HTTPS + ":443",  # explicit default port, not byte-identical
            _ALLOWED_HTTPS + "/",  # trailing slash
            _ALLOWED_HTTPS.replace("https://", "http://"),  # scheme downgrade
        ):
            az = _authorize(base, cid, challenge, redirect=lookalike)
            assert az.status_code == 400, f"{lookalike!r} unexpectedly accepted"


def test_refresh_wrong_client_id_preserves_token(oauth_gateway):
    base, _ = oauth_gateway
    cid, _, _, _, tok = _full_flow(base)
    rt = tok.json()["refresh_token"]
    # a wrong client_id must be rejected WITHOUT destroying the valid token
    bad = _token(
        base, {"grant_type": "refresh_token", "refresh_token": rt, "client_id": "wrong"}
    )
    assert bad.status_code == 400 and bad.json()["error"] == "invalid_grant"
    good = _token(
        base, {"grant_type": "refresh_token", "refresh_token": rt, "client_id": cid}
    )
    assert good.status_code == 200


def test_token_missing_grant_is_invalid_request(oauth_gateway):
    base, _ = oauth_gateway
    r = _token(base, {"foo": "bar"})
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_request"


def test_401_hint_uses_pinned_issuer():
    with _run(oauth=_provider(public_url="https://gw.example.org")) as (base, _):
        r = httpx.post(
            base + "/mcp",
            content=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "echo"}),
            timeout=10,
        )
        assert r.status_code == 401
        assert (
            'resource_metadata="https://gw.example.org/.well-known/'
            'oauth-protected-resource/mcp"'
        ) in r.headers["www-authenticate"]


def test_redact_query():
    out = server._redact_query('"GET /authorize?state=SECRET&x=1 HTTP/1.1" 302 -')
    assert out == '"GET /authorize?<redacted> HTTP/1.1" 302 -'
    assert "SECRET" not in out
    # absolute-form request target (RFC 7230, e.g. via a forwarding proxy) too
    out2 = server._redact_query(
        '"GET http://gw.example.org/authorize?state=SECRET&code=ABC HTTP/1.1" 404 -'
    )
    assert out2 == '"GET http://gw.example.org/authorize?<redacted> HTTP/1.1" 404 -'
    assert "SECRET" not in out2 and "ABC" not in out2
    # a query-less line is unchanged
    assert (
        server._redact_query('"POST /mcp HTTP/1.1" 200 -')
        == '"POST /mcp HTTP/1.1" 200 -'
    )


def test_concurrent_refresh_single_use(oauth_gateway):
    # The same refresh token submitted concurrently must rotate exactly once.
    base, _ = oauth_gateway
    cid, _, _, _, tok = _full_flow(base)
    rt = tok.json()["refresh_token"]
    data = {"grant_type": "refresh_token", "refresh_token": rt, "client_id": cid}
    with ThreadPoolExecutor(max_workers=8) as ex:
        codes = list(ex.map(lambda _: _token(base, data).status_code, range(8)))
    assert codes.count(200) == 1
    assert codes.count(400) == 7


def test_refresh_token_expires():
    clock = [1000.0]
    prov = _provider(refresh_ttl=50, now=lambda: clock[0])
    with _run(oauth=prov) as (base, _):
        cid, _, _, _, tok = _full_flow(base)
        rt = tok.json()["refresh_token"]
        clock[0] += 100  # advance past refresh_ttl
        r = _token(
            base, {"grant_type": "refresh_token", "refresh_token": rt, "client_id": cid}
        )
        assert r.status_code == 400
        assert r.json()["error"] == "invalid_grant"


# -- RFC 6750 invalid_token challenge (audit fix A) --


def test_invalid_token_challenge_has_error(oauth_gateway):
    """RFC 6750 Sec. 3.1: a presented-but-invalid bearer token yields
    error="invalid_token" in the challenge."""
    base, _ = oauth_gateway
    r = _authed_mcp(base, "bogus-token")
    assert r.status_code == 401
    wa = r.headers.get("www-authenticate", "")
    assert 'error="invalid_token"' in wa
    assert "resource_metadata=" in wa


def test_no_token_challenge_omits_error(oauth_gateway):
    """RFC 6750 Sec. 3: with NO token presented, the error attribute is omitted
    (the bare challenge is how the client learns to authenticate)."""
    base, _ = oauth_gateway
    r = _post(base + "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "echo"})
    assert r.status_code == 401
    wa = r.headers.get("www-authenticate", "")
    assert "error=" not in wa
    assert "resource_metadata=" in wa


# -- RFC 8707 / MCP audience binding (audit fix H) --


def test_validate_access_token_audience():
    """A token minted for resource A is rejected when guarding resource B."""
    prov = _provider()
    _, body = prov._issue("u", "c", "", "https://api.example.com/mcp", family="f")
    token = body["access_token"]
    assert prov.validate_access_token(token, "https://api.example.com/mcp") is True
    # trailing-slash difference tolerated
    assert prov.validate_access_token(token, "https://api.example.com/mcp/") is True
    # a different audience is rejected even though the token is live
    assert prov.validate_access_token(token, "https://other.example.com/mcp") is False
    # no expected resource supplied -> lenient (back-compat)
    assert prov.validate_access_token(token, None) is True


def test_validate_access_token_no_audience_binding():
    """A token with no resource binding is accepted for any resource."""
    prov = _provider()
    _, body = prov._issue("u", "c", "", None, family="f")
    token = body["access_token"]
    assert prov.validate_access_token(token, "https://api.example.com/mcp") is True


def test_mcp_call_rejects_token_for_other_audience():
    """End-to-end: a token bound to a different resource cannot call this MCP."""
    with _run(oauth=_provider()) as (base, _):
        cid = _register(base).json()["client_id"]
        verifier, challenge = client_oauth.generate_pkce()
        # Authorize with a resource that is NOT this gateway's MCP endpoint.
        az = httpx.get(
            base + "/authorize",
            params={
                "client_id": cid,
                "response_type": "code",
                "redirect_uri": _REDIRECT,
                "state": "s",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "resource": "https://other.example.com/mcp",
            },
            follow_redirects=False,
            timeout=10,
        )
        code = _redirect_params(az)["code"]
        tok = _token(
            base,
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": _REDIRECT,
                "client_id": cid,
                "code_verifier": verifier,
            },
        )
        access = tok.json()["access_token"]
        # The token is live but bound to other.example.com -> this RS rejects it.
        assert _authed_mcp(base, access).status_code == 401


# -- authorization-code replay revocation (audit fix F, RFC 6749 Sec. 4.1.2) --


def test_auth_code_replay_revokes_family():
    clock = [1000.0]
    prov = _provider(now=lambda: clock[0])
    with _run(oauth=prov) as (base, _):
        cid, verifier, challenge, code, tok = _full_flow(base)
        assert tok.status_code == 200
        access = tok.json()["access_token"]
        assert _authed_mcp(base, access).status_code == 200
        # Past the reuse grace window, replaying the code is a theft signal.
        clock[0] += _grace() + 5
        replay = _token(
            base,
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": _REDIRECT,
                "client_id": cid,
                "code_verifier": verifier,
            },
        )
        assert replay.status_code == 400
        assert replay.json()["error"] == "invalid_grant"
        assert "revoked" in replay.json()["error_description"]
        # The previously-issued token is now revoked.
        assert _authed_mcp(base, access).status_code == 401


# -- refresh-token reuse revocation (audit fix G, RFC 9700 Sec. 4.14.2) --


def test_refresh_reuse_revokes_family():
    clock = [1000.0]
    prov = _provider(now=lambda: clock[0])
    with _run(oauth=prov) as (base, _):
        cid, _, _, _, tok = _full_flow(base)
        rt0 = tok.json()["refresh_token"]
        # Rotate rt0 -> rt1.
        r1 = _token(
            base,
            {"grant_type": "refresh_token", "refresh_token": rt0, "client_id": cid},
        )
        assert r1.status_code == 200
        access1 = r1.json()["access_token"]
        rt1 = r1.json()["refresh_token"]
        assert _authed_mcp(base, access1).status_code == 200
        # Within the grace window, reusing rt0 is denied but does NOT revoke.
        benign = _token(
            base,
            {"grant_type": "refresh_token", "refresh_token": rt0, "client_id": cid},
        )
        assert benign.status_code == 400
        assert benign.json()["error_description"] == "refresh_token already rotated"
        assert _authed_mcp(base, access1).status_code == 200  # survives
        # Past the grace window, reusing rt0 is theft -> revoke the whole family.
        clock[0] += _grace() + 5
        theft = _token(
            base,
            {"grant_type": "refresh_token", "refresh_token": rt0, "client_id": cid},
        )
        assert theft.status_code == 400
        assert "reuse detected" in theft.json()["error_description"]
        # access1 and rt1 (same family) are now revoked.
        assert _authed_mcp(base, access1).status_code == 401
        r3 = _token(
            base,
            {"grant_type": "refresh_token", "refresh_token": rt1, "client_id": cid},
        )
        assert r3.status_code == 400
        # #428: rt1 is now individually tombstoned by the family revocation
        # (not just bare-deleted), so this specifically hits the tombstone
        # branch rather than falling through to "unknown refresh_token".
        assert r3.json()["error_description"] == "refresh_token already rotated"


def _grace():
    return server._REUSE_GRACE_SECS


class _HookLock:
    """A Lock whose next release runs a hook, outside the lock, first."""

    def __init__(self):
        self._lock = threading.Lock()
        self.hook = None

    def __enter__(self):
        self._lock.acquire()
        return self

    def __exit__(self, *exc):
        self._lock.release()
        hook, self.hook = self.hook, None
        if hook is not None:
            hook()


def test_refresh_replay_racing_the_rotation_revokes_the_new_pair():
    """#507: a replay that is detected the moment the refresh releases its
    lock must also revoke the pair that refresh mints. Minting after the
    lock was released let the pair escape the family revocation."""
    clock = [1000.0]
    prov = _provider(now=lambda: clock[0])
    prov._lock = _HookLock()
    _, body = prov._issue("u", "c", "", None, family="f")
    rt0 = body["refresh_token"]
    status, body = prov.token(
        {"grant_type": "refresh_token", "refresh_token": rt0, "client_id": "c"}
    )
    assert status == 200
    rt1 = body["refresh_token"]
    clock[0] += _grace() + 5

    replays = []
    prov._lock.hook = lambda: replays.append(
        prov.token(
            {"grant_type": "refresh_token", "refresh_token": rt0, "client_id": "c"}
        )
    )
    status, body = prov.token(
        {"grant_type": "refresh_token", "refresh_token": rt1, "client_id": "c"}
    )
    assert status == 200
    assert "reuse detected" in replays[0][1]["error_description"]
    assert prov.validate_access_token(body["access_token"]) is False
    status, _ = prov.token(
        {
            "grant_type": "refresh_token",
            "refresh_token": body["refresh_token"],
            "client_id": "c",
        }
    )
    assert status == 400


# --- --token-store: AS state persistence across restarts (#277) ---
#
# Rationale: every serve restart (deploy, config change) previously
# invalidated ALL issued tokens; hosted remote-connector clients that do not
# re-authorize on 401/invalid_grant were left silently dead until a manual
# reconnect. These tests drive the provider directly (no HTTP) and simulate a
# restart by constructing a second provider over the same store file.


def _direct_flow(prov, *, resource=None, redirect=_REDIRECT):
    """register -> authorize -> token directly against the provider."""
    status, reg = prov.register(json.dumps({"redirect_uris": [redirect]}).encode())
    assert status == 201, reg
    cid = reg["client_id"]
    verifier, challenge = client_oauth.generate_pkce()
    params = {
        "client_id": cid,
        "response_type": "code",
        "redirect_uri": redirect,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    if resource is not None:
        params["resource"] = resource
    out = prov.authorize(params, "alice", "https://gw.example")
    assert out["kind"] == "redirect", out
    code = parse_qs(urlsplit(out["location"]).query)["code"][0]
    status, tok = prov.token(
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect,
            "client_id": cid,
            "code_verifier": verifier,
        }
    )
    assert status == 200, tok
    return cid, tok


def test_token_store_access_token_survives_restart(tmp_path):
    path = tmp_path / "as-state.json"
    p1 = _provider(store_path=path)
    _, tok = _direct_flow(p1)
    p2 = _provider(store_path=path)  # simulated restart
    assert p2.validate_access_token(tok["access_token"]) is True
    assert p2.user_for_token(tok["access_token"]) == "alice"


def test_token_store_refresh_and_client_survive_restart(tmp_path):
    path = tmp_path / "as-state.json"
    p1 = _provider(store_path=path)
    cid, tok = _direct_flow(p1)
    p2 = _provider(store_path=path)
    status, body = p2.token(
        {
            "grant_type": "refresh_token",
            "refresh_token": tok["refresh_token"],
            "client_id": cid,
        }
    )
    assert status == 200, body
    assert p2.validate_access_token(body["access_token"]) is True
    # The DCR registration also survived: the same client_id can authorize
    # again without a fresh POST /register.
    _, challenge = client_oauth.generate_pkce()
    out = p2.authorize(
        {
            "client_id": cid,
            "response_type": "code",
            "redirect_uri": _REDIRECT,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        "alice",
        "https://gw.example",
    )
    assert out["kind"] == "redirect" and "code=" in out["location"]


def test_token_store_resource_binding_survives_restart(tmp_path):
    path = tmp_path / "as-state.json"
    p1 = _provider(store_path=path)
    _, tok = _direct_flow(p1, resource="https://gw.example/mcp")
    p2 = _provider(store_path=path)
    access = tok["access_token"]
    assert p2.validate_access_token(access, "https://gw.example/mcp") is True
    # RFC 8707 audience binding is not laundered away by the round-trip.
    assert p2.validate_access_token(access, "https://other.example/mcp") is False


def test_token_store_refresh_reuse_detected_across_restart(tmp_path):
    # The rotation tombstone survives: replaying the pre-restart refresh
    # token after the grace window revokes the family in the NEW process.
    clock = [1000.0]
    path = tmp_path / "as-state.json"
    p1 = _provider(store_path=path, now=lambda: clock[0])
    cid, tok = _direct_flow(p1)
    rt0 = tok["refresh_token"]
    status, r1 = p1.token(
        {
            "grant_type": "refresh_token",
            "refresh_token": rt0,
            "client_id": cid,
        }
    )
    assert status == 200
    clock[0] += _grace() + 5
    p2 = _provider(store_path=path, now=lambda: clock[0])
    status, theft = p2.token(
        {
            "grant_type": "refresh_token",
            "refresh_token": rt0,
            "client_id": cid,
        }
    )
    assert status == 400
    assert "reuse detected" in theft["error_description"]
    # The family minted by the rotation is revoked in p2 as well.
    assert p2.validate_access_token(r1["access_token"]) is False
    status, _ = p2.token(
        {
            "grant_type": "refresh_token",
            "refresh_token": r1["refresh_token"],
            "client_id": cid,
        }
    )
    assert status == 400


def test_token_store_consumed_code_not_resurrected_by_restart(tmp_path):
    # Single-use survives: an authorization code spent before the restart
    # stays spent, and its replay past the grace window revokes the family.
    clock = [1000.0]
    path = tmp_path / "as-state.json"
    p1 = _provider(store_path=path, now=lambda: clock[0])
    status, reg = p1.register(json.dumps({"redirect_uris": [_REDIRECT]}).encode())
    cid = reg["client_id"]
    verifier, challenge = client_oauth.generate_pkce()
    out = p1.authorize(
        {
            "client_id": cid,
            "response_type": "code",
            "redirect_uri": _REDIRECT,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        "alice",
        "https://gw.example",
    )
    code = parse_qs(urlsplit(out["location"]).query)["code"][0]
    exchange = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": _REDIRECT,
        "client_id": cid,
        "code_verifier": verifier,
    }
    status, tok = p1.token(exchange)
    assert status == 200
    clock[0] += _grace() + 5
    p2 = _provider(store_path=path, now=lambda: clock[0])
    status, replay = p2.token(exchange)
    assert status == 400
    assert "already used" in replay["error_description"]
    assert p2.validate_access_token(tok["access_token"]) is False


def test_token_store_expired_entries_dropped_on_load(tmp_path):
    clock = [1000.0]
    path = tmp_path / "as-state.json"
    p1 = _provider(store_path=path, now=lambda: clock[0], access_ttl=60.0)
    _, tok = _direct_flow(p1)
    clock[0] += 120  # access expired; refresh (30 days) still live
    p2 = _provider(store_path=path, now=lambda: clock[0])
    assert p2.validate_access_token(tok["access_token"]) is False
    assert tok["access_token"] not in p2._access  # dropped at load, not lazily
    assert tok["refresh_token"] in p2._refresh


def test_token_store_corrupt_file_starts_empty_then_replaced(tmp_path, capsys):
    path = tmp_path / "as-state.json"
    path.write_text("{not json", encoding="utf-8")
    p = _provider(store_path=path)
    assert p._access == {}
    assert "unreadable or corrupt" in capsys.readouterr().err
    # The next issuance replaces the corrupt file with a valid store.
    _direct_flow(p)
    assert json.loads(path.read_text(encoding="utf-8"))["version"] == 1


def test_token_store_unsupported_version_starts_empty(tmp_path, capsys):
    path = tmp_path / "as-state.json"
    path.write_text(json.dumps({"version": 99, "access": {"t": {}}}), encoding="utf-8")
    p = _provider(store_path=path)
    assert p._access == {}
    assert "unsupported version" in capsys.readouterr().err


def test_token_store_malformed_entries_dropped(tmp_path, capsys):
    good = {
        "user": "alice",
        "client_id": "c",
        "scope": "",
        "resource": None,
        "family": None,
        "expires_at": 4102444800.0,
    }
    path = tmp_path / "as-state.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "clients": {"cid": {"redirect_uris": "not-a-list", "created_at": 1.0}},
                "access": {
                    "good": good,
                    "non-str-user": {**good, "user": 42},
                    "bool-expiry": {**good, "expires_at": True},
                    "inf-expiry": {**good, "expires_at": float("inf")},
                    "not-a-dict": "x",
                },
                "refresh": {"": good},  # empty key
                "codes": "not-a-dict",  # whole store malformed
            }
        ),
        encoding="utf-8",
    )
    p = _provider(store_path=path)
    assert set(p._access) == {"good"}
    assert p._clients == {}
    assert p._refresh == {}
    assert p._codes == {}
    assert "dropped" in capsys.readouterr().err


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_token_store_file_created_0600(tmp_path):
    path = tmp_path / "as-state.json"
    p = _provider(store_path=path)
    _direct_flow(p)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_token_store_persist_failure_soft_fails_and_warns_once(
    tmp_path, capsys, monkeypatch
):
    path = tmp_path / "as-state.json"
    p = _provider(store_path=path)

    def boom(_path, _data):
        raise OSError("disk full")

    monkeypatch.setattr(server, "_atomic_write_json_file", boom)
    _, tok = _direct_flow(p)  # issuance still succeeds (availability first)
    assert p.validate_access_token(tok["access_token"]) is True
    _direct_flow(p)  # more mutations: still no second warning
    assert capsys.readouterr().err.count("could not persist OAuth state") == 1


def test_token_store_none_never_writes(monkeypatch):
    calls = []
    monkeypatch.setattr(server, "_atomic_write_json_file", lambda *a: calls.append(a))
    p = _provider()  # no store_path: pre-existing in-memory-only behavior
    _direct_flow(p)
    assert calls == []


def test_serve_main_token_store_requires_oauth():
    with pytest.raises(SystemExit):
        server.serve_main(["--token-store", "/tmp/x.json", "--", "true"])


def test_serve_main_token_store_empty_path_rejected():
    with pytest.raises(SystemExit):
        server.serve_main(
            [
                "--enable-oauth",
                "--dev-user",
                "a",
                "--token-store",
                "  ",
                "--",
                "true",
            ]
        )


def test_token_store_removed_allowlist_entry_stops_matching_after_restart(tmp_path):
    # redirect_keys are recomputed on load against the CURRENT allowlist: a
    # client registered for an https redirect the operator later removes from
    # --allow-redirect-uri is dropped, not resurrected via a stale key.
    path = tmp_path / "as-state.json"
    allowed = "https://client.example/cb"
    p1 = _provider(store_path=path, allowed_redirect_uris=frozenset({allowed}))
    status, reg = p1.register(json.dumps({"redirect_uris": [allowed]}).encode())
    assert status == 201
    cid = reg["client_id"]
    p2 = _provider(store_path=path)  # restart WITHOUT the allowlist entry
    _, challenge = client_oauth.generate_pkce()
    out = p2.authorize(
        {
            "client_id": cid,
            "response_type": "code",
            "redirect_uri": allowed,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        "alice",
        "https://gw.example",
    )
    assert out["kind"] == "bad_request"
    # Restarted WITH the allowlist entry, the registration keeps working.
    p3 = _provider(store_path=path, allowed_redirect_uris=frozenset({allowed}))
    out = p3.authorize(
        {
            "client_id": cid,
            "response_type": "code",
            "redirect_uri": allowed,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        "alice",
        "https://gw.example",
    )
    assert out["kind"] == "redirect" and "code=" in out["location"]


def test_token_store_tombstone_missing_family_dropped(tmp_path):
    # A tombstone without the "family" KEY (not merely None) must be dropped
    # at load: the replay path subscripts tomb["family"], so trusting it
    # would 500 the token endpoint and skip the family revocation.
    path = tmp_path / "as-state.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "consumed_refresh": {
                    "rt-no-family": {"consumed_at": 1000.0, "expires_at": 4102444800.0},
                    "rt-ok": {
                        "family": None,
                        "consumed_at": 1000.0,
                        "expires_at": 4102444800.0,
                    },
                },
                "refresh": {
                    "rt-no-resource": {
                        "user": "alice",
                        "client_id": "c",
                        "scope": "",
                        "family": None,
                        "expires_at": 4102444800.0,
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    p = _provider(store_path=path)
    assert set(p._consumed_refresh) == {"rt-ok"}
    # A grant record missing the "resource" KEY is dropped for the same
    # reason (the refresh path subscripts entry["resource"]).
    assert p._refresh == {}


def test_token_store_persist_now_raises_on_unwritable_path(tmp_path):
    target = tmp_path / "occupied-dir"
    target.mkdir()  # an existing directory: os.replace onto it must fail
    p = _provider(store_path=target)
    with pytest.raises(OSError):
        p.persist_now()


def test_token_store_persist_now_creates_file_at_startup(tmp_path):
    path = tmp_path / "as-state.json"
    p = _provider(store_path=path)
    p.persist_now()
    assert json.loads(path.read_text(encoding="utf-8"))["version"] == 1


def test_serve_main_token_store_unwritable_fails_fast(tmp_path):
    # A --token-store pointing at an existing directory must abort startup
    # (parser.error), not silently run in-memory-only after logging that
    # persistence is on.
    target = tmp_path / "state-dir"
    target.mkdir()
    with pytest.raises(SystemExit):
        server.serve_main(
            [
                "--enable-oauth",
                "--dev-user",
                "a",
                "--token-store",
                str(target),
                "--",
                "true",
            ]
        )


def test_token_store_sidecar_lock_refuses_second_holder(tmp_path):
    # The in-test skip below handles a platform with no lock primitive
    # (_acquire_store_lock returns None there).
    path = tmp_path / "as-state.json"
    fd1 = server._acquire_store_lock(path)
    if fd1 is None:
        pytest.skip("no lock primitive on this platform")
    try:
        with pytest.raises(OSError):
            server._acquire_store_lock(path)
    finally:
        os.close(fd1)
    # Released: a new holder succeeds.
    fd2 = server._acquire_store_lock(path)
    assert fd2 is not None
    os.close(fd2)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_token_store_mkdir_private_tightens_intermediates(tmp_path):
    deep = tmp_path / "a" / "b" / "c"
    server._mkdir_private(deep)
    for d in (tmp_path / "a", tmp_path / "a" / "b", deep):
        assert stat.S_IMODE(os.stat(d).st_mode) == 0o700


def test_token_store_allowlist_drop_warning_names_client(tmp_path, capsys):
    path = tmp_path / "as-state.json"
    allowed = "https://client.example/cb"
    p1 = _provider(store_path=path, allowed_redirect_uris=frozenset({allowed}))
    status, reg = p1.register(json.dumps({"redirect_uris": [allowed]}).encode())
    assert status == 201
    _provider(store_path=path)  # restart without the allowlist entry
    err = capsys.readouterr().err
    assert "dropping persisted client registration" in err
    assert reg["client_id"] in err


# --- --token-store-firestore (#Firestore) ---
#
# google-cloud-firestore is an optional extra (see pyproject.toml), so these
# tests fake the module at the sys.modules level rather than importing the
# real package — CI's `dev` group deliberately does not install `firestore`,
# matching the "plain `pip install mcp-stdio` never needs it on disk"
# guarantee documented on _get_firestore_client.


class _FakeFirestoreSnapshot:
    def __init__(self, data):
        self._data = data

    @property
    def exists(self):
        return self._data is not None

    def to_dict(self):
        return self._data


class _FakeFirestoreDocument:
    def __init__(self, store, key, *, fail_set_with=None, fail_get_with=None):
        self._store = store
        self._key = key
        self._fail_set_with = fail_set_with
        self._fail_get_with = fail_get_with

    def get(self, transaction=None):
        # `transaction` is accepted (and ignored) so the fake mirrors the
        # real client's transactional get() signature -- the fake store has
        # no real MVCC, so a transactional read just returns current state.
        if self._fail_get_with is not None:
            raise self._fail_get_with
        return _FakeFirestoreSnapshot(self._store.get(self._key))

    def set(self, data):
        if self._fail_set_with is not None:
            raise self._fail_set_with
        self._store[self._key] = data


class _FakeFirestoreTransaction:
    """Fakes just enough of google.cloud.firestore.Transaction for
    _write_firestore_snapshot_locked: set() delegates straight to the
    document (reusing its fail_set_with injection) since the fake store has
    no real contention to retry on.
    """

    def set(self, doc_ref, data):
        doc_ref.set(data)


class _FakeFirestoreCollection:
    def __init__(self, store, name, **doc_kwargs):
        self._store = store
        self._name = name
        self._doc_kwargs = doc_kwargs

    def document(self, doc_id):
        return _FakeFirestoreDocument(
            self._store, (self._name, doc_id), **self._doc_kwargs
        )


class _FakeFirestoreClient:
    def __init__(self, store, **doc_kwargs):
        self._store = store
        self._doc_kwargs = doc_kwargs

    def collection(self, name):
        return _FakeFirestoreCollection(self._store, name, **self._doc_kwargs)

    def transaction(self):
        return _FakeFirestoreTransaction()


@pytest.fixture()
def fake_firestore(monkeypatch):
    """Installs a fake google.cloud.firestore module backed by a shared
    in-memory dict, so multiple _OAuthProvider instances constructed within
    one test see the same "database" (simulating a restart) the same way
    the --token-store tests reuse one tmp_path file. Yields the backing
    dict for direct inspection/seeding.
    """
    store: dict[tuple[str, str], dict] = {}
    fake_module = types.ModuleType("google.cloud.firestore")
    fake_module.Client = lambda: _FakeFirestoreClient(store)  # type: ignore[attr-defined]
    # transactional() just runs the wrapped function directly against the
    # fake transaction -- the fake store has no real contention to retry.
    fake_module.transactional = lambda fn: fn  # type: ignore[attr-defined]
    google_module = types.ModuleType("google")
    google_cloud_module = types.ModuleType("google.cloud")
    google_cloud_module.firestore = fake_module  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "google", google_module)
    monkeypatch.setitem(sys.modules, "google.cloud", google_cloud_module)
    monkeypatch.setitem(sys.modules, "google.cloud.firestore", fake_module)
    yield store


def test_token_store_firestore_access_token_survives_restart(fake_firestore):
    ref = ("oauth-state", "jquants")
    p1 = _provider(firestore_ref=ref)
    _, tok = _direct_flow(p1)
    p2 = _provider(firestore_ref=ref)  # simulated restart
    assert p2.validate_access_token(tok["access_token"]) is True
    assert p2.user_for_token(tok["access_token"]) == "alice"


def test_token_store_firestore_missing_document_is_clean_start(fake_firestore):
    # No prior .set() call for this ref -- get().exists is False, same as a
    # missing --token-store file: a clean first start, not an error.
    p = _provider(firestore_ref=("oauth-state", "jquants"))
    assert p.validate_access_token("nonexistent") is False


def test_token_store_firestore_read_failure_raises_instead_of_starting_empty(
    fake_firestore, monkeypatch
):
    # R1F1 (ai-review round 1): a transient read failure (network blip,
    # momentary permission error) must NOT be treated like a missing
    # document. If it silently started empty here, the CLI's persist_now()
    # right after construction would overwrite the real (merely unread)
    # document with an empty snapshot, permanently destroying every
    # previously issued token. It must propagate instead.
    monkeypatch.setattr(
        sys.modules["google.cloud.firestore"],
        "Client",
        lambda: _FakeFirestoreClient(
            fake_firestore, fail_get_with=RuntimeError("boom")
        ),
    )
    with pytest.raises(server._FirestoreReadError, match="boom"):
        _provider(firestore_ref=("oauth-state", "jquants"))


def test_token_store_firestore_persist_failure_soft_fails_and_warns_once(
    fake_firestore, monkeypatch, capsys
):
    ref = ("oauth-state", "jquants")
    p = _provider(firestore_ref=ref)
    monkeypatch.setattr(
        p,
        "_firestore_document",
        lambda: _FakeFirestoreDocument(
            fake_firestore, ref, fail_set_with=RuntimeError("boom")
        ),
    )
    _direct_flow(p)  # a mutation triggers _persist_locked
    _direct_flow(p)  # a second mutation must not warn again
    err = capsys.readouterr().err
    assert err.count("could not persist OAuth state") == 1
    assert "continuing in-memory only" in err


def test_token_store_firestore_persist_now_propagates_failure(
    fake_firestore, monkeypatch
):
    ref = ("oauth-state", "jquants")
    p = _provider(firestore_ref=ref)
    monkeypatch.setattr(
        p,
        "_firestore_document",
        lambda: _FakeFirestoreDocument(
            fake_firestore, ref, fail_set_with=RuntimeError("boom")
        ),
    )
    with pytest.raises(RuntimeError, match="boom"):
        p.persist_now()


def test_get_firestore_client_missing_package_raises_clear_error(
    fake_firestore, monkeypatch
):
    # Construct successfully with the fake module present (so __init__'s
    # _load_state has something real to talk to), then discard the cached
    # client and remove the fake module -- forcing the NEXT call to
    # actually re-attempt the lazy `from google.cloud import firestore`
    # import, hitting the ImportError path in isolation.
    p = _provider(firestore_ref=("oauth-state", "jquants"))
    p._firestore_client = None
    monkeypatch.delitem(sys.modules, "google.cloud.firestore", raising=False)
    monkeypatch.delitem(sys.modules, "google.cloud", raising=False)
    monkeypatch.delitem(sys.modules, "google", raising=False)
    with pytest.raises(RuntimeError, match=r"pip install mcp-stdio\[firestore\]"):
        p._get_firestore_client()


def test_load_state_firestore_missing_package_raises_read_error(monkeypatch):
    # The same missing-package condition, but hit during __init__ ->
    # _load_state itself (no fake module ever installed): construction
    # must raise, not silently start empty -- same R1F1 rationale as the
    # transient-read-failure test above, just a different underlying cause.
    monkeypatch.delitem(sys.modules, "google.cloud.firestore", raising=False)
    monkeypatch.delitem(sys.modules, "google.cloud", raising=False)
    monkeypatch.delitem(sys.modules, "google", raising=False)
    with pytest.raises(
        server._FirestoreReadError, match=r"pip install mcp-stdio\[firestore\]"
    ):
        _provider(firestore_ref=("oauth-state", "jquants"))


def test_serve_main_token_store_firestore_requires_oauth():
    with pytest.raises(SystemExit):
        server.serve_main(["--token-store-firestore", "coll/doc", "--", "true"])


def test_serve_main_token_store_firestore_and_token_store_mutually_exclusive():
    with pytest.raises(SystemExit):
        server.serve_main(
            [
                "--enable-oauth",
                "--dev-user",
                "a",
                "--token-store",
                "/tmp/x.json",
                "--token-store-firestore",
                "coll/doc",
                "--",
                "true",
            ]
        )


def test_serve_main_token_store_firestore_read_failure_aborts_startup(
    fake_firestore, monkeypatch, capsys
):
    monkeypatch.setattr(
        sys.modules["google.cloud.firestore"],
        "Client",
        lambda: _FakeFirestoreClient(
            fake_firestore, fail_get_with=RuntimeError("boom")
        ),
    )
    with pytest.raises(SystemExit):
        server.serve_main(
            [
                "--enable-oauth",
                "--dev-user",
                "a",
                "--token-store-firestore",
                "oauth-state/jquants",
                "--",
                "true",
            ]
        )
    err = capsys.readouterr().err
    assert "--token-store-firestore" in err
    assert "boom" in err


@pytest.mark.parametrize("value", ["nocollectionslash", "coll/", "/doc", "a/b/c"])
def test_serve_main_token_store_firestore_malformed_ref_rejected(value):
    with pytest.raises(SystemExit):
        server.serve_main(
            [
                "--enable-oauth",
                "--dev-user",
                "a",
                "--token-store-firestore",
                value,
                "--",
                "true",
            ]
        )


# --- #406: concurrent Firestore writers no longer blind-overwrite ---


def test_merge_oauth_snapshots_no_remote_returns_local_unchanged():
    local = {"version": 1, "access": {"a": {"x": 1}}}
    assert server._merge_oauth_snapshots(None, local) == local


def test_merge_oauth_snapshots_version_mismatch_returns_local_unchanged():
    local = {"version": 1, "access": {"a": {"x": 1}}}
    remote = {"version": 999, "access": {"b": {"x": 2}}}
    assert server._merge_oauth_snapshots(remote, local) == local


def test_merge_oauth_snapshots_unions_disjoint_keys_per_store():
    local = {
        "version": 1,
        "clients": {},
        "codes": {},
        "access": {"local-tok": {"user": "local"}},
        "refresh": {},
        "consumed_codes": {},
        "consumed_refresh": {},
    }
    remote = {
        "version": 1,
        "clients": {},
        "codes": {},
        "access": {"remote-tok": {"user": "remote"}},
        "refresh": {},
        "consumed_codes": {},
        "consumed_refresh": {},
    }
    merged = server._merge_oauth_snapshots(remote, local)
    assert merged["access"] == {
        "local-tok": {"user": "local"},
        "remote-tok": {"user": "remote"},
    }


def test_merge_oauth_snapshots_local_wins_on_key_collision():
    local = {"version": 1, "access": {"tok": {"user": "local-view"}}}
    remote = {"version": 1, "access": {"tok": {"user": "remote-view"}}}
    merged = server._merge_oauth_snapshots(remote, local)
    assert merged["access"] == {"tok": {"user": "local-view"}}


def test_merge_oauth_snapshots_tombstone_stores_union_too():
    local = {"version": 1, "consumed_refresh": {"local-rt": {"family": "f1"}}}
    remote = {"version": 1, "consumed_refresh": {"remote-rt": {"family": "f2"}}}
    merged = server._merge_oauth_snapshots(remote, local)
    assert merged["consumed_refresh"] == {
        "local-rt": {"family": "f1"},
        "remote-rt": {"family": "f2"},
    }


def test_merge_oauth_snapshots_tombstoned_key_does_not_survive_merge():
    # The one thing a plain union CAN'T do on its own: a key live in remote
    # but tombstoned by local (this side already consumed/rotated it) must
    # not come back to life just because remote still has it live.
    local = {
        "version": 1,
        "refresh": {},
        "consumed_refresh": {"rt": {"family": "f1"}},
        "codes": {},
        "consumed_codes": {},
    }
    remote = {
        "version": 1,
        "refresh": {"rt": {"user": "stale-live-copy"}},
        "consumed_refresh": {},
        "codes": {},
        "consumed_codes": {},
    }
    merged = server._merge_oauth_snapshots(remote, local)
    assert "rt" not in merged["refresh"]
    assert "rt" in merged["consumed_refresh"]


def test_merge_oauth_snapshots_tombstoned_access_key_does_not_survive_merge():
    # #428: the access/consumed_access pair added for _revoke_family_locked
    # protects the same way the refresh/codes pairs already did.
    local = {
        "version": 1,
        "access": {},
        "consumed_access": {"at": {"family": "f1"}},
    }
    remote = {
        "version": 1,
        "access": {"at": {"user": "stale-live-copy"}},
        "consumed_access": {},
    }
    merged = server._merge_oauth_snapshots(remote, local)
    assert "at" not in merged["access"]
    assert "at" in merged["consumed_access"]


def test_token_store_firestore_legacy_nonceless_writer_does_not_clobber(
    fake_firestore,
):
    # PR #429 review round 2: known_nonce is None both when no document has
    # ever been read (a brand new provider) AND when the last document read
    # had no write_nonce field at all (an old-code / pre-#429 writer, which
    # never sets one). Comparing `remote.get("write_nonce") == known_nonce`
    # treats those two None-producing situations as if they matched -- so a
    # SECOND, still-legacy writer's overwrite in between our read and our
    # persist would be silently discarded via the plain-overwrite fast
    # path, reintroducing #406 for a mixed-version rollout.
    ref = ("oauth-state", "jquants")
    legacy = server._OAuthProvider(
        public_url=None, trusted_user_header=None, dev_user="alice"
    )
    fake_firestore[ref] = legacy._snapshot_locked()  # no write_nonce key

    p1 = _provider(firestore_ref=ref)
    assert p1._known_nonce is None

    # A second, still-legacy (no write_nonce) writer overwrites the
    # document with DIFFERENT content in between.
    other = server._OAuthProvider(
        public_url=None, trusted_user_header=None, dev_user="bob"
    )
    _, other_tok = _direct_flow(other)
    fake_firestore[ref] = other._snapshot_locked()  # still no write_nonce

    # p1 persists its own mutation. Its known_nonce (None) must not be
    # treated as matching the still-nonce-less remote document.
    _, tok1 = _direct_flow(p1)

    persisted = fake_firestore[ref]
    assert other_tok["access_token"] in persisted["access"], (
        "the other (still-legacy) writer's token was silently clobbered"
    )
    assert tok1["access_token"] in persisted["access"]


def test_token_store_firestore_single_writer_rotation_is_a_real_deletion(
    fake_firestore,
):
    # PR #429 review: an earlier version of this fix always read-merge-wrote,
    # so even a LONE writer's own rotation would be resurrected by its own
    # next persist (reading back its pre-rotation document), defeating RFC
    # 9700 Sec. 4.14.2 replay detection with no concurrency required. The
    # nonce-gated design must make a single writer's persist behave exactly
    # like the pre-#406 blind .set(): a deletion is really deleted.
    ref = ("oauth-state", "jquants")
    p1 = _provider(firestore_ref=ref)
    cid, tok = _direct_flow(p1)
    rt = tok["refresh_token"]

    status, rotated = p1.token(
        {"grant_type": "refresh_token", "refresh_token": rt, "client_id": cid}
    )
    assert status == 200, rotated

    persisted = fake_firestore[ref]
    assert rt not in persisted["refresh"], "rotated-out token resurrected in Firestore"

    # A fresh provider restored from that (correctly pruned) document must
    # detect a replay of the spent token, not silently accept it.
    p2 = _provider(firestore_ref=ref)
    status, resp = p2.token(
        {"grant_type": "refresh_token", "refresh_token": rt, "client_id": cid}
    )
    assert status == 400
    assert resp["error"] == "invalid_grant"


def test_token_store_firestore_family_revocation_siblings_not_resurrected(
    fake_firestore,
):
    """#428: a genuinely concurrent writer must not resurrect the OTHER
    tokens a family revocation killed, on either access or refresh.

    p1 (instance A) rotates a refresh token, then detects a replay of the
    now-spent original and revokes the whole family -- killing the
    access/refresh pair the rotation minted. p2 (instance B) loaded state
    right after the rotation but before the revocation, so its own
    in-memory view still has that pair live and has no way to know A
    revoked them. p2's next persist must not write them back."""
    ref = ("oauth-state", "jquants")
    clock = [1000.0]
    p1 = _provider(firestore_ref=ref, now=lambda: clock[0])
    cid, tok0 = _direct_flow(p1)
    rt0 = tok0["refresh_token"]

    status, rotated = p1.token(
        {"grant_type": "refresh_token", "refresh_token": rt0, "client_id": cid}
    )
    assert status == 200, rotated
    access1 = rotated["access_token"]
    rt1 = rotated["refresh_token"]

    # p2 loads state AFTER the rotation but BEFORE the revocation below --
    # access1/rt1 are live in its own memory, and it never learns otherwise.
    p2 = _provider(firestore_ref=ref, now=lambda: clock[0])
    assert p2.validate_access_token(access1) is True

    # Past the grace window, replaying rt0 is a theft signal -- revokes
    # the whole family (access1, rt1), each now individually tombstoned.
    clock[0] += server._REUSE_GRACE_SECS + 5
    status, resp = p1.token(
        {"grant_type": "refresh_token", "refresh_token": rt0, "client_id": cid}
    )
    assert status == 400
    assert "reuse detected" in resp["error_description"]

    # p2 does an unrelated mutation and persists, still unaware of the
    # revocation. Its stale local view still has access1/rt1 live; the
    # merge must not write them back.
    _direct_flow(p2)

    persisted = fake_firestore[ref]
    assert access1 not in persisted["access"], "revoked access sibling resurrected"
    assert rt1 not in persisted["refresh"], "revoked refresh sibling resurrected"
    # Adoption must also heal p2's own in-memory view, not just the
    # written document.
    assert p2.validate_access_token(access1) is False


def _authorize_only(prov):
    """register -> authorize, returning (client_id, verifier, code) unspent."""
    status, reg = prov.register(json.dumps({"redirect_uris": [_REDIRECT]}).encode())
    assert status == 201, reg
    cid = reg["client_id"]
    verifier, challenge = client_oauth.generate_pkce()
    out = prov.authorize(
        {
            "client_id": cid,
            "response_type": "code",
            "redirect_uri": _REDIRECT,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        "alice",
        "https://gw.example",
    )
    code = parse_qs(urlsplit(out["location"]).query)["code"][0]
    return cid, verifier, code


def _redeem(prov, cid, verifier, code):
    return prov.token(
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": _REDIRECT,
            "client_id": cid,
            "code_verifier": verifier,
        }
    )


def test_token_store_firestore_failed_redemption_does_not_resurrect_code(
    fake_firestore,
):
    """#503: p1 spends a code whose redemption fails validation after p2 has
    written the shared document. The persist merges, and the remote copy of
    the code must not come back to p1 or to the document."""
    ref = ("oauth-state", "doc")
    clock = [1000.0]
    p1 = _provider(firestore_ref=ref, now=lambda: clock[0])
    cid, verifier, code = _authorize_only(p1)
    p2 = _provider(firestore_ref=ref, now=lambda: clock[0])
    _direct_flow(p2)  # moves the document's write_nonce past p1's

    status, resp = _redeem(p1, cid, "x" * 43, code)  # wrong PKCE verifier
    assert status == 400 and resp["error"] == "invalid_grant", resp
    assert code not in fake_firestore[ref]["codes"]
    # Past the grace window, so only the missing family keeps this replay
    # from being treated as a theft signal.
    clock[0] += server._REUSE_GRACE_SECS + 5
    status, resp = _redeem(p1, cid, verifier, code)
    assert status == 400, resp
    # The code never issued a token: a plain denial, not a revocation.
    assert "revoked" not in resp["error_description"]


def test_token_store_firestore_redeemed_code_not_resurrected_by_merge(
    fake_firestore,
):
    """#503: a successful redemption after another instance's write leaves
    the code tombstoned in the merged document, and a replay is denied."""
    ref = ("oauth-state", "doc")
    p1 = _provider(firestore_ref=ref)
    cid, verifier, code = _authorize_only(p1)
    p2 = _provider(firestore_ref=ref)
    _direct_flow(p2)

    status, tok = _redeem(p1, cid, verifier, code)
    assert status == 200, tok
    assert code not in fake_firestore[ref]["codes"]
    assert fake_firestore[ref]["consumed_codes"][code]["family"] == code
    status, resp = _redeem(p1, cid, verifier, code)
    assert status == 400, resp


def test_failed_redemptions_keep_code_tombstones_within_cap(monkeypatch):
    """#503 review: a failed redemption returns before _issue(), so the new
    tombstone path must enforce the store cap itself."""
    monkeypatch.setattr(server, "_STORE_CAP", 3)
    prov = _provider()
    for _ in range(6):
        cid, _, code = _authorize_only(prov)
        status, _ = _redeem(prov, cid, "x" * 43, code)
        assert status == 400
    assert len(prov._consumed_codes) <= 3


def test_failed_redemption_does_not_evict_a_grant_tombstone(monkeypatch):
    """#508 review: with the tombstone store full, a failed exchange makes
    room from family-less markers, never from a tombstone that would let a
    later replay revoke a live grant."""
    monkeypatch.setattr(server, "_STORE_CAP", 3)
    clock = [1000.0]
    prov = _provider(now=lambda: clock[0])
    cid, verifier, code = _authorize_only(prov)
    status, tok = _redeem(prov, cid, verifier, code)
    assert status == 200, tok
    for _ in range(4):
        clock[0] += 1
        fcid, _, fcode = _authorize_only(prov)
        status, _ = _redeem(prov, fcid, "x" * 43, fcode)
        assert status == 400
    assert prov._consumed_codes[code]["family"] == code
    clock[0] += server._REUSE_GRACE_SECS + 5
    status, resp = _redeem(prov, cid, verifier, code)
    assert status == 400 and "revoked" in resp["error_description"], resp
    assert prov.validate_access_token(tok["access_token"]) is False


def test_merge_keeps_the_family_bearing_code_tombstone():
    """#503 review: a stale instance's family-less tombstone for a code that
    another instance already redeemed must not erase the grant family the
    remote tombstone records, or a later replay could not revoke it."""
    remote = {
        "version": server._STATE_VERSION,
        "consumed_codes": {
            "c1": {"family": "c1", "consumed_at": 1.0, "expires_at": 9.0}
        },
    }
    local = {
        "version": server._STATE_VERSION,
        "consumed_codes": {
            "c1": {"family": None, "consumed_at": 2.0, "expires_at": 9.0}
        },
    }
    merged = server._merge_oauth_snapshots(remote, local)
    assert merged["consumed_codes"]["c1"]["family"] == "c1"


def test_token_store_firestore_concurrent_writers_both_survive(fake_firestore):
    # Two instances start from the SAME empty document (a Cloud Run revision
    # overlap): neither has seen the other's writes yet.
    ref = ("oauth-state", "jquants")
    p1 = _provider(firestore_ref=ref)
    p2 = _provider(firestore_ref=ref)

    # p1 persists first: the (still-empty) remote document merges with p1's
    # snapshot and is written.
    _, tok1 = _direct_flow(p1)

    # p2 persists next, WITHOUT ever having seen p1's write locally -- a
    # blind .set() here would discard tok1 entirely. The merge transaction
    # must instead union p2's snapshot with the now-p1-containing remote
    # document.
    _, tok2 = _direct_flow(p2)

    # A third "instance" restarting after both writes must see BOTH tokens.
    p3 = _provider(firestore_ref=ref)
    assert p3.validate_access_token(tok1["access_token"]) is True
    assert p3.validate_access_token(tok2["access_token"]) is True

    # p2 itself, WITHOUT restarting, must also recognize tok1 immediately:
    # its merge-persist above adopted the merged document (including p1's
    # tok1) into its own in-memory state, not just Firestore's.
    assert p2.validate_access_token(tok1["access_token"]) is True


# --- cross-SDK guard tests (#273) ---


def test_register_ignores_application_type(oauth_gateway):
    # SEP-837 clients send RFC 7591 `application_type: "native"`; per RFC 7591
    # Sec. 2 a server ignores client metadata it does not understand, so
    # registration must still return 201. Guards against ever rejecting
    # unknown metadata fields.
    base, _ = oauth_gateway
    r = httpx.post(
        base + "/register",
        json={"redirect_uris": [_REDIRECT], "application_type": "native"},
        timeout=10,
    )
    assert r.status_code == 201, r.text
    assert r.json()["client_id"]


def test_token_response_is_identity_encoded(oauth_gateway):
    # No Content-Encoding on /token responses: a compressed body breaks
    # clients that JSON.parse the raw bytes (the typescript-sdk#2408 failure
    # class). httpx headers are case-insensitive.
    base, _ = oauth_gateway
    _, _, _, _, tok = _full_flow(base)
    assert tok.status_code == 200, tok.text
    assert "content-encoding" not in tok.headers
    assert tok.headers["content-type"] == "application/json"


# --- --max-message-size (#416) ---


class TestMaxMessageSize:
    """A declared Content-Length over the cap is rejected with 413 before
    any of the body is read — the whole point is to never allocate the
    memory the cap exists to bound (CWE-770)."""

    @pytest.fixture()
    def capped(self):
        httpd, registry = server.build_server(
            _BACKEND, host="127.0.0.1", port=0, max_message_size=10
        )
        host, port = httpd.server_address[0], httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://{host}:{port}/mcp"
        finally:
            httpd.shutdown()
            registry.shutdown_all()
            httpd.modern_pool.shutdown_all()
            httpd.server_close()

    def test_oversized_body_gets_413_before_reaching_the_backend(self, capped):
        url = capped
        big = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": "init",
                "method": "initialize",
                "params": {"pad": "x" * 100},
            }
        )
        assert len(big) > 10
        resp = httpx.post(url, content=big, timeout=10)
        assert resp.status_code == 413
        assert resp.json()["error"]["message"].startswith(
            "request body exceeds --max-message-size"
        )

    def test_default_cap_does_not_affect_ordinary_traffic(self, gateway):
        # The shared `gateway` fixture uses the (generous, 10 MiB) default
        # cap — an ordinary small request must be completely unaffected.
        url, _ = gateway
        sid, resp = _init(url)
        assert resp.status_code == 200
        assert sid


# --- Request body framing (RFC 9112 §6, §7.1) ---


_INIT_BODY = json.dumps({"jsonrpc": "2.0", "id": "init", "method": "initialize"})


def _raw_http(url: str, request: bytes, *, read_two: bool = False) -> list[bytes]:
    """Send raw bytes on one connection and return the response(s) read.

    Each response is read by its Content-Length. With ``read_two`` a second
    response on the same connection is read too; an empty entry means the
    server closed the connection instead.
    """
    import socket
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    with socket.create_connection((parts.hostname, parts.port), timeout=10) as sock:
        sock.sendall(request)
        reader = sock.makefile("rb")
        out = []
        for _ in range(2 if read_two else 1):
            head = b""
            while not head.endswith(b"\r\n\r\n"):
                byte = reader.read(1)
                if not byte:
                    break
                head += byte
            if not head:
                out.append(b"")
                break
            length = 0
            for line in head.split(b"\r\n"):
                if line.lower().startswith(b"content-length:"):
                    length = int(line.split(b":", 1)[1])
            out.append(head + reader.read(length))
        return out


def _post_head(url: str, extra: str) -> bytes:
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    return (
        f"POST {parts.path} HTTP/1.1\r\nHost: {parts.netloc}\r\n"
        f"Content-Type: application/json\r\n"
        f"Accept: application/json, text/event-stream\r\n{extra}\r\n"
    ).encode()


def _chunked(body: bytes, size: int = 7) -> bytes:
    out = b""
    for i in range(0, len(body), size):
        piece = body[i : i + size]
        out += f"{len(piece):x};ext=1\r\n".encode() + piece + b"\r\n"
    return out + b"0\r\nX-Trailer: ok\r\n\r\n"


class TestRequestBodyFraming:
    def test_a_chunked_body_is_decoded_and_the_connection_reused(self, gateway):
        """Every HTTP/1.1 recipient must parse chunked (RFC 9112 §7.1).
        The old code read it as length 0 and left the body in the socket,
        where it was read as the next request."""
        url, _ = gateway
        first = _post_head(url, "Transfer-Encoding: chunked\r\n") + _chunked(
            _INIT_BODY.encode()
        )
        second = _post_head(url, f"Content-Length: {len(_INIT_BODY)}\r\n") + (
            _INIT_BODY.encode()
        )
        responses = _raw_http(url, first + second, read_two=True)
        assert len(responses) == 2
        for resp in responses:
            assert resp.startswith(b"HTTP/1.1 200"), resp[:200]
            assert b"mcp-session-id" in resp.lower()

    @pytest.mark.parametrize(
        "extra, status",
        [
            ("Transfer-Encoding: chunked\r\nContent-Length: 5\r\n", b"400"),
            ("Transfer-Encoding: gzip, chunked\r\n", b"501"),
            ("Transfer-Encoding: identity\r\n", b"400"),
            ("Transfer-Encoding: chunked, chunked\r\n", b"400"),
            ("Transfer-Encoding: chunked, gzip\r\n", b"400"),
            ("Transfer-Encoding: ,\r\n", b"400"),
            # A quoted comma does not split a coding: one chunked, after an
            # unsupported coding.
            ('Transfer-Encoding: custom; p="a,chunked,b", chunked\r\n', b"501"),
            ("Content-Length: +10\r\n", b"400"),
            ("Content-Length: 1_0\r\n", b"400"),
            ("Content-Length: 10\r\nContent-Length: 11\r\n", b"400"),
            ("Content-Length: 10, 11\r\n", b"400"),
        ],
    )
    def test_an_ambiguous_body_length_is_refused_and_closed(
        self, gateway, extra, status
    ):
        url, _ = gateway
        responses = _raw_http(
            url, _post_head(url, extra) + b"0123456789" * 3, read_two=True
        )
        assert responses[0].split(b" ", 2)[1] == status, responses[0][:200]
        # The leftover bytes must never be read as a request.
        assert responses[1:] in ([], [b""])

    def test_framing_errors_say_connection_close(self, gateway):
        url, _ = gateway
        resp = _raw_http(url, _post_head(url, "Content-Length: +1\r\n") + b"x")[0]
        assert b"connection: close" in resp.lower()

    def test_chunked_on_http_1_0_closes_the_connection(self, gateway):
        """RFC 9112 §6.1: Transfer-Encoding in an HTTP/1.0 message is faulty
        framing; it is decoded but the connection is not reused."""
        url, _ = gateway
        head = _post_head(
            url, "Connection: keep-alive\r\nTransfer-Encoding: chunked\r\n"
        ).replace(b"HTTP/1.1", b"HTTP/1.0", 1)
        first = head + _chunked(_INIT_BODY.encode())
        second = _post_head(url, f"Content-Length: {len(_INIT_BODY)}\r\n") + (
            _INIT_BODY.encode()
        )
        responses = _raw_http(url, first + second, read_two=True)
        assert responses[0].split(b" ", 2)[1] == b"200"
        assert responses[1:] in ([], [b""])

    def test_identical_repeated_content_length_is_accepted(self, gateway):
        """RFC 9112 §6.3 item 5: identical values may be treated as one."""
        url, _ = gateway
        n = len(_INIT_BODY)
        request = _post_head(url, f"Content-Length: {n}\r\nContent-Length: {n}\r\n") + (
            _INIT_BODY.encode()
        )
        assert _raw_http(url, request)[0].startswith(b"HTTP/1.1 200")

    @pytest.mark.parametrize(
        "body",
        [
            b"zz\r\nabc\r\n0\r\n\r\n",  # not hex
            b"3\nabc\r\n0\r\n\r\n",  # bare LF after the size
            b"3\r\nabc\r\n0\r\n\n",  # bare LF ending the body
            b"3\r\nabc\r\n\r\n\r\n",  # no digits read as the last chunk
            b"3\r\nabc\r\n;ext\r\n\r\n",  # an extension without a size
            b" 3\r\nabc\r\n0\r\n\r\n",  # leading space
            b"3\r\r\nabc\r\n0\r\n\r\n",  # bare CR before CRLF
            b"3;\r\nabc\r\n0\r\n\r\n",  # ";" with no extension name
            b"3; \r\nabc\r\n0\r\n\r\n",  # ";" with only BWS after it
        ],
    )
    def test_a_malformed_chunk_is_refused(self, gateway, body):
        """The framing error itself, not a later JSON parse error of "abc"."""
        url, _ = gateway
        request = _post_head(url, "Transfer-Encoding: chunked\r\n") + body
        resp = _raw_http(url, request)[0]
        assert resp.split(b" ", 2)[1] == b"400"
        assert b"malformed chunked" in resp

    def test_an_absurd_chunk_size_gets_413_under_the_default_cap(self, gateway):
        url, _ = gateway
        request = _post_head(url, "Transfer-Encoding: chunked\r\n") + (
            b"1" + b"0" * 20 + b"\r\nabc\r\n0\r\n\r\n"
        )
        assert _raw_http(url, request)[0].split(b" ", 2)[1] == b"413"

    def test_a_content_length_with_too_many_digits_gets_an_answer(self, gateway):
        """A Content-Length past int()'s conversion limit is refused by its
        digit count before conversion, with an HTTP response and a close."""
        url, _ = gateway
        request = _post_head(url, "Content-Length: " + "9" * 5000 + "\r\n")
        follow = _post_head(url, f"Content-Length: {len(_INIT_BODY)}\r\n")
        responses = _raw_http(
            url, request + follow + _INIT_BODY.encode(), read_two=True
        )
        assert responses[0].split(b" ", 2)[1] in (b"400", b"413")
        assert responses[1:] in ([], [b""])  # closed, not reused

    def test_sixty_four_trailer_fields_are_accepted(self, gateway):
        url, _ = gateway
        trailers = b"".join(f"X-T{i}: v\r\n".encode() for i in range(64))
        body = _INIT_BODY.encode()
        request = (
            _post_head(url, "Transfer-Encoding: chunked\r\n")
            + f"{len(body):x}\r\n".encode()
            + body
            + b"\r\n0\r\n"
            + trailers
            + b"\r\n"
        )
        assert _raw_http(url, request)[0].startswith(b"HTTP/1.1 200")

    def test_a_short_body_is_refused(self, gateway):
        """A peer that declares more than it sends and half-closes must not
        get its truncated body dispatched."""
        import socket
        from urllib.parse import urlsplit

        url, _ = gateway
        body = _INIT_BODY.encode()
        parts = urlsplit(url)
        with socket.create_connection((parts.hostname, parts.port), timeout=10) as s:
            s.sendall(_post_head(url, f"Content-Length: {len(body) + 1}\r\n") + body)
            s.shutdown(socket.SHUT_WR)
            data = s.makefile("rb").read()
        assert data.split(b" ", 2)[1] == b"400"

    def test_a_bodyless_delete_with_content_length_00_keeps_the_connection(
        self, gateway
    ):
        from urllib.parse import urlsplit

        url, _ = gateway
        parts = urlsplit(url)
        delete = (
            f"DELETE {parts.path} HTTP/1.1\r\nHost: {parts.netloc}\r\n"
            "Content-Length: 00\r\n\r\n"
        ).encode()
        follow = _post_head(url, f"Content-Length: {len(_INIT_BODY)}\r\n") + (
            _INIT_BODY.encode()
        )
        responses = _raw_http(url, delete + follow, read_two=True)
        assert len(responses) == 2 and responses[1].startswith(b"HTTP/1.1 200")

    def test_a_delete_with_an_empty_content_length_list_closes(self, gateway):
        """`Content-Length: ,` declares no valid zero, so the connection is
        not reused for bytes that might be a body."""
        from urllib.parse import urlsplit

        url, _ = gateway
        parts = urlsplit(url)
        delete = (
            f"DELETE {parts.path} HTTP/1.1\r\nHost: {parts.netloc}\r\n"
            "Content-Length: ,\r\n\r\n"
        ).encode()
        follow = _post_head(url, f"Content-Length: {len(_INIT_BODY)}\r\n") + (
            _INIT_BODY.encode()
        )
        responses = _raw_http(url, delete + follow, read_two=True)
        assert responses[-1] == b""


class TestChunkedBodyCap:
    @pytest.fixture()
    def capped(self):
        httpd, registry = server.build_server(
            _BACKEND, host="127.0.0.1", port=0, max_message_size=10
        )
        host, port = httpd.server_address[0], httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://{host}:{port}/mcp"
        finally:
            httpd.shutdown()
            registry.shutdown_all()
            httpd.modern_pool.shutdown_all()
            httpd.server_close()

    def test_a_chunked_body_over_the_cap_gets_413(self, capped):
        request = _post_head(capped, "Transfer-Encoding: chunked\r\n") + _chunked(
            _INIT_BODY.encode()
        )
        assert _raw_http(capped, request)[0].split(b" ", 2)[1] == b"413"


# --- #449: Origin validation (DNS rebinding) ---


@pytest.mark.parametrize(
    "value, expected",
    [
        ("http://localhost:6274", "http://localhost:6274"),
        ("HTTPS://App.Example.COM:443", "https://app.example.com"),
        ("http://[::1]:80", "http://[::1]"),
        ("https://app.example.com/", "https://app.example.com"),  # lone "/" ok
        ("chrome-extension://ABCdef", "chrome-extension://abcdef"),
        ("vscode-webview://1a2b3c", "vscode-webview://1a2b3c"),
    ],
)
def test_normalize_origin_canonical(value, expected):
    assert server._normalize_origin(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "null",
        "",
        "file://",
        "http://localhost@evil.example",  # userinfo (typescript-sdk#2489)
        "http://app.example.com/path",
        "http://app.example.com?q=1",
        "http://app.example.com#f",
        "http://app.example.com:99999",
        "http://app.example.com extra",
        "\x00http://localhost",  # urlsplit would strip the control byte
        "https://a\x00b.example",
        "https://app.example.com\x7f",
        "https://app.example.com\u00a0",  # non-ASCII whitespace
        "https://bücher.example",  # browsers send punycode
        "chrome-extension://",
        "chrome-extension://x@y",
    ],
)
def test_normalize_origin_rejects(value):
    with pytest.raises(ValueError):
        server._normalize_origin(value)


@pytest.mark.parametrize(
    "values, expected",
    [
        ([], True),  # non-browser client
        (["http://localhost:6274"], True),
        (["http://127.0.0.1"], True),
        (["https://[::1]:8443"], True),
        (["HTTP://LOCALHOST:1"], True),  # case-insensitive (python-sdk#3437)
        (["https://app.example.com"], True),
        (["https://APP.example.com:443"], True),
        (["https://app.example.com.evil.example"], False),  # suffix (#3463)
        (["https://app.example.co"], False),  # prefix (python-sdk#3364)
        (["http://localhost.evil.example"], False),
        (["http://127.0.0.1.nip.io"], False),
        (["http://localhost@evil.example"], False),
        (["null"], False),
        (["http://attacker.example:8080"], False),
        (["http://localhost", "http://localhost"], False),  # duplicated header
        (["http://127.0.1.1:8000"], True),  # 127.0.0.0/8
        (["http://app.localhost:3000"], True),  # *.localhost
        (["http://localhost.:8080"], True),  # trailing dot
        (["chrome-extension://allowed"], True),
        (["chrome-extension://other"], False),
        (["chrome-extension://localhost"], False),  # never the loopback rule
    ],
)
def test_origin_allowed(values, expected):
    allowed = frozenset({"https://app.example.com", "chrome-extension://allowed"})
    assert server._origin_allowed(values, allowed) is expected


def _origin_post(url, origin, sid=None):
    headers = {"Origin": origin, "Content-Type": "text/plain"}
    if sid:
        headers["Mcp-Session-Id"] = sid
    return httpx.post(
        url,
        content=json.dumps({"jsonrpc": "2.0", "id": "init", "method": "initialize"}),
        headers=headers,
        timeout=10,
    )


def test_dns_rebinding_origin_is_rejected(gateway):
    url, registry = gateway
    resp = _origin_post(url, "http://attacker.example:8080")
    assert resp.status_code == 403
    assert "mcp-session-id" not in resp.headers
    assert not registry._sessions  # no backend child was spawned


def test_loopback_origin_and_no_origin_are_served(gateway):
    url, _ = gateway
    assert _origin_post(url, "http://localhost:6274").status_code == 200
    sid, resp = _init(url)
    assert resp.status_code == 200 and sid


def test_get_and_delete_check_origin_too(gateway):
    url, _ = gateway
    sid, _ = _init(url)
    bad = {"Origin": "http://attacker.example", "Mcp-Session-Id": sid}
    assert httpx.get(url, headers=bad, timeout=10).status_code == 403
    assert httpx.delete(url, headers=bad, timeout=10).status_code == 403
    # The session survived the rejected DELETE.
    ok = _post(url, {"jsonrpc": "2.0", "id": 1, "method": "echo"}, sid)
    assert ok.status_code == 200


def test_allow_origin_extends_the_allowlist():
    httpd, registry = server.build_server(
        _BACKEND,
        host="127.0.0.1",
        port=0,
        allowed_origins=["HTTPS://App.Example.com:443"],
    )
    host, port = httpd.server_address[0], httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    url = f"http://{host}:{port}/mcp"
    try:
        assert _origin_post(url, "https://app.example.com").status_code == 200
        assert _origin_post(url, "https://other.example.com").status_code == 403
    finally:
        httpd.shutdown()
        registry.shutdown_all()
        httpd.server_close()


def test_public_url_origin_is_allowed_but_not_a_reflected_host():
    with _run(oauth=_provider(public_url="https://gw.example.org/team-a")) as (
        base,
        _,
    ):
        # The explicit --public-url origin is trusted for the AS endpoints...
        ok = httpx.post(
            base + "/team-a/register",
            json={"client_name": "t", "redirect_uris": [_REDIRECT]},
            headers={"Origin": "https://gw.example.org"},
            timeout=10,
        )
        assert ok.status_code == 201
    with _run(oauth=_provider()) as (base, _):
        # ...but without one, an Origin matching the (attacker-controlled)
        # Host is not.
        resp = httpx.post(
            base + "/register",
            json={"client_name": "t", "redirect_uris": [_REDIRECT]},
            headers={"Origin": "http://attacker.example", "Host": "attacker.example"},
            timeout=10,
        )
        assert resp.status_code == 403


@pytest.mark.parametrize("value", ["null", "http://localhost@evil.example", "x"])
def test_serve_main_bad_allow_origin(value):
    with pytest.raises(SystemExit):
        server.serve_main(["--allow-origin", value, "--", "true"])


def test_serve_main_passes_allow_origin(monkeypatch):
    seen = {}
    monkeypatch.setattr(server, "serve", lambda command, **kw: seen.update(kw))
    server.serve_main(["--allow-origin", "HTTPS://App.Example.com:443", "--", "true"])
    # Validated here, normalized once in build_server.
    assert seen["allowed_origins"] == ["HTTPS://App.Example.com:443"]


def test_serve_main_public_url_origin_without_oauth(monkeypatch):
    """--public-url names the gateway's own origin even without the AS."""
    seen = {}
    monkeypatch.setattr(server, "serve", lambda command, **kw: seen.update(kw))
    server.serve_main(
        [
            "--public-url",
            "https://tools.example.com/x",
            "--auth-token",
            "t",
            "--",
            "true",
        ]
    )
    assert seen["allowed_origins"] == ["https://tools.example.com"]


@pytest.mark.parametrize(
    "headers",
    [
        {"Content-Length": "-1"},  # would be 400 before the Origin check
        {"Content-Length": str(server._DEFAULT_MAX_MESSAGE_SIZE + 1)},  # 413
    ],
)
def test_bad_origin_gets_403_before_body_checks(gateway, headers):
    """The spec's 403 wins over the Content-Length 400/413 branches, and the
    body is never read (the connection is closed instead)."""
    import socket

    url, _ = gateway
    host, port = urlsplit(url).hostname, urlsplit(url).port
    lines = [
        "POST /mcp HTTP/1.1",
        f"Host: {host}:{port}",
        "Origin: http://attacker.example",
        *(f"{k}: {v}" for k, v in headers.items()),
        "",
        "",
    ]
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.sendall("\r\n".join(lines).encode())
        status = sock.recv(1024).split(b"\r\n", 1)[0]
    assert b" 403 " in status


def test_idn_public_url_starts_without_guessing_its_origin(capsys):
    """An internationalized --public-url still starts the gateway, but its
    origin is not guessed (Python's IDNA 2003 can differ from browsers'):
    the operator lists the punycode origin with --allow-origin (#450 review)."""
    with pytest.raises(ValueError):
        server._origin_of_url("https://faß.example/x")
    httpd, registry = server.build_server(
        _BACKEND,
        host="127.0.0.1",
        port=0,
        oauth=_provider(public_url="https://faß.example"),
        allowed_origins=["https://xn--fa-hia.example"],
    )
    try:
        assert httpd.RequestHandlerClass.allowed_origins == frozenset(
            {"https://xn--fa-hia.example"}
        )
        assert "--allow-origin" in capsys.readouterr().err
    finally:
        registry.shutdown_all()
        httpd.server_close()


# --- #456: claude.ai's upper-cased connector URL (/MCP) ---


def test_mcp_path_is_case_insensitive(gateway):
    url, _ = gateway
    base = _base(url)
    sid, resp = _init(base + "/MCP")
    assert resp.status_code == 200 and sid
    # GET and DELETE route through the same path check: an unknown session
    # on /MCP is the session 404, not the wrong-path one, and DELETE works.
    get = httpx.get(base + "/MCP", headers={"Mcp-Session-Id": "unknown"}, timeout=10)
    assert get.status_code == 404 and "unknown or expired session" in get.text
    gone = httpx.delete(base + "/MCP", headers={"Mcp-Session-Id": sid}, timeout=10)
    assert gone.status_code in (200, 204)
    assert httpx.post(base + "/mcpx", content="{}", timeout=10).status_code == 404


def test_mcp_path_case_folding_is_ascii_only():
    """str.lower() would map the Kelvin sign (U+212A) to "k"; a path compare
    must not."""
    assert server._ascii_lower("/MCP") == "/mcp"
    assert server._ascii_lower("/\u212a") == "/\u212a"


def test_validate_access_token_audience_ignores_case():
    prov = _provider()
    _, body = prov._issue("u", "c", "", "https://API.EXAMPLE.COM/MCP", family="f")
    token = body["access_token"]
    assert prov.validate_access_token(token, "https://api.example.com/mcp") is True
    assert prov.validate_access_token(token, "https://api.example.com/other") is False


def test_upper_cased_connector_url_end_to_end():
    """Authorize for `<BASE>/MCP`, then call `/MCP` with the token: 200."""
    with _run(oauth=_provider()) as (base, _):
        *_, tok = _full_flow(base, resource=base.upper() + "/MCP")
        access = tok.json()["access_token"]
        assert _authed_mcp(base, access, path="/MCP").status_code == 200


# -- Client ID Metadata Documents (#463) --

_CIMD_URL = "https://claude.ai/oauth/mcp-oauth-client-metadata"
_CIMD_CALLBACK = "https://claude.ai/api/mcp/auth_callback"
# claude.ai's live document, verbatim (2026-10-06): jwt-bearer in grant_types,
# no scope, token_endpoint_auth_method=none.
_CIMD_DOC = {
    "client_id": _CIMD_URL,
    "client_name": "Claude",
    "client_uri": "https://claude.ai",
    "redirect_uris": [_CIMD_CALLBACK],
    "grant_types": [
        "authorization_code",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
    ],
    "response_types": ["code"],
    "token_endpoint_auth_method": "none",
}


class _FakeFetch:
    """Injectable fetcher: returns queued (body, max_age) results or raises
    queued exceptions, recording every URL it was asked for."""

    def __init__(self, *results):
        self.results = list(results)
        self.calls: list[str] = []

    def __call__(self, url):
        self.calls.append(url)
        r = self.results.pop(0) if len(self.results) > 1 else self.results[0]
        if isinstance(r, Exception):
            raise r
        return r


def _doc_bytes(**over):
    doc = {**_CIMD_DOC, **over}
    for k, v in over.items():
        if v is _DROP:
            del doc[k]
    return json.dumps(doc).encode()


_DROP = object()


def _cimd_provider(fetch, **kw):
    return _provider(
        client_id_urls=frozenset({_CIMD_URL}), fetch_client_metadata=fetch, **kw
    )


def _cimd_authorize(
    prov, *, redirect=_CIMD_CALLBACK, cid=_CIMD_URL, challenge="c" * 43
):
    return prov.authorize(
        {
            "client_id": cid,
            "response_type": "code",
            "redirect_uri": redirect,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scope": "mcp offline_access",
            "state": "s",
        },
        "alice",
        "https://gw.example",
    )


@pytest.mark.parametrize(
    "url",
    [
        _CIMD_URL,
        "https://example.com/client.json",
        "https://example.com:8443/c",
        "https://example.com/c/",
    ],
)
def test_validate_client_id_url_accepts(url):
    assert server._validate_client_id_url(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com/client.json",  # not https
        "https://example.com",  # no path
        "https://example.com/",  # path "/"
        "https://user@example.com/c",  # userinfo
        "https://example.com/a/../c",  # dot-dot segment
        "https://example.com/./c",  # dot segment
        "https://example.com/c?x=1",  # query
        "https://example.com/c?",  # empty query
        "https://example.com/c#f",  # fragment
        "https://example.com/c#",  # empty fragment
        "https://127.0.0.1/c",  # IP literal
        "https://[::1]/c",  # IPv6 literal
        "https://ex ample.com/c",  # space
        "https://example.com/c\r\n",  # CR/LF
        "https://exämple.com/c",  # non-ASCII (use the punycode form)
        "https://example.com:0/c",  # port 0
        "https://example.com:99999/c",  # port out of range
        "https:///c",  # no host
    ],
)
def test_validate_client_id_url_rejects(url):
    with pytest.raises(ValueError):
        server._validate_client_id_url(url)


@pytest.mark.parametrize(
    "addr,ok",
    [
        ("160.79.104.10", True),
        ("2607:6bc0::10", True),
        ("127.0.0.1", False),
        ("::1", False),
        ("10.1.2.3", False),
        ("172.16.0.1", False),
        ("192.168.1.1", False),
        ("100.64.0.1", False),  # CGNAT
        ("169.254.169.254", False),  # link-local / cloud metadata
        ("fe80::1", False),
        ("fc00::1", False),
        ("::ffff:10.0.0.1", False),  # IPv4-mapped private
        ("::ffff:127.0.0.1", False),
        ("224.0.0.1", False),  # multicast
        ("ff02::1", False),
        ("0.0.0.0", False),
        ("::", False),
        ("255.255.255.255", False),
        ("fec0::1", False),  # deprecated site-local; CPython says is_global
        ("2002:a00:1::1", False),  # 6to4 of 10.0.0.1
        ("2002:a04f:680a::1", True),  # 6to4 of 160.79.104.10
        ("64:ff9b::a00:1", False),  # NAT64 of 10.0.0.1
        ("64:ff9b::a04f:680a", True),  # NAT64 of 160.79.104.10
        ("2001:db8::1", False),  # documentation
        ("192.0.0.9", False),  # PCP anycast: is_global, but special-purpose
        ("2001:1::1", False),  # likewise (2001::/23)
        ("2001:3::1", False),  # AMT
        ("::7f00:1", False),  # IPv4-compatible ::127.0.0.1
        ("64:ff9b::c000:9", False),  # NAT64 of 192.0.0.9
        ("64:ff9b:1::1", False),  # local-use NAT64
    ],
)
def test_cimd_address_allowed(addr, ok):
    import ipaddress

    assert server._cimd_address_allowed(ipaddress.ip_address(addr)) is ok


@pytest.mark.parametrize(
    "header,expected",
    [
        (None, None),
        ("", None),
        ("public, max-age=300", 300.0),
        ("MAX-AGE=60", 60.0),
        ('max-age="120"', 120.0),
        ("no-store", 0.0),
        ("private, no-cache", 0.0),
        ("public", None),
        ("max-age=abc", None),
        # Restrictive directives win whatever the order.
        ("max-age=86400, no-cache", 0.0),
        ("no-store, max-age=86400", 0.0),
    ],
)
def test_cimd_max_age(header, expected):
    assert server._cimd_max_age(header) == expected


def test_parse_client_metadata_accepts_claude_ai_document():
    keys, exact = server._parse_client_metadata(_doc_bytes(), _CIMD_URL)
    assert exact == frozenset({_CIMD_CALLBACK})
    assert ("exact", _CIMD_CALLBACK) in keys


def test_parse_client_metadata_loopback_redirects_are_port_agnostic():
    # Claude Code's document lists port-less loopback callbacks; its CLI then
    # listens on an ephemeral port (RFC 8252 Sec. 7.3).
    body = _doc_bytes(
        redirect_uris=["http://localhost/callback", "http://127.0.0.1/callback"]
    )
    keys, exact = server._parse_client_metadata(body, _CIMD_URL)
    assert exact == frozenset()
    assert server._match_key("http://127.0.0.1:53817/callback", exact) in keys
    assert server._match_key("http://localhost:4000/callback", exact) in keys


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b"[]",
        b"\xff\xfe",
        _doc_bytes(client_id=_CIMD_URL + "/"),  # trailing slash
        _doc_bytes(client_id="https://claude.ai:443/oauth/mcp-oauth-client-metadata"),
        _doc_bytes(client_id=_DROP),
        _doc_bytes(client_name=_DROP),
        _doc_bytes(client_name="  "),
        _doc_bytes(client_secret="s"),
        _doc_bytes(client_secret_expires_at=0),
        _doc_bytes(token_endpoint_auth_method="private_key_jwt"),
        _doc_bytes(token_endpoint_auth_method="client_secret_basic"),
        _doc_bytes(redirect_uris=[]),
        _doc_bytes(redirect_uris=_DROP),
        _doc_bytes(redirect_uris="https://claude.ai/cb"),
        _doc_bytes(redirect_uris=["http://evil.example/cb"]),  # http, not loopback
        _doc_bytes(redirect_uris=["https://claude.ai/cb?x=1"]),  # query
        _doc_bytes(redirect_uris=[42]),
    ],
)
def test_parse_client_metadata_rejects(body):
    with pytest.raises(server._CimdInvalidError):
        server._parse_client_metadata(body, _CIMD_URL)


def test_parse_client_metadata_skips_bad_entry_keeps_good(capsys):
    body = _doc_bytes(redirect_uris=["http://evil.example/cb", _CIMD_CALLBACK])
    keys, exact = server._parse_client_metadata(body, _CIMD_URL)
    assert exact == frozenset({_CIMD_CALLBACK})
    assert "skipping redirect_uri" in capsys.readouterr().err


def test_parse_client_metadata_absent_auth_method_is_public():
    keys, _ = server._parse_client_metadata(
        _doc_bytes(token_endpoint_auth_method=_DROP), _CIMD_URL
    )
    assert keys


def test_cimd_metadata_flag_never_advertised():
    # Advertising it would move every CIMD-capable client (Claude Code, ...)
    # off DCR onto its own, non-allowlisted URL.
    md = _cimd_provider(_FakeFetch((_doc_bytes(), 300.0))).metadata(
        "https://gw.example"
    )
    assert "client_id_metadata_document_supported" not in md
    assert md["registration_endpoint"] == "https://gw.example/register"


def test_cimd_authorize_mints_code_without_allow_redirect_uri():
    fetch = _FakeFetch((_doc_bytes(), 300.0))
    prov = _cimd_provider(fetch)
    out = _cimd_authorize(prov)
    assert out["kind"] == "redirect", out
    assert out["location"].startswith(_CIMD_CALLBACK + "?code=")
    assert fetch.calls == [_CIMD_URL]


def test_cimd_authorize_rejects_unlisted_redirect(capsys):
    prov = _cimd_provider(_FakeFetch((_doc_bytes(), 300.0)))
    out = _cimd_authorize(prov, redirect="https://claude.ai/api/mcp/other")
    assert out == {"kind": "bad_request", "message": "invalid redirect_uri"}
    # The whole (allowlisted, non-secret) client_id URL is logged, not "https:/".
    assert f"for client {_CIMD_URL}" in capsys.readouterr().err


def test_cimd_authorize_allow_redirect_uri_does_not_widen_document():
    # --allow-redirect-uri belongs to DCR clients; it must not add a redirect
    # the document does not list.
    other = "https://other.example/cb"
    prov = _cimd_provider(
        _FakeFetch((_doc_bytes(), 300.0)), allowed_redirect_uris=frozenset({other})
    )
    assert _cimd_authorize(prov, redirect=other)["kind"] == "bad_request"


def test_cimd_unlisted_url_is_never_fetched():
    fetch = _FakeFetch((_doc_bytes(client_id="https://evil.example/c"), 300.0))
    prov = _cimd_provider(fetch)
    out = _cimd_authorize(prov, cid="https://evil.example/c")
    assert out == {"kind": "bad_request", "message": "unknown or missing client_id"}
    assert fetch.calls == []


def test_cimd_without_allowlist_url_client_id_is_unknown():
    fetch = _FakeFetch((_doc_bytes(), 300.0))
    prov = _provider(fetch_client_metadata=fetch)
    assert _cimd_authorize(prov)["kind"] == "bad_request"
    assert fetch.calls == []


def test_cimd_fetch_failure_without_cache_is_bad_request():
    prov = _cimd_provider(_FakeFetch(server._CimdFetchError("HTTP 403")))
    out = _cimd_authorize(prov)
    assert out == {
        "kind": "bad_request",
        "message": "client metadata document unavailable or invalid",
    }


def test_cimd_cache_honours_max_age_and_refetches():
    clock = [1000.0]
    fetch = _FakeFetch((_doc_bytes(), 300.0))
    prov = _cimd_provider(fetch, now=lambda: clock[0])
    assert _cimd_authorize(prov)["kind"] == "redirect"
    clock[0] += 299
    assert _cimd_authorize(prov)["kind"] == "redirect"
    assert len(fetch.calls) == 1
    clock[0] += 2
    assert _cimd_authorize(prov)["kind"] == "redirect"
    assert len(fetch.calls) == 2


@pytest.mark.parametrize(
    "max_age,ttl",
    [(None, 3600.0), (0.0, 60.0), (5.0, 60.0), (10**9, 86400.0)],
)
def test_cimd_cache_ttl_default_and_clamps(max_age, ttl):
    clock = [0.0]
    fetch = _FakeFetch((_doc_bytes(), max_age))
    cache = server._ClientMetadataCache(
        frozenset({_CIMD_URL}), fetch=fetch, now=lambda: clock[0]
    )
    entry = cache.resolve(_CIMD_URL)
    assert entry.fresh_until == ttl


def test_cimd_stale_copy_used_on_transport_failure(capsys):
    clock = [0.0]
    fetch = _FakeFetch((_doc_bytes(), 300.0), server._CimdFetchError("HTTP 403"))
    prov = _cimd_provider(fetch, now=lambda: clock[0])
    assert _cimd_authorize(prov)["kind"] == "redirect"
    clock[0] = 300 + 3600  # expired, within the 24 h stale grace
    assert _cimd_authorize(prov)["kind"] == "redirect"
    assert "using the copy validated earlier" in capsys.readouterr().err
    clock[0] = 300 + 86400 + 1  # past the grace
    assert _cimd_authorize(prov)["kind"] == "bad_request"


def test_cimd_invalid_refetch_aborts_and_evicts():
    clock = [0.0]
    fetch = _FakeFetch(
        (_doc_bytes(), 300.0),
        (_doc_bytes(token_endpoint_auth_method="private_key_jwt"), 300.0),
        server._CimdFetchError("timed out"),
    )
    prov = _cimd_provider(fetch, now=lambda: clock[0])
    assert _cimd_authorize(prov)["kind"] == "redirect"
    clock[0] = 301
    # The client changed its document into one serve cannot accept: no stale.
    assert _cimd_authorize(prov)["kind"] == "bad_request"
    # ... and the old copy is gone, so a later transport failure has nothing
    # to fall back on either.
    clock[0] = 301 + 31
    assert _cimd_authorize(prov)["kind"] == "bad_request"
    assert len(fetch.calls) == 3


def test_cimd_gone_document_is_withdrawn_not_stale():
    clock = [0.0]
    fetch = _FakeFetch(
        (_doc_bytes(), 300.0), server._CimdInvalidError("HTTP 410: gone")
    )
    prov = _cimd_provider(fetch, now=lambda: clock[0])
    assert _cimd_authorize(prov)["kind"] == "redirect"
    clock[0] = 301  # within the stale grace, but a 410 is not an outage
    assert _cimd_authorize(prov)["kind"] == "bad_request"


def test_cimd_failure_backoff_limits_refetches(capsys):
    clock = [0.0]
    fetch = _FakeFetch(server._CimdFetchError("HTTP 403"))
    prov = _cimd_provider(fetch, now=lambda: clock[0])
    for _ in range(5):
        assert _cimd_authorize(prov)["kind"] == "bad_request"
    assert len(fetch.calls) == 1
    assert capsys.readouterr().err.count("cannot fetch client metadata") == 1
    clock[0] = 30.0  # the backoff is over: fetch again
    _cimd_authorize(prov)
    assert len(fetch.calls) == 2


def test_cimd_backoff_still_serves_the_stale_copy():
    clock = [0.0]
    fetch = _FakeFetch((_doc_bytes(), 300.0), server._CimdFetchError("HTTP 403"))
    prov = _cimd_provider(fetch, now=lambda: clock[0])
    assert _cimd_authorize(prov)["kind"] == "redirect"
    clock[0] = 400.0
    for _ in range(3):
        assert _cimd_authorize(prov)["kind"] == "redirect"
    assert len(fetch.calls) == 2


def test_cimd_refresh_refused_after_url_leaves_allowlist(tmp_path):
    # Grants outlive the process with --token-store; a URL the operator took
    # off --allow-client-id-url must not keep refreshing.
    store = tmp_path / "store.json"
    prov = _cimd_provider(_FakeFetch((_doc_bytes(), 300.0)), store_path=store)
    verifier, challenge = client_oauth.generate_pkce()
    out = _cimd_authorize(prov, challenge=challenge)
    code = parse_qs(urlsplit(out["location"]).query)["code"][0]
    status, tok = prov.token(
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": _CIMD_CALLBACK,
            "client_id": _CIMD_URL,
            "code_verifier": verifier,
        }
    )
    assert status == 200, tok
    restarted = _provider(store_path=store)
    status, body = restarted.token(
        {
            "grant_type": "refresh_token",
            "refresh_token": tok["refresh_token"],
            "client_id": _CIMD_URL,
        }
    )
    assert status == 400
    assert body["error_description"] == "client is no longer allowed"
    # DCR clients are untouched by the check.
    assert restarted._client_still_allowed("Abc_-123") is True


# The concurrency tests below hold the first fetch on an Event until it has
# started; whether the other workers queue on the flight lock or arrive after
# the outcome, the cache (or the failure backoff) answers them, so the
# assertions do not depend on thread timing.


def test_cimd_concurrent_authorizes_share_one_failed_fetch(capsys):
    gate = threading.Event()
    started = threading.Event()
    calls = []

    def slow_failing_fetch(url):
        calls.append(url)
        started.set()
        gate.wait(5)
        raise server._CimdFetchError("timed out")

    prov = _cimd_provider(slow_failing_fetch)
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = [ex.submit(_cimd_authorize, prov) for _ in range(4)]
        assert started.wait(5)
        gate.set()
        results = [f.result(timeout=10) for f in futs]
    assert all(r["kind"] == "bad_request" for r in results)
    assert calls == [_CIMD_URL]
    assert capsys.readouterr().err.count("cannot fetch client metadata") == 1


def test_cimd_concurrent_waiters_share_stale_copy_on_failure():
    clock = [0.0]
    gate = threading.Event()
    calls = []

    started = threading.Event()

    def fetch(url):
        calls.append(url)
        if len(calls) == 1:
            return _doc_bytes(), 300.0
        started.set()
        gate.wait(5)
        raise server._CimdFetchError("HTTP 403")

    prov = _cimd_provider(fetch, now=lambda: clock[0])
    assert _cimd_authorize(prov)["kind"] == "redirect"
    clock[0] = 1000.0
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = [ex.submit(_cimd_authorize, prov) for _ in range(3)]
        assert started.wait(5)
        gate.set()
        results = [f.result(timeout=10) for f in futs]
    assert all(r["kind"] == "redirect" for r in results)
    assert len(calls) == 2


def test_cimd_concurrent_authorizes_share_one_fetch():
    gate = threading.Event()
    calls = []

    started = threading.Event()

    def slow_fetch(url):
        calls.append(url)
        started.set()
        gate.wait(5)
        return _doc_bytes(), 300.0

    prov = _cimd_provider(slow_fetch)
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = [ex.submit(_cimd_authorize, prov) for _ in range(4)]
        assert started.wait(5)
        gate.set()
        results = [f.result(timeout=10) for f in futs]
    assert all(r["kind"] == "redirect" for r in results)
    assert calls == [_CIMD_URL]


def test_cimd_fetch_runs_outside_provider_lock():
    # A DCR client must still be served while a CIMD fetch is in flight.
    gate = threading.Event()
    started = threading.Event()

    def slow_fetch(url):
        started.set()
        gate.wait(5)
        return _doc_bytes(), 300.0

    prov = _cimd_provider(slow_fetch)
    status, reg = prov.register(json.dumps({"redirect_uris": [_REDIRECT]}).encode())
    assert status == 201
    with ThreadPoolExecutor(max_workers=1) as ex:
        fut = ex.submit(_cimd_authorize, prov)
        assert started.wait(5)
        out = _cimd_authorize(prov, cid=reg["client_id"], redirect=_REDIRECT)
        assert out["kind"] == "redirect"
        gate.set()
        assert fut.result(timeout=10)["kind"] == "redirect"


def test_cimd_full_flow_over_http_code_token_refresh():
    fetch = _FakeFetch((_doc_bytes(), 300.0))
    with _run(oauth=_cimd_provider(fetch)) as (base, _):
        md = httpx.get(
            base + "/.well-known/oauth-authorization-server", timeout=10
        ).json()
        assert "client_id_metadata_document_supported" not in md
        verifier, challenge = client_oauth.generate_pkce()
        az = _authorize(base, _CIMD_URL, challenge, redirect=_CIMD_CALLBACK)
        assert az.status_code == 302, az.text
        code = _redirect_params(az)["code"]
        tok = _token(
            base,
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": _CIMD_CALLBACK,
                "client_id": _CIMD_URL,
                "code_verifier": verifier,
            },
        )
        assert tok.status_code == 200, tok.text
        assert _authed_mcp(base, tok.json()["access_token"]).status_code == 200
        ref = _token(
            base,
            {
                "grant_type": "refresh_token",
                "refresh_token": tok.json()["refresh_token"],
                "client_id": _CIMD_URL,
            },
        )
        assert ref.status_code == 200, ref.text
        # The code is bound to the client_id string: another client cannot
        # redeem a CIMD client's refresh token.
        bad = _token(
            base,
            {
                "grant_type": "refresh_token",
                "refresh_token": ref.json()["refresh_token"],
                "client_id": "someone-else",
            },
        )
        assert bad.status_code == 400


def test_serve_main_allow_client_id_url_requires_oauth():
    with pytest.raises(SystemExit):
        server.serve_main(["--allow-client-id-url", _CIMD_URL, "--", "true"])


def test_serve_main_bad_allow_client_id_url():
    with pytest.raises(SystemExit):
        server.serve_main(
            [
                "--enable-oauth",
                "--dev-user",
                "a",
                "--allow-client-id-url",
                "https://example.com/",
                "--",
                "true",
            ]
        )


# _fetch_client_metadata against a local plain-HTTP server: getaddrinfo,
# the address policy and the TLS wrap are patched so the real request, status,
# size-cap, header and deadline code runs.


@contextlib.contextmanager
def _cimd_http_server(handler_fn):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    seen = {}

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            seen["path"] = self.path
            seen["host"] = self.headers.get("Host")
            handler_fn(self)

        def log_message(self, *a):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        yield httpd.server_address[1], seen
    finally:
        httpd.shutdown()
        httpd.server_close()


@pytest.fixture()
def _plain_tls(monkeypatch):
    def patch(port):
        monkeypatch.setattr(
            server,
            "_cimd_getaddrinfo",
            lambda host, p: [(2, 1, 6, "", ("127.0.0.1", port))],
        )
        monkeypatch.setattr(server, "_cimd_address_allowed", lambda ip: True)

        # A real SSLContext subclass: HTTPSConnection reads verify_mode /
        # check_hostname from it on 3.10-3.11. Only the TLS wrap is skipped.
        class Ctx(ssl.SSLContext):
            def wrap_socket(self, sock, server_hostname=None, **kw):
                return sock

        ctx = Ctx(ssl.PROTOCOL_TLS_CLIENT)
        monkeypatch.setattr(server, "_cimd_ssl_context", lambda: ctx)

    return patch


def _reply(status, body=b"", headers=()):
    def fn(h):
        h.send_response(status)
        for k, v in headers:
            h.send_header(k, v)
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        h.wfile.write(body)

    return fn


def test_fetch_client_metadata_ok(_plain_tls):
    body = _doc_bytes()
    with _cimd_http_server(
        _reply(200, body, [("Cache-Control", "public, max-age=300")])
    ) as (port, seen):
        _plain_tls(port)
        got, max_age = server._fetch_client_metadata(
            f"https://claude.ai:{port}/oauth/mcp-oauth-client-metadata"
        )
    assert got == body and max_age == 300.0
    assert seen["path"] == "/oauth/mcp-oauth-client-metadata"
    assert seen["host"] == f"claude.ai:{port}"


@pytest.mark.parametrize("status", [404, 410])
def test_fetch_client_metadata_gone_is_invalid(_plain_tls, status):
    with _cimd_http_server(_reply(status, b"{}")) as (port, _):
        _plain_tls(port)
        with pytest.raises(server._CimdInvalidError, match=f"HTTP {status}"):
            server._fetch_client_metadata(f"https://claude.ai:{port}/doc")


@pytest.mark.parametrize("status", [301, 302, 304, 403, 500])
def test_fetch_client_metadata_non_200_is_error(_plain_tls, status):
    with _cimd_http_server(
        _reply(status, b"{}", [("Location", "https://evil.example/doc")])
    ) as (port, _):
        _plain_tls(port)
        with pytest.raises(server._CimdFetchError, match=f"HTTP {status}"):
            server._fetch_client_metadata(f"https://claude.ai:{port}/doc")


def test_fetch_client_metadata_oversize_is_error(_plain_tls):
    with _cimd_http_server(_reply(200, b" " * (5 * 1024 + 1))) as (port, _):
        _plain_tls(port)
        with pytest.raises(server._CimdFetchError, match="larger than"):
            server._fetch_client_metadata(f"https://claude.ai:{port}/doc")


def test_fetch_client_metadata_truncated_body_is_transport_error(_plain_tls):
    def short(h):
        h.send_response(200)
        h.send_header("Content-Length", "100")
        h.end_headers()
        h.wfile.write(b'{"client_id":')
        h.close_connection = True

    with _cimd_http_server(short) as (port, _):
        _plain_tls(port)
        with pytest.raises(server._CimdFetchError, match="before the whole body"):
            server._fetch_client_metadata(f"https://claude.ai:{port}/doc")


@pytest.mark.parametrize("phase", ["headers", "body", "close-delimited body"])
def test_fetch_client_metadata_deadline_bounds_trickle(_plain_tls, monkeypatch, phase):
    # A peer that keeps every single read under the socket timeout must still
    # be cut off at the overall deadline -- in http.client's header loop as
    # well as in the body reads. The peer paces itself on an Event that the
    # teardown sets, so the server thread ends promptly.
    monkeypatch.setattr(server, "_CIMD_FETCH_TIMEOUT_SECS", 0.5)
    stop = threading.Event()

    def trickle(h):
        if phase == "headers":
            h.wfile.write(b"HTTP/1.1 200 OK\r\n")
            for i in range(40):
                h.wfile.write(f"X-Pad-{i}: x\r\n".encode())
                h.wfile.flush()
                if stop.wait(0.05):
                    return
        else:
            h.send_response(200)
            if phase == "body":
                h.send_header("Content-Length", "100")
            h.end_headers()
            for _ in range(40):
                h.wfile.write(b" ")
                h.wfile.flush()
                if stop.wait(0.05):
                    return

    try:
        with _cimd_http_server(trickle) as (port, _):
            _plain_tls(port)
            t0 = time.monotonic()
            # A body the watchdog cut short is a timeout, never a document.
            with pytest.raises(server._CimdFetchError, match="timed out"):
                server._fetch_client_metadata(f"https://claude.ai:{port}/doc")
            assert time.monotonic() - t0 < 1.5
            stop.set()
    finally:
        stop.set()


def test_fetch_client_metadata_refuses_private_address(monkeypatch):
    monkeypatch.setattr(
        server,
        "_cimd_getaddrinfo",
        lambda host, p: [
            (2, 1, 6, "", ("160.79.104.10", p)),
            (2, 1, 6, "", ("10.0.0.5", p)),
        ],
    )

    def no_connect(*a, **kw):
        raise AssertionError("must not connect")

    monkeypatch.setattr(server.socket, "create_connection", no_connect)
    with pytest.raises(server._CimdFetchError, match="not a public address"):
        server._fetch_client_metadata(_CIMD_URL)


def test_fetch_client_metadata_dns_failure(monkeypatch):
    def fail(*a, **kw):
        raise OSError("nodename nor servname provided")

    monkeypatch.setattr(server, "_cimd_getaddrinfo", fail)
    with pytest.raises(server._CimdFetchError, match="cannot resolve"):
        server._fetch_client_metadata(_CIMD_URL)


# -- --drop-client-capability (#466) --

_CLAUDE_INIT = {
    "jsonrpc": "2.0",
    "id": "init",
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {
            "roots": {"listChanged": True},
            "elicitation": {},
            "experimental": {"x": {}},
        },
        "clientInfo": {"name": "claude-code", "version": "2.1.220"},
    },
}


@contextlib.contextmanager
def _gateway_dropping(drop):
    httpd, registry = server.build_server(
        _BACKEND, host="127.0.0.1", port=0, drop_client_capabilities=drop
    )
    host, port = httpd.server_address[0], httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://{host}:{port}/mcp"
    finally:
        httpd.shutdown()
        registry.shutdown_all()
        httpd.server_close()


def _seen_initialize(url, init):
    r = _post(url, init)
    assert r.status_code == 200, r.text
    sid = r.headers["mcp-session-id"]
    seen = _post(url, {"jsonrpc": "2.0", "id": 2, "method": "seen_initialize"}, sid)
    return r, seen.json()["result"]["msg"]


def test_drop_client_capability_removes_keys_before_the_child():
    with _gateway_dropping({"roots", "elicitation"}) as url:
        r, seen = _seen_initialize(url, _CLAUDE_INIT)
    assert seen["params"]["capabilities"] == {"experimental": {"x": {}}}
    # Everything else reaches the child unchanged ...
    assert seen["params"]["clientInfo"] == _CLAUDE_INIT["params"]["clientInfo"]
    assert seen["id"] == "init"
    # ... and the client still gets the child's own initialize result.
    assert r.json()["result"]["serverInfo"]["name"] == "fake"


def test_drop_client_capability_off_forwards_initialize_untouched():
    with _gateway_dropping(()) as url:
        _, seen = _seen_initialize(url, _CLAUDE_INIT)
    assert seen == _CLAUDE_INIT


@pytest.mark.parametrize(
    "params",
    [
        None,
        "not an object",
        {"capabilities": "not an object"},
        {"capabilities": {"sampling": {}}},  # nothing to drop
    ],
)
def test_drop_client_capabilities_leaves_other_shapes_alone(params):
    msg = {"jsonrpc": "2.0", "id": 1, "method": "initialize"}
    if params is not None:
        msg["params"] = params
    assert server._drop_client_capabilities(msg, frozenset({"roots"})) is msg


def test_drop_client_capabilities_does_not_mutate_input():
    msg = json.loads(json.dumps(_CLAUDE_INIT))
    out = server._drop_client_capabilities(msg, frozenset({"roots"}))
    assert msg == _CLAUDE_INIT
    assert "roots" not in out["params"]["capabilities"]


def test_serve_main_drop_client_capability_choices(monkeypatch):
    seen = {}
    monkeypatch.setattr(server, "serve", lambda cmd, **kw: seen.update(kw))
    server.serve_main(
        [
            "--drop-client-capability",
            "roots",
            "--drop-client-capability",
            "elicitation",
            "--",
            "true",
        ]
    )
    assert seen["drop_client_capabilities"] == ["roots", "elicitation"]
    with pytest.raises(SystemExit):
        server.serve_main(["--drop-client-capability", "tools", "--", "true"])
