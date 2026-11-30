"""Core relay logic: stdin JSON-RPC -> HTTP POST -> stdout."""

from __future__ import annotations

import base64
import copy
import email.utils
import json
import math
import os
import queue
import re
import signal
import socket
import sys
import threading
import time
import zlib
from collections.abc import Callable, Iterable, Iterator
from datetime import datetime, timezone
from typing import Any, NamedTuple
from urllib.parse import urljoin, urlsplit
from urllib.request import parse_http_list

import httpx

from mcp_stdio import __version__

MAX_RETRIES = 3
RETRY_DELAY = 1  # seconds

# HTTP 429 rate-limit handling. If the server sends ``Retry-After`` we
# honour it up to the cap; beyond the cap we give up rather than make the
# client hang on an unreasonable server-requested wait. Missing
# ``Retry-After`` falls back to the same linear backoff used for
# transient connection errors. Closes the gap called out by
# modelcontextprotocol/typescript-sdk#1892.
_RATE_LIMIT_SLEEP_CAP_SECS = 60.0

# Status codes whose ``Retry-After`` we honour for a backoff-and-retry, and
# whose final value we surface as ``error.data.retryAfter`` when we give up.
# Both are spec-sanctioned Retry-After carriers (RFC 9110 §10.2.3 lists 503
# alongside 429). 429 Too Many Requests (RFC 6585 §4) is rate limiting and
# means the request was rejected at the gate, so replaying the non-idempotent
# POST is genuinely safe — no server-side work happened. 503 Service
# Unavailable (RFC 9110 §15.6.4) is a weaker guarantee: it means the server is
# *currently unable* to handle the request (transient overload / maintenance),
# which usually but does not STRICTLY guarantee no side effect occurred (a
# server could begin work, hit overload, then answer 503). We still replay it —
# retrying 503 on POST is conventional and the partial-work case is rare — but
# a server that performs non-idempotent work before it can answer 503 could see
# a duplicated effect after replay. Accepted as the conventional tradeoff.
_RETRYABLE_RATE_LIMIT_STATUSES = (429, 503)

# Transport errors httpx raises only before the request was fully sent, so
# the server cannot have acted on it and a replay is safe for every method
# (#444). Any other transport error (``ReadTimeout``, ``ReadError``,
# ``RemoteProtocolError``, ``DecodingError``, ...) fires after the body went
# out, when the server may already have executed the request.
_NOT_SENT_ERRORS: tuple[type[httpx.HTTPError], ...] = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.PoolTimeout,
    httpx.WriteError,
    httpx.WriteTimeout,
    httpx.ProxyError,
    httpx.UnsupportedProtocol,
)

# Client-to-server methods that are read-only or idempotent, so replaying one
# after a post-send transport error at worst repeats a harmless read (#444).
# Everything else — ``tools/call`` above all, plus unknown/custom methods —
# is surfaced as an error instead, because the tool may already have run.
_REPLAY_SAFE_METHODS = frozenset(
    {
        "initialize",
        "ping",
        "server/discover",
        "tools/list",
        "resources/list",
        "resources/templates/list",
        "resources/read",
        "resources/subscribe",
        "resources/unsubscribe",
        "prompts/list",
        "prompts/get",
        "completion/complete",
        "logging/setLevel",
    }
)


# What parsing a JSON text this module did not write can raise. A body
# nested deeper than the interpreter's recursion limit makes ``json.loads``
# raise ``RecursionError``, which subclasses ``RuntimeError``, not
# ``ValueError``: left out, a server could end a listen thread (whose
# ``except RuntimeError`` arm re-raises) with one small, deeply nested frame,
# and a stdin line could cost its request an "internal relay error" instead
# of the usual parse fallback. ``TypeError`` covers a non-str argument.
_JSON_PARSE_ERRORS: tuple[type[BaseException], ...] = (
    ValueError,
    TypeError,
    RecursionError,
)


def _exceeds_json_decoder_limits(text: str) -> bool:
    """True when ``text`` fails ``json.loads`` for a decoder limit only.

    That is, nesting past the recursion limit or an integer past
    ``sys.get_int_max_str_digits()``: text a peer may well consider valid
    JSON. A syntax error the decoder reaches first is False. Malformed text
    nested past the recursion limit fails on depth before its syntax error
    is seen, so it cannot be told apart and is True as well.
    """
    try:
        json.loads(text)
    except json.JSONDecodeError:
        return False
    except _JSON_PARSE_ERRORS:
        return True
    return False


def _replay_safe(content: str) -> bool:
    """Whether ``content`` may be re-POSTed after a post-send transport error.

    A request is safe when its method is in ``_REPLAY_SAFE_METHODS``.
    Notifications and JSON-RPC responses (no ``id``-bearing ``method``) keep
    the pre-#444 retry policy: a replay can deliver one twice, and the
    server's handler may then run twice, which is accepted because no
    request result depends on it. Unparseable content cannot have executed.
    A batch array is unsafe: it may carry a ``tools/call``. So is a body
    nested too deeply for this parser: it is still valid JSON that the
    server may have parsed and run, so ``RecursionError`` is not "unparseable".
    """
    try:
        msg = json.loads(content)
    except json.JSONDecodeError:
        return True
    except _JSON_PARSE_ERRORS:
        # A decoder limit (nesting depth, integer digits), not a syntax
        # error: valid JSON the server may have parsed and run.
        return False
    if not isinstance(msg, dict):
        return False
    method = msg.get("method")
    if not isinstance(method, str) or "id" not in msg:
        return True
    return method in _REPLAY_SAFE_METHODS


# TCP keepalive tuning. Together (60 s idle + 4 × 15 s probes) a silent
# half-open TCP is surfaced as a socket error within ~120 s — fast enough
# to matter during a long tool call, slow enough to tolerate transient
# network blips. Used by ``_tcp_keepalive_socket_options`` below.
_KEEPALIVE_IDLE_SECS = 60
_KEEPALIVE_INTVL_SECS = 15
_KEEPALIVE_CNT = 4


def _tcp_keepalive_socket_options() -> list[tuple[int, int, int]]:
    """Return a cross-platform socket_options list for TCP keepalive.

    Portable baseline: ``SO_KEEPALIVE`` is enabled on every platform that
    supports it. The detailed idle/interval/count tuning uses platform
    branches:

    - **Linux / FreeBSD / NetBSD** — expose ``TCP_KEEPIDLE`` /
      ``TCP_KEEPINTVL`` / ``TCP_KEEPCNT`` via ``socket``. Numeric
      constant values differ across OSes but Python resolves them
      correctly per platform, so the same three tuples apply.
    - **macOS** — ``TCP_KEEPALIVE`` sets the idle time; ``TCP_KEEPINTVL``
      and ``TCP_KEEPCNT`` were added in macOS 10.15 and are used when
      available.
    - **Windows** — per-socket idle/interval tuning requires the
      ``SIO_KEEPALIVE_VALS`` ioctl which httpx's ``socket_options``
      mechanism cannot deliver. We set ``SO_KEEPALIVE`` alone; the
      OS default probe interval (~2 h) still beats the current
      forever-hang on a half-open TCP. Half-open detection under
      Windows requires an out-of-band mechanism (e.g. MCP ``ping``)
      for tighter bounds.

    Always includes ``SO_KEEPALIVE`` so the returned list is never
    empty; callers can therefore treat the absence of a keepalive
    entry as "the caller opted out" rather than "the platform is
    unsupported".
    """
    opts: list[tuple[int, int, int]] = [
        (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),
    ]
    plat = sys.platform
    if plat == "linux" or plat.startswith("freebsd") or plat.startswith("netbsd"):
        for name in ("TCP_KEEPIDLE", "TCP_KEEPINTVL", "TCP_KEEPCNT"):
            if not hasattr(socket, name):
                return opts
        opts += [
            (socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, _KEEPALIVE_IDLE_SECS),
            (socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, _KEEPALIVE_INTVL_SECS),
            (socket.IPPROTO_TCP, socket.TCP_KEEPCNT, _KEEPALIVE_CNT),
        ]
    elif plat == "darwin":
        # TCP_KEEPALIVE is the idle timer on darwin; without it, the
        # interval / count options alone are meaningless. Guard
        # consistently with the Linux branch above.
        if not hasattr(socket, "TCP_KEEPALIVE"):
            return opts
        opts.append((socket.IPPROTO_TCP, socket.TCP_KEEPALIVE, _KEEPALIVE_IDLE_SECS))
        if hasattr(socket, "TCP_KEEPINTVL"):
            opts.append(
                (socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, _KEEPALIVE_INTVL_SECS)
            )
        if hasattr(socket, "TCP_KEEPCNT"):
            opts.append((socket.IPPROTO_TCP, socket.TCP_KEEPCNT, _KEEPALIVE_CNT))
    # win32 / cygwin / other: only SO_KEEPALIVE. See docstring.
    return opts


def _make_httpx_transport(*, tcp_keepalive: bool) -> httpx.HTTPTransport:
    """Build the HTTPTransport used by relay clients.

    Injects TCP keepalive socket options unless the caller opted out.
    Isolated as a helper so tests can patch it and both ``run`` and
    ``run_sse`` share the same transport construction.
    """
    socket_options = _tcp_keepalive_socket_options() if tcp_keepalive else None
    return httpx.HTTPTransport(socket_options=socket_options)


# MCP spec defines four paginated list methods. Some clients (notably
# Claude Code, cf. anthropics/claude-code#39586) silently drop pages beyond
# the first; auto-paginating in the gateway hides the bug from callers.
PAGINATED_LIST_METHODS: dict[str, str] = {
    "tools/list": "tools",
    "resources/list": "resources",
    "resources/templates/list": "resourceTemplates",
    "prompts/list": "prompts",
}

# Safety cap for runaway or malicious cursor chains.
MAX_LIST_PAGES = 100


def _enforce_lf_stdio() -> None:
    """Force bare LF line endings on stdin/stdout.

    Python's default ``TextIOWrapper`` on Windows translates ``\\n`` to
    ``\\r\\n`` on output, which corrupts the NDJSON wire format used by
    MCP. A no-op on POSIX where LF is already the default. See
    modelcontextprotocol/python-sdk#2433 for the same class of bug.
    """
    if sys.platform != "win32":
        return
    for stream in (sys.stdin, sys.stdout):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(newline="")


_enforce_lf_stdio()


def _enforce_utf8_stdio() -> None:
    """Pin the relay's stdin/stdout to UTF-8 (#491).

    MCP's stdio transport is UTF-8, but Python 3.11-3.14 without UTF-8 mode
    opens the standard streams with the locale encoding and strict errors:
    one invalid byte on stdin raises ``UnicodeDecodeError`` in the stdin loop
    and kills the relay, and Windows pipes use the ANSI code page. stdin gets
    ``errors="replace"`` so a bad byte becomes U+FFFD in that one line instead
    of a crash; the line is recovered with U+FFFD in place of the bad byte,
    by design (the same trade serve already makes for its child's output),
    and then goes through the usual handling, which may forward it or
    reject it (a modern request whose method is no longer ASCII, say). stdout gets ``errors="backslashreplace"``: the only text UTF-8
    cannot encode is a lone surrogate, and the escape it writes (``\\udXXX``)
    is still a valid JSON string escape.

    Called by the CLI right before ``run()`` / ``run_sse()``, not at import
    time, so importing this module never re-encodes a host's streams. A
    stream without ``reconfigure()`` is left alone; one that refuses it
    (including a host stream whose ``reconfigure`` takes only ``newline``)
    is left alone too, with a one-line warning so a returning crash has an
    explanation in stderr.
    """
    for name, stream, errors in (
        ("stdin", sys.stdin, "replace"),
        ("stdout", sys.stdout, "backslashreplace"),
    ):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors=errors)
        except (ValueError, OSError, TypeError) as exc:
            log(
                f"warning: could not switch {name} to UTF-8 ({exc}); keeping its encoding"
            )


# Matches the userinfo of a URL: the ``//user:pass@`` between the scheme
# separator and the host. Anchored on the literal ``://`` and a required
# trailing ``@`` with a single non-backtracking ``[^/@\s]*`` in between, so it
# stays linear (no polynomial-ReDoS from a greedy scheme prefix scanned at
# every position).
_USERINFO_RE = re.compile(r"://[^/@\s]*@")


def scrub_secrets(text: str) -> str:
    """Strip URL userinfo from arbitrary text before it is logged.

    Direct URL logging goes through ``redact_url``, but URLs also reach the
    log via exception messages (httpx puts ``request.url`` — including any
    ``user:pass@`` userinfo — into its error text). This backstop removes the
    userinfo from any URL embedded anywhere in a log line.
    """
    return _USERINFO_RE.sub("://", text)


def log(msg: str) -> None:
    """Log to stderr (visible in Claude Desktop/Code logs).

    With no stderr at all (``sys.stderr is None``, e.g. an embedding host),
    the line is dropped: ``print(file=None)`` would write it to stdout, which
    is the JSON-RPC wire.
    """
    if sys.stderr is None:
        return
    print(f"[mcp-stdio] {scrub_secrets(msg)}", file=sys.stderr, flush=True)


def redact_url(url: str) -> str:
    """Return a URL safe for logging: strip userinfo and query.

    The upstream URL may carry credentials (``https://user:pass@host`` or a
    bearer token in the query string), so we log only scheme/host/port/path.
    """
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port  # SplitResult.port raises ValueError on a bad port
    except ValueError:
        return "<url>"
    if ":" in host:  # IPv6 literal — .hostname drops the brackets, restore them
        host = f"[{host}]"
    netloc = f"{host}:{port}" if port is not None else host
    suffix = "?<redacted>" if parts.query else ""
    return f"{parts.scheme}://{netloc}{parts.path}{suffix}"


# Serializes writes to stdout. ``run_sse`` drives two writers — the SSE
# reader thread (message events via ``_emit``) and the main loop (error
# responses) — and ``print`` is not atomic across the content and its
# trailing newline, so without this lock a POST error coinciding with a
# message event could interleave mid-line and corrupt the NDJSON wire
# format. ``run`` drives concurrent writers too: the cold-start daemon's
# gate-lift ``list_changed`` notifications (#296) and the modern era's
# ``subscriptions/listen`` reader thread (#270 Phase 2) both ``_emit``
# concurrently with the stdin loop, so the lock is load-bearing on both
# transports.
_STDOUT_LOCK = threading.Lock()


def _write_line(line: str) -> None:
    """Write one line to stdout atomically (content + newline under a lock)."""
    with _STDOUT_LOCK:
        sys.stdout.write(f"{line}\n")
        sys.stdout.flush()


def _extract_id_and_presence(line: str) -> tuple[Any, bool]:
    """Return ``(id_value, has_id)`` from a SINGLE JSON parse of a line.

    The relay's per-stdin-line hot path needs both the id value AND whether an
    ``id`` key is present (a notification has none and must never receive a
    response), so this parses once rather than re-walking the JSON twice under
    load. A present ``id:null`` (a request) is distinguished from an absent id
    (a notification). A notification (no id) → ``(None, False)``; a request →
    ``(id, True)``; a non-object / unparseable line → ``(None, False)`` (no
    response synthesized).
    """
    try:
        msg = json.loads(line)
    except _JSON_PARSE_ERRORS:
        return None, False
    if not isinstance(msg, dict):
        return None, False
    return msg.get("id"), "id" in msg


_DEFAULT_SCHEME_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}


def _same_origin(url_a: str, url_b: str) -> bool:
    """Return True if two URLs share an RFC 6454 origin (scheme/host/port)."""
    try:
        a, b = urlsplit(url_a), urlsplit(url_b)
        oa = (
            a.scheme,
            (a.hostname or "").lower(),
            a.port if a.port is not None else _DEFAULT_SCHEME_PORTS.get(a.scheme),
        )
        ob = (
            b.scheme,
            (b.hostname or "").lower(),
            b.port if b.port is not None else _DEFAULT_SCHEME_PORTS.get(b.scheme),
        )
    except ValueError:
        return False
    return oa == ob


# MCP-Protocol-Version header (spec rev 2025-06-18, "Protocol Version Header").
# After initialization the client MUST send the negotiated protocol version on
# every subsequent HTTP request; servers that enforce it return 400 when it is
# absent. The header is a Streamable-HTTP-era construct — it is absent from the
# 2025-03-26 spec and from the 2024-11-05 legacy SSE transport — so it is
# injected on the Streamable HTTP path (``run``) only. A cheap regex pre-check
# gates the slow json.loads, mirroring ``_CANCELLED_METHOD_RE``.
_INITIALIZE_METHOD_RE = re.compile(r'"method"\s*:\s*"initialize"')


def _looks_like_initialize(line: str) -> bool:
    """Return True if ``line`` looks like a JSON-RPC ``initialize`` request.

    A cheap pre-filter so the relay only attempts to capture the negotiated
    protocol version from initialize responses. The trailing quote in the
    pattern means ``notifications/initialized`` does not match.

    Pre-filter ONLY: this is a substring regex, so a ``tools/call`` whose nested
    ``arguments`` merely contains a ``"method":"initialize"`` key also matches.
    That is fine for the response-capture use (over-triggering it is harmless —
    a non-initialize response carries no ``result.protocolVersion``), but a
    request-header MUTATION must NOT key off this; use ``_is_initialize_request``.
    """
    return bool(_INITIALIZE_METHOD_RE.search(line))


def _is_initialize_request(line: str) -> bool:
    """Authoritatively confirm ``line`` is a JSON-RPC ``initialize`` REQUEST.

    Parses the line and checks the TOP-LEVEL ``method``, mirroring
    ``_normalize_null_arguments`` / ``_detect_paginated_list``. Unlike the
    ``_looks_like_initialize`` regex pre-filter, a ``tools/call`` whose nested
    ``arguments`` contains a ``"method":"initialize"`` substring does NOT
    false-positive here — so this is safe to gate the request-header strip on,
    where a false positive would wrongly drop MCP-Protocol-Version from a real
    tool call and break it against a strict 2025-06-18 server. The cheap regex
    still short-circuits the parse for the common non-matching line.
    """
    if not _INITIALIZE_METHOD_RE.search(line):
        return False
    try:
        msg = json.loads(line)
    except _JSON_PARSE_ERRORS:
        return False
    return isinstance(msg, dict) and msg.get("method") == "initialize"


def _extract_protocol_version(payload: str) -> str | None:
    """Return ``result.protocolVersion`` from an InitializeResult, else None.

    Accepts the JSON-RPC response payload (the text after ``data: `` for an
    SSE-framed response, or the whole JSON body otherwise). Returns None for
    anything that is not an object carrying a string ``result.protocolVersion``.
    """
    try:
        msg = json.loads(payload)
    except _JSON_PARSE_ERRORS:
        return None
    if not isinstance(msg, dict):
        return None
    result = msg.get("result")
    if not isinstance(result, dict):
        return None
    pv = result.get("protocolVersion")
    # Validate before this value can be injected as the MCP-Protocol-Version
    # request header on every subsequent request. Unlike
    # Mcp-Session-Id (an HTTP RESPONSE header h11 already vets for CR/LF), this
    # comes from the JSON BODY and bypasses all header validation — a malicious /
    # buggy server returning "2025-06-18\r\nEvil: 1" (or a NUL) would otherwise
    # poison the header, and httpx's send-time LocalProtocolError would brick the
    # session permanently, breaking the #11 never-crash invariant. Restrict to a
    # non-empty visible-ASCII token (0x21-0x7E: no control / CR / LF / NUL /
    # space), which every real date-form protocolVersion satisfies; anything else
    # degrades to None so the header is simply omitted (server assumes default).
    if isinstance(pv, str) and pv and all(0x21 <= ord(c) <= 0x7E for c in pv):
        return pv
    return None


# --- modern (spec rev 2026-07-28) dispatch path ---
#
# The 2026-07-28 revision removes the initialize handshake and
# Mcp-Session-Id from the wire entirely: every request instead carries its
# own per-request metadata (protocol version, capabilities, ...) as
# ``params._meta``, plus two new REQUIRED-on-every-POST headers. Everything
# in this section is used ONLY when the relay has resolved (or been forced
# via --protocol-era) onto that modern path — see ``run()``'s ``era``
# variable. The legacy path (spec rev 2025-06-18 and earlier) is completely
# untouched by any of this: it neither calls nor imports from here, so it
# stays byte-identical to pre-#270 behaviour (acceptance criterion #3).

# Default protocol version to advertise on the modern path when nothing
# better is known (no server/discover ever ran, or it returned no
# supportedVersions, or the local client's initialize omitted
# protocolVersion). This is this relay's own floor for "definitely modern",
# mirroring how "2024-11-05" already serves as the floor on the legacy path
# (_cold_start_response, _reinitialize).
_MODERN_PROTOCOL_VERSION_DEFAULT = "2026-07-28"

# The modern protocol revisions this relay actually IMPLEMENTS. Everything
# the modern dispatch path emits — the server/discover lifecycle,
# per-request ``Mcp-Method``/``Mcp-Name`` headers, ``params._meta``
# injection — is written against spec rev 2026-07-28, so that is the only
# member today. Upstream version negotiation
# (``_negotiate_modern_version``) selects EXCLUSIVELY from this set:
# "date-form and >= the floor" proves only which ERA a version belongs to,
# not that this relay speaks its wire semantics, and using era membership
# as the eligibility rule falsely negotiated future revisions the relay
# does not implement (#350 review round 9, finding 9-1). Add a revision
# here ONLY when the modern path's wire behavior has actually been updated
# to conform to it.
_RELAY_IMPLEMENTED_MODERN_VERSIONS = frozenset({_MODERN_PROTOCOL_VERSION_DEFAULT})

# Fallback ``serverInfo`` used by ``_handle_modern_special_method`` ONLY when
# the era-detection ``server/discover`` probe never yielded a real one (probe
# failed transport-level, or returned a recognized-modern JSON-RPC error with
# no result, or a compliant server simply chose not to send the SHOULD-only
# ``_meta.serverInfo`` field). The design goal (#270 revision comment) is to
# source ``serverInfo`` from real discover data "instead of inventing a
# placeholder" — this name is deliberately NOT a bare ``"mcp-stdio"`` (which
# would misrepresent this relay's own identity AS the remote server's
# self-reported identity, the exact thing #270 says not to do) but says
# plainly that the real upstream identity is unknown, while still naming the
# relay for troubleshooting. ``serverInfo`` is spec-documented as
# "self-reported... intended for display, logging, and debugging" (server/
# discover, "DiscoverResult") — never used for behavior/security decisions —
# so an honestly-labelled placeholder here is display-only degraded-mode
# behavior, not a protocol violation, as long as it does not claim to BE the
# remote's own report.
_UNKNOWN_UPSTREAM_SERVER_INFO = {
    "name": "mcp-stdio (upstream identity unknown)",
    "version": __version__,
}

# _meta keys mirrored per request/result on the modern path (spec rev
# 2026-07-28, clientInfo/serverInfo revision comment of 2026-07-27 — see the
# table in the issue: protocolVersion and clientCapabilities are REQUIRED;
# clientInfo is a SHOULD (never fabricated — see _handle_modern_special_method);
# serverInfo appears on RESULTS, nested under this same namespace, not as a
# top-level field (confirmed against server/discover's own worked example).
_META_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion"
_META_CLIENT_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
_META_CLIENT_INFO = "io.modelcontextprotocol/clientInfo"
_META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"
# Amendment added 2026-07-27: mirror a client-set logging level into _meta on
# the modern path (there is no other per-request channel for it now that
# initialize/session state is gone). See _extract_log_level.
_META_LOG_LEVEL = "io.modelcontextprotocol/logLevel"
# Correlation key a modern server stamps on every notification delivered
# over a subscriptions/listen stream (spec rev 2026-07-28, subscriptions
# pattern). Relay-internal: stripped before a forwarded notification
# reaches the legacy stdio client (see _strip_listen_subscription_id).
_META_SUBSCRIPTION_ID = "io.modelcontextprotocol/subscriptionId"

# Client capability keys spec rev 2026-07-28 (SEP-2322) REPLACED with MRTR:
# a server needing ``sampling``/``elicitation``/``roots`` input no longer
# initiates a request of its own, it answers the client's request with an
# ``InputRequiredResult``. Phase 1 could not translate that exchange back
# into the server-initiated requests a 2025-era stdio client understands, so
# #350 review round 10 (finding 10-1) STRIPPED these keys before anything
# was advertised upstream: advertising a flow the relay could not deliver
# invited exactly the ``input_required`` results it could only forward
# verbatim.
#
# #270 Phase 2 PR C bridges that exchange, so the strip is gone by default —
# the relay now advertises what the client really declared and answers the
# MRTR results that invitation legitimately produces. The set survives as
# the KILL-SWITCH's filter (``MCP_STDIO_MRTR_STRIP``, see
# ``_mrtr_strip_enabled``), which restores the round-10 behavior in one
# environment variable if a real deployment needs the invitation withdrawn.
# Every other key (notably ``experimental``, and any future additions) never
# mapped to an MRTR-replaced flow and was always passed through untouched.
_MRTR_REPLACED_CLIENT_CAPABILITIES = frozenset({"sampling", "elicitation", "roots"})

# --- MRTR bridge (#270 Phase 2 PR C) ---------------------------------
#
# The multi round-trip requests pattern (spec rev 2026-07-28,
# /basic/patterns/mrtr, SEP-2322) is how a modern server asks the client
# for input: "Servers MUST send server-to-client requests (such as
# roots/list, sampling/createMessage, or elicitation/create) using the
# MRTR pattern. The previous pattern of server-initiated requests is no
# longer supported. This is a breaking change." Instead of initiating a
# request of its own, the server ANSWERS the client's request with an
# InputRequiredResult, and the client re-issues the SAME request carrying
# the answers in ``params.inputResponses``.
#
# A 2025-era stdio client understands only the previous pattern, so this
# relay bridges the two: an ``input_required`` result is swallowed, its
# ``inputRequests`` entries are minted as ordinary server-initiated
# JSON-RPC requests on stdout, the client's responses are collected, and
# the original request is re-POSTed with ``inputResponses``. The final
# result is re-keyed to the client's original id and emitted. Everything
# unbridgeable (an undeclared capability, ``mode: "url"``, a client error
# on a minted id, a cap breach) funnels into ONE clean JSON-RPC error
# under the client's id — never a verbatim ``input_required`` forwarded to
# a client that would misread it as an oddly-shaped success (the Phase 1
# residual this PR closes).
_MRTR_RESULT_TYPE = "input_required"
# The ONLY client requests a server may answer with an InputRequiredResult
# ("Supported Requests": prompts/get, resources/read, tools/call, followed
# by "Servers MUST NOT send InputRequiredResult responses on any other
# client requests"). The bridge hooks exactly these three; every other
# dispatch runs with no hook at all, so an ``input_required`` smuggled onto
# e.g. ``tools/list`` keeps Phase 1's verbatim-forward behavior rather than
# being silently swallowed by a path the spec says cannot produce it.
# None of the three is in ``PAGINATED_LIST_METHODS``, so an MRTR-eligible
# request never takes ``_dispatch``'s pagination branch (which buffers
# through ``_post_parsed`` and has no hook) — keep that true if either
# table grows.
_MRTR_SUPPORTED_METHODS = frozenset({"tools/call", "resources/read", "prompts/get"})
# The three request kinds an ``inputRequests`` entry may carry ("values are
# request objects that MUST be one of ElicitRequest, CreateMessageRequest,
# or ListRootsRequest"), mapped to the client capability key that legitimises
# each one. Server requirement 7 is the gate: "Servers MUST NOT send an
# inputRequests that the client has not declared support for in its
# capabilities." The relay enforces the same rule from the client's side —
# it will not mint a request the local client never declared, because that
# client has no handler for it and would answer with -32601 (or nothing).
# An entry naming any OTHER method is unbridgeable and aborts the whole
# transaction.
_MRTR_REQUEST_CAPABILITY = {
    "elicitation/create": "elicitation",
    "sampling/createMessage": "sampling",
    "roots/list": "roots",
}
# The relay's RESERVED JSON-RPC id namespace. Every id the relay mints for
# itself — the MRTR pair below, ``_LISTEN_ID_PREFIX`` (PR A, C10) — lives
# under it, and on the modern era an incoming client REQUEST claiming a
# string id in this namespace is REJECTED at intake (#356 review R2F1).
# C10's original argument was that a collision needs a client that
# "maliciously adopts the relay's prefix"; PR C made the consequence worse
# than a curiosity — a client request whose own id is literally a minted id
# routes its cancellation into ANOTHER transaction — so the namespace is now
# owned rather than merely assumed. Everything derives from this one string
# so the reservation and the minting cannot drift apart.
_RELAY_ID_NAMESPACE = "mcp-stdio/"
# Relay-minted MRTR id namespaces (design change 8; ``_LISTEN_ID_PREFIX``
# C10 precedent). STRING ids, and `"1" == 1` is False in Python, so even a
# numeric-looking suffix can never alias an int id. Two DISTINCT prefixes so
# a server-chosen ``inputRequests`` key (arbitrary text) can never forge a
# retry id: "<seq>/<key>" lives under the first, "<seq>/<round>" under the
# second.
_MRTR_ID_PREFIX = f"{_RELAY_ID_NAMESPACE}mrtr/"
_MRTR_RETRY_ID_PREFIX = f"{_RELAY_ID_NAMESPACE}mrtr-retry/"
# #459: the relay-minted `tools/list` the -32020 rung re-lists with. Its
# answer is consumed by the relay and never reaches stdout.
_PARAM_ID_PREFIX = f"{_RELAY_ID_NAMESPACE}param/"
# JSON-RPC `HeaderMismatch` (spec rev 2026-07-28).
_HEADER_MISMATCH = -32020
# Round cap per transaction (design change 4). An InputRequiredResult that
# carries ONLY ``requestState`` is legal ("Servers MUST include at least one
# of inputRequests or requestState") and the client "MAY retry the original
# request immediately" — so a hostile or looping server can drive the relay
# through unbounded POSTs with zero client involvement. Cap the rounds and
# fail the transaction to the client's id instead.
_MRTR_MAX_ROUNDS = 32
# Hard cap on pending transactions (design change 5). Deliberately NOT a TTL:
# a transaction waits on a human at an elicitation dialog, so a TTL races the
# user and — worse — would put a synthesized error AND a later real result on
# the wire for one id, the two-responses-one-id hazard ``_SSE_PENDING_MAX``
# documents. At the cap the NEW transaction fails with an error under its own
# id (never-hang beats hang); the older, already-prompted ones survive.
_MRTR_MAX_TXNS = 256
# Kill-switch environment variable. Setting it restores the pre-PR-C
# advertisement filter (``_MRTR_REPLACED_CLIENT_CAPABILITIES``), so a
# COMPLIANT modern server is told the client cannot do sampling /
# elicitation / roots and therefore has no standing invitation to send MRTR
# at all ("Only use capabilities that were successfully negotiated" —
# lifecycle spec). One variable, no arg-surface change.
#
# It does NOT disable the bridge: the minting legitimacy gate reads the
# client's DECLARED capabilities, not the advertised ones, so a
# NON-compliant server that sends ``input_required`` anyway is still
# bridged rather than rejected. The local client genuinely declared those
# flows, so answering serves the user better than failing — and this is
# exactly the state PR C's own commits 2-5 ran and were tested in, while
# the strip was still in place. A full off-switch would be a separate flag.
_MRTR_STRIP_ENV = "MCP_STDIO_MRTR_STRIP"
_MRTR_STRIP_TRUTHY = frozenset({"1", "true", "yes", "on"})


def _mrtr_strip_enabled() -> bool:
    """Whether the operator asked for the pre-PR-C capability strip back.

    Read per ``initialize`` rather than cached at import: the cost is one
    dict lookup on a once-per-session path, and it keeps the switch
    observable in tests without module reloading.
    """
    return os.environ.get(_MRTR_STRIP_ENV, "").strip().lower() in _MRTR_STRIP_TRUTHY


# MCP request metadata headers (spec rev 2026-07-28, "Request Metadata",
# SEP-2243). Every Streamable HTTP POST on the modern path mirrors the
# request's `method` into an `Mcp-Method` header; `tools/call` /
# `resources/read` / `prompts/get` additionally mirror `params.name` (or
# `params.uri` for resources/read) into `Mcp-Name`. Sent ONLY on the modern
# path — see the module docstring above and _prepare_headers in run().
# `x-mcp-header` / `Mcp-Param-{Name}` (custom per-tool headers mirrored from
# `inputSchema` annotations) needs each tool's schema from `tools/list`, so it
# lives in its own block below (`_scan_x_mcp_headers` and friends, #459).
#
# Batches: MCP removed JSON-RPC batching in spec rev 2025-06-18, and a batch
# has no single top-level `method` to mirror, so `_extract_method_and_name`
# only recognises a top-level JSON object; an array (or unparseable content)
# yields `(None, None)` and the caller sends neither header.
_NAME_BEARING_METHODS = {
    "tools/call": "name",
    "resources/read": "uri",
    "prompts/get": "name",
}


def _extract_method_and_name(line: str) -> tuple[str | None, str | None]:
    """Return ``(method, name_or_uri)`` for the ``Mcp-Method``/``Mcp-Name`` headers.

    ``name_or_uri`` is populated only for the three methods
    ``_NAME_BEARING_METHODS`` lists; every other method (``tools/list``, the
    plain list methods, notifications, ...) returns ``(method, None)`` so the
    caller sends ``Mcp-Method`` alone, matching the spec's "Required For"
    column.
    """
    try:
        msg = json.loads(line)
    except _JSON_PARSE_ERRORS:
        return None, None
    if not isinstance(msg, dict):
        return None, None  # batch array, or a scalar — no single method
    method = msg.get("method")
    if not isinstance(method, str):
        return None, None
    name_key = _NAME_BEARING_METHODS.get(method)
    if name_key is None:
        return method, None
    params = msg.get("params")
    if not isinstance(params, dict):
        return method, None
    value = params.get(name_key)
    return method, value if isinstance(value, str) else None


def _is_method(line: str, method: str) -> bool:
    """Whether ``line`` is a JSON-RPC message for ``method``.

    Parsed, not substring-matched: JSON lets a serializer escape ``/`` as
    ``\\/``, so ``"tools\\/call"`` is the same method.
    """
    return _extract_method_and_name(line)[0] == method


_BASE64_SENTINEL_RE = re.compile(r"\A=\?base64\?.*\?=\Z", re.DOTALL)


def _is_header_safe_ascii(value: str) -> bool:
    """True if ``value`` can ride an HTTP header verbatim, unencoded.

    Per RFC 9110 field-value syntax (spec rev 2026-07-28 "Value Encoding"),
    the safe set is visible ASCII (0x21-0x7E) plus space (0x20) and
    horizontal tab (0x09) — but the spec additionally forbids
    leading/trailing whitespace even though the wire grammar would allow it,
    so a value with either is NOT header-safe here and must be encoded.
    """
    if not value:
        return True
    if value[0] in (" ", "\t") or value[-1] in (" ", "\t"):
        return False
    return all(c in (" ", "\t") or 0x21 <= ord(c) <= 0x7E for c in value)


def _encode_mcp_name(value: str) -> str:
    """Encode a ``Mcp-Name`` header value per spec rev 2026-07-28 Value Encoding.

    A plain ASCII value with no leading/trailing whitespace, that does not
    itself look like the sentinel, rides verbatim. Everything else —
    non-ASCII, control characters, leading/trailing whitespace, or a value
    that would otherwise be mistaken for an already-encoded sentinel — is
    Base64-encoded as ``=?base64?{...}?=``: the exact literal markers the
    spec mandates (lowercase, no charset segment — unlike MIME
    encoded-words). ``Mcp-Method`` must NOT go through this encoder: the
    sentinel is defined only for ``Mcp-Name`` / ``Mcp-Param-{Name}`` — the
    "Server Validation" section requires servers to decode exactly those two
    before comparing against the body, so an encoded ``Mcp-Method`` would
    fail header-body validation (-32020 ``HeaderMismatch``) on a compliant
    server. A JSON-RPC ``method`` that is not itself header-safe therefore
    cannot be mirrored at all and is rejected before dispatch (#350 review
    round 5, finding 5-2 — see the gate in ``run()``'s modern branch).
    """
    if _is_header_safe_ascii(value) and not _BASE64_SENTINEL_RE.match(value):
        return value
    return _base64_sentinel(value)


def _base64_sentinel(value: str) -> str:
    """``=?base64?{Base64(UTF-8)}?=`` — the one spec-defined escape, shared by
    ``Mcp-Name`` and ``Mcp-Param-{Name}`` (only their "plain" tests differ)."""
    encoded = base64.b64encode(value.encode("utf-8")).decode("ascii")
    return f"=?base64?{encoded}?="


# The literal markers spec rev 2026-07-28 mandates around an encoded value.
# Sliced off by `_decode_mcp_name` rather than re-matched with a capturing
# group, so encoder and decoder cannot drift apart on what the sentinel is.
_BASE64_SENTINEL_PREFIX = "=?base64?"
_BASE64_SENTINEL_SUFFIX = "?="


def _decode_mcp_name(value: str | None) -> str | None:
    """Decode a received ``Mcp-Name`` header value — the inverse of the encoder.

    #270 Phase 3 P3-A. Spec rev 2026-07-28 "Server Validation" makes this a
    server obligation, not a nicety: servers "**MUST** decode an encoded
    ``Mcp-Name`` or ``Mcp-Param-{Name}`` value before comparing it to the
    corresponding request body value". Without it a compliant client that
    encodes a non-ASCII tool name gets a spurious ``-32020 HeaderMismatch``
    for a header that in fact matches.

    ``None`` in, ``None`` out (an absent header). A value that does not
    match the sentinel rides back VERBATIM — the encoder only encodes what
    it must, so most values never took the sentinel path at all.

    INVALID INPUT RETURNS ``None``, NEVER RAISES, and gets no distinct
    error code. That is the load-bearing design decision (mirroring the
    SDK's own): ``None`` never equals a body string, so a corrupt header
    surfaces through the ordinary comparison as ``-32020`` — "a corrupt
    header never matches a body value by accident" — instead of needing a
    second rejection path with its own code the spec does not define.

    Three ways to be invalid, all folded into that one outcome:

    1. the payload is not valid Base64 (``validate=True``, so characters
       outside the standard alphabet are rejected rather than discarded).
       Caught as ``ValueError``, NOT the narrower ``binascii.Error``:
       HTTP headers decode as latin-1, so a header can legitimately hand
       us a non-ASCII payload, and ``b64decode`` fails such a string at
       its internal ``s.encode("ascii")`` step — BEFORE the base64
       decoder runs — with a plain ``ValueError`` that ``binascii.Error``
       does not cover. Missing that raised straight out of serve's
       validation ladder and killed the handler thread, so a request with
       ``Mcp-Name: =?base64?<0xFF>?=`` got NO response at all instead of
       the ``-32020`` it had earned (#371 review R1F1). ``binascii.Error``
       is itself a ``ValueError`` subclass, so the wider catch is a
       superset, not a trade;
    2. the payload is not CANONICAL. ``validate=True`` still accepts
       encodings with non-zero trailing bits, which decode fine but are
       not what ``b64encode`` would produce — so a round-trip check
       rejects them. Without it, two distinct header values could decode
       to the same string and one of them was never emitted by any
       compliant encoder;
    3. the decoded bytes are not UTF-8. The spec defines the payload as
       Base64 of the UTF-8 bytes, so anything else is malformed.

    Uses relay's OWN ``_BASE64_SENTINEL_RE`` (DOTALL, deliberately — an
    encoded value may contain a newline, which the encoder happily
    produces and a non-DOTALL pattern would then fail to recognise), so
    ``_decode_mcp_name(_encode_mcp_name(v)) == v`` holds for every ``v``.
    It lives here, next to the encoder, for exactly that reason; serve
    imports it.
    """
    if value is None:
        return None
    if not _BASE64_SENTINEL_RE.match(value):
        return value
    payload = value[len(_BASE64_SENTINEL_PREFIX) : -len(_BASE64_SENTINEL_SUFFIX)]
    try:
        raw = base64.b64decode(payload, validate=True)
    except ValueError:
        return None
    if base64.b64encode(raw).decode("ascii") != payload:
        # Non-canonical encoding (see point 2 above).
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _mcp_request_headers(line: str) -> dict[str, str]:
    """Build the ``Mcp-Method``/``Mcp-Name`` headers for one dispatched line.

    Returns ``{}`` for a batch / unparseable / methodless line — there is no
    single method to mirror. Used only on the modern path (see run()'s
    ``_prepare_headers``). ``method`` rides verbatim: a non-header-safe
    method never reaches this builder — run()'s modern branch rejects it
    before dispatch, because the Base64 sentinel escape is spec-defined only
    for ``Mcp-Name``/``Mcp-Param-{Name}``, never ``Mcp-Method`` (#350 review
    round 5, finding 5-2 — see ``_encode_mcp_name``'s docstring).
    """
    method, name = _extract_method_and_name(line)
    if method is None:
        return {}
    headers = {"Mcp-Method": method}
    if name is not None:
        headers["Mcp-Name"] = _encode_mcp_name(name)
    return headers


# --- x-mcp-header -> Mcp-Param-{Name} (spec rev 2026-07-28, SEP-2243, #459) ---
#
# A server may annotate a tool's ``inputSchema`` property with
# ``"x-mcp-header": "<Name>"``; a client MUST then mirror that argument into
# an ``Mcp-Param-<Name>`` header on every ``tools/call`` (python-sdk v2
# servers reject a missing one with ``-32020``), and MUST exclude a tool
# whose annotations are invalid from the ``tools/list`` it exposes. The
# rules below are the final spec text, cross-checked with the conformance
# suite (which, unlike the TS SDK, rejects ``number``-typed annotations).
# These helpers are pure; the cache and the wiring live in run().

_X_MCP_HEADER_KEY = "x-mcp-header"
_MCP_PARAM_HEADER_PREFIX = "Mcp-Param-"
# RFC 9110 ``tchar``; used with ``fullmatch`` (``$`` would accept a trailing
# newline, which is exactly the kind of value this exists to refuse).
_MCP_PARAM_TCHAR_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_MCP_PARAM_TYPES = frozenset({"string", "integer", "boolean"})
# Subschema keywords an annotation must NOT sit under: the property is then
# not "statically reachable" through ``properties`` keys alone. They are
# still walked (with reachable=False) so an annotation there is DETECTED and
# rejects the tool instead of being silently ignored. ``$ref`` is never
# followed. Keywords whose value is a map of NAME -> subschema:
_MCP_PARAM_SCHEMA_MAP_KEYWORDS = frozenset(
    {"patternProperties", "dependentSchemas", "dependencies", "$defs", "definitions"}
)
_MCP_PARAM_UNREACHABLE_KEYWORDS = (
    "items",
    "prefixItems",
    "additionalItems",  # draft-07
    "contains",
    "additionalProperties",
    "unevaluatedProperties",
    "unevaluatedItems",
    "propertyNames",
    "patternProperties",
    "dependentSchemas",
    "dependencies",  # draft-07: name -> schema (or a list of names, skipped)
    "contentSchema",
    "oneOf",
    "anyOf",
    "allOf",
    "not",
    "if",
    "then",
    "else",
    "$defs",
    "definitions",
)
# A tool schema is server-supplied input: bound the walk so a hostile or
# pathological one cannot exhaust the relay. Generous — real catalogs
# (GitHub's) carry large schemas — and exceeding either rejects the tool,
# the spec-safe outcome.
_MCP_PARAM_MAX_DEPTH = 64
_MCP_PARAM_MAX_NODES = 10_000
# Integer values must be within the JavaScript safe range (spec).
_MCP_PARAM_MAX_SAFE_INT = 2**53 - 1


class _McpParamDecl(NamedTuple):
    """One valid ``x-mcp-header`` annotation of a tool's ``inputSchema``."""

    path: tuple[str, ...]  # chain of ``properties`` keys from the root
    header: str  # the annotation value, verbatim (declared case)
    type: str  # "string" | "integer" | "boolean"


def _scan_x_mcp_headers(input_schema: Any) -> tuple[_McpParamDecl, ...] | str:
    """Collect a tool's ``x-mcp-header`` declarations, or say why it is invalid.

    Returns the declarations (empty when the schema carries none — or is not
    an object at all, which this feature has no opinion on), or a reason
    string when the tool must be excluded from ``tools/list``. First fault
    wins, in the conformance order: reachability, non-empty string, RFC 9110
    ``tchar``, a primitive ``type`` (exactly ``string``/``integer``/
    ``boolean``: ``number``, a type array and a missing type are invalid),
    then case-insensitive uniqueness. Iterative, depth- and node-bounded.
    """
    if not isinstance(input_schema, dict):
        return ()
    # A schema that never mentions the key cannot be invalid for this
    # feature — skip the walk, so the bounds below can only ever reject a
    # tool that actually carries an annotation. (A body too deep to
    # serialize falls through to the bounded walk.)
    try:
        if f'"{_X_MCP_HEADER_KEY}"' not in json.dumps(input_schema):
            return ()
    except (ValueError, TypeError, RecursionError):
        pass
    decls: list[_McpParamDecl] = []
    seen: set[str] = set()
    stack: list[tuple[Any, tuple[str, ...], bool, int]] = [(input_schema, (), True, 0)]
    nodes = 0
    while stack:
        node, path, reachable, depth = stack.pop()
        if not isinstance(node, dict):
            continue
        nodes += 1
        if nodes > _MCP_PARAM_MAX_NODES:
            return "schema too large"
        if depth > _MCP_PARAM_MAX_DEPTH:
            return "schema too deeply nested"
        if _X_MCP_HEADER_KEY in node:
            name = node[_X_MCP_HEADER_KEY]
            if not reachable or not path:
                return "x-mcp-header on a property that is not statically reachable"
            if not isinstance(name, str) or not name:
                return "x-mcp-header must be a non-empty string"
            if not _MCP_PARAM_TCHAR_RE.fullmatch(name):
                return f"x-mcp-header {name!r} is not an HTTP field-name token"
            ptype = node.get("type")
            if not (isinstance(ptype, str) and ptype in _MCP_PARAM_TYPES):
                return (
                    f"x-mcp-header {name!r} must be on a string, integer or "
                    f"boolean property"
                )
            if name.lower() in seen:
                return f"x-mcp-header {name!r} is not unique (case-insensitive)"
            seen.add(name.lower())
            decls.append(_McpParamDecl(path, name, ptype))
        properties = node.get("properties")
        if isinstance(properties, dict):
            for key, sub in properties.items():
                stack.append((sub, (*path, key), reachable, depth + 1))
        for keyword in _MCP_PARAM_UNREACHABLE_KEYWORDS:
            value = node.get(keyword)
            if isinstance(value, dict) and keyword in _MCP_PARAM_SCHEMA_MAP_KEYWORDS:
                subs: Iterable[Any] = value.values()
            elif isinstance(value, dict):
                subs = (value,)
            elif isinstance(value, list):
                subs = value
            else:
                continue
            for sub in subs:
                stack.append((sub, path, False, depth + 1))
    return tuple(decls)


def _mcp_param_text(value: Any) -> str | None:
    """Render an argument for ``Mcp-Param-*``, or None to omit the header.

    Rendered from the RUNTIME type, not the declared one: the server compares
    the header against the body value, so a header omitted for a value of an
    unexpected type is a guaranteed ``-32020``. JSON ``42.0`` / ``4.2e1``
    decode as float; an integral finite float renders as its integer. Out of
    the JavaScript safe range, ``None`` and non-primitives are omitted.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value) if abs(value) <= _MCP_PARAM_MAX_SAFE_INT else None
    if isinstance(value, float):
        if math.isfinite(value) and value.is_integer():
            as_int = int(value)
            if abs(as_int) <= _MCP_PARAM_MAX_SAFE_INT:
                return str(as_int)
        return None
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:  # a lone surrogate: no UTF-8 to Base64
            return None
        return value
    return None


def _is_mcp_param_plain(value: str) -> bool:
    """True when a ``Mcp-Param-*`` value can ride verbatim.

    Stricter than ``_is_header_safe_ascii`` (which ``Mcp-Name`` keeps): an
    empty value is encoded (``=?base64??=``; an empty header may be dropped
    by an intermediary) and so is a tab anywhere (a control character).
    Visible ASCII plus interior spaces only, and never a value that already
    looks like the sentinel.
    """
    if not value or value[0] == " " or value[-1] == " ":
        return False
    if not all(c == " " or 0x21 <= ord(c) <= 0x7E for c in value):
        return False
    return not _BASE64_SENTINEL_RE.match(value)


def _encode_mcp_param_value(value: str) -> str:
    """Spec rev 2026-07-28 Value Encoding for one ``Mcp-Param-*`` value."""
    return value if _is_mcp_param_plain(value) else _base64_sentinel(value)


def _build_mcp_param_headers(
    decls: Iterable[_McpParamDecl], arguments: Any
) -> dict[str, str]:
    """``Mcp-Param-*`` headers for one ``tools/call``'s ``arguments``.

    Reads each declaration's exact property path; an absent value, ``null``,
    a non-object ``arguments`` or a non-object step on the path omits that
    header (spec: "If no value is present at that path ... the header is
    omitted"). Never raises on malformed input.
    """
    if not isinstance(arguments, dict):
        return {}
    headers: dict[str, str] = {}
    for decl in decls:
        value: Any = arguments
        for key in decl.path:
            if not isinstance(value, dict) or key not in value:
                value = None
                break
            value = value[key]
        text = _mcp_param_text(value)
        if text is not None:
            headers[_MCP_PARAM_HEADER_PREFIX + decl.header] = _encode_mcp_param_value(
                text
            )
    return headers


# Pre-gate for ``_ToolHeaderCache.observe``: a bare substring, not the full
# method, so a serializer that escapes ``/`` as ``\/`` still matches; the
# frame is then parsed authoritatively.
_TOOLS_LIST_CHANGED_HINT = "list_changed"


_SET_LEVEL_METHOD_RE = re.compile(r'"method"\s*:\s*"logging/setLevel"')


def _extract_log_level(line: str) -> str | None:
    """Return ``params.level`` from a ``logging/setLevel`` REQUEST, else None.

    Tracked on BOTH eras — this is a cheap regex-gated READ, it never mutates
    what is forwarded, so calling it unconditionally in run()'s loop cannot
    change the legacy path's wire bytes. The captured level feeds the modern
    path's ``io.modelcontextprotocol/logLevel`` _meta (amendment added
    2026-07-27): a level set while the session was still on/resolving to
    legacy is not lost if a later request needs it mirrored. The legacy
    path's own forwarding of the raw ``logging/setLevel`` request is
    completely unaffected — this function never rewrites the line.
    """
    if not _SET_LEVEL_METHOD_RE.search(line):
        return None
    try:
        msg = json.loads(line)
    except _JSON_PARSE_ERRORS:
        return None
    if not isinstance(msg, dict) or msg.get("method") != "logging/setLevel":
        return None
    params = msg.get("params")
    if not isinstance(params, dict):
        return None
    level = params.get("level")
    return level if isinstance(level, str) and level else None


def _negotiate_modern_version(requested: str | None, supported: list[str]) -> str:
    """Pick the ``MCP-Protocol-Version`` to advertise UPSTREAM on the modern
    path (request headers and ``params._meta``) — the actual wire version
    the remote server understands, NOT what is echoed back to the local
    stdio client (that is the client's own requested string, verbatim —
    see ``_handle_modern_special_method``, #350 review round 3).

    Only versions this relay IMPLEMENTS are eligible
    (``_RELAY_IMPLEMENTED_MODERN_VERSIONS``), which rules out BOTH
    directions of over-claim:

    - LEGACY strings (#350 review round 7): everything else this dispatch
      path does — no ``initialize`` handshake, no ``Mcp-Session-Id``,
      per-request ``Mcp-Method``/``_meta`` — is the 2026-07-28 stateless
      lifecycle, and a legacy version string on top of that wire shape is
      incoherent. A dual-mode server advertising both ``2025-06-18`` and
      ``2026-07-28`` while the local legacy client requests ``2025-06-18``
      must still get a modern version upstream.
    - FUTURE modern revisions (#350 review round 9, finding 9-1): round 7
      used era membership ("date-form and >= the floor") as the
      eligibility rule, but that proves only which ERA a version belongs
      to, not that this relay speaks its wire semantics — a server
      advertising ``["2026-07-28", "2027-01-01"]`` was answered with
      ``max()`` = ``2027-01-01``, falsely negotiating a revision whose
      (potentially incompatible) requirements this relay does not
      implement. Exact set membership also subsumes round 7's date-form
      shape check: a non-compliant server's ``"zzz"`` can never be a
      member, ASCII ordering notwithstanding.

    Selection: the client's requested version wins when it is advertised
    AND implemented; otherwise the highest advertised-and-implemented
    version; with an EMPTY intersection (a probe that never ran, a
    legacy-only ``supportedVersions``, or a future-only one), an
    implemented requested version, then this relay's own floor
    (``_MODERN_PROTOCOL_VERSION_DEFAULT``). Advertising a version the
    relay actually speaks and letting a future-only server reject it with
    ``UnsupportedProtocolVersionError`` (-32022) is honest; claiming wire
    semantics the relay does not implement is not.
    """
    eligible = [v for v in supported if v in _RELAY_IMPLEMENTED_MODERN_VERSIONS]
    if requested and requested in eligible:
        return requested
    if eligible:
        return max(eligible)
    if requested and requested in _RELAY_IMPLEMENTED_MODERN_VERSIONS:
        return requested
    return _MODERN_PROTOCOL_VERSION_DEFAULT


class _ToolHeaderCache:
    """Per-session ``x-mcp-header`` declarations, learned from ``tools/list``.

    #459. Fed by the ``tools/list`` responses the client already receives
    (and by the ``-32020`` rung's relay-minted re-list), read by
    ``_prepare_headers`` for every ``tools/call``. Holds only VALID tools; a
    tool with an invalid annotation is dropped from the list the client sees
    (spec MUST) and is absent here.

    Its own lock, not a ``_ModernState`` slot: ``invalidate`` is called from
    the listen daemon threads when a ``notifications/tools/list_changed``
    passes, which ``_ModernState``'s no-lock single-mutator invariant forbids.
    ``generation`` lets a re-list detect an invalidation that landed while it
    was in flight, so a stale catalog is never committed over it.
    """

    # Bound on the once-per-(tool, reason) warning set, so a server that keeps
    # renaming broken tools cannot grow it without limit. Past the cap the
    # relay stays SILENT about new pairs (still excluding the tools): a
    # thousand distinct warnings already make the point, and warning on
    # every re-list from then on would flood stderr.
    _WARNED_CAP = 1000

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_tool: dict[str, tuple[_McpParamDecl, ...]] = {}
        self._generation = 0
        self._warned: set[tuple[str, str]] = set()

    @staticmethod
    def _scan(tools: list[Any]) -> tuple[list[Any], dict[str, Any], dict[str, str]]:
        """Validate a list WITHOUT the lock (pure; the walk can be large).

        Returns the tools to show, the valid declarations by name, and the
        rejection reason by name for the ones dropped.
        """
        kept: list[Any] = []
        valid: dict[str, tuple[_McpParamDecl, ...]] = {}
        invalid: dict[str, str] = {}
        for tool in tools:
            name = tool.get("name") if isinstance(tool, dict) else None
            if not isinstance(name, str):
                kept.append(tool)
                continue
            result = _scan_x_mcp_headers(tool.get("inputSchema"))
            if isinstance(result, str):
                invalid[name] = result
                continue
            kept.append(tool)
            valid[name] = result
        return kept, valid, invalid

    def _warn_locked(self, invalid: dict[str, str]) -> None:
        for name, reason in invalid.items():
            key = (name, reason)
            if key not in self._warned and len(self._warned) < self._WARNED_CAP:
                self._warned.add(key)
                log(
                    f"warning: excluding tool {name!r} from tools/list: "
                    f"invalid x-mcp-header declaration — {reason}"
                )

    def _commit_locked(
        self, valid: dict[str, Any], invalid: dict[str, str], *, complete: bool
    ) -> None:
        if complete:
            self._by_tool = valid
            return
        self._by_tool.update(valid)
        for name in invalid:  # seen and now invalid: no stale headers
            self._by_tool.pop(name, None)

    def learn(
        self,
        tools: list[Any],
        *,
        complete: bool,
        generation: int | None = None,
    ) -> tuple[list[Any], bool]:
        """Learn from a ``tools/list`` answer; return ``(shown, committed)``.

        ``complete`` (a whole catalog) replaces the cache; otherwise (one
        page, a truncated merge) it upserts the valid tools seen, evicts the
        ones seen invalid, and never forgets unseen ones. ``generation`` is
        the value read before the list was fetched: if a
        ``tools/list_changed`` invalidated the cache since, nothing is
        committed (the list may predate the change) and ``committed`` is
        False — the tools are still filtered. ``shown`` is the list for the
        client: the SAME object when nothing was dropped, so callers can
        emit the original bytes. The schema walk runs outside the lock, so
        a listen thread's ``invalidate`` never waits for it.
        """
        kept, valid, invalid = self._scan(tools)
        with self._lock:
            self._warn_locked(invalid)
            committed = generation is None or generation == self._generation
            if committed:
                self._commit_locked(valid, invalid, complete=complete)
        return (tools if len(kept) == len(tools) else kept), committed

    def declarations_for(self, name: Any) -> tuple[_McpParamDecl, ...]:
        if not isinstance(name, str):
            return ()
        with self._lock:
            return self._by_tool.get(name, ())

    def invalidate(self) -> None:
        with self._lock:
            self._by_tool = {}
            self._generation += 1

    @property
    def generation(self) -> int:
        with self._lock:
            return self._generation

    def observe(self, payload: str) -> None:
        """Invalidate when ``payload`` is a ``tools/list_changed`` notification.

        Called for every frame that passes on a stream, so a substring
        pre-gate keeps the common case to one search; JSON is parsed only on
        a hit.
        """
        if _TOOLS_LIST_CHANGED_HINT not in payload:
            return
        try:
            msg = json.loads(payload)
        except (json.JSONDecodeError, ValueError, RecursionError):
            return
        if (
            isinstance(msg, dict)
            and msg.get("method") == "notifications/tools/list_changed"
            and "id" not in msg
        ):
            self.invalidate()


class _ModernState:
    """Per-session state for the modern (spec rev 2026-07-28) dispatch path.

    ``server_info`` / ``capabilities`` / ``supported_versions`` are seeded
    once from the era-detection ``server/discover`` probe (see
    ``_probe_protocol_era``) — plus at most ONE reseed retry when that
    probe left ``capabilities`` empty and the local client's real,
    non-empty capabilities have since become known
    (``discover_retry_attempted`` latches the attempt so it can never
    repeat — see ``_handle_modern_special_method``, #350 review rounds 4 +
    9). ``client_capabilities`` / ``client_info`` /
    ``negotiated_version`` are captured once from the local stdio client's
    own ``initialize`` request (see ``_handle_modern_special_method`` — the
    modern path never forwards that request upstream, so this is the only
    place those values are ever seen). ``client_capabilities`` is what the
    relay ADVERTISES upstream — the client's own set, or that set minus
    ``_MRTR_REPLACED_CLIENT_CAPABILITIES`` when the
    ``MCP_STDIO_MRTR_STRIP`` kill-switch restores #350 round 10's filter —
    and every upstream advertisement reads this one field, so the decision
    is made once, at capture. ``client_capabilities_declared`` is what the
    client actually DECLARED, always unfiltered (#270 PR C design change
    2): the MRTR bridge may only mint a server-requested
    elicitation/sampling/roots request when the local client said it can
    answer that kind, and that question is about the client's real
    abilities, not about what the relay chose to advertise. ``log_level``
    is updated on every
    ``logging/setLevel`` line regardless of era (see ``_extract_log_level``).

    A single plain object (no lock): ``run()``'s stdin loop DISPATCHES one
    line at a time, fully synchronously, on both eras — and that is still
    true on the modern path after #270 Phase 2 PR D added the stdin
    handoff. What that PR moved to a second thread is READING stdin, not
    dispatching from it: the reader enqueues every line unchanged and
    acts out-of-band on exactly one thing, closing the published
    in-flight response (or a client listen stream, below) when a
    ``notifications/cancelled`` names it (the cancellation signal on this
    transport — see ``_InFlightPost``). Every
    single-writer invariant this note used to protect —
    ``protocol_version``, the 401/403/404 recovery ladder, the MRTR
    dicts, and this object — still has exactly one mutator, the consumer,
    which is why the handoff needed no re-audit of them.

    One dispatch is NOT synchronous (#446): a ``subscriptions/listen`` a
    modern stdio client sends runs on its own thread, because its stream
    never ends. That thread touches none of this state — its headers are
    built on the consumer before it starts, it writes to stdout only
    through ``_emit`` (frames) and ``_write_line`` (its own synthesized
    error, after the non-consuming cancel-tracker check), and it only reads
    the thread-safe cancel tracker — so the single-mutator invariant above
    still holds.
    """

    __slots__ = (
        "server_info",
        "capabilities",
        "supported_versions",
        "client_capabilities",
        "client_capabilities_declared",
        "client_info",
        "negotiated_version",
        "log_level",
        "discover_retry_attempted",
    )

    def __init__(self) -> None:
        self.server_info: dict[str, Any] | None = None
        self.capabilities: dict[str, Any] = {}
        self.supported_versions: list[str] = []
        self.client_capabilities: dict[str, Any] | None = None
        self.client_capabilities_declared: dict[str, Any] | None = None
        self.client_info: dict[str, Any] | None = None
        self.negotiated_version: str | None = None
        self.log_level: str | None = None
        self.discover_retry_attempted: bool = False


def _seed_modern_state_from_discover(
    modern_state: "_ModernState", discover_result: dict[str, Any] | None
) -> None:
    """Populate ``modern_state`` from a parsed ``server/discover`` response.

    A no-op (state keeps its empty defaults) when ``discover_result`` is
    ``None`` (probe failed / forced ``--protocol-era modern`` skipped or
    could not parse the probe) or is a JSON-RPC error rather than a result —
    the synthesized InitializeResult then falls back to
    ``_UNKNOWN_UPSTREAM_SERVER_INFO`` / empty capabilities / the client's own
    requested version. That fallback name says plainly that the real
    upstream identity is unknown (see ``_UNKNOWN_UPSTREAM_SERVER_INFO``'s own
    comment) — never a bare ``"mcp-stdio"`` that would misrepresent this
    relay's identity AS the remote's self-reported one, which is exactly
    what the #270 design says not to do ("source it from real discover data
    instead of inventing a placeholder").

    Seeding never ERASES (#350 review round 9, finding 9-2): the reseed
    retry can now fire with ``server_info``/``supported_versions`` already
    seeded by the startup probe (it re-runs whenever ``capabilities`` came
    back empty, not only when nothing seeded at all), so a reseed payload
    that omits a field — or answers it with an empty ``{}``/``[]`` — must
    keep the previously-seeded value rather than clobber it back to a
    default. Skipping an empty value is lossless on the FIRST seed too:
    the state's own defaults are exactly those empty values.
    """
    if not isinstance(discover_result, dict):
        return
    result = discover_result.get("result")
    if not isinstance(result, dict):
        return
    caps = result.get("capabilities")
    if isinstance(caps, dict) and caps:
        modern_state.capabilities = caps
    versions = result.get("supportedVersions")
    if (
        isinstance(versions, list)
        and versions
        and all(isinstance(v, str) for v in versions)
    ):
        modern_state.supported_versions = versions
    meta = result.get("_meta")
    if isinstance(meta, dict):
        server_info = meta.get(_META_SERVER_INFO)
        if isinstance(server_info, dict):
            modern_state.server_info = server_info


# Base Protocol "Error Codes" (spec rev 2026-07-28): JSON-RPC 2.0 reserves
# -32000..-32099 for implementation-defined server errors. This revision
# partitions that range further: -32000..-32019 is legacy/grandfathered
# (no new allocations), while -32020..-32099 is "reserved for the MCP
# specification... defined exclusively by the MCP specification" — currently
# -32020 (HeaderMismatch), -32021 (MissingRequiredClientCapability), -32022
# (UnsupportedProtocolVersion). Standard pre-existing JSON-RPC codes such as
# -32601 (Method not found) are OUTSIDE this range entirely (they predate
# the -32000..-32099 implementation-defined range's own sub-partitioning),
# so they can never be mistaken for a spec-defined modern error by range
# membership alone.
_MCP_RESERVED_ERROR_CODES = range(-32099, -32019)


def _is_recognized_modern_error(parsed: dict[str, Any] | None) -> bool:
    """True iff ``parsed`` is a JSON-RPC error object whose ``error.code``
    falls in ``_MCP_RESERVED_ERROR_CODES`` (see that constant's comment for
    the exact spec citation) — i.e. a "recognized modern JSON-RPC error" in
    the sense used by the Streamable HTTP "Backward Compatibility" section.

    A generic/pre-existing JSON-RPC code such as ``-32601`` (``Method not
    found``) sits outside that sub-range and is exactly what an unmodified
    LEGACY server would send for an unrecognized ``server/discover`` method
    — over HTTP 400 by some servers' conventions, or HTTP 200 by others
    (JSON-RPC-over-HTTP commonly returns 200 with the error in the body).
    Neither counts as proof the remote speaks a modern version of MCP.
    Shared by ``_probe_protocol_era``'s HTTP 200 and HTTP 400 paths so both
    are judged by the identical rule.
    """
    if not isinstance(parsed, dict):
        return False
    error = parsed.get("error")
    if not isinstance(error, dict):
        return False
    code = error.get("code")
    return isinstance(code, int) and code in _MCP_RESERVED_ERROR_CODES


def _build_discover_probe_request(
    headers: dict[str, str],
    request_id: int = 0,
    modern_state: "_ModernState | None" = None,
) -> tuple[str, dict[str, str]]:
    """Build the body + headers for a spec-compliant ``server/discover`` probe.

    Shared by ``_probe_protocol_era`` (the ``auto``/``modern`` startup probe),
    ``check_connection``'s discover retry, and ``_reseed_discover_probe``
    (the one-shot post-initialize reseed, #350 review round 4), so all send
    byte-identical request shapes instead of independently-drifting probes
    (#350 review finding 1).

    Body: ``server/discover``'s own worked example (spec rev 2026-07-28,
    "Discovery") carries ``params._meta`` with
    ``io.modelcontextprotocol/protocolVersion`` and
    ``.../clientCapabilities`` even on this very first, pre-negotiation
    request — neither field requires prior knowledge of the remote (the
    version is this relay's own advertised floor, capabilities are the
    client's own, always-known set). Reusing ``_inject_modern_meta`` against
    a throwaway, never-seeded ``_ModernState()`` produces exactly that:
    ``negotiated_version`` falls back to ``_MODERN_PROTOCOL_VERSION_DEFAULT``
    and ``client_capabilities`` falls back to ``{}`` — the same defaults
    ``_prepare_headers`` uses before any real negotiation has happened.
    ``clientInfo`` is correctly omitted (SHOULD, never fabricated — no real
    client has spoken yet at probe time). A server that treats a discover
    request lacking this ``_meta`` as a header/body mismatch (``HeaderMismatch``
    / ``MissingRequiredClientCapabilityError``, both in the spec-reserved
    ``-32020..-32099`` range) would otherwise reject an otherwise-valid probe.

    ``modern_state``: pass the session's REAL state to build a discover
    request that advertises the local client's actual
    ``clientCapabilities``/``clientInfo`` in ``params._meta`` — used by the
    reseed retry, which exists precisely because the startup probe could
    only send ``{}``. The ``MCP-Protocol-Version`` header is derived from
    the SAME state (``negotiated_version`` falling back to the modern
    floor) as the ``_meta`` version ``_inject_modern_meta`` writes, keeping
    the two equal — the spec's Server Validation section rejects a
    header/``_meta`` version mismatch with ``HeaderMismatch`` (-32020).
    Default ``None`` keeps the pre-negotiation throwaway-state behavior.

    Headers: ``Mcp-Method``/``MCP-Protocol-Version`` are REQUIRED on every
    POST (Streamable HTTP, "Standard Request Headers" / "Protocol Version
    Header") — including this one. Any case-variant the operator pinned via
    ``-H`` is dropped first so httpx never serialises two header lines for
    the same field (mirrors ``_prepare_headers``' strip-then-set discipline).

    ``Mcp-Name``/``Mcp-Session-Id`` are unconditionally STRIPPED (never
    re-added — unlike ``Mcp-Method``/``MCP-Protocol-Version`` above, this
    probe derives no replacement value for either) and any case-variant the
    operator pinned via ``-H`` is dropped too (#350 review rounds 2 AND 3,
    flagged independently by both): ``server/discover`` has no ``name``
    parameter at all — a header asserting one is exactly the header/body
    mismatch ``HeaderMismatch`` (-32020) exists to reject — and, being the
    pre-negotiation probe, must never carry a session id either. This
    mirrors ``_prepare_headers``' modern-era branch (#350 review finding 3),
    which strips both unconditionally for the identical reason.
    """
    state = modern_state if modern_state is not None else _ModernState()
    discover_msg = json.dumps(
        {
            "jsonrpc": "2.0",
            "method": "server/discover",
            "id": request_id,
            "params": {},
        }
    )
    discover_msg = _inject_modern_meta(discover_msg, state)
    probe_headers = {k: v for k, v in headers.items() if k.lower() != "mcp-method"}
    probe_headers["Mcp-Method"] = "server/discover"
    probe_headers = {
        k: v for k, v in probe_headers.items() if k.lower() != "mcp-protocol-version"
    }
    probe_headers["MCP-Protocol-Version"] = (
        state.negotiated_version or _MODERN_PROTOCOL_VERSION_DEFAULT
    )
    probe_headers = {
        k: v
        for k, v in probe_headers.items()
        if k.lower() not in ("mcp-name", "mcp-session-id")
    }
    return discover_msg, probe_headers


def _has_media_type(resp: httpx.Response, media_type: str) -> bool:
    """True when ``resp``'s Content-Type names ``media_type`` (lowercase).

    Media types are case-insensitive (RFC 9110 §8.3.1), and only the
    type/subtype is compared, never the parameters. A Content-Type sent on
    more than one header line (an origin and a proxy both setting it) matches
    only when every line names ``media_type``: identical duplicates keep
    working, conflicting ones never match. The lines are read one by one
    rather than comma-split, so a comma inside a quoted parameter cannot
    break the comparison.
    """
    lines = resp.headers.get_list("content-type")
    return bool(lines) and all(
        line.split(";", 1)[0].strip().lower() == media_type for line in lines
    )


def _is_sse_response(resp: httpx.Response) -> bool:
    """True when ``resp`` declares an SSE body (``text/event-stream``).

    Media types are case-insensitive (RFC 9110 §8.3.1 / RFC 2045 §5.1), so
    the containment test runs against the lowercased header value — a
    compliant server answering ``Content-Type: Text/Event-Stream`` is still
    an SSE stream (#350 review round 8, finding 8-1). A case-sensitive
    compare routed such a response to the buffered plain-JSON branch, where
    ``resp.read()`` on a stream the server keeps open (the final response
    only SHOULD terminate it) blocks until the read timeout: ``auto`` then
    misclassifies the live modern server as legacy, and forced-modern
    discovery / ``--check`` stall and lose the valid response.

    Only the type/subtype is compared, never the parameters, so a JSON
    reply whose ``profile`` parameter happens to contain the string
    ``text/event-stream`` stays JSON.

    Every Streamable HTTP detection site uses it (``_post_probe``,
    ``_parse_streamable_response``, ``_post_and_stream``, ``_post_parsed``,
    ``_reinitialize``, ``_listen_stream_loop`` and ``_client_listen_loop``),
    so they all apply the identical rule. The dispatch helpers were left
    case-sensitive by #350 to keep legacy wire behavior byte-identical and
    were moved onto this helper later as a spec-compliance fix.
    """
    return _has_media_type(resp, "text/event-stream")


def _first_response_message(
    events: Iterable[tuple[str, str]],
) -> dict[str, Any] | None:
    """Return the first SSE ``message`` event that is a JSON-RPC *response*.

    A response is the message object carrying ``result`` or ``error``
    (JSON-RPC 2.0 §5). Interleaved notifications — which a compliant server
    MAY send before the final response (Streamable HTTP, "Receiving
    Messages") — plus non-``message`` frames and non-JSON payloads are
    skipped. Shared by the streaming probe reader (``_post_probe``) and the
    buffered parser (``_parse_streamable_response``) so both apply the
    identical keep-reading gate instead of independently-drifting copies.
    """
    for event_type, payload in events:
        if event_type != "message":
            continue
        try:
            parsed = json.loads(payload)
        except _JSON_PARSE_ERRORS:
            continue
        if isinstance(parsed, dict) and ("result" in parsed or "error" in parsed):
            return parsed
    return None


def _post_probe(
    client: httpx.Client,
    url: str,
    content: str,
    headers: dict[str, str],
) -> tuple[httpx.Response, dict[str, Any] | None]:
    """POST a one-shot probe and return ``(response, parsed_response_or_None)``.

    Streams the response instead of buffering it (#350 review round 5): a
    server answering a probe over SSE is only SHOULD-bound to close the
    stream after the response — "The final JSON-RPC *response* **SHOULD**
    terminate the stream" (Streamable HTTP, "Receiving Messages") — so a
    compliant server MAY deliver the probe's result as an SSE event and keep
    the POST stream open afterwards. A buffered ``client.post()`` would then
    block until the read timeout despite the result having already arrived:
    ``auto`` era detection would misclassify a live modern server as legacy
    (the timeout surfaces as a transport error), and a forced ``modern``
    probe / ``--check`` fallback would stall for the full timeout and lose
    the discovered capabilities. This reader instead stops at the first
    JSON-RPC response message (``_first_response_message``) and closes the
    stream — the same incremental SSE decoding the dispatch path uses
    (``_iter_sse_lines``/``_iter_sse_events``), without its stdout / retry
    state, which does not apply at probe time.

    A plain-JSON (non-SSE) body is fully read inside the stream context and
    parsed by ``_parse_streamable_response`` exactly as the buffered probes
    always did. Either way the returned (closed) response still exposes
    ``status_code`` / ``headers`` — everything probe callers inspect.
    Transport errors propagate as ``httpx.HTTPError`` for the callers'
    existing degrade-to-legacy / soft-fail handling; note a read error while
    streaming surfaces HERE (inside the iteration) rather than inside
    ``client.post()``, so callers must wrap this whole call, not just the
    POST.
    """
    with client.stream("POST", url, content=content, headers=headers) as resp:
        if _is_sse_response(resp):
            return resp, _first_response_message(
                _iter_sse_events(_iter_sse_lines(_iter_text_bounded(resp, client)))
            )
        _read_bounded(resp, client)
    return resp, _parse_streamable_response(resp)


def _post_discover_with_recovery(
    client: httpx.Client,
    url: str,
    headers: dict[str, str],
    auth_recovery: Callable[[httpx.Response], dict[str, str] | None] | None = None,
    modern_state: "_ModernState | None" = None,
    log_prefix: str = "protocol-era probe",
) -> tuple[httpx.Response, dict[str, Any] | None]:
    """POST a ``server/discover`` probe with bounded 401/403 credential
    recovery; return the final ``(response, parsed_response_or_None)``.

    ONE implementation of the recovery loop for both probe call sites —
    ``_probe_protocol_era`` (startup) and ``_reseed_discover_probe`` (the
    one-shot post-initialize reseed) — extracted in #350 review round 8
    (finding 8-2): the reseed had NO recovery at all, so a token that
    expired between a ``-32021``-gated startup probe and the local
    ``initialize`` made the reseed 401 and permanently synthesize empty
    capabilities — and a compliant client told ``capabilities: {}`` never
    issues tools/resources/prompts requests, so the dispatch path's own
    401 recovery never even gets a request to repair. Sharing the loop
    (instead of duplicating it) follows the same rationale as
    ``_build_discover_probe_request``: byte-identical behavior at every
    call site instead of independently-drifting copies (#350 review
    finding 1).

    The loop is the round-6 shape, unchanged: recovery is bounded PER
    STAGE, not per probe — gating on "first attempt only" (the round-4
    shape) could repair a 401 but then had no attempt left when the
    refreshed token 403'd with ``insufficient_scope``, a chained challenge
    the dispatch ladder handles fine. Keying on status code lets each
    stage fire once (bounded: initial post + one per stage = three posts
    max) while a repeated same-status challenge still cannot loop. A
    recovery that declines/fails (``None``) ends the loop with the
    challenge response, identical to not having ``auth_recovery`` at all.

    ``modern_state`` is forwarded to ``_build_discover_probe_request`` on
    the initial build AND every recovery rebuild, so a reseed retry keeps
    advertising the client's REAL capabilities/info after a token refresh.
    ``log_prefix`` labels the recovery log lines with the caller's name.
    Transport errors (``httpx.HTTPError``) propagate — each caller keeps
    its own degrade path (startup: assume legacy; reseed: keep unseeded).
    """
    discover_msg, probe_headers = _build_discover_probe_request(
        headers, modern_state=modern_state
    )
    recovered_statuses: set[int] = set()
    while True:
        resp, parsed = _post_probe(client, url, discover_msg, probe_headers)
        if (
            resp.status_code in (401, 403)
            and resp.status_code not in recovered_statuses
            and auth_recovery is not None
        ):
            refreshed = auth_recovery(resp)
            if refreshed is not None:
                recovered_statuses.add(resp.status_code)
                log(
                    f"{log_prefix}: HTTP {resp.status_code} recovered; "
                    "re-probing with refreshed credentials"
                )
                discover_msg, probe_headers = _build_discover_probe_request(
                    refreshed, modern_state=modern_state
                )
                continue
        return resp, parsed


def _probe_protocol_era(
    client: httpx.Client,
    url: str,
    headers: dict[str, str],
    auth_recovery: Callable[[httpx.Response], dict[str, str] | None] | None = None,
) -> tuple[str, dict[str, Any] | None]:
    """One-shot ``server/discover`` probe implementing the spec's era-detection
    algorithm (Streamable HTTP, "Backward Compatibility") for
    ``--protocol-era auto``.

    Sends a MODERN-shaped request first (``server/discover`` — the modern
    replacement for ``initialize``) and classifies the remote from the
    response:

    - HTTP 200 whose body is a JSON-RPC RESULT -> modern; the parsed body
      is returned for the caller to seed ``_ModernState`` from (via
      ``_seed_modern_state_from_discover``). A 200 with an
      empty/unparseable/result-less body is NOT proof (#350 review round
      13): a sloppy legacy endpoint or intermediary can 200 an unknown
      method with an empty body or bare ``{}``, and classifying that as
      modern would swallow the client's ``initialize`` and send stateless
      requests the server cannot process — so it falls to legacy, the
      same "empty or unrecognized" rule the 400 branch applies.
    - HTTP 200 or HTTP 400 whose body IS a recognized-modern JSON-RPC error
      per ``_is_recognized_modern_error`` -> STILL modern (spec: a modern
      server also uses 400 for ``UnsupportedProtocolVersionError`` /
      ``MissingRequiredClientCapabilityError`` / header-validation
      failures — a recognized-modern error body proves the server
      UNDERSTOOD ``server/discover`` as a method, just rejected THIS
      request, so the client should retry/correct rather than fall back).
      The same rule applies at HTTP 200 because a recognized-modern error
      code is diagnostic regardless of which HTTP status carried it.
    - HTTP 401/403 with ``auth_recovery`` provided: the challenge is
      AUTHENTICATION evidence, not protocol evidence (#350 review round 4)
      — a modern-only server with an expired cached OAuth token 401s
      before ever inspecting ``server/discover``, and classifying that as
      legacy would permanently misconfigure the session (the relay would
      later send ``initialize``, which the modern remote rejects, while
      the first real dispatch's own 401 recovery silently fixes only the
      credentials, not the era). ``auth_recovery`` is handed the raw
      response (it needs the status and any ``WWW-Authenticate``
      challenge) and returns the FULL refreshed header set on successful
      recovery — the probe is then rebuilt from those headers and
      retried. Each recovery STAGE fires at most once, keyed by status
      code (401 -> token refresh, 403 -> step-up), so a CHAINED challenge
      — 401, refresh succeeds, then the refreshed token 403s with
      ``insufficient_scope`` (#350 review round 6) — is repaired
      end-to-end exactly like the dispatch ladder would repair it, while
      a REPEATED challenge of the same status (a refresh that still
      401s) cannot loop: at most three posts total (the initial probe
      plus one per stage). A recovery that declines/fails (``None``), or
      a retry that fails with an already-recovered status, falls through
      to the conservative rules below — identical to not having
      ``auth_recovery`` at all.
    - HTTP 200 or HTTP 400 whose body is a GENERIC/unrecognized JSON-RPC
      error (e.g. ``-32601`` Method not found — the ordinary reply an
      unmodified LEGACY server sends for an unknown method), HTTP 404
      (method not recognized at all — the transport spec's mandated
      response for an unknown method), any OTHER status (unrecovered
      401/403, 5xx, ...), or a transport failure -> legacy, the
      conservative default on anything ambiguous. Spec: "If the body is
      empty or is not a recognized modern JSON-RPC error, fall back to
      `initialize` and continue with the legacy version for subsequent
      requests" (Streamable HTTP, "Backward Compatibility").

    A transport-level exception is swallowed (not propagated) so a
    detection-probe failure degrades to legacy rather than crashing startup;
    the first REAL request from the local client still surfaces a genuine
    connectivity problem through the normal legacy retry path.

    The probe request itself is built by ``_build_discover_probe_request``
    (headers AND body, including ``params._meta`` — see that function's
    docstring for why a discover probe needs ``_meta`` too, not just the
    two headers), and POSTed via ``_post_discover_with_recovery`` — the
    build + bounded-recovery loop shared with ``_reseed_discover_probe``
    (#350 review round 8, finding 8-2) — over ``_post_probe`` (#350 review
    round 5),
    which streams the response and stops at the first JSON-RPC response
    message — a server that SSE-frames the discover result and keeps the
    stream open (the final response only SHOULD terminate the stream) must
    classify as modern promptly, not block until the read timeout and fall
    through to the legacy branch above.
    """
    # The posting + bounded per-stage 401/403 recovery loop lives in
    # _post_discover_with_recovery, shared with _reseed_discover_probe
    # (#350 review round 8, finding 8-2) — see that helper's docstring for
    # the round-6 bounded-per-stage rationale it preserves verbatim.
    try:
        resp, parsed = _post_discover_with_recovery(client, url, headers, auth_recovery)
    except httpx.HTTPError as e:
        log(f"protocol-era probe failed ({e}); assuming legacy")
        return "legacy", None
    if resp.status_code == 200:
        if isinstance(parsed, dict) and "error" in parsed:
            if _is_recognized_modern_error(parsed):
                log(
                    "protocol-era probe: 200 with a recognized-modern "
                    "JSON-RPC error body; assuming modern"
                )
                return "modern", parsed
            log(
                "protocol-era probe: 200 with a generic JSON-RPC error "
                "body; assuming legacy"
            )
            return "legacy", None
        if isinstance(parsed, dict) and isinstance(parsed.get("result"), dict):
            return "modern", parsed
        # 200 with an empty/unparseable/result-less body proves nothing: a
        # sloppy legacy endpoint (or an intermediary) can 200 an unknown
        # method with an empty body or bare {}. Only a genuine
        # DiscoverResult or a recognized-modern error is proof of modern —
        # the same "empty or unrecognized -> fall back" rule the 400 branch
        # applies (#350 review round 13). The result must itself be an
        # OBJECT (#350 review round 14): a permissive legacy endpoint can
        # answer an unknown method with ``"result": null`` (or a scalar),
        # which is not a DiscoverResult shape either. Its FIELDS are
        # deliberately not schema-validated beyond that — demanding
        # resultType/supportedVersions would misclassify a slightly
        # non-compliant but genuinely modern server, while a legacy server
        # has no plausible reason to answer server/discover with an object
        # result at all.
        log("protocol-era probe: 200 with an empty/unrecognized body; assuming legacy")
        return "legacy", None
    if resp.status_code == 400:
        if _is_recognized_modern_error(parsed):
            log(
                "protocol-era probe: 400 with a recognized-modern JSON-RPC "
                "error body; assuming modern"
            )
            return "modern", parsed
        log("protocol-era probe: 400 with an empty/generic body; assuming legacy")
        return "legacy", None
    # Any other status — 404 (unknown method), an unrecovered 401/403 (no
    # auth_recovery configured, or recovery/retry failed), 5xx, ... — is the
    # conservative legacy fallback. Logged explicitly so an operator whose
    # modern-only server is being misclassified can see WHY (and knows the
    # workaround: fix credentials, or pin --protocol-era modern).
    log(f"protocol-era probe: HTTP {resp.status_code}; assuming legacy")
    return "legacy", None


def _reseed_discover_probe(
    client: httpx.Client,
    url: str,
    headers: dict[str, str],
    modern_state: "_ModernState",
    auth_recovery: Callable[[httpx.Response], dict[str, str] | None] | None = None,
) -> None:
    """One-shot ``server/discover`` re-probe carrying the local client's REAL
    capabilities (#350 review round 4).

    The startup era-detection probe necessarily runs before the local stdio
    client's own ``initialize``, so it can only advertise
    ``clientCapabilities: {}``. A remote that gates ``server/discover``
    itself on a real client capability (``-32021``
    ``MissingRequiredClientCapabilityError``) is still classified modern but
    seeds nothing — and a server can equally answer the probe SUCCESSFULLY
    with ``serverInfo``/``supportedVersions`` while filtering
    ``capabilities`` down to ``{}`` against that placeholder (#350 review
    round 9, finding 9-2). Either way the lifecycle spec makes empty
    synthesized capabilities NOT cosmetic: "Both parties MUST ... Only use
    capabilities that were successfully negotiated", so a compliant client
    told ``capabilities: {}`` will never issue ``tools/list`` at all. This
    re-probe repeats discovery exactly once, now that
    ``modern_state.client_capabilities``/``client_info`` hold the client's
    real values (``_build_discover_probe_request`` puts them in
    ``params._meta``), and reseeds ``modern_state`` from the result —
    without erasing identity/version state the startup probe already
    seeded, when the reseed only needed to fill capabilities (see
    ``_seed_modern_state_from_discover``).

    Called only from ``_handle_modern_special_method``'s ``initialize``
    branch, only when the startup probe left ``capabilities`` empty AND the
    client's own capabilities are non-empty (a re-probe carrying the same
    ``{}`` the startup probe sent could not change the outcome), and at
    most once per
    session (``modern_state.discover_retry_attempted`` is latched by the
    caller BEFORE this runs) — zero cost on the common already-seeded path,
    one extra round-trip only on the rare failure path, which is exactly the
    per-session-cost objection that killed the retry-on-every-session
    variant in round 3. Any failure (transport error, non-200, JSON-RPC
    error again) is logged and leaves the state untouched, degrading to the
    round-3 documented under-report. Runs synchronously on the stdin loop
    thread, before the synthesized ``InitializeResult`` is emitted, so there
    is no race with any other dispatch.

    ``auth_recovery`` (#350 review round 8, finding 8-2): the reseed runs
    the same bounded 401/403 refresh/step-up loop as the startup probe
    (``_post_discover_with_recovery``, one shared implementation). Without
    it, a token that expired between a ``-32021``-gated startup probe and
    the local ``initialize`` made this reseed 401 and permanently
    synthesize empty capabilities — and since a compliant client told
    ``capabilities: {}`` issues no tools/resources/prompts requests at
    all, the dispatch path's own 401 recovery never got a request to
    repair the session with. Recovery declining/absent degrades to the
    same keep-unseeded behavior as before.
    """
    try:
        # _post_discover_with_recovery streams via _post_probe and stops at
        # the first JSON-RPC response message (#350 review round 5) — an
        # SSE-framed discover result on a stream the server keeps open must
        # not stall this reseed (which runs synchronously before the
        # synthesized InitializeResult is emitted) until the read timeout.
        resp, parsed = _post_discover_with_recovery(
            client,
            url,
            headers,
            auth_recovery,
            modern_state=modern_state,
            log_prefix="discover reseed probe",
        )
    except httpx.HTTPError as e:
        log(f"discover reseed probe failed ({e}); keeping unseeded state")
        return
    if resp.status_code != 200:
        log(
            f"discover reseed probe returned HTTP {resp.status_code}; "
            "keeping unseeded state"
        )
        return
    if isinstance(parsed, dict) and "error" in parsed:
        log("discover reseed probe returned a JSON-RPC error; keeping unseeded state")
        return
    _seed_modern_state_from_discover(modern_state, parsed)
    log("discover reseed probe succeeded with the client's real capabilities")


def _handle_modern_special_method(
    line: str,
    req_id: Any,
    modern_state: "_ModernState",
    discover_retry: Callable[[], None] | None = None,
    listen_seed: Callable[[], None] | None = None,
    listen_start: Callable[[], None] | None = None,
    resource_subscription: Callable[[str, str, Any], bool] | None = None,
) -> tuple[bool, str | None]:
    """Intercept ``initialize`` / ``notifications/initialized`` /
    ``notifications/cancelled`` on the modern path, where none of the three
    exist on the wire to the remote: there is no initialize handshake
    (``server/discover`` replaces it, already run before the stdin loop
    starts) and no ``Mcp-Session-Id``, and cancellation is signalled by
    closing the response stream, not a forwarded notification (spec rev
    2026-07-28).

    Returns ``(True, reply_or_None)`` when the line was fully handled
    locally — the caller must NOT dispatch it upstream:

    - ``initialize`` synthesizes a legacy-SHAPED ``InitializeResult`` (the
      local stdio client still expects one) from ``modern_state``'s
      discover-seeded ``server_info``/``capabilities``/``supported_versions``
      — ``serverInfo`` falls back to ``_UNKNOWN_UPSTREAM_SERVER_INFO`` (never
      a bare ``"mcp-stdio"`` claiming to BE the remote — see that constant's
      comment) only when the probe never yielded a real one — and captures
      the client's own ``capabilities``/``clientInfo`` into ``modern_state``
      for later ``_meta`` injection (``_inject_modern_meta``) — this is the
      ONLY place those values are ever observed, since the modern path never
      forwards the request that carries them. When the era-detection probe
      left ``capabilities`` EMPTY — it seeded nothing at all (e.g. the
      remote gated ``server/discover`` itself on a real client capability,
      ``-32021``, round 4), or it returned ``serverInfo``/
      ``supportedVersions`` but a capability set filtered down to ``{}``
      against the probe's placeholder ``clientCapabilities: {}`` (#350
      review round 9, finding 9-2) — and the client's own capabilities are
      non-empty, ``discover_retry`` — when the caller provides one —
      re-runs discovery exactly ONCE, now that the client's real
      ``capabilities``/``clientInfo`` are known, before the result is
      synthesized (see ``_reseed_discover_probe``). Already-seeded
      identity/version state survives a reseed that only fills
      capabilities (``_seed_modern_state_from_discover`` never erases).
      ``modern_state.discover_retry_attempted``
      latches the attempt so a client-driven re-``initialize`` can never
      probe again; a retry that fails degrades to the same under-reporting
      as before. The client's OWN data is still never copied into
      ``server_info``/``capabilities`` — client capabilities are not server
      capabilities; only a real discover response may seed those fields.
      The returned ``protocolVersion``
      is the client's OWN ``requested`` string, not ``negotiated_version``
      (#350 review rounds 3 AND 4 — deliberate, analyzed twice; the full
      contract, so it need not be re-litigated:

      (1) What the echo promises: nothing about wire shapes. This relay
      never re-shapes request/response BODIES based on protocol version,
      and for every request type a stdio client itself SENDS through this
      relay (``tools/list``/``tools/call``, ``resources/*``, ``prompts/*``,
      ``ping``, ``completion/complete``, ``logging/setLevel``) spec rev
      2026-07-28 changes the RESULT shapes only ADDITIVELY over 2025-06-18:
      the new required ``resultType`` discriminator and the ``_meta``-nested
      ``serverInfo`` are extra fields on otherwise-unchanged result shapes
      (#270's verified change list, items 2/8 — every other 2026 change is
      transport-level: sessions, streams, headers, cancellation — all
      absorbed by this relay, never surfaced downstream). MCP result
      objects are open/extensible, so a 2025 client ignores the additions.

      (2) The ONE genuinely incompatible result shape is MRTR's
      ``InputRequiredResult`` (``resultType: "input_required"`` REPLACES
      the real result payload, SEP-2322) — it substitutes for
      server-INITIATED sampling/elicitation/roots round-trips, so a
      COMPLIANT server only initiates it when the client's advertised
      capabilities include those flows. #350 review round 10 (finding
      10-1) removed that invitation by stripping the keys here; #270
      Phase 2 PR C instead BRIDGES the exchange — the capture below
      advertises what the client really declared, and an
      ``input_required`` result is translated back into the
      server-initiated requests a 2025-era client understands (see
      run()'s MRTR section). What survives is the strip as an operator
      kill-switch (``MCP_STDIO_MRTR_STRIP``) and the clean-reject
      fallback for shapes the bridge cannot carry — never a verbatim
      forward of a result the client would misread, whatever this field
      echoes.

      (3) Why not report ``negotiated_version`` (the reviewer-proposed
      alternative): lifecycle spec, Version Negotiation — "If the client
      does not support the version in the server's response, it SHOULD
      disconnect." Reporting the upstream's 2026-07-28 to a 2025-only
      client makes every spec-conformant legacy client disconnect from
      every modern-only server at the handshake, destroying the additive-
      compatible majority flows in (1) to guard against the single Phase 2
      gap in (2). Rejecting the mismatch outright is the same outcome.
      Echoing the client's own ask is therefore the honest maximum this
      relay can promise — and the promise it actually keeps.)

      ``negotiated_version`` (computed below, from the
      remote's OWN advertised ``supportedVersions``) remains the version
      used UPSTREAM in headers/``_meta`` — the actual wire protocol the
      remote server understands — and is symmetric: it diverges from the
      client's ask whichever direction the mismatch runs (a legacy client
      against a modern-only remote, or a modern-savvy client against a
      remote that only advertised an older version).
    - ``notifications/initialized`` and ``notifications/cancelled`` are
      swallowed (``None`` reply — both are notifications, which never get a
      response either way).

    ``listen_seed`` / ``listen_start`` (#270 Phase 2 PR A): ``listen_seed``
    is invoked on every ``initialize`` — AFTER ``negotiated_version`` is
    computed, so the frozen listen body snapshot (C1) sees the negotiated
    state — while ``listen_start`` (the thread start) is invoked only on
    ``notifications/initialized`` (#352 review finding 1): the lifecycle
    spec (2025-06-18) has the client send ``initialized`` only after it
    received the InitializeResult, and the server "SHOULD NOT send
    requests other than pings and logging" before receiving it — starting
    the thread on ``initialize`` let a fast server deliver a
    ``list_changed`` notification to stdout BEFORE run()'s loop had even
    emitted the synthesized InitializeResult, which a lifecycle-enforcing
    client may reject or drop. Both hooks are guarded by the caller
    (``_start_listen_stream`` is latched one-shot; an ``initialized``
    with no prior ``initialize`` finds no seeded snapshot and starts
    nothing), so a client-driven re-``initialize`` or a repeated
    ``initialized`` can never spawn a second thread. The
    synthesized ``InitializeResult`` unions ``listChanged: true`` (and,
    on ``resources``, ``subscribe: true`` — #270 Phase 2 PR B, since the
    RELAY implements that method now) into
    the capability families ALREADY PRESENT in the discover-seeded
    ``modern_state.capabilities`` — never creating an absent
    ``tools``/``resources``/``prompts`` family (C8, narrowed by #352
    round-3 finding 2): a capabilities object's mere presence advertises
    the whole feature family, so fabricating e.g. ``resources`` over a
    discover seed of ``{"tools": {}}`` would invite a capability-gated
    client to issue ``resources/list`` against an upstream that never
    claimed to support it. The relay forwards a ``list_changed`` kind
    downstream only for families advertised here
    (``_listen_advertised_families``, frozen into the listen state at
    seed time and enforced by ``_handle_listen_message``), keeping the
    lifecycle spec's "Only use capabilities that were successfully
    negotiated" coherent in BOTH directions; with an empty discover seed
    (the #350 chicken-and-egg case) nothing is advertised and every
    listen notification is swallowed — the documented degraded mode
    (precedent for advertising exactly what is forwarded:
    ``_COLD_START_LIST_CHANGED``, which advertises the union it later
    emits while the cold-start gate is closed).

    ``resource_subscription`` (#270 Phase 2 PR B, implementation spec 1):
    intercepts ``resources/subscribe`` / ``resources/unsubscribe``, which
    spec rev 2026-07-28 removed from the wire — the subscriptions pattern
    replaced them with the ``resourceSubscriptions`` filter on
    ``subscriptions/listen``, so forwarding one upstream can only earn a
    ``-32601`` a 2025-era client never expected from a server that
    advertised ``resources.subscribe``. The hook records the URI and
    (re)opens the dedicated resource listen stream; the reply is
    synthesized HERE and IMMEDIATELY — the legacy ``EmptyResult`` ``{}``,
    the exact shape 2025-06-18 defines for both methods (base change 3:
    reply-then-degrade). It is deliberately NOT held until the upstream
    acknowledgement: the stdin loop DISPATCHES one line at a time (the
    #270 PR D handoff moved stdin READING to its own thread, not
    dispatching), so waiting would stall every other request behind a
    network round-trip, and the subscription is best-effort by nature. A duplicate subscribe and an
    unsubscribe for a URI that was never subscribed both answer ``{}``
    too — idempotent, because erroring would invent wire behavior the
    legacy methods never had (base change 7).

    The hook returns ``False`` to DECLINE, which falls the line through
    to the ordinary dispatch path — the one case that matters is Design
    A1: the id-intake guards this interception runs BEFORE (the reserved
    ``mcp-stdio/`` namespace, #356 review R2F1, and a pending MRTR
    transaction) must be the only responders for such an id, or the
    client gets TWO responses for one id. The guards are not duplicated
    here; the caller's hook simply declines and lets them fire. A hook
    that is absent entirely (legacy era, direct callers) also declines,
    keeping the pre-PR-B forward behavior byte-identical.

    Only a well-formed request is intercepted: an ``id`` member (a
    notification could not be answered at all) and a non-empty string
    ``params.uri``. Anything else falls through rather than being
    answered with a synthesized success for a request the relay could not
    actually carry out.

    Returns ``(False, None)`` for every other line, which the caller
    dispatches normally (through ``_inject_modern_meta`` first).
    """
    try:
        msg = json.loads(line)
    except _JSON_PARSE_ERRORS:
        return False, None
    if not isinstance(msg, dict):
        return False, None
    method = msg.get("method")
    if method == "initialize":
        params = msg.get("params")
        params = params if isinstance(params, dict) else {}
        requested = params.get("protocolVersion")
        requested = requested if isinstance(requested, str) and requested else None
        # Presence-based, like every other MCP capabilities object (see
        # _report_initialize's own note) — an absent/malformed capabilities
        # object becomes {} (present, empty), never omitted downstream.
        #
        # THE UN-STRIP (#270 Phase 2 PR C, final commit). #350 review round
        # 10 (finding 10-1) filtered sampling/elicitation/roots out here,
        # because advertising a flow Phase 1 could not deliver invited
        # exactly the ``input_required`` results it could only forward
        # verbatim. PR C delivers the flow — the bridge mints those
        # requests onto stdout and re-POSTs the original with
        # ``inputResponses`` — so withholding the declaration now costs the
        # user the feature for nothing: a COMPLIANT server may "only use
        # capabilities that were successfully negotiated" (lifecycle spec),
        # and one told the client cannot elicit will refuse rather than
        # ask. Only keys the client ITSELF declared reach the wire, by
        # construction — this is a copy of its own object, never a
        # fabrication.
        #
        # ``MCP_STDIO_MRTR_STRIP`` puts the filter back for an operator who
        # needs the invitation withdrawn (see ``_mrtr_strip_enabled``); the
        # bridge itself keeps working for a non-compliant server, because
        # the minting gate reads the DECLARED set below.
        #
        # The SERVER capability set echoed in the synthesized result is
        # untouched either way: this is about what the relay claims the
        # CLIENT can do, never about what the remote reported.
        caps = params.get("capabilities")
        caps = caps if isinstance(caps, dict) else {}
        # The UNFILTERED declaration (#270 PR C design change 2). This is
        # the ONLY observation point for what the local client can actually
        # do — the modern path never forwards the initialize that carries
        # it — and the MRTR bridge needs it to decide whether a
        # server-requested elicitation / sampling / roots round-trip may
        # legitimately be minted onto stdout: "Servers MUST NOT send an
        # inputRequests that the client has not declared support for in its
        # capabilities" (MRTR server requirement 7) is a rule the relay
        # enforces from this side too. It stays distinct from the
        # advertised set below because the kill-switch can still narrow
        # that one.
        modern_state.client_capabilities_declared = dict(caps)
        modern_state.client_capabilities = (
            {
                k: v
                for k, v in caps.items()
                if k not in _MRTR_REPLACED_CLIENT_CAPABILITIES
            }
            if _mrtr_strip_enabled()
            else dict(caps)
        )
        client_info = params.get("clientInfo")
        modern_state.client_info = (
            client_info if isinstance(client_info, dict) else None
        )
        # Reseed retry (#350 review rounds 4 + 9): re-run discovery once,
        # now that the client's REAL capabilities are known, when the
        # startup probe left CAPABILITIES empty and the client actually
        # has capabilities to advertise. Round 4 gated this on ALL three
        # discover fields being unseeded, but seeded serverInfo/
        # supportedVersions do not prove capability negotiation was
        # complete: a server can return identity/versions fine while
        # filtering ``capabilities`` down to {} against the probe's
        # placeholder ``clientCapabilities: {}`` (finding 9-2) — and
        # capabilities is the ONE field that placeholder can plausibly
        # distort. A client that itself has no capabilities gets no
        # retry: the re-probe would carry the same ``{}`` the startup
        # probe already sent and cannot change the outcome. The condition
        # reads the ADVERTISED set (``client_capabilities``), which is
        # what the re-probe would actually send — so it stays correct as
        # that set's contents change: round 10's carve-out for "a client
        # whose only capabilities are the MRTR-replaced keys" applied
        # while they were stripped, and #270 PR C's un-strip retires it
        # by making such a client have something real to advertise again.
        # Under ``MCP_STDIO_MRTR_STRIP`` the round-10 reading returns,
        # unchanged and for the same reason. Latch the
        # attempt BEFORE probing so neither a failed retry nor a
        # re-initialize can ever probe a second time (zero extra
        # round-trips on the common path: a non-empty capabilities seed
        # means discovery already answered).
        if (
            discover_retry is not None
            and not modern_state.discover_retry_attempted
            and not modern_state.capabilities
            and modern_state.client_capabilities
        ):
            modern_state.discover_retry_attempted = True
            discover_retry()
        # Negotiated AFTER the possible reseed, so a retry that recovered
        # the remote's real supportedVersions feeds the negotiation.
        modern_state.negotiated_version = _negotiate_modern_version(
            requested, modern_state.supported_versions
        )
        # Seed the frozen listen body snapshot (#270 Phase 2 PR A, C1) —
        # AFTER negotiation so it carries the negotiated version. Only the
        # SNAPSHOT is built here; the thread itself starts on
        # notifications/initialized (#352 review finding 1, see the
        # docstring): the InitializeResult synthesized below has not even
        # been returned to run()'s loop yet, let alone emitted, so a
        # thread started here could put a list_changed on stdout ahead of
        # the handshake reply.
        if listen_seed is not None:
            listen_seed()
        # C8 (#270 Phase 2 PR A), NARROWED by #352 round-3 finding 2:
        # union `listChanged: true` into the capability families the
        # discover seed actually advertised — never CREATING an absent
        # family. A capabilities object's mere presence advertises the
        # whole feature family (tools/resources/prompts), not just its
        # change notifications, so fabricating e.g. `resources` over a
        # seed of `{"tools": {}}` would send a capability-gated client
        # after `resources/list` on an upstream that never claimed
        # resources at all. Three distinct layers now cooperate: the
        # listen FILTER still over-REQUESTS all three kinds
        # (_LISTEN_REQUESTED_NOTIFICATIONS — spec-safe, see its comment),
        # the server's ack narrows what ARRIVES, and the advertised set
        # frozen at listen-seed time (_listen_advertised_families — the
        # same helper used here) gates what the relay FORWARDS
        # (_handle_listen_message). So a forwarded list_changed always has
        # its family advertised ("Only use capabilities that were
        # successfully negotiated" holds in BOTH directions), and an empty
        # discover seed ({} — the #350 chicken-and-egg case) advertises
        # nothing and forwards nothing: the documented degraded mode.
        # Deep-copied so the union never leaks into the discover-seeded
        # `modern_state.capabilities` (which every later re-initialize
        # re-reads). Precedent for advertising exactly what is forwarded:
        # _COLD_START_LIST_CHANGED. Advertising listChanged when the
        # stream later turns out unsupported (the C6 terminal arm) merely
        # promises notifications that never arrive, which listChanged
        # never guarantees anyway.
        capabilities = copy.deepcopy(modern_state.capabilities)
        for key in _listen_advertised_families(capabilities):
            entry = capabilities.get(key)
            if not isinstance(entry, dict):
                # Present but malformed (non-object): the family IS
                # advertised, so coerce to an object we can flag.
                entry = {}
            entry["listChanged"] = True
            if key == "resources":
                # #270 Phase 2 PR B, implementation spec 2. The relay —
                # not the remote — now implements `resources/subscribe`
                # (intercepted above, served by the dedicated resource
                # listen stream), so it is the relay that advertises it.
                # Unioned under exactly the same C8 rule as `listChanged`:
                # only onto a `resources` family the discover seed ALREADY
                # contained, never creating one. With an empty seed
                # nothing is advertised and a capability-gated client
                # never subscribes — the same documented degraded mode
                # `_listen_advertised_families` describes, and the same
                # one the forwarding gate for
                # `notifications/resources/updated` enforces from the
                # other side.
                entry["subscribe"] = True
            capabilities[key] = entry
        result = {
            # Downstream ack: what the LOCAL client asked for (falling back
            # to the upstream-negotiated version only when the client sent
            # no usable protocolVersion at all — see this function's own
            # docstring for why these two are deliberately different).
            "protocolVersion": requested or modern_state.negotiated_version,
            "capabilities": capabilities,
            "serverInfo": modern_state.server_info or _UNKNOWN_UPSTREAM_SERVER_INFO,
        }
        return True, json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result})
    if method == "notifications/initialized":
        # THE lifecycle-correct start point for the listen thread (#352
        # review finding 1): the client only sends initialized after it
        # has consumed the InitializeResult (lifecycle spec 2025-06-18:
        # "After successful initialization, the client MUST send an
        # initialized notification"), and the same spec forbids the
        # server unsolicited pre-initialized traffic ("The server SHOULD
        # NOT send requests other than pings and logging before receiving
        # the initialized notification") — so nothing the thread forwards
        # can now precede the handshake reply on stdout. One-shot latch
        # and the no-prior-initialize guard live in the caller
        # (_start_listen_stream).
        if listen_start is not None:
            listen_start()
        return True, None
    if method == "notifications/cancelled":
        return True, None
    if method in (_SUBSCRIBE_METHOD, _UNSUBSCRIBE_METHOD):
        # #270 Phase 2 PR B — see this function's docstring for the
        # decline rules (Design A1) and for why the reply is synthesized
        # rather than held for the upstream acknowledgement.
        if resource_subscription is None or "id" not in msg:
            return False, None
        params = msg.get("params")
        uri = params.get("uri") if isinstance(params, dict) else None
        if not isinstance(uri, str) or not uri:
            return False, None
        if not resource_subscription(method, uri, req_id):
            return False, None
        # The legacy EmptyResult both methods are defined to return.
        return True, json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {}})
    return False, None


def _inject_modern_meta(line: str, modern_state: "_ModernState") -> str:
    """Merge the modern per-request ``_meta`` block into ``params._meta``.

    Placement follows the MCP base protocol's established ``_meta``
    convention (``params._meta`` — unchanged since 2025-03-26, already used
    for e.g. ``progressToken``), not a new location invented for spec rev
    2026-07-28.

    ``io.modelcontextprotocol/protocolVersion`` and
    ``.../clientCapabilities`` are ALWAYS present (both REQUIRED per the
    clientInfo/serverInfo revision comment — capabilities uses presence-based
    semantics like every other MCP capabilities object, so an empty client
    capabilities set is sent as ``{}`` rather than omitted).
    ``client_capabilities`` arrives here exactly as it will go on the wire
    — the client's own declaration since #270 Phase 2 PR C bridged the MRTR
    flows, or that declaration minus the MRTR-replaced keys when the
    ``MCP_STDIO_MRTR_STRIP`` kill-switch is set. Either way the decision
    was made once, at the single capture site
    (``_handle_modern_special_method``), and is never re-applied per
    request.
    ``.../clientInfo`` is sent only when the LOCAL client's own ``initialize``
    actually provided one (SHOULD, never fabricated — see
    ``_handle_modern_special_method``). ``.../logLevel`` is sent only once
    the client has issued a ``logging/setLevel`` (see ``_extract_log_level``).

    Returns ``line`` unchanged for a batch / unparseable / methodless line —
    mirrors ``_extract_method_and_name``'s batch exemption (a batch has no
    single top-level ``params`` to attach ``_meta`` to).
    """
    try:
        msg = json.loads(line)
    except _JSON_PARSE_ERRORS:
        return line
    if not isinstance(msg, dict) or "method" not in msg:
        return line
    params = msg.get("params")
    params = dict(params) if isinstance(params, dict) else {}
    existing_meta = params.get("_meta")
    meta = dict(existing_meta) if isinstance(existing_meta, dict) else {}
    meta[_META_PROTOCOL_VERSION] = (
        modern_state.negotiated_version or _MODERN_PROTOCOL_VERSION_DEFAULT
    )
    meta[_META_CLIENT_CAPABILITIES] = modern_state.client_capabilities or {}
    if modern_state.client_info:
        meta[_META_CLIENT_INFO] = modern_state.client_info
    if modern_state.log_level:
        meta[_META_LOG_LEVEL] = modern_state.log_level
    params["_meta"] = meta
    msg["params"] = params
    return json.dumps(msg)


def _modern_client_meta(line: str) -> dict[str, Any] | None:
    """The ``io.modelcontextprotocol/*`` ``_meta`` of a modern client's line.

    #459: what a relay-minted request made on behalf of a #446 modern stdio
    client carries, so the server sees that client's own version and
    capabilities. None for a legacy client's line (the relay injects its own).
    """
    if not _client_meta_protocol_version(line)[0]:
        return None
    meta = json.loads(line)["params"]["_meta"]
    return {k: v for k, v in meta.items() if k.startswith("io.modelcontextprotocol/")}


def _client_meta_protocol_version(line: str) -> tuple[bool, str | None]:
    """Detect a line sent by a 2026-07-28 (modern) stdio client (#446).

    Returns ``(is_modern, version)``. ``is_modern`` is True when
    ``params._meta`` carries the ``io.modelcontextprotocol/protocolVersion``
    KEY — the same positive evidence serve's ``_request_era`` uses. A legacy
    client never puts it there, so its lines keep the relay's own ``_meta``
    injection and MRTR bridging. ``version`` is the key's value when it is a
    string, else None.
    """
    try:
        msg = json.loads(line)
    except _JSON_PARSE_ERRORS:
        return False, None
    if not isinstance(msg, dict):
        return False, None
    params = msg.get("params")
    meta = params.get("_meta") if isinstance(params, dict) else None
    if not isinstance(meta, dict) or _META_PROTOCOL_VERSION not in meta:
        return False, None
    version = meta[_META_PROTOCOL_VERSION]
    return True, version if isinstance(version, str) else None


# Cancel-aware response filter (MCP cancellation spec SHOULDs).
#
# The MCP cancellation utility mandates two reciprocal SHOULDs:
# - a *receiver* must not send a response for a cancelled request;
# - a *canceller* must ignore any late response for a cancelled request.
# Both are violated in the wild (cf. anthropics/claude-code#51073 for the
# canceller side; modelcontextprotocol/python-sdk#2480 for the receiver
# side). As a stdin-to-HTTP middleman, mcp-stdio can enforce the receiver
# SHOULD on the wire by dropping any upstream response whose id has been
# cancelled by the client — see _CancelTracker and _emit below.
_CANCEL_TTL_SECS = 60.0
_CANCEL_GC_THRESHOLD = 256
_CANCELLED_METHOD_RE = re.compile(r'"method"\s*:\s*"notifications/cancelled"')


class _CancelTracker:
    """Thread-safe id→timestamp map of cancelled in-flight request ids.

    Callers on the stdin side push ids with ``add(id)`` when they see a
    ``notifications/cancelled``; the response-emit path queries with
    ``consume(id)`` and drops a matching response. ``consume`` removes the
    entry on the first match, so a cancelled id's late response is dropped
    exactly once — a later request that legitimately *reuses* the same id
    (permitted by JSON-RPC once the prior call is done) is then forwarded
    normally instead of being dropped for the whole TTL window. Entries
    expire after ``ttl`` seconds (monotonic clock — immune to NTP jumps), and
    once the map grows past ``_CANCEL_GC_THRESHOLD`` every ``add`` sweeps out
    the TTL-aged entries. The GC reclaims only entries older than ``ttl``, so
    it is not a hard size cap: the bound against an adversarial peer is "one
    TTL window of distinct-cancel throughput", which then self-expires — never
    an unbounded leak. Both transports share one instance; the SSE reader
    thread in ``run_sse`` reads concurrently with the main loop, hence the lock.
    """

    __slots__ = ("_seen", "_lock", "_ttl", "_now")

    def __init__(
        self,
        ttl: float = _CANCEL_TTL_SECS,
        now: Any = time.monotonic,
    ) -> None:
        self._seen: dict[Any, float] = {}
        self._lock = threading.Lock()
        self._ttl = ttl
        self._now = now

    def add(self, req_id: Any) -> None:
        if req_id is None:
            return
        with self._lock:
            self._seen[req_id] = self._now()
            if len(self._seen) > _CANCEL_GC_THRESHOLD:
                self._gc_locked()

    def contains(self, req_id: Any) -> bool:
        if req_id is None:
            return False
        with self._lock:
            ts = self._seen.get(req_id)
            if ts is None:
                return False
            if self._now() - ts > self._ttl:
                del self._seen[req_id]
                return False
            return True

    def consume(self, req_id: Any) -> bool:
        """Return True for a still-live cancelled id, removing it on match.

        Consuming on the first match bounds the drop to a single response per
        cancelled id, so a request that reuses the id within the TTL is not
        collateral-dropped. An expired entry is also removed and returns False.
        """
        if req_id is None:
            return False
        with self._lock:
            ts = self._seen.pop(req_id, None)
            if ts is None:
                return False
            return self._now() - ts <= self._ttl

    def discard(self, req_id: Any) -> None:
        """Untrack an id when the client forwards a fresh request reusing it.

        A new request with a previously-cancelled id supersedes the cancel
        (JSON-RPC permits id reuse once the prior call is done), so its response
        must be delivered rather than dropped as a "late cancelled response".
        """
        if req_id is None:
            return
        with self._lock:
            self._seen.pop(req_id, None)

    def _gc_locked(self) -> None:
        cutoff = self._now() - self._ttl
        expired = [k for k, ts in self._seen.items() if ts < cutoff]
        for k in expired:
            del self._seen[k]


def _is_scalar_id(rid: Any) -> bool:
    """True when ``rid`` is a usable JSON-RPC id: a String or finite Number.

    A NON-SCALAR id (object / array) is malformed AND unhashable, so any
    set/dict tracking keyed on it would raise ``TypeError`` — and it can never
    match a real response id anyway. ``None``/``null`` is excluded: it is
    uncorrelatable (multiple requests could share it). A non-finite float
    (``json.loads`` accepts the non-standard ``NaN``/``Infinity`` literals by
    default) is excluded too: echoing it back through ``json.dumps`` would put
    invalid JSON on the wire, and ``NaN != NaN`` breaks key correlation.
    """
    if isinstance(rid, float) and not math.isfinite(rid):
        return False
    return rid is not None and isinstance(rid, (str, int, float))


def _extract_cancel_id(line: str) -> Any:
    """Return ``params.requestId`` if ``line`` is a ``notifications/cancelled``.

    Uses a cheap regex pre-check to avoid a full ``json.loads`` on every
    stdin line — only cancellation notifications go through the slow
    path. Returns ``None`` if the line is not a cancellation (malformed
    JSON, wrong method, missing params, or missing requestId).

    Only a single (non-batch) ``notifications/cancelled`` is tracked: a
    cancellation buried inside a JSON-RPC batch array is intentionally not
    extracted, consistent with the cancel filter passing batches through
    untouched (the filter's narrow scope mirrors exactly what the spec
    covers, and batch responses are forwarded verbatim).
    """
    if not _CANCELLED_METHOD_RE.search(line):
        return None
    try:
        msg = json.loads(line)
    except _JSON_PARSE_ERRORS:
        return None
    if not isinstance(msg, dict) or msg.get("method") != "notifications/cancelled":
        return None
    params = msg.get("params")
    if not isinstance(params, dict):
        return None
    rid = params.get("requestId")
    # A non-scalar requestId would make the caller's ``tracker.add(rid)``
    # raise ``TypeError: unhashable type`` on the stdin hot path — drop it
    # (return None) so a malformed cancellation is a clean no-op rather than
    # an exception (see _is_scalar_id). ``null`` also returns None here and
    # is filtered by the caller's ``cid is not None`` guard.
    if rid is not None and not _is_scalar_id(rid):
        return None
    return rid


def _error_response(
    message: str, req_id: Any = None, data: Any = None, code: int = -32000
) -> str:
    """Build a JSON-RPC error response.

    ``data`` is attached as the optional ``error.data`` member when not None
    (JSON-RPC 2.0 §5.1) — used to surface machine-readable hints such as a 429
    ``retryAfter`` alongside the human-readable message.

    ``code`` defaults to -32000 (the implementation-defined server-error
    range JSON-RPC 2.0 §5.1 reserves for exactly this kind of gateway-
    synthesized failure), which every pre-existing caller relies on. The
    MRTR bridge (#270 PR C, #356 review R2F1) overrides it with -32600
    Invalid Request for the cases where the fault is in the MESSAGE rather
    than in the relay's attempt to deliver it: an unbridgeable
    ``input_required`` result, a client reusing an id that still has a
    transaction pending, and a client request whose id intrudes on the
    relay's reserved minted-id namespace.
    """
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "error": error,
            "id": req_id,
        }
    )


# --max-message-size (#416): bounds how much of an upstream response this
# gateway will buffer before parsing it, so a malicious or misbehaving MCP
# server cannot OOM the relay with an arbitrarily large body (CWE-770). Ten
# MiB comfortably fits an ordinary tool result while sitting well under
# python-sdk#3330's reported single-event amplification (21.9 MB -> 2.35 GB
# RSS in that SDK's own unbounded read). ``0`` disables the cap.
_DEFAULT_MAX_MESSAGE_SIZE = 10 * 1024 * 1024

# Attribute name used to stash the configured cap on the httpx.Client that
# will make the request, read back by _read_bounded/_iter_text_bounded.
# ``client`` is already a parameter (or closure variable) at every one of
# the ~10 resp.read()/resp.iter_text() call sites this module has, while
# run()/run_sse() sit many frames higher in the call graph (through
# _post_and_stream, _post_probe, _listen_stream_loop, _sse_reader_loop,
# MRTR retry closures, ...) — threading an explicit parameter through all
# of those signatures just to carry one int would touch a large fraction
# of this file for no behavioral reason. The one-shot ``--check`` clients
# (check_connection/_check_connection_sse) also set this attribute, from
# their own ``max_message_size`` parameter (#417 review R1F3) — the flag's
# help text makes no ``--check``-specific exception, so it must not be the
# one path where --max-message-size silently does nothing.
_MAX_MESSAGE_SIZE_ATTR = "_mcp_stdio_max_message_size"

# #417 review R1F2: httpx.Client() advertises "Accept-Encoding: gzip,
# deflate" by default, and resp.iter_bytes()/resp.iter_text() decompress a
# Content-Encoding body transparently BEFORE _read_bounded/_iter_text_bounded
# ever see it — decompression can amplify a small compressed chunk into one
# far larger than --max-message-size before the cap check runs on it (a
# decompression bomb, CWE-409). Every httpx.Client this module builds for
# real MCP traffic sends this instead, asking a compliant server not to
# compress at all; _reject_content_encoding() then refuses outright (never
# decodes) any response that carries Content-Encoding anyway — unless it
# was itself explicitly negotiated (a per-request override wins over this
# default, same as any other header), in which case a single gzip/deflate
# coding is decoded through a genuinely size-bounded decompressor instead
# of a blanket refusal (#418; see _BOUNDED_DECODABLE_CODINGS).
_ACCEPT_ENCODING_IDENTITY = {"accept-encoding": "identity"}


class _MessageTooLargeError(httpx.TransportError):
    """A response exceeded ``--max-message-size`` while being read.

    Deliberately a SUBCLASS of ``httpx.TransportError`` (itself an
    ``httpx.HTTPError``), not a bare ``Exception``: every pre-existing
    ``except httpx.HTTPError`` in this module already treats a read
    failure as a soft-fail — a protocol-era probe degrades to legacy, a
    discovery retry falls back — so this rides those paths unchanged with
    zero call-site changes. The one place that DOES need to tell it apart,
    ``_post_and_stream``, checks ``isinstance(e, _MessageTooLargeError)``
    to skip the sleep-and-retry arm: unlike a transient network fault, an
    oversized response is a deterministic property of the response itself
    and will exceed the cap identically on every retry, so retrying only
    spends ``MAX_RETRIES`` attempts re-fetching the same too-large body.
    """


def _client_max_message_size(client: httpx.Client) -> int:
    """The ``--max-message-size`` cap stashed on ``client`` (0 = unlimited).

    See ``_MAX_MESSAGE_SIZE_ATTR`` for why this rides on the client
    instance instead of an explicit parameter threaded through every
    intermediate call site.
    """
    return getattr(client, _MAX_MESSAGE_SIZE_ATTR, 0)


def _parse_accept_encoding(accept_encoding: str) -> dict[str, float]:
    """Map each coding token (RFC 9110 §12.5.3, including ``*``) named in
    ``accept_encoding`` — an ``Accept-Encoding`` header value — to its
    weight. Comma-separated tokens, each optionally ``;q=VALUE``; a token
    whose weight parses to ``0`` is recorded (explicitly EXCLUDED, not
    merely absent). Malformed ``q`` defaults to accepting the token
    (``1``), the same lenient-receiver posture this module takes
    elsewhere.
    """
    weights: dict[str, float] = {}
    for part in accept_encoding.split(","):
        token, _, params = part.strip().partition(";")
        token = token.strip().lower()
        if not token:
            continue
        weight = 1.0
        for param in params.split(";"):
            key, _, value = param.strip().partition("=")
            if key.strip().lower() == "q":
                try:
                    parsed = float(value.strip())
                except ValueError:
                    parsed = 1.0
                # RFC 9110 §12.4.2: qvalue is in [0, 1] — a value outside
                # that range (negative, or NaN, which float() parses
                # without raising and which every comparison against it
                # is False for) is exactly as malformed as text float()
                # rejects outright, so it gets the same accepting
                # fallback (#417 review R5F1) rather than silently
                # excluding the token via a failed "> 0" comparison.
                weight = parsed if 0.0 <= parsed <= 1.0 else 1.0
        weights[token] = weight
    return weights


def _content_coding_is_negotiated(coding: str, weights: dict[str, float]) -> bool:
    """True iff one ``coding`` token from a (possibly STACKED, RFC 9110
    §8.4.1) ``Content-Encoding`` value is acceptable per ``weights`` (from
    ``_parse_accept_encoding``). An explicit entry for ``coding`` always
    wins over ``*`` either way — RFC 9110 §12.5.3: "'*' matches any
    content-coding not otherwise listed in the header field" — so
    ``gzip;q=0, *`` still excludes ``gzip`` even though ``*`` is present
    and non-zero (#417 review R4F1).
    """
    if coding in weights:
        return weights[coding] > 0
    return weights.get("*", 0.0) > 0


def _content_encoding_codings(resp: httpx.Response) -> list[str]:
    """The (possibly STACKED, RFC 9110 §8.4.1) coding tokens named in
    ``resp``'s ``Content-Encoding`` header, lowercased, with a redundant
    explicit ``identity`` filtered out (it is a no-op coding). Empty when
    the header is absent or names only ``identity``.
    """
    raw = resp.headers.get("content-encoding", "").strip()
    codings = [c.strip().lower() for c in raw.split(",") if c.strip() != ""]
    return [c for c in codings if c != "identity"]


def _reject_content_encoding(resp: httpx.Response) -> None:
    """Refuse an UNNEGOTIATED ``Content-Encoding`` (#417 review R1F2/R3F1).

    ``resp.iter_bytes()``/``resp.iter_text()`` decode a ``Content-Encoding``
    body (gzip/deflate/br/zstd) internally, chunk by chunk, BEFORE
    ``_read_bounded``/``_iter_text_bounded`` ever see the decoded bytes to
    count them — so a small compressed chunk that decompresses to far more
    than ``--max-message-size`` (a decompression bomb, CWE-409) would already
    be allocated by the time the cap check fires on it. Every client this
    module builds DEFAULTS to sending ``Accept-Encoding: identity`` so a
    compliant server never compresses in the first place.

    That default can be overridden per request — ``-H 'Accept-Encoding:
    gzip'`` (or any header source ahead of it) wins over the client-level
    default, same as every other header this relay lets the user set. This
    checks what was actually SENT (``resp.request.headers``, the
    merged/effective value — httpx always populates ``resp.request``), not
    what the client merely defaults to, and lets a response through ONLY
    when EVERY coding in its ``Content-Encoding`` is one that request's
    ``Accept-Encoding`` actually negotiates, honoring ``*`` and ``;q=0``
    semantics via ``_content_coding_is_negotiated`` (#417 review R3F1/R4F1
    — a request for ``br`` does not license a ``gzip`` reply just because
    SOMETHING other than ``identity`` was asked for, and a genuinely
    stacked or wildcard-negotiated response is not penalized for not being
    one single exact-string match).

    This function ONLY validates negotiation — it does not decide HOW a
    negotiated response gets decoded. That is
    ``_single_bounded_coding_or_raise``'s job, called by
    ``_read_bounded``/``_iter_text_bounded`` right after this (#418): a
    single negotiated ``gzip`` or ``deflate`` coding is decoded through a
    genuinely SIZE-BOUNDED path (``_bounded_decompress_bytes``/
    ``_bounded_decompress_text``); anything else negotiated (stacked
    codings, or a coding this module has no bounded decoder for, e.g.
    ``br``/``zstd``) is refused UNLESS ``--max-message-size 0`` — the
    whole point of #418 was closing the residual "negotiated but
    unbounded" gap #417 review R2F2 left open by design, not leaving it
    in place for every negotiated coding forever. Anything NOT negotiated
    at all is refused regardless of the cap: this first check is a
    content-integrity check, not a size check, so it runs even under
    ``--max-message-size 0``.

    Returns the parsed ``codings`` list (possibly empty) so callers don't
    need to re-parse the ``Content-Encoding`` header a second time.
    """
    codings = _content_encoding_codings(resp)
    if not codings:
        return codings
    weights = _parse_accept_encoding(
        resp.request.headers.get("accept-encoding", "identity")
    )
    if all(_content_coding_is_negotiated(c, weights) for c in codings):
        return codings
    raise _MessageTooLargeError(
        f"response has Content-Encoding: {resp.headers.get('content-encoding')!r}, "
        "which this request's Accept-Encoding did not negotiate; refusing "
        "to decode (see #418); aborting"
    )


def _single_bounded_coding_or_raise(
    codings: list[str], resp: httpx.Response
) -> str | None:
    """The single ``gzip``/``deflate`` coding to bounded-decode, given the
    already negotiation-validated ``codings`` from ``_reject_content_encoding``
    — or ``None`` when there is no ``Content-Encoding`` at all (``codings``
    empty). Raises ``_MessageTooLargeError`` when codings are present but
    cannot be safely bounded (stacked, or a coding outside
    ``_BOUNDED_DECODABLE_CODINGS``) — shared by ``_read_bounded``/
    ``_iter_text_bounded`` so the rejection message isn't duplicated
    between them (#418 review, code-review).
    """
    if not codings:
        return None
    if len(codings) == 1 and codings[0] in _BOUNDED_DECODABLE_CODINGS:
        return codings[0]
    raise _MessageTooLargeError(
        f"response has Content-Encoding: "
        f"{resp.headers.get('content-encoding')!r}, which cannot be "
        "safely size-bounded under --max-message-size (only a single "
        "negotiated gzip or deflate coding can be); use "
        "--max-message-size 0 to accept it anyway (#418); aborting"
    )


# Codings #418's bounded decompressors actually support. Deliberately just
# these two: they cover httpx._decoders.SUPPORTED_DECODERS's baseline
# ({"identity", "gzip", "deflate"} with no optional third-party dependency
# — verified against httpx 0.28.1) without mcp-stdio taking on a brotli/
# zstandard dependency of its own. If "brotli"/"brotlicffi"/"zstandard"
# happens to be installed in a given environment (a transitive dependency
# of something else, say), httpx itself COULD decode a negotiated "br"/
# "zstd" response — this is a deliberate scope decision to not attempt
# bounding those too, not a claim that no environment could ever decode
# them; #417 review R2F2's original "negotiated-but-unbounded, accept the
# residual exposure" posture still applies to that case via
# --max-message-size 0.
_BOUNDED_DECODABLE_CODINGS = frozenset({"gzip", "deflate"})

# Cap on a SINGLE decompress() call's output, independent of
# --max-message-size's cumulative total: bounds how much one compressed
# chunk can amplify to in a single step (#418), which is exactly the gap
# httpx's own (unbounded) decoder chunk-at-a-time design leaves open — the
# cumulative check below only fires AFTER a chunk's full output already
# exists. 1 MiB matches the reference point python-sdk's own SSE client
# library defaults to for one event's size.
_DECOMPRESS_CHUNK_CAP = 1024 * 1024


class _BoundedGZipDecoder:
    """Reimplements ``httpx._decoders.GZipDecoder.decode()`` with a hard
    cap on OUTPUT bytes per call (via ``zlib``'s ``max_length``), so one
    compressed chunk cannot decompress to an unbounded amount in a single
    step (#418). Same ``wbits`` (``zlib.MAX_WBITS | 16``) as httpx's own
    ``GZipDecoder`` — verified against httpx 0.28.1's source.

    ``decode()`` is a GENERATOR that yields one ``<= max_output``-byte
    piece per ``zlib`` call — not a function that decompresses ``data`` to
    completion and returns the accumulated list (#418 review R1F1: that
    shape lets the caller's cumulative ``--max-message-size`` check run
    only AFTER the entire chunk — which can be a decompression bomb
    amplifying to gigabytes — is already fully resident in memory,
    silently defeating the per-call bound this class exists to provide).
    Because the caller (``_bounded_decompress_bytes``/
    ``_bounded_decompress_text``) checks the cumulative total between
    every ``yield`` and raises before asking for the next one, peak memory
    for one raw chunk is bounded by ``max_output`` beyond whatever the
    cumulative check had already accepted — not by how large that one raw
    chunk could amplify to.
    """

    def __init__(self) -> None:
        self._z = zlib.decompressobj(zlib.MAX_WBITS | 16)

    def decode(self, data: bytes, max_output: int) -> Iterator[bytes]:
        if self._z.eof:
            # The first gzip member has ended. Like httpx's own decoder,
            # this one does not decode further members, so their bytes are
            # ignored; feeding them to zlib would only grow ``unused_data``
            # with no output to count against the cap.
            return
        while True:
            try:
                out = self._z.decompress(data, max_output)
            except zlib.error as exc:
                raise httpx.DecodingError(str(exc)) from exc
            if out:
                yield out
            if not self._z.unconsumed_tail:
                break
            data = self._z.unconsumed_tail

    def flush(self) -> bytes:
        try:
            return self._z.flush()
        except zlib.error as exc:  # pragma: no cover
            raise httpx.DecodingError(str(exc)) from exc


class _BoundedDeflateDecoder:
    """Reimplements ``httpx._decoders.DeflateDecoder.decode()`` with the
    same per-call output cap and generator shape as ``_BoundedGZipDecoder``
    (#418, review R1F1 — see that class's docstring), plus the
    raw-vs-zlib-wrapped deflate fallback httpx's own decoder performs
    (some servers send RFC 1951 raw deflate despite the header nominally
    meaning RFC 1950 zlib-wrapped deflate) — verified against httpx
    0.28.1's source.

    ``decode()`` here is fed the exact same raw, wire-fragmented chunks
    (``resp.iter_raw()``) that httpx's OWN unbounded ``DeflateDecoder``
    is — an HTTP chunk or HTTP/2 DATA frame is free to split the zlib
    2-byte header (CMF+FLG, RFC 1950 §2.2) across two deliveries (a
    1-byte-then-rest split, say), and ``max_length`` bounds ``zlib``'s
    OUTPUT per call, never how much of the caller-supplied INPUT chunk
    boundary landed where. Deciding the wrapped-vs-raw mode from an
    incomplete header (#418 review R2F1/R3F1) can silently commit to the
    wrong one and then reject a perfectly valid raw-deflate response once
    the rest of the header arrives — whether or not httpx's own decoder
    happens to share this exposure is not this class's concern; it must
    not have it regardless. So no zlib call is made at all — and no mode
    decision taken — until at least ``_HEADER_BYTES`` (2) bytes have been
    accumulated across ``decode()`` calls; only then does the SAME
    try-zlib-wrapped-then-fall-back-to-raw attempt httpx performs run,
    exactly once, on that first now-header-complete buffer. From that
    point on this decoder is in one fixed, confirmed mode for the rest of
    the stream — no further retries, no further buffering.
    """

    _HEADER_BYTES = 2  # RFC 1950 SS2.2: CMF (1 byte) + FLG (1 byte)

    def __init__(self) -> None:
        self._z: zlib._Decompress | None = None  # set once the mode is decided
        self._pending = b""  # bytes accumulated while still undecided

    def _step(self, data: bytes, max_output: int) -> bytes:
        assert self._z is not None
        try:
            return self._z.decompress(data, max_output)
        except zlib.error as exc:
            raise httpx.DecodingError(str(exc)) from exc

    def _drain_tail(self, max_output: int) -> Iterator[bytes]:
        while self._z.unconsumed_tail:
            out = self._step(self._z.unconsumed_tail, max_output)
            if out:
                yield out

    def _decide_and_start(
        self, header_complete_data: bytes, max_output: int
    ) -> Iterator[bytes]:
        self._z = zlib.decompressobj()
        try:
            out = self._step(header_complete_data, max_output)
        except httpx.DecodingError:
            self._z = zlib.decompressobj(-zlib.MAX_WBITS)
            out = self._step(header_complete_data, max_output)  # a second
            # failure now propagates as httpx.DecodingError — the mode is
            # confirmed either way, no more retries after this point.
        if out:
            yield out
        yield from self._drain_tail(max_output)

    def decode(self, data: bytes, max_output: int) -> Iterator[bytes]:
        if self._z is not None and self._z.eof:
            return  # past the end of the stream; ignored, see _BoundedGZipDecoder
        if self._z is not None:
            out = self._step(data, max_output)
            if out:
                yield out
            yield from self._drain_tail(max_output)
            return
        self._pending += data
        if len(self._pending) < self._HEADER_BYTES:
            return  # still can't even validate the header; wait for more
        header_complete_data, self._pending = self._pending, b""
        yield from self._decide_and_start(header_complete_data, max_output)

    def flush(self) -> bytes:
        if self._z is None:
            if not self._pending:
                # NO bytes ever arrived at all — a legitimately empty body
                # (e.g. a 0-byte 200 OK), indistinguishable from
                # truncation only by whether anything was received in the
                # first place (code-review, #418 follow-up: gzip's sibling
                # and real httpx.DeflateDecoder both return b"" for this
                # case; raising here previously did not — including via
                # _MessageTooLargeError's own non-retry path, since
                # httpx.DecodingError IS retried, so a legitimate empty
                # ack was retried MAX_RETRIES times before surfacing).
                return b""
            # 1..._HEADER_BYTES-1 bytes arrived and then the stream ended:
            # genuinely truncated before a complete zlib/raw-deflate
            # header could even be validated.
            raise httpx.DecodingError(
                "truncated deflate response: fewer than "
                f"{self._HEADER_BYTES} bytes received"
            )
        try:
            return self._z.flush()
        except zlib.error as exc:  # pragma: no cover
            raise httpx.DecodingError(str(exc)) from exc


def _raise_no_output(max_bytes: int) -> None:
    raise _MessageTooLargeError(
        f"compressed response sent more than {max_bytes} bytes "
        f"(--max-message-size) in chunks without any decoded output; aborting"
    )


def _make_bounded_decoder(
    coding: str,
) -> "_BoundedGZipDecoder | _BoundedDeflateDecoder":
    """``coding`` must be a member of ``_BOUNDED_DECODABLE_CODINGS`` —
    enforced by every caller before this is reached, so an unrecognized
    value here is an internal invariant violation, not a wire-input error.
    """
    if coding == "gzip":
        return _BoundedGZipDecoder()
    if coding == "deflate":
        return _BoundedDeflateDecoder()
    raise AssertionError(
        f"not a bounded-decodable coding: {coding!r}"
    )  # pragma: no cover


def _bounded_decompress_bytes(
    raw_chunks: Iterable[bytes], coding: str, max_bytes: int
) -> bytes:
    """Decompress ``raw_chunks`` (an iterable of RAW, pre-decode bytes —
    e.g. ``resp.iter_raw()``) incrementally, bounding both a single
    ``decode()`` call's output (``_DECOMPRESS_CHUNK_CAP``) and the
    CUMULATIVE decompressed size (``max_bytes``, i.e.
    ``--max-message-size``). Raises ``_MessageTooLargeError`` the moment
    the cumulative bound would be exceeded — the same exception (and the
    same never-retry handling in ``_post_and_stream``) as every other
    ``--max-message-size`` trip, since this is equally a deterministic
    property of the response. Raises ``httpx.DecodingError`` on genuinely
    corrupt compressed data, the same exception type httpx's own decoder
    raises for that case, so it rides the existing soft-fail handling
    every ``except httpx.HTTPError`` in this module already has.
    """
    decoder = _make_bounded_decoder(coding)
    out: list[bytes] = []
    total = 0
    # The decoded total cannot end input that decodes to nothing (empty
    # deflate blocks without end), so consecutive raw chunks that decode to
    # nothing are capped too, counted AFTER each chunk is decoded so a chunk
    # that does produce output is never refused for its size. A chunk with
    # any output resets the count; the compressed total is not capped, since
    # a body flushed many times can legitimately take more bytes on the wire
    # than decoded. Memory never grows with silent input either way.
    silent_raw = 0
    for raw in raw_chunks:
        produced = False
        for piece in decoder.decode(raw, _DECOMPRESS_CHUNK_CAP):
            produced = True
            total += len(piece)
            if total > max_bytes:
                raise _MessageTooLargeError(
                    f"decompressed response exceeds --max-message-size "
                    f"({max_bytes} bytes); aborting"
                )
            out.append(piece)
        silent_raw = 0 if produced else silent_raw + len(raw)
        if silent_raw > max_bytes:
            _raise_no_output(max_bytes)
    tail = decoder.flush()
    if tail:
        total += len(tail)
        if total > max_bytes:
            raise _MessageTooLargeError(
                f"decompressed response exceeds --max-message-size "
                f"({max_bytes} bytes); aborting"
            )
        out.append(tail)
    return b"".join(out)


def _bounded_decompress_text(
    raw_chunks: Iterable[bytes], coding: str, max_bytes: int, encoding: str | None
) -> Iterator[str]:
    """Same bounding as ``_bounded_decompress_bytes``, but yields TEXT
    incrementally for the SSE-consuming path. Decodes via httpx's own
    ``TextDecoder`` (``httpx._decoders`` — a private import, the same
    reliance on httpx internals ``_read_bounded`` already has on
    ``Response._content``, see that function's docstring) so multi-byte
    characters split across a chunk boundary are handled identically to
    ``httpx.Response.iter_text()``.
    """
    from httpx._decoders import TextDecoder

    decoder = _make_bounded_decoder(coding)
    text_decoder = TextDecoder(encoding=encoding or "utf-8")
    total = 0
    # Same silent-chunk cap as _bounded_decompress_bytes. A long-lived
    # stream that sync-flushes small keepalives can put several times more
    # bytes on the wire than it decodes, so the compressed total is not
    # capped.
    silent_raw = 0
    for raw in raw_chunks:
        produced = False
        for piece in decoder.decode(raw, _DECOMPRESS_CHUNK_CAP):
            produced = True
            total += len(piece)
            if total > max_bytes:
                raise _MessageTooLargeError(
                    f"decompressed response exceeds --max-message-size "
                    f"({max_bytes} bytes); aborting"
                )
            text = text_decoder.decode(piece)
            if text:
                yield text
        silent_raw = 0 if produced else silent_raw + len(raw)
        if silent_raw > max_bytes:
            _raise_no_output(max_bytes)
    tail = decoder.flush()
    if tail:
        total += len(tail)
        if total > max_bytes:
            raise _MessageTooLargeError(
                f"decompressed response exceeds --max-message-size "
                f"({max_bytes} bytes); aborting"
            )
        text = text_decoder.decode(tail)
        if text:
            yield text
    text = text_decoder.flush()
    if text:
        yield text


def _read_bounded(resp: httpx.Response, client: httpx.Client) -> None:
    """Drop-in replacement for ``resp.read()`` enforcing ``--max-message-size``.

    Raises ``_MessageTooLargeError`` the moment the accumulated body would
    exceed the cap, instead of buffering the whole body first regardless of
    size (#416) — and rejects an UNNEGOTIATED compressed response before
    reading any of it (``_reject_content_encoding``, #417 review R1F2/R2F2).
    A negotiated SINGLE ``gzip``/``deflate`` coding is decoded through the
    genuinely size-bounded ``_bounded_decompress_bytes`` (#418); a
    negotiated coding this module cannot bound (stacked codings, or one
    outside ``_BOUNDED_DECODABLE_CODINGS``) is refused unless the cap is
    disabled. On success this populates ``resp``'s private ``_content``
    exactly as ``httpx.Response.read()`` does internally (``self._content =
    b"".join(self.iter_bytes())``, per httpx's own implementation), so
    ``resp.text``/``resp.json()`` keep working for every existing caller
    exactly as before. A cap of ``0`` (unlimited, the default when unset)
    still runs the Content-Encoding negotiation check, then delegates to
    the unmodified ``resp.read()`` for everything else (no bounding, no
    coding restriction — the user fully opted out).
    """
    codings = _reject_content_encoding(resp)
    max_bytes = _client_max_message_size(client)
    if max_bytes <= 0:
        resp.read()
        return
    coding = _single_bounded_coding_or_raise(codings, resp)
    if coding is not None:
        resp._content = _bounded_decompress_bytes(resp.iter_raw(), coding, max_bytes)
        return
    chunks: list[bytes] = []
    total = 0
    for chunk in resp.iter_bytes():
        total += len(chunk)
        if total > max_bytes:
            raise _MessageTooLargeError(
                f"response exceeds --max-message-size ({max_bytes} bytes); aborting"
            )
        chunks.append(chunk)
    resp._content = b"".join(chunks)  # mirrors httpx.Response.read()'s own side effect


def _iter_text_bounded(resp: httpx.Response, client: httpx.Client) -> Iterator[str]:
    """Drop-in replacement for ``resp.iter_text()`` enforcing ``--max-message-size``.

    Used on every SSE-consuming path, where the response has no single
    final size to check upfront — the cap instead bounds the CUMULATIVE
    bytes read off one stream, so a server cannot evade it by trickling an
    unbounded body across arbitrarily many small chunks (#416). Unlike
    ``_read_bounded`` this never touches ``resp._content``: every SSE
    caller in this module consumes the stream incrementally, line by line,
    and never reads ``.text``/``.content`` on the same response afterward.
    Rejects an UNNEGOTIATED compressed response before reading any of it
    (``_reject_content_encoding``, #417 review R1F2/R2F2) — an SSE stream
    is long-lived, so the decompression-bomb risk this closes is not a
    one-shot allocation but an unbounded one across the whole connection.
    A negotiated SINGLE ``gzip``/``deflate`` coding streams through the
    genuinely size-bounded ``_bounded_decompress_text`` (#418); anything
    else negotiated this module cannot bound is refused unless the cap is
    disabled, same posture as ``_read_bounded``.
    """
    codings = _reject_content_encoding(resp)
    max_bytes = _client_max_message_size(client)
    if max_bytes <= 0:
        yield from resp.iter_text()
        return
    coding = _single_bounded_coding_or_raise(codings, resp)
    if coding is not None:
        yield from _bounded_decompress_text(
            resp.iter_raw(), coding, max_bytes, resp.encoding
        )
        return
    total = 0
    for chunk in resp.iter_text():
        total += len(chunk.encode("utf-8", errors="surrogatepass"))
        if total > max_bytes:
            raise _MessageTooLargeError(
                f"response exceeds --max-message-size ({max_bytes} bytes); aborting"
            )
        yield chunk


def _parse_retry_after(value: str | None) -> float | None:
    """Parse an HTTP ``Retry-After`` header value.

    Per RFC 9110 §10.2.3 (formerly RFC 7231 §7.1.3), ``Retry-After`` is either
    a non-negative integer number of seconds (delta-seconds) or an HTTP-date.
    Returns the number of seconds to wait, or ``None`` if the header is absent
    or unparseable. A past HTTP-date returns ``0`` (retry immediately).
    """
    if not value:
        return None
    stripped = value.strip()
    if not stripped:
        return None
    # delta-seconds is the common case; try it first.
    try:
        secs = float(stripped)
    except ValueError:
        pass
    else:
        if math.isnan(secs) or math.isinf(secs):
            return None
        return max(0.0, secs)
    # Fall back to HTTP-date (RFC 9110 §5.6.7, formerly RFC 7231 §7.1.1.1 —
    # IMF-fixdate, obsolete RFC 850, or ANSI C's asctime()).
    try:
        dt = email.utils.parsedate_to_datetime(stripped)
    except (TypeError, ValueError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    delta = (dt - datetime.now(timezone.utc)).total_seconds()
    return max(0.0, delta)


def _handle_rate_limit(
    resp_headers: Any,
    attempt: int,
) -> float | None:
    """Decide how long to sleep for a 429/503 before retrying.

    Status-agnostic: callers gate on ``_RETRYABLE_RATE_LIMIT_STATUSES``
    (429, 503), the two spec-sanctioned ``Retry-After`` carriers, and pass
    the response here. Returns the seconds to sleep if a retry should be
    attempted, or ``None`` if the caller should give up (wait exceeds the cap,
    or this was the last allowed attempt — caller must then surface the status).

    ``resp_headers`` accepts anything with ``.get("retry-after")``.
    ``attempt`` is the 1-based retry counter shared with the surrounding
    retry loop.
    """
    if attempt >= MAX_RETRIES:
        return None
    retry_after = _parse_retry_after(
        resp_headers.get("retry-after") if hasattr(resp_headers, "get") else None
    )
    if retry_after is None:
        # No hint from the server: reuse the transient-error backoff so
        # retry timing stays predictable across failure modes.
        return float(RETRY_DELAY * attempt)
    if retry_after > _RATE_LIMIT_SLEEP_CAP_SECS:
        # Server is asking for longer than we're willing to block. Let
        # the 429 propagate so the client can decide what to do.
        return None
    return retry_after


def _escape_js_line_separators(line: str) -> str:
    """Escape raw U+2028 / U+2029 to their JSON ``\\uXXXX`` form.

    Both are legal *unescaped* inside JSON strings but are JavaScript line
    terminators; some clients treat them as line breaks and hang or
    mis-frame the response (cf. modelcontextprotocol/typescript-sdk#2155).
    Escaping is lossless — the escaped form decodes to the identical
    character — so it is applied unconditionally, mirroring the
    no-flag, lossless ``_enforce_lf_stdio`` normalization. The cheap
    ``in`` pre-check keeps the common case allocation-free.

    Only upstream pass-through content reaches this path with raw
    separators: mcp-stdio's own responses go through ``json.dumps``
    (``ensure_ascii=True``), which already escapes them.
    """
    if "\u2028" in line or "\u2029" in line:
        return line.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    return line


def _emit(line: str, tracker: "_CancelTracker | None") -> None:
    """Write one JSON-RPC line to stdout, filtering cancelled-id responses.

    Raw U+2028 / U+2029 are escaped first (``_escape_js_line_separators``)
    so a client that treats them as line terminators cannot mis-frame the
    output. The line is then parsed. Valid JSON this parser refuses only
    for a decoder limit (nesting depth, integer digits) is dropped, with or
    without the cancel filter: it may be a response for a cancelled id, and
    the callers that decide whether the request was answered
    (``_is_pure_response_for``, ``_extract_response_id``) cannot read it
    either, so they owe the client an error; forwarding it too would give
    the id two answers. Then the cancel filter runs: when ``tracker`` is
    ``None`` (feature disabled) the line is written; otherwise only proper
    JSON-RPC *responses* (objects with an id and either ``result`` or
    ``error``) are eligible for dropping. Notifications, server-initiated
    requests, JSON-RPC batches, and text that is not JSON at all pass
    through — the filter is narrowly scoped to the case the spec covers.

    mcp-stdio's own synthesized error responses (``_error_response``)
    intentionally bypass this gate and call ``_write_line`` directly, so a
    cancel arriving mid-retry never leaves the client hanging without
    an answer for the line it just sent.
    """
    line = _escape_js_line_separators(line)
    try:
        msg = json.loads(line)
    except json.JSONDecodeError:
        _write_line(line)
        return
    except _JSON_PARSE_ERRORS:
        log("dropped a message too large or deeply nested to inspect")
        return
    if tracker is None or not isinstance(msg, dict):
        _write_line(line)
        return
    # Drop only a pure JSON-RPC RESPONSE (id + result/error, NO method — see
    # _is_pure_response, shared with _extract_response_id so the two gates
    # can never drift). A message carrying `method` is by definition a
    # request / notification, not a response — so a malformed peer that sends
    # `method` alongside result/error under a (coincidentally cancelled) id
    # must still pass through, matching this function's documented scope
    # ("server-initiated requests ... pass through"). The scalar guard is a
    # behavior no-op (a non-scalar id can never have been tracked) that keeps
    # an unhashable id out of tracker.consume's dict lookup.
    if _is_pure_response(msg):
        rid = msg["id"]
        if _is_scalar_id(rid) and tracker.consume(rid):
            log(f"dropped late response for cancelled id {rid!r}")
            return
    _write_line(line)


def _is_pure_response(msg: Any) -> bool:
    """True for a pure JSON-RPC response: an object with a non-null id, NO
    ``method``, and ``result`` or ``error`` present.

    The single source of truth for "is this a response" — shared by
    ``_emit``'s cancel gate and ``_extract_response_id`` (the SSE in-flight
    tracker) so the two can never drift apart.
    """
    return (
        isinstance(msg, dict)
        and msg.get("id") is not None
        and "method" not in msg
        and ("result" in msg or "error" in msg)
    )


def _extract_response_id(line: str) -> Any:
    """The id of a pure JSON-RPC response, or ``None``.

    ``_is_pure_response`` plus the ``_is_scalar_id`` guard, so the SSE
    in-flight tracker only ever pops keys it could have stored. Standalone
    rather than a ``_emit`` return value: ``_emit`` skips parsing entirely
    when the cancel filter is off, but in-flight tracking must work under
    ``--no-cancel-filter`` too.
    """
    try:
        msg = json.loads(line)
    except _JSON_PARSE_ERRORS:
        return None
    if _is_pure_response(msg) and _is_scalar_id(msg["id"]):
        return msg["id"]
    return None


def _parse_client_response(line: str) -> dict[str, Any] | None:
    """Return the parsed message when ``line`` is a pure JSON-RPC response.

    The stdin-side counterpart of ``_extract_response_id``, sharing the same
    ``_is_pure_response`` gate so the two can never drift: a line with an id
    and ``result``/``error`` but no ``method`` is the client ANSWERING
    something, not asking for anything.

    Used only on the modern era (#270 PR C), where such a line is either a
    response to a relay-minted MRTR request or a spec violation: rev
    2026-07-28 states "Servers MUST send server-to-client requests (such as
    roots/list, sampling/createMessage, or elicitation/create) using the
    MRTR pattern. The previous pattern of server-initiated requests is no
    longer supported." — so nothing upstream can have asked the client a
    question that a POSTed response would answer.

    Deliberately does NOT apply the ``_is_scalar_id`` filter that
    ``_extract_response_id`` needs for its dict keys: a response with a
    non-scalar (object/array) id is malformed and could never match a
    minted id, but it is still a response, and the caller must recognise it
    as one so it takes the drop path rather than being POSTed upstream.
    """
    try:
        msg = json.loads(line)
    except _JSON_PARSE_ERRORS:
        return None
    return msg if _is_pure_response(msg) else None


def _extract_input_required(payload: str, upstream_id: Any) -> dict[str, Any] | None:
    """Return the ``InputRequiredResult`` of ``payload``, or ``None``.

    ``payload`` is one streamed JSON-RPC message from the POST that carried
    ``upstream_id``; ``None`` means "not an MRTR result — emit it normally".

    Three gates, all deliberate (#270 PR C):

    - ``_is_pure_response`` — a notification or a server-initiated request
      interleaved on the same stream is not a result for our request.
    - id equality with the request we actually sent. On a RETRY the id is
      the relay's own fresh one ("The JSON-RPC ``id`` MUST be different
      between the initial request and the retry, as they are independent
      requests" — MRTR client requirement 3), so this is the only way to
      tell our own answer from an unrelated frame.
    - ``resultType`` compared EXACTLY to ``"input_required"``. The schema
      types ``resultType`` as an open-ended ``string``, so prefix/substring
      matching would swallow a future ``input_required_v2``-style result the
      bridge does not understand; an exact miss falls through to verbatim
      forwarding, which is Phase 1's documented behavior.
    """
    try:
        msg = json.loads(payload)
    except _JSON_PARSE_ERRORS:
        return None
    if not _is_pure_response(msg):
        return None
    # Type-aware: `"1" == 1` is False in Python, so a string minted id can
    # never alias a numeric client id (the _LISTEN_ID_PREFIX C10 argument).
    if msg["id"] != upstream_id:
        return None
    result = msg.get("result")
    if not isinstance(result, dict):
        return None
    if result.get("resultType") != _MRTR_RESULT_TYPE:
        return None
    return result


def _mrtr_rekey(payload: str, upstream_id: Any, client_id: Any) -> str:
    """Re-key a retry's answer from the relay's upstream id to the client's.

    MRTR client requirement 3: "The JSON-RPC ``id`` MUST be different
    between the initial request and the retry, as they are independent
    requests." The relay is the one that retries, so the FINAL result comes
    back under an id the local client never sent and could not correlate.
    Rewriting it is the last step of the bridge.

    A no-op — not even a parse — when the two ids are equal (the initial
    POST, and every non-MRTR request), so the common path pays nothing.
    Only a pure response carrying exactly ``upstream_id`` is rewritten;
    notifications and anything else interleaved on the stream pass through
    untouched.
    """
    if upstream_id == client_id:
        return payload
    try:
        msg = json.loads(payload)
    except _JSON_PARSE_ERRORS:
        return payload
    if not _is_pure_response(msg) or msg["id"] != upstream_id:
        return payload
    msg["id"] = client_id
    return json.dumps(msg)


def _is_pure_response_for(payload: str, target_id: Any) -> bool:
    """True when ``payload`` is a pure JSON-RPC response carrying ``target_id``.

    The per-POST MRTR hook (``_make_input_required_hook``) needs this as a
    standalone check, independent of ``_extract_input_required``'s
    ``resultType`` gate and of ``_mrtr_rekey``'s ``upstream_id == client_id``
    short-circuit (which — on the INITIAL POST, where the two ids are equal
    by construction — returns the payload untouched without ever looking at
    whether it carries ``target_id`` at all). The hook's latch (#356
    deep-review finding, minted-orphan) has to know "did THIS payload match
    the id I'm listening for", regardless of which of those two downstream
    functions would go on to treat it specially.

    Parse-lenient like its siblings: a malformed payload is simply "not a
    match", not an error to raise here.
    """
    try:
        msg = json.loads(payload)
    except _JSON_PARSE_ERRORS:
        return False
    return _is_pure_response(msg) and msg["id"] == target_id


def _mrtr_pinned_version(line: str) -> str | None:
    """The ``_meta`` protocol version of a stored MRTR request line.

    Pinned at transaction start and replayed on every retry (design change
    7): ``_prepare_headers`` re-derives ``MCP-Protocol-Version`` from LIVE
    state, so a client-driven re-``initialize`` between rounds would send a
    header disagreeing with the ``_meta`` version frozen in the stored
    body — HeaderMismatch (-32020) on a compliant server, killing a
    transaction the user has already answered dialogs for. Same pinning
    rule PR A (#352) applies to listen reconnects.

    ``None`` (no override) when the line has no usable version, which can
    only happen if the stored body never went through
    ``_inject_modern_meta``.
    """
    try:
        msg = json.loads(line)
    except _JSON_PARSE_ERRORS:
        return None
    if not isinstance(msg, dict):
        return None
    params = msg.get("params")
    meta = params.get("_meta") if isinstance(params, dict) else None
    version = meta.get(_META_PROTOCOL_VERSION) if isinstance(meta, dict) else None
    return version if isinstance(version, str) and version else None


class _StreamResult:
    """Result of a streaming request."""

    __slots__ = (
        "session_id",
        "status_code",
        "www_authenticate",
        "protocol_version",
        "retry_after",
        "aborted",
        "error_response",
    )

    def __init__(
        self,
        session_id: str | None,
        status_code: int,
        www_authenticate: str | None = None,
        protocol_version: str | None = None,
        retry_after: float | None = None,
        *,
        aborted: bool = False,
        error_response: dict[str, Any] | None = None,
    ):
        self.session_id = session_id
        self.status_code = status_code
        self.www_authenticate = www_authenticate
        # Negotiated MCP protocol version captured from an InitializeResult
        # (only populated when the caller requests capture). See run().
        self.protocol_version = protocol_version
        # Retry-After seconds parsed from a 429 whose retries were exhausted or
        # whose wait exceeded the cap — surfaced in the synthesized error's
        # ``data.retryAfter`` so a client can back off. See #8.
        self.retry_after = retry_after
        # #270 Phase 2 PR D, required change 2: this POST was deliberately
        # aborted by a ``notifications/cancelled`` the stdin reader thread
        # matched against the in-flight request, NOT by a transport failure.
        # A DISTINCT TERMINAL OUTCOME, never an exception: every consumer
        # must short-circuit on it before reading ``status_code`` — the
        # request has already been answered by not answering it, per the
        # cancellation spec's receiver SHOULD ("Not send a response for the
        # cancelled request"). It is what keeps the attempt loop from
        # re-POSTing a cancelled ``tools/call`` MAX_RETRIES times and the
        # 401/403/404 recovery ladder from re-dispatching it.
        self.aborted = aborted
        # #459: the JSON-RPC error a non-200 body carried for THIS request,
        # parsed only when the caller asked (``capture_error``) — the
        # ``-32020`` rung keys on it. None otherwise — always so on a legacy
        # session unless ``--mcp-param-headers always`` opted in, so the
        # default legacy era's non-200 bodies stay unparsed.
        self.error_response = error_response

    @property
    def error_code(self) -> int | None:
        error = self.error_response.get("error") if self.error_response else None
        code = error.get("code") if isinstance(error, dict) else None
        return code if isinstance(code, int) and not isinstance(code, bool) else None


def _error_response_for(body: str, req_id: Any) -> dict[str, Any] | None:
    """The JSON-RPC error response ``body`` carries for ``req_id``, or None.

    #459. ``body`` is a non-200 response body already read (and bounded) by
    ``_read_bounded``. Only ONE plain JSON object that is a pure error
    response for exactly this id — with the ``"jsonrpc": "2.0"`` marker —
    counts: a proxy's stale or malformed error must never drive a re-POST
    of a non-idempotent ``tools/call``. An
    SSE-formatted or otherwise unparseable body is None (the caller's
    generic path). ``RecursionError`` is caught: a deeply nested body is
    server-controlled input and must not escape into the never-crash net.
    """
    try:
        parsed = json.loads(body)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict) or "error" not in parsed or "result" in parsed:
        return None
    if parsed.get("jsonrpc") != "2.0":
        return None
    if "method" in parsed or "id" not in parsed or parsed["id"] != req_id:
        return None
    if type(parsed["id"]) is not type(req_id):  # 1 vs "1" vs True
        return None
    return parsed if isinstance(parsed.get("error"), dict) else None


_TOKEN68_RE = re.compile(r"[A-Za-z0-9\-._~+/]+=*")
# An auth-scheme is an HTTP token (RFC 9110 §11.1, §5.6.2): the same
# character set as an x-mcp-header name.
_AUTH_SCHEME_RE = _MCP_PARAM_TCHAR_RE


def _unquote_auth_value(value: str) -> str:
    """Strip the quotes of an auth-param quoted-string (RFC 9110 §5.6.4).

    ``parse_http_list`` has already decoded the quoted-pairs while
    splitting, so the value is not unescaped again here: a second pass
    would eat a literal backslash.
    """
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1]
    return value


def _parse_auth_challenges(header: str) -> list[tuple[str | None, dict[str, str]]]:
    """Split a WWW-Authenticate value into ``(scheme, params)`` challenges.

    RFC 9110 §11.6.1: the field carries one or more comma-separated
    challenges, each an auth-scheme followed by a token68 or by
    comma-separated auth-params, and httpx joins repeated header lines with
    ", " too. The comma split is quote-aware (``parse_http_list``), so a
    comma inside a quoted value stays in that value. An element whose first
    word carries no "=" starts a new challenge; a ``name=value`` element
    belongs to the challenge before it. Auth-param names are lowercased
    (RFC 9110 §11.2). A repeated name (which RFC 6750 §3 forbids) keeps its
    last value, as the stdlib parser this replaced did. A token68 is
    skipped. Params that appear before any scheme form a challenge with
    scheme None.
    """
    challenges: list[tuple[str | None, dict[str, str]]] = []
    current: dict[str, str] | None = None
    for item in parse_http_list(header):
        item = item.strip()
        if not item:
            continue
        head, sep, rest = item.partition(" ")
        # An auth-param may have whitespace around its "=" (RFC 9110 §11.2,
        # BWS), so "realm = x" is a param, not a scheme named "realm".
        is_param = rest.lstrip().startswith("=")
        if not is_param and "=" not in head and _AUTH_SCHEME_RE.fullmatch(head):
            current = {}
            challenges.append((head.lower(), current))
            item = rest.strip()
            if not item or (
                _TOKEN68_RE.fullmatch(item) and "=" not in item.rstrip("=")
            ):
                continue  # bare scheme, or a token68
        name, eq, value = item.partition("=")
        name = name.strip().lower()
        if not eq or not name:
            continue
        if current is None:
            current = {}
            challenges.append((None, current))
        current[name] = _unquote_auth_value(value.strip())
    return challenges


def _bearer_challenges(header: str | None) -> list[dict[str, str]]:
    """The auth-params of every Bearer challenge in a WWW-Authenticate value.

    Uses ``_parse_auth_challenges``, so a decoy param whose name merely ends
    in the target (``error_scope=``, ``x.resource_metadata=``) is a distinct
    key, and a ``scope=`` substring inside another param's quoted value
    stays in that value (cf. modelcontextprotocol/python-sdk#3009). Other
    schemes (Basic, DPoP, ...) are left out, so their ``error`` / ``scope``
    never count as Bearer's. Params sent with no scheme at all count as one
    Bearer challenge, as they always have. A server may send several Bearer
    challenges (RFC 9110 §11.6.1), so a caller after one particular param
    looks through all of them, from the LAST: the stdlib parser this
    replaced merged every challenge into one dict where a later value won,
    and RFC 9110 does not rank challenges, so that order is kept.
    """
    if not header:
        return []
    challenges = _parse_auth_challenges(header.strip())
    bearer = [params for scheme, params in challenges if scheme == "bearer"]
    if bearer:
        return bearer
    return [params for scheme, params in challenges if scheme is None]


def _parse_auth_params(header: str | None) -> dict[str, str]:
    """The auth-params of the first Bearer challenge (see ``_bearer_challenges``).

    An empty value yields {}. Parsing is best-effort: a malformed value
    (an unclosed quote, say) is kept as sent rather than rejected, as the
    stdlib parser this replaced did. Kept for the tests that pin the
    parser; production callers look through ``_bearer_challenges`` instead,
    because the param they want may be in a later Bearer challenge.
    """
    challenges = _bearer_challenges(header)
    return challenges[0] if challenges else {}


def _parse_www_authenticate_scope(header: str | None) -> str | None:
    """Extract the required scope from a Bearer insufficient_scope challenge.

    Returns the scope string when the challenge signals
    ``error="insufficient_scope"`` and carries a ``scope`` parameter;
    otherwise returns ``None``.

    Used to drive RFC 9470 / MCP step-up authorization (cf.
    anthropics/claude-code#44652).
    """
    for params in reversed(_bearer_challenges(header)):
        if params.get("error") != "insufficient_scope":
            continue
        scope = (params.get("scope") or "").strip()
        if scope:
            return scope
    return None


# WHATWG Server-Sent Events recognises only CR, LF, and CRLF as line
# terminators. Python's ``str.splitlines()`` and httpx's ``iter_lines`` split on
# a much larger set (``\n \r \x0b \x0c \x1c \x1d \x1e \x85 U+2028 U+2029``), but
# U+2028 / U+2029 / U+0085 are legal *unescaped* inside JSON strings (RFC 8259).
# Splitting an SSE ``data:`` payload on one of them tears the JSON-RPC message in
# half — the first fragment is emitted truncated and the continuation is dropped
# as an unknown field. This is the inbound mirror of the outbound hazard
# ``_escape_js_line_separators`` already guards (typescript-sdk#2155), so the SSE
# decoders below split on CR/LF/CRLF only.
_SSE_LINE_SPLIT_RE = re.compile(r"\r\n|\r|\n")


def _split_sse_text(text: str) -> list[str]:
    """Split a fully-buffered SSE body into lines on CR / LF / CRLF only."""
    return _SSE_LINE_SPLIT_RE.split(text)


def _iter_sse_lines(chunks: Iterable[str]) -> Iterator[str]:
    """Yield SSE lines from a text-chunk stream, splitting on CR/LF/CRLF only.

    Buffers across chunk boundaries so a ``\\r\\n`` straddling two chunks counts
    as a single terminator (a trailing ``\\r`` is held back until the next chunk
    resolves whether it is a lone CR or the first half of a CRLF). The final
    unterminated remainder is yielded last. Used for the streaming SSE paths,
    where httpx's ``iter_lines`` would over-split (see ``_SSE_LINE_SPLIT_RE``).
    """
    buf = ""
    for chunk in chunks:
        if not chunk:
            continue
        buf += chunk
        hold = ""
        if buf.endswith("\r"):
            # A trailing CR may be the first half of a CRLF whose LF is in the
            # next chunk; hold it so the pair is not split into two lines.
            hold = "\r"
            buf = buf[:-1]
        parts = _SSE_LINE_SPLIT_RE.split(buf)
        buf = parts.pop() + hold
        for line in parts:
            yield line
    if buf.endswith("\r"):
        # A held CR at end of input is itself a terminator.
        buf = buf[:-1]
    if buf:
        yield buf


def _iter_sse_events(lines: Iterable[str]) -> Iterator[tuple[str, str]]:
    """Yield ``(event_type, data)`` pairs from SSE lines per the WHATWG spec.

    Implements the WHATWG Server-Sent Events line-decoding algorithm so every
    SSE-decoding site parses identically:

    - a ``data:`` field strips at most one leading U+0020 from its value, so a
      space-less ``data:{...}`` is valid (servers are not required to emit the
      conventional ``data: {...}`` with a space);
    - ``event:`` sets the event type, which defaults to ``"message"`` and resets
      after every dispatched event;
    - ``:``-prefixed comment lines and unrecognised fields are ignored;
    - the ``id:`` and ``retry:`` fields are intentionally ignored: mcp-stdio
      does not implement SSE resumption (no ``Last-Event-ID`` replay on
      reconnect) or server-driven reconnect timing for the legacy GET stream;
    - an event is dispatched on each blank-line boundary with its ``data:``
      fields concatenated by LF;
    - a final unterminated event with non-empty data is also dispatched at end
      of input, so a response body that omits the trailing blank line is not
      silently dropped.

    Callers decide which event types to act on (``message`` for JSON-RPC
    payloads, ``endpoint`` for the legacy SSE bootstrap).
    """
    event_type = "message"
    data_lines: list[str] = []
    first = True
    for line in lines:
        if first:
            first = False
            # WHATWG SSE stream-decode mandates removing ONE leading U+FEFF BOM
            # before line decoding. httpx does not strip it, so a BOM-prefixed
            # stream would otherwise parse the first field as a BOM-prefixed field
            # name (e.g. a U+FEFF before ``event``) — an unrecognised field —
            # silently misclassifying the critical first event (the legacy SSE
            # ``endpoint`` bootstrap) as a default ``message`` and breaking
            # startup. (Escape used, not a raw BOM, to keep the source ASCII.)
            if line[:1] == "\ufeff":
                line = line[1:]
        if line == "":
            # WHATWG "dispatch the event": if the data buffer is the empty
            # string the event is NOT dispatched. Gate on the joined buffer, not
            # list non-emptiness — a bare ``data:`` appends "" yet must not
            # produce a ('message', '') event a strict decoder never would.
            data = "\n".join(data_lines)
            if data:
                yield event_type, data
            event_type = "message"
            data_lines = []
            continue
        if line.startswith(":"):
            continue
        field, _, value = line.partition(":")
        if value.startswith(" "):
            value = value[1:]
        if field == "event":
            # WHATWG SSE "dispatch the event": an EMPTY event-type buffer
            # dispatches as the default "message". A frame `event:\ndata: {...}`
            # (explicitly-empty event field) must therefore be treated as a
            # message, not silently dropped under an "" type.
            event_type = value or "message"
        elif field == "data":
            data_lines.append(value)
    data = "\n".join(data_lines)
    if data:
        yield event_type, data


# Name of the modern era's stdin reader thread. Named rather than
# anonymous so an operator reading a traceback or a `faulthandler` dump
# can tell the gateway's own reader apart from the two listen threads,
# and so the AC3 guard test can assert on `threading.enumerate()` by name
# instead of on a thread COUNT the refresh timer and listen threads make
# unstable.
_STDIN_READER_THREAD_NAME = "mcp-stdio-stdin-reader"

# End-of-input marker enqueued by the reader thread. A unique sentinel
# object rather than None or "": both are legal queue payloads in
# principle, and confusing one for EOF would silently truncate a session.
_STDIN_EOF = object()


def _stdin_reader_loop(
    lines: "queue.SimpleQueue[Any]",
    on_cancel: "Callable[[Any], None] | None" = None,
) -> None:
    """Read stdin on a dedicated thread and hand every line to the queue.

    #270 Phase 2 PR D, §3.1 — the permanent stdin handoff, started ONCE
    at era resolution and ONLY on the modern era. Its whole reason to
    exist is that on that era cancellation does not exist at all today:
    the cancel notification sits unread in the pipe while run() blocks
    inside a dispatch, and the v2 wire offers no other signal —
    "**Streamable HTTP**: Closing the SSE response stream is the
    cancellation signal. The server **MUST** treat a client disconnect as
    cancellation of that request. No ``notifications/cancelled`` message
    is required or expected." So the only way to honor a cancel is to be
    reading stdin while the dispatch blocks.

    A blocking read on a daemon thread is the ONLY portable mechanism
    (§3.6): `select()` does not work on pipes on Windows, a blocked
    `ReadFile` cannot be cancelled from Python, and the between-chunks
    `os.read` variants fail structurally anyway — during a long call the
    consumer is parked INSIDE `resp.iter_text()`, which is precisely when
    the cancel arrives. It follows that any second thread that ever
    touches stdin must own it forever, which is why the handoff is
    permanent rather than scoped to a dispatch.

    It iterates ``sys.stdin`` itself — the same text-mode object
    ``_enforce_lf_stdio`` reconfigures on win32 — and never mixes in
    ``os.read(0)`` or ``sys.stdin.buffer``, which would strand data
    already sitting in Python's own buffer.

    THE READER MUTATES NO RELAY STATE (required change 7). Per line it
    does exactly two things: run the cheap pure-function cancel check and,
    on a match against the published in-flight request, invoke
    ``on_cancel``; then enqueue the line UNCHANGED, in order, including
    the cancel lines it acted on. ``tracker.add``, ``_mrtr_handle_cancel``,
    ``protocol_version``, ``session_id``, the recovery ladder and every
    MRTR dict stay on the consumer thread, so each single-dispatch
    invariant survives the handoff untouched. It writes nothing to stdout.

    Because exactly one thread ever reads stdin, nothing is reordered, no
    double-dispatch is possible, and a partial-line split cannot occur.

    EOF enqueues the sentinel and NOTHING ELSE — deliberately, and
    contrary to the first reading of the design (#270 PR D, owner
    question 1). Aborting the in-flight POST at EOF is not implementable:
    "the client crashed after sending A" and "``echo A | mcp-stdio``" are
    byte-identical at this layer, both leave the consumer mid-dispatch
    when EOF arrives, and cutting the second one off means a piped
    request never gets its answer. It is also unnecessary — a genuinely
    dead client makes ``_write_line`` raise ``BrokenPipeError``, which
    run()'s never-crash net already absorbs before the consumer drains to
    the sentinel and exits. So EOF buys latency at best, and a regression
    at worst.
    """
    cancel_check_failed = False
    try:
        for line in sys.stdin:
            if on_cancel is not None:
                try:
                    cancel_id = _extract_cancel_id(line)
                    if cancel_id is not None:
                        on_cancel(cancel_id)
                except Exception as e:  # noqa: BLE001 — per-line resilience boundary (#362 review finding 2)
                    # The per-line half of run()'s never-crash net (#11),
                    # one thread over: a poison line must cost only its own
                    # cancel DETECTION, never the reader. Before this wrap,
                    # e.g. a cancel whose ``params`` nests deep enough to
                    # raise ``RecursionError`` through ``json.loads`` (past
                    # ``_extract_cancel_id``'s narrow catch) ended the loop,
                    # and the ``finally`` sentinel made a live session read
                    # as a clean client disconnect — every later request
                    # silently vanished. The line is still enqueued below:
                    # the consumer's own per-line net owns rejecting it.
                    # Logged once per reader lifetime, not per line
                    # (the ``input_required_logged`` precedent) — a client
                    # streaming poison must not flood stderr.
                    if not cancel_check_failed:
                        cancel_check_failed = True
                        log(
                            f"stdin reader: cancel detection failed, line still forwarded: {e}"
                        )
            lines.put(line)
    except Exception as e:  # noqa: BLE001 — never crash the gateway
        # The TRANSPORT half of the net: only a failure of stdin iteration
        # itself lands here now (the cancel-detect step recovers per line
        # above), and a dead stdin must end THIS thread quietly, with the
        # sentinel still enqueued below so the consumer drains and shuts
        # down cleanly instead of blocking on a queue nobody will feed
        # again.
        log(f"stdin reader stopped: {e}")
    finally:
        lines.put(_STDIN_EOF)


def _iter_queued_stdin(lines: "queue.SimpleQueue[Any]") -> Iterator[str]:
    """Yield the reader thread's lines in order, ending at the sentinel.

    #270 Phase 2 PR D, §3.1/§3.8. The FIFO ordering is what makes the
    drain automatic (required change 9): the sentinel is enqueued last,
    so every request that arrived before EOF is already ahead of it in
    the queue and gets served before the consumer honors the end of
    input. Dropping them instead would silently lose work a client
    legitimately pipelined.
    """
    while True:
        item = lines.get()
        if item is _STDIN_EOF:
            return
        yield item


class _InFlightPost:
    """The one upstream POST a modern-era stdin cancel may abort (PR D).

    #270 Phase 2 PR D, required change 8. Written by run()'s CONSUMER
    (the stdin loop thread, which owns publication and un-publication)
    and read by the stdin READER thread, which is the only other toucher
    and does exactly two things with it: match a
    ``notifications/cancelled``'s ``requestId`` against the published id,
    and — on a match — set the abort event and close the published
    response handle. It mutates no other relay state, which is what lets
    every single-dispatch invariant in run() (``protocol_version``, the
    401/403/404 recovery ladder, the MRTR dicts) survive the handoff
    without a re-audit.

    The published id is always the id the LOCAL CLIENT is waiting on —
    the only id a cancel can name. On an MRTR retry that is ``client_id``
    (N), not the relay's own ``retry_id``, and it stays published across
    the whole ``_mrtr_run_retry`` loop rather than per POST: a
    ``requestState``-only chain re-POSTs with no client involvement at
    all, so a cell published only for the duration of each POST would
    miss a cancel landing in the gap and let the chain run on until the
    queued cancel line finally unwinds it.

    ``_response`` mirrors ``_ResourceSubscriptions``' base-change-5
    pattern exactly (PR B): the RESPONSE is closed, never the client —
    run()'s teardown owns the client and closing it would make every
    later request raise. Closing a response the consumer has already
    finished with is harmless; ``httpx`` makes it idempotent. The
    consumer un-publishes in a ``finally`` on both levels (per attempt
    inside ``_post_and_stream``, per stdin line in run()), so a cancel
    can never reach a STALE handle and end request N+1's stream because
    request N's cancel arrived late.

    A fresh ``threading.Event`` per publication, rather than one
    session-wide event that would need clearing: there is no later
    request to hand a stale set() to, so "consuming" the abort is a
    read (see ``_abort_requested``) and no clear-vs-set race exists.

    THE WINDOW THIS COVERS, and the three it does not. A cancel is
    honored from the moment the consumer publishes the request until the
    per-line ``finally`` releases it, and it can actually END the POST
    only while a response handle is published. Outside that, a cancel is
    still enqueued and still reaches the tracker and the MRTR bridge on
    the consumer — it simply cannot cut the request short. None of the
    three is a regression: before this PR the modern era honored no
    cancel at all.

    1. BEFORE PUBLICATION. The reader can enqueue a request and read its
       cancel before the consumer has picked the request up (the window
       is the handful of parses between dequeue and publish, so this
       needs a client that cancels essentially simultaneously). The
       cancel then matches nothing and is not re-tried when the consumer
       later dequeues it, so the call runs to completion. Re-arming it
       from a "seen before publication" set is NOT obviously correct:
       JSON-RPC lets a client reuse an id once the prior call is done —
       which is exactly what the tracker's ``discard``-on-reuse encodes —
       so a naive set would abort an unrelated LATER request under the
       same id.
    2. BEFORE RESPONSE HEADERS. ``client.stream()`` does not return until
       the server sends headers, so a server that does its long work
       first and only then responds leaves ``_response`` None for the
       whole of it: the abort event is set, nothing is closed, and the
       relay waits out the server or the read timeout. Closing that
       window means a dedicated ``httpx.Client`` per abortable request
       (the listen threads' pattern) so the teardown has something to
       close — a real cost per request, deliberately not paid here.
    3. PAGINATION. See the ``_paginate_and_stream`` branch in run()'s
       ``_dispatch`` — continuations go through ``_post_parsed``, which
       publishes no handle (#270 PR D owner question 2, a recorded gap).
    """

    __slots__ = ("_lock", "_req_id", "_live", "_abort", "_response")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._req_id: Any = None
        # Explicit, because ``None`` is a legal JSON-RPC id value and an
        # unpublished cell must never match a cancel that carries one.
        self._live = False
        self._abort: threading.Event | None = None
        self._response: httpx.Response | None = None

    def publish(self, req_id: Any) -> threading.Event:
        """Claim the cell for ``req_id``; returns its fresh abort event."""
        abort = threading.Event()
        with self._lock:
            self._req_id = req_id
            self._live = True
            self._abort = abort
            self._response = None
        return abort

    def clear(self) -> None:
        """Release the cell. Idempotent, and a no-op when unpublished."""
        with self._lock:
            self._req_id = None
            self._live = False
            self._abort = None
            self._response = None

    def abort_event_for(self, req_id: Any) -> "threading.Event | None":
        """This request's abort event, or None when it is not the published one.

        Compared with ``==``, which is exactly the type-aware semantics a
        dict key already gives every other id lookup in this file (``1``
        and ``"1"`` are different, ``1`` and ``1.0`` are not).
        """
        with self._lock:
            if not self._live or req_id != self._req_id:
                return None
            return self._abort

    def publish_response(self, resp: "httpx.Response | None") -> None:
        """Publish (or retract) the attempt's live response handle.

        Silently drops a publish for an already-released cell: the
        consumer clears on its way out of a stdin line, and a handle
        recorded after that could only ever be closed on behalf of a
        request nobody is cancelling.
        """
        with self._lock:
            if self._live:
                self._response = resp

    def abort_if_matches(self, cancel_id: Any) -> bool:
        """Abort the published POST when ``cancel_id`` names it.

        Called ONLY from the stdin reader thread. Sets the abort event
        BEFORE closing the handle, so the consumer — which wakes from
        that close inside ``_post_and_stream``'s exception arms — is
        guaranteed to see the flag that tells a deliberate cancellation
        apart from a transport fault. Returns whether it matched, for
        the caller's log line.
        """
        with self._lock:
            if not self._live or cancel_id != self._req_id:
                return False
            abort = self._abort
            resp = self._response
        if abort is not None:
            abort.set()
        if resp is not None:
            try:
                resp.close()
            except Exception as e:  # noqa: BLE001 — best-effort wake-up
                # The consumer may have finished with it concurrently. The
                # abort event is already set, so the outcome is classified
                # either way; a failure here must never escape into the
                # reader thread's per-line loop and stop it reading stdin.
                log(f"cancel for {cancel_id!r}: closing the in-flight response: {e}")
        return True


def _abort_requested(abort: "threading.Event | None") -> bool:
    """True when a stdin cancel has claimed the POST this event guards.

    #270 Phase 2 PR D, required change 2 — the read half of the abort
    protocol, factored out so every consultation site reads identically
    (the ``_consume_restart`` template at the listen loop, minus the
    clear: the event is created PER PUBLISHED REQUEST, so there is
    nothing to hand back to a later one and "consuming" it is a read).

    ``None`` — the legacy era in its entirety, and every modern line that
    cannot be cancelled (a notification, a non-scalar id) — is always
    False, which is what restores each guarded site to its pre-PR-D
    behaviour byte for byte (acceptance criterion #3).
    """
    return abort is not None and abort.is_set()


def _aborted_result() -> _StreamResult:
    """The flagged terminal ``_StreamResult`` for a cancelled POST.

    #270 Phase 2 PR D. ``status_code`` is 0 — deliberately NOT 200 — so
    that a consumer which somehow reaches a status comparison before the
    ``aborted`` check still falls on the silent side of every one of
    them: ``>= 400`` (the fall-through error write), ``== 202`` (the
    non-compliant-202 error write) and ``== 401/403/404`` (the recovery
    ladder) are all False, and ``session_id`` is None so no rotation is
    adopted. Silence is the correct outcome: the cancellation spec's
    receiver SHOULD is "Not send a response for the cancelled request".
    """
    return _StreamResult(None, 0, aborted=True)


def _post_and_stream(
    client: httpx.Client,
    url: str,
    content: str,
    headers: dict[str, str],
    req_id: Any,
    tracker: _CancelTracker | None = None,
    *,
    capture_init: bool = False,
    has_id: bool = True,
    input_required_hook: Callable[[str], str | None] | None = None,
    input_required_abort: Callable[[str], bool] | None = None,
    abort: "threading.Event | None" = None,
    publish_response: Callable[["httpx.Response | None"], None] | None = None,
    capture_error: bool = False,
    observe: Callable[[str], None] | None = None,
) -> _StreamResult | None:
    """Send a POST and stream the response to stdout with retry.

    Handles both SSE and JSON responses.  Returns a ``_StreamResult``
    on success (including non-200 status for caller to handle), or
    ``None`` when all retries are exhausted (error already printed).

    A transport error after the body was sent is retried only when
    ``_replay_safe(content)`` holds (#444); otherwise the request may
    already have executed server-side, so the error is printed at once and
    ``None`` returned without a replay.

    When ``capture_init`` is set the streamed payload is additionally
    parsed for ``result.protocolVersion`` (the negotiated MCP protocol
    version from an InitializeResult), surfaced via
    ``_StreamResult.protocol_version``. Parsing is read-only and never
    affects what is written to stdout.

    ``has_id`` mirrors the run() loop's notification policy one frame
    deeper: a notification (no JSON-RPC id) must never receive a
    synthesized error response, so the retry-exhausted / stream-interrupted /
    unanswered-stream (#475) error writes below are suppressed when ``has_id``
    is False (the failure
    is still logged to stderr), matching the ``req_has_id`` gating in run().

    ``input_required_hook`` is the MRTR interception point (#270 Phase 2 PR
    C, design change 1). It is passed by run()'s modern-era dispatch of an
    MRTR-eligible request, and — its second use (#459) — for a modern-era
    ``tools/list`` with ``x-mcp-header`` mirroring on (run()'s dispatch and
    both of ``_paginate_and_stream``'s fallbacks), where it teaches the
    tool-header cache and drops invalid tools: that hook always returns a
    string, so it never swallows, and it comes without
    ``input_required_abort``. Every other caller (``_post_parsed``,
    ``_reinitialize``, run_sse, cold-start, and the legacy era in its
    entirety) leaves it ``None``, which restores this
    function byte-for-byte — the interception CANNOT be "when dispatch
    returns", because a payload is committed to stdout the moment it is
    parsed off the stream, before any caller regains control. The hook is
    called with each streamed message and returns either the line to emit
    (possibly REWRITTEN — a retry answers under the relay's own fresh id and
    must be re-keyed to the id the client is waiting on) or ``None`` to
    swallow it. A swallow suppresses the empty-response synthesis below:
    the hook has taken responsibility for answering this request (it either
    put minted requests on stdout and is now waiting for the client, it
    already wrote a JSON-RPC error, or — the hook's own per-POST latch,
    #356 deep-review finding, minted-orphan — this id was already matched
    earlier in this same POST and the payload is a non-compliant server's
    extra frame), so synthesizing "empty response from server" on top would
    put a SECOND response on the wire for one id.
    A swallow also disables the mid-stream retry for the same reason
    ``emitted`` does: minted requests are already on the client's stdin and
    the tool call may already have run server-side, so replaying the POST
    is not safe. A swallow is therefore TERMINAL for this POST: every exit
    below it returns a 200 ``_StreamResult``, so neither this function's own
    attempt loop nor run()'s 401/403/404 recovery ladder can re-POST the
    original body while a transaction it opened is still alive.

    ``input_required_abort`` (#356 review R1F1) is the failure counterpart,
    passed by exactly the same two call sites and never alone. It returns
    whether it answered: ``False`` when no transaction is live. When the
    stream breaks AFTER a swallow, writing the ordinary
    "upstream stream interrupted" error under ``req_id`` would answer the
    client while the transaction stays alive and its minted requests stay on
    the client's stdin — the client then answers them, the retry fires, and
    the final result lands under the SAME id: two responses for one id, the
    hazard ``_SSE_PENDING_MAX`` documents. So on that one path the abort
    callback is invoked INSTEAD of the generic write; it funnels through
    ``_mrtr_abort``, which purges the transaction, cancels the outstanding
    minted requests downstream and writes exactly one error under the
    client's id. Every other "this id is owed one error" outcome — an empty
    reply, a stream that ended without the response (#475), an interruption
    after a non-response payload — goes through the same ``_owe_error``
    helper: the funnel first, and the plain write only when the funnel did
    not answer and nothing was swallowed. Once the request's own response
    (re-keyed or not) has been emitted, nothing more is written for its id:
    a later interruption is ignored and a repeated response is dropped
    (#475; this replaced the older "result plus an interrupted error under
    one id" outcome).

    A non-compliant server can also make a payload LOOK swallowed when
    nothing is actually pending: a duplicate of an already-emitted terminal
    answer hits the hook's per-POST latch and is dropped via ``return
    None``, which reads to this function exactly like a swallow (#356
    review R5F1). That would wrongly route an interrupt AFTER such a
    duplicate through ``input_required_abort`` even though the transaction
    already has its answer. It stays safe because
    ``_make_input_required_hook`` purges the transaction at the moment it
    computes the terminal answer — BEFORE any duplicate or interrupt in the
    same stream can reach here — so ``input_required_abort``'s membership
    check (R1F1) finds nothing registered and no-ops instead of writing a
    second response.

    ``abort`` is the true-cancellation event (#270 Phase 2 PR D, required
    changes 2/4/6/8), set by run()'s stdin reader thread when a
    ``notifications/cancelled`` names the request this POST is serving. It
    is passed ONLY on the modern era, and only for a request whose id a
    cancel can name; ``None`` — the whole legacy era, every notification,
    ``_paginate_and_stream``'s sibling ``_post_parsed``, ``_reinitialize``,
    run_sse and cold-start — restores this function byte for byte
    (acceptance criterion #3).

    Abort is a DISTINCT TERMINAL OUTCOME, never an exception. The
    cancellation signal on this transport is the reader closing the
    published response handle, so it surfaces here as an
    ``httpx.HTTPError`` (a read-side ``TransportError``) or an
    ``httpx.StreamClosed`` (a ``RuntimeError`` subclass) — and left
    unclassified, ``emitted=False`` sends the attempt loop back around to
    **re-POST a cancelled ``tools/call`` up to MAX_RETRIES times**, the
    recorded trap this parameter exists to close. Every terminal exit
    therefore consults the event FIRST (stop-wins, the ``_consume_restart``
    template) and returns ``_aborted_result()`` instead — including the two
    NORMAL returns, because a close landing between chunks can end
    ``iter_text()`` without raising at all, which would otherwise leak a
    false-normal 200 that the caller's recovery ladder and
    ``_mrtr_run_retry`` would act on. Nothing is written to stdout under an
    aborted id: the empty-response synthesis, the MRTR
    ``input_required_abort`` funnel and the "stream interrupted" error are
    each gated, and the cancel TRACKER cannot substitute for those gates
    because ``tracker.add`` runs only when the CONSUMER dequeues the cancel
    line — i.e. after every one of those writes. A deliberate abort also
    never re-issues the request: the changelog's "broken response stream …
    clients MUST re-issue with a new request ID" rule covers UNINTENTIONAL
    drops only (required change 6), so the event is consulted before each
    attempt and before the inter-attempt sleep as well.

    ``publish_response`` is the other half (required change 8), the same
    parameter ``_listen_stream_loop`` already takes from PR B: it hands
    THIS attempt's live ``httpx.Response`` to run()'s in-flight cell so
    the reader thread has something to close, and is called with ``None``
    from a ``finally`` the moment the attempt ends. Never leaving a
    finished attempt's handle published is what makes "a cancel can only
    ever close the stream it names" true rather than merely intended —
    a stale handle would otherwise be closable on behalf of a request
    that already got its answer.
    """
    last_error: Exception | None = None
    for attempt in range(1, MAX_RETRIES + 1):
        if _abort_requested(abort):
            # Required change 8, the pre-ATTEMPT half: a cancel landing in
            # the inter-attempt gap must never be answered with one more
            # POST of a request the client has withdrawn. The rate-limit
            # branch checks the event itself after draining the body (#362
            # review finding 1), so this loop-top check is the backstop for
            # a cancel that lands DURING that sleep and `continue`s here.
            log(f"request {req_id!r} cancelled by the client before attempt {attempt}")
            return _aborted_result()
        # Tracks whether any payload has been committed to stdout on this
        # attempt. Once a byte is written to the client the non-idempotent
        # POST can no longer be safely replayed, so a mid-stream transient
        # error must surface an error instead of retrying — otherwise the
        # server re-streams and the client sees duplicate JSON-RPC responses
        # (and tools/call may execute twice server-side).
        emitted = False
        # Whether the MRTR hook swallowed a payload on THIS attempt (#270
        # PR C). Tracked separately from ``emitted`` because nothing
        # reached stdout under the request's own id — but the hook has
        # already answered for it (minted requests emitted, or an error
        # written), so both the empty-response synthesis and the
        # mid-stream replay must treat it exactly like a partial delivery.
        swallowed = False

        def _owe_error(reason: str, swallowed: bool) -> None:
            """Write the one error a request with an id is still owed (#475).

            A live MRTR transaction answers through its own funnel; when it
            does not (no transaction), the error is written here unless a
            swallowed payload means the hook already answered, or the client
            has cancelled the id (the non-consuming tracker check REVIEW.md
            §3 asks of every synthesized response, as in #444's path).
            """
            if input_required_abort is not None and input_required_abort(reason):
                return
            if swallowed:
                return
            if tracker is not None and tracker.contains(req_id):
                return
            _write_line(_error_response(reason, req_id))

        # Whether the request's own JSON-RPC response has reached stdout on
        # this attempt (#475). ``emitted`` alone is not enough: a server may
        # send notifications (progress, logging) on a request-scoped SSE
        # stream before the response, and a stream that then ends without
        # it must not pass for an answered request. The check runs on what
        # reached stdout, i.e. after an MRTR hook rewrote the payload to the
        # client's id. A request with a null id cannot be matched (a pure
        # response needs a non-null id), so it is not tracked.
        # Deliberately NOT era-gated, like #444 and #416: both outcomes it
        # changes (an id left unanswered forever, and two answers for one id)
        # are JSON-RPC violations to fix, not legacy wire behavior to freeze.
        # A server that answers its requests over a stream that stays intact
        # sees no difference.
        answered = False
        tracked = has_id and req_id is not None
        try:
            with client.stream("POST", url, content=content, headers=headers) as resp:
                if publish_response is not None:
                    # Earliest point the handle exists. From here until the
                    # `finally` below, a cancel naming this request can end
                    # the stream from the reader thread — which IS the
                    # cancellation signal on this transport.
                    publish_response(resp)
                session = resp.headers.get("mcp-session-id")
                www_auth = resp.headers.get("www-authenticate")

                if resp.status_code in _RETRYABLE_RATE_LIMIT_STATUSES:
                    _read_bounded(resp, client)
                    if _abort_requested(abort):
                        # The NON-200 half of the false-normal arm below
                        # (#362 review finding 1): a cancel that lands while
                        # ``client.stream()`` is still awaiting headers (the
                        # documented pre-headers window — event set, nothing
                        # to close) arrives here once the server answers, and
                        # ``resp.read()`` drains the small buffered body
                        # without raising. One check after the drain covers
                        # BOTH exits of this branch: the exhausted return
                        # (whose ``aborted=False`` result would skip
                        # ``_mrtr_run_retry``'s aborted-guard and reach the
                        # recovery ladder) and the rate-limit sleep (the
                        # client stops waiting NOW — the same pre-sleep rule
                        # as the ``RETRY_DELAY`` sleep below).
                        log(
                            f"request {req_id!r} cancelled by the client "
                            f"(rate-limited HTTP {resp.status_code})"
                        )
                        return _aborted_result()
                    sleep_secs = _handle_rate_limit(resp.headers, attempt)
                    if sleep_secs is None:
                        return _StreamResult(
                            session,
                            resp.status_code,
                            www_auth,
                            retry_after=_parse_retry_after(
                                resp.headers.get("retry-after")
                            ),
                        )
                    log(
                        f"attempt {attempt}/{MAX_RETRIES} got HTTP "
                        f"{resp.status_code}, sleeping {sleep_secs:.1f}s before retry"
                    )
                    time.sleep(sleep_secs)
                    continue

                if resp.status_code != 200:
                    _read_bounded(resp, client)
                    if _abort_requested(abort):
                        # Same non-200 half of the false-normal arm (#362
                        # review finding 1): without this check a cancelled
                        # request answered with e.g. a plain 500 — or a 401
                        # that the recovery ladder would then re-POST — comes
                        # back ``aborted=False``, and run() writes an error
                        # under the id the client just withdrew while
                        # ``_mrtr_run_retry`` purges the transaction and
                        # strands its outstanding minted dialogs.
                        log(
                            f"request {req_id!r} cancelled by the client "
                            f"(HTTP {resp.status_code})"
                        )
                        return _aborted_result()
                    # #459: parse the already-read body only when asked
                    # (the -32020 rung); a legacy-default non-200 stays
                    # byte-for-byte the opaque status it always was.
                    return _StreamResult(
                        session,
                        resp.status_code,
                        www_auth,
                        error_response=(
                            _error_response_for(resp.text, req_id)
                            if capture_error
                            else None
                        ),
                    )

                pv: str | None = None
                if _is_sse_response(resp):
                    for event_type, payload in _iter_sse_events(
                        _iter_sse_lines(_iter_text_bounded(resp, client))
                    ):
                        if event_type != "message":
                            continue
                        if capture_init and pv is None:
                            pv = _extract_protocol_version(payload)
                        # _emit -> _write_line can raise BrokenPipeError (an
                        # OSError, not an httpx.HTTPError) mid-stream if the
                        # downstream reader closed stdout. That intentionally
                        # bypasses the httpx.HTTPError handler below and unwinds
                        # to run()/run_sse()'s outer `except Exception` safety
                        # net, which swallows the re-raised write error: a dead
                        # reader cannot observe the truncated body anyway.
                        if observe is not None:
                            observe(payload)
                        if input_required_hook is not None:
                            replacement = input_required_hook(payload)
                            if replacement is None:
                                swallowed = True
                                continue
                            payload = replacement
                        if answered and _is_pure_response_for(payload, req_id):
                            # A misbehaving server repeated the response: one
                            # answer per id. Reading continues, so frames that
                            # follow (e.g. list_changed) still arrive and the
                            # connection can return to the pool.
                            log(f"request {req_id!r}: repeated response dropped")
                            continue
                        _emit(payload, tracker)
                        emitted = True
                        if (
                            tracked
                            and not answered
                            and _is_pure_response_for(payload, req_id)
                        ):
                            answered = True
                else:
                    _read_bounded(resp, client)
                    text = resp.text.strip()
                    if text:
                        if capture_init:
                            pv = _extract_protocol_version(text)
                        if observe is not None:
                            observe(text)
                        # Same hook on the non-SSE branch: a modern server
                        # may answer with a bare JSON body, and an MRTR
                        # result arrives there just as legitimately.
                        if input_required_hook is not None:
                            replacement = input_required_hook(text)
                            if replacement is None:
                                swallowed = True
                                text = ""
                            else:
                                text = replacement
                        if text:
                            _emit(text, tracker)
                            emitted = True
                            # A single JSON body is the whole reply, passed
                            # through as-is even when malformed; only the SSE
                            # branch can carry notifications ahead of it.
                            answered = True

                if _abort_requested(abort):
                    # Required changes 2 and 4, the FALSE-NORMAL arm. A
                    # cross-thread close does not always raise: landing
                    # between chunks, after the underlying stream already
                    # reached EOF, it simply ends ``iter_text()`` and control
                    # arrives here with ``emitted=False``. Falling through
                    # would write "empty response from server" under the id
                    # the client just cancelled AND hand the caller a
                    # normal-looking 200 that the recovery ladder and
                    # ``_mrtr_run_retry`` would act on. Classify it as the
                    # abort it is, before either can happen.
                    log(f"request {req_id!r} cancelled by the client mid-stream")
                    return _aborted_result()
                if not emitted and has_id and not swallowed:
                    # A 200 that delivered NO JSON-RPC payload (empty body, or
                    # only non-message SSE events) would leave a request-with-id
                    # waiting forever. Synthesize an error so the client is not
                    # left hanging, mirroring the >=400 fall-through in run().
                    # Notifications (has_id False) stay silent.
                    _owe_error("empty response from server", False)
                elif emitted and tracked and not answered and not swallowed:
                    # #475: the stream delivered only notifications and ended
                    # without the response. Same reasoning as above: without
                    # this the client waits forever for an id nobody answers.
                    # Worded like #444: the server may have run the request.
                    log(f"request {req_id!r}: stream ended without a response")
                    _owe_error(
                        "upstream stream ended without a response; "
                        "the request may have executed",
                        False,
                    )
                # pv is intentionally None here: no InitializeResult was
                # delivered, so an empty-200 to an `initialize` request leaves
                # the relay's protocol_version unset rather than guessing a
                # version it never negotiated. The client received
                # the synthesized error above and will re-initialize; the server
                # that answered initialize with an empty 200 is already
                # non-compliant. Contrast the partial-delivery path below, which
                # deliberately PRESERVES a pv captured before the stream broke.
                return _StreamResult(session, 200, protocol_version=pv)
        except httpx.HTTPError as e:
            # httpx.HTTPError is the broadest request-level supertype: every
            # transient transport failure (TransportError — ConnectError/
            # ReadError/Write*/timeouts/RemoteProtocolError) AND DecodingError,
            # which is a SIBLING of TransportError (not a subclass) raised when a
            # response body's Content-Encoding/charset is malformed or truncated.
            # A buggy/hostile server (e.g. ``Content-Encoding: gzip`` on a
            # non-gzip body) would otherwise propagate DecodingError out of the
            # for-line loop and crash the whole gateway mid-session, violating
            # the #11 "never crash the stdio connection" contract. Non-HTTP
            # (programming) errors still propagate.
            if _abort_requested(abort):
                # #270 Phase 2 PR D, required change 2. Consulted BEFORE
                # anything else in this arm (stop-wins, the
                # ``_consume_restart`` template): the reader thread closed
                # the published handle, so httpcore could not return the
                # partially-read connection to the pool and the read failed
                # — but that is the relay's own cancellation, not a
                # transport fault. Without this the ``emitted=False`` path
                # below falls straight into ``if attempt < MAX_RETRIES`` and
                # re-POSTs a cancelled ``tools/call``. Nothing is written:
                # not the generic interrupted error, not the MRTR abort
                # funnel — required changes 4 and 10.
                log(f"request {req_id!r} cancelled by the client: {e}")
                return _aborted_result()
            if answered:
                # #475: the response already reached the client; a read
                # failure after it (a trailing frame, the close) must not
                # produce a second answer for the same id, nor count as a
                # failed attempt.
                log(f"request {req_id!r}: transport error after the response; ignored")
                return _StreamResult(session, 200, protocol_version=pv)
            last_error = e
            log(f"attempt {attempt}/{MAX_RETRIES} failed: {e}")
            if emitted or swallowed:
                # Response already partially delivered to the client; replaying
                # the POST would duplicate it. Surface a stream-interrupted
                # error (at-most-once) rather than retry. ``swallowed`` joins
                # the guard (#270 PR C): an MRTR round already put minted
                # requests on the client's stdin and the server-side work may
                # already have run, so a replay would duplicate both.
                log("upstream stream interrupted after partial delivery; not retrying")
                if has_id:
                    # #356 review R1F1: when an MRTR transaction is STILL
                    # alive (minted requests already on the client's stdin), a
                    # plain error under req_id would answer the client now and
                    # the completed retry would answer it again later, so
                    # ``_owe_error`` routes through the transaction's own abort
                    # funnel first — exactly one error under this id, plus the
                    # downstream cancels that retire the dialogs nobody will
                    # collect. When the funnel finds no live transaction after
                    # a swallow, the hook ALREADY answered (an unbridgeable
                    # round answers and purges from inside the swallow), so
                    # nothing more is written; without a swallow the plain
                    # error is written.
                    _owe_error(f"upstream stream interrupted: {e}", swallowed)
                # Return a 200 result carrying any captured protocol_version instead of None: the InitializeResult was already
                # delivered, so the client considers init complete. Returning None
                # would discard the negotiated version, leaving the relay's
                # protocol_version None and omitting MCP-Protocol-Version on every
                # subsequent request — which a strict 2025-06-18 server 400s.
                # (session/pv are bound here: emitted/swallowed both imply the
                # loop ran past their assignment.)
                return _StreamResult(session, 200, protocol_version=pv)
            if isinstance(e, _MessageTooLargeError):
                # #416: unlike every other httpx.HTTPError this loop retries,
                # an oversized response is a deterministic property of the
                # response itself — it will exceed --max-message-size again,
                # identically, on every retry. Skip straight to the loop's
                # normal exhausted-retries tail below (log + synthesize one
                # error under req_id + return None) instead of burning
                # MAX_RETRIES attempts re-fetching the same too-large body.
                break
            if not isinstance(e, _NOT_SENT_ERRORS) and not _replay_safe(content):
                # #444: the body already went out, so the server may have
                # executed this request (a slow tools/call past
                # --timeout-read, a drop before the first response byte).
                # Replaying it could run a non-idempotent tool again; tell
                # the client instead and let it decide. Deliberately NOT
                # era-gated: the legacy era (the default) replays exactly
                # the same way, and a duplicated tool call is a bug to
                # fix, not wire behavior to freeze (cf. #416's
                # --max-message-size, also applied to both eras). The
                # synthesized error skips an id the client has already
                # cancelled, through the non-consuming tracker check
                # ``_drain_pending`` uses.
                log(f"request {req_id!r} may have reached the server; not retrying")
                if has_id and not (tracker is not None and tracker.contains(req_id)):
                    _write_line(
                        _error_response(
                            "upstream connection failed after the request was "
                            f"sent; not retried because it may have executed: {e}",
                            req_id,
                        )
                    )
                return None
            if attempt < MAX_RETRIES:
                if _abort_requested(abort):
                    # Required change 8, the pre-SLEEP half. The loop-top
                    # check alone would still burn RETRY_DELAY * attempt
                    # seconds sleeping before noticing, and the whole point
                    # of a true abort is that the client stops waiting NOW.
                    log(f"request {req_id!r} cancelled by the client; not retrying")
                    return _aborted_result()
                time.sleep(RETRY_DELAY * attempt)
        except RuntimeError as e:
            # #270 Phase 2 PR D, required change 3. The cancellation
            # mechanism on this transport is the reader thread closing the
            # published response handle, and httpx raises ``StreamClosed``
            # for a close that lands mid-read — part of the ``StreamError``
            # family, which subclasses RuntimeError and is a SIBLING of
            # ``HTTPError``, not a subclass, so the arm above cannot see it.
            # Left unhandled it escapes to run()'s never-crash net, which
            # writes "internal relay error" under the very id the client
            # just cancelled: the loudest possible wrong answer. Shaped like
            # the listen loop's own RuntimeError arm, which absorbs the same
            # family for the same reason — abort set → this close is the
            # relay's OWN doing, return the flagged terminal result
            # silently; abort NOT set → nothing legitimate raises a
            # RuntimeError from a POST here, so re-raise loudly rather than
            # mask a real logic bug as a silently dropped request.
            if _abort_requested(abort):
                log(f"request {req_id!r} cancelled by the client: {e}")
                return _aborted_result()
            raise
        finally:
            # Never leave a finished attempt's handle published (required
            # change 8), the same rule and the same shape as
            # `_listen_stream_loop`'s own finally: closing a stale response
            # is a no-op at best, and at worst ends the NEXT request's
            # stream on behalf of a cancel that arrived after this one was
            # already answered.
            if publish_response is not None:
                publish_response(None)

    log(f"request failed after retries: {last_error}")
    if has_id:
        _write_line(_error_response(str(last_error), req_id))
    return None


def _post_parsed(
    client: httpx.Client,
    url: str,
    content: str,
    headers: dict[str, str],
    req_id: Any,
    *,
    tracker: "_CancelTracker | None" = None,
    has_id: bool = True,
    emit_error_on_failure: bool = True,
    observe: Callable[[str], None] | None = None,
) -> tuple[dict[str, Any] | None, _StreamResult | None]:
    """Send a POST and return the parsed JSON-RPC response.

    Mirrors the retry behaviour of ``_post_and_stream`` but buffers the
    response so that callers can inspect the JSON before writing anything
    to stdout. Used by the pagination helper, which needs to inspect
    ``result.nextCursor`` across multiple requests.

    Returns a tuple of ``(parsed, stream_result)``. ``parsed`` is the
    decoded response dict on success, or ``None`` on non-200 / parse
    failure. ``stream_result`` is ``None`` only when all retries are
    exhausted.

    ``has_id`` suppresses the retry-exhausted error write for a
    notification, matching ``_post_and_stream`` and the run() loop.

    ``emit_error_on_failure`` lets the pagination caller suppress the
    exhaustion error for page>=2: there the caller flushes the partial
    result it already collected, so writing an error too would emit a
    SECOND JSON-RPC response for the same id. Page 1 keeps it True (no
    partial exists, so the error is the only response).

    ``observe`` (#459) sees every interleaved non-response frame before it
    is emitted, so a ``tools/list_changed`` riding this stream still
    invalidates the ``x-mcp-header`` cache.
    """
    last_error: Exception | None = None
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            # #416: was a buffered client.post() (which always fully reads
            # the body internally before returning); now streamed so
            # _read_bounded can enforce --max-message-size BEFORE the body
            # is buffered, instead of after. _read_bounded still leaves
            # resp.text/.content working exactly as before for every branch
            # below, buffered just the same — only bounded.
            with client.stream("POST", url, content=content, headers=headers) as resp:
                session = resp.headers.get("mcp-session-id")
                www_auth = resp.headers.get("www-authenticate")
                _read_bounded(resp, client)
                if resp.status_code in _RETRYABLE_RATE_LIMIT_STATUSES:
                    sleep_secs = _handle_rate_limit(resp.headers, attempt)
                    if sleep_secs is None:
                        return None, _StreamResult(
                            session,
                            resp.status_code,
                            www_auth,
                            retry_after=_parse_retry_after(
                                resp.headers.get("retry-after")
                            ),
                        )
                    log(
                        f"attempt {attempt}/{MAX_RETRIES} got HTTP "
                        f"{resp.status_code}, sleeping {sleep_secs:.1f}s before retry"
                    )
                    time.sleep(sleep_secs)
                    continue
                if resp.status_code != 200:
                    return None, _StreamResult(session, resp.status_code, www_auth)

                if _is_sse_response(resp):
                    # A spec-compliant server MAY interleave server-initiated
                    # requests and notifications on the POST's SSE stream BEFORE the
                    # actual JSON-RPC response. Return only the response object (one
                    # carrying ``result``/``error``); a bare notification has
                    # neither, and returning it would make the pagination merge treat
                    # it as the page result and drop the real list. Mirrors the
                    # keep-reading gate in _check_connection_sse.
                    #
                    # every NON-response message event (a server-
                    # initiated request / notification) must still be DELIVERED to
                    # stdout — _post_and_stream emits every message event, so the
                    # pagination path must too, or interleaved frames are silently
                    # dropped only on the paginated methods.
                    for event_type, payload in _iter_sse_events(
                        _split_sse_text(resp.text)
                    ):
                        if event_type != "message":
                            continue
                        try:
                            parsed = json.loads(payload)
                        except json.JSONDecodeError:
                            # Non-JSON message: not the response object. Leave it to
                            # trigger the parsed=None fallback (re-POST) rather than
                            # forwarding garbage — the fallback re-fetches the real
                            # result, so dropping the malformed frame loses nothing.
                            continue
                        if isinstance(parsed, dict) and (
                            "result" in parsed or "error" in parsed
                        ):
                            return parsed, _StreamResult(session, 200)
                        # A well-formed but NON-response message (a server-initiated
                        # request / notification interleaved before the response) must
                        # be delivered, not dropped — _post_and_stream emits every
                        # message event, so the pagination path must too.
                        if observe is not None:
                            observe(payload)
                        _emit(payload, tracker)
                    return None, _StreamResult(session, 200)

                text = resp.text.strip()
                if not text:
                    return None, _StreamResult(session, 200)
                try:
                    return json.loads(text), _StreamResult(session, 200)
                except json.JSONDecodeError:
                    return None, _StreamResult(session, 200)
        except httpx.HTTPError as e:
            # Broadest request-level supertype: covers every transient transport
            # failure AND DecodingError (a SIBLING of TransportError, not a
            # subclass) raised on a malformed/truncated Content-Encoding or
            # charset. Catching only TransportError let a DecodingError propagate
            # out of the run() loop and crash the gateway mid-session — see the
            # matching note in _post_and_stream and #11. Non-HTTP errors still
            # propagate.
            last_error = e
            log(f"attempt {attempt}/{MAX_RETRIES} failed: {e}")
            if isinstance(e, _MessageTooLargeError):
                # #416: deterministic property of the response, not a
                # transient fault — retrying re-fetches the same oversized
                # body. Fall straight to the exhausted-retries tail below.
                break
            if attempt < MAX_RETRIES:
                time.sleep(RETRY_DELAY * attempt)

    log(f"request failed after retries: {last_error}")
    if has_id and emit_error_on_failure:
        _write_line(_error_response(str(last_error), req_id))
    return None, None


# tools/call requests that serialize an empty argument map as ``null``.
# Some clients (Go/Java/C# serializers) emit ``"arguments": null``; strict
# MCP servers validate ``arguments`` as an optional object and reject the
# null form with -32603 (cf. modelcontextprotocol/typescript-sdk#2012). The
# regex is a cheap gate before the json round-trip; the parsed-structure
# check below is authoritative.
_NULL_ARGUMENTS_RE = re.compile(r'"arguments"\s*:\s*null')


def _normalize_null_arguments(line: str) -> str:
    """Rewrite a ``tools/call`` request's null ``arguments`` to ``{}``.

    ``{}`` is accepted by both optional- and required-object servers, so it
    is the safe normalization of the "no arguments" intent. Narrowly
    scoped: only a ``tools/call`` whose ``params.arguments`` key is present
    and ``null`` is rewritten — a string value that merely contains the
    literal ``"arguments":null`` is left untouched (the parsed-structure
    check, not the regex, decides). JSON-RPC batch arrays and other methods
    (e.g. ``prompts/get``, a deliberate non-goal) pass through unchanged.
    """
    if not _NULL_ARGUMENTS_RE.search(line):
        return line
    try:
        msg = json.loads(line)
    except _JSON_PARSE_ERRORS:
        return line
    if not isinstance(msg, dict) or msg.get("method") != "tools/call":
        return line
    params = msg.get("params")
    if (
        isinstance(params, dict)
        and "arguments" in params
        and params["arguments"] is None
    ):
        params["arguments"] = {}
        return json.dumps(msg)
    return line


# CacheableResult fields (spec rev 2026-07-28, SEP-2549): ``tools/list`` /
# ``prompts/list`` / ``resources/list`` / ``resources/read`` /
# ``resources/templates/list`` results now carry ``ttlMs`` (a freshness
# hint, in milliseconds) and ``cacheScope`` (``"public"`` lets shared
# intermediaries cache the response; ``"private"`` restricts caching to the
# requesting client). Rank higher = more restrictive, so
# ``_merge_cacheable_field`` can compare across pages without special-casing
# each field's own value semantics.
_CACHE_SCOPE_RESTRICTIVENESS = {"public": 0, "private": 1}
_CACHEABLE_MERGE_FIELDS = frozenset({"ttlMs", "cacheScope"})

# Conservative fallback fed into ``_merge_cacheable_field`` by
# ``_paginate_and_stream`` for a page that OMITS the field entirely, per the
# spec's own stated behavior for absence (#350 review round 3): "Caching"
# says "If ttlMs is absent, clients SHOULD assume a default of 0 (immediately
# stale)", and separately "Servers MUST apply the same cacheScope to all
# response pages for a given list request" — an omission is therefore itself
# non-compliant and must not let another page's laxer/present value leak
# into the merged result. Both values already sit at the most-restrictive
# extreme of their own domain (0 is the global minimum ttlMs the spec allows;
# "private" is the highest ``_CACHE_SCOPE_RESTRICTIVENESS`` rank), so feeding
# them into the existing min/most-restrictive merge rule "just works"
# regardless of which page (first or later) is the one that omits the field.
_CACHEABLE_FIELD_CONSERVATIVE_DEFAULT: dict[str, Any] = {
    "ttlMs": 0,
    "cacheScope": "private",
}


def _is_valid_cacheable_value(key: str, value: Any) -> bool:
    """True iff ``value`` is a usable ``ttlMs``/``cacheScope`` per SEP-2549.

    Feeds ``_paginate_and_stream``'s per-page bookkeeping: a page whose field
    fails this check is recorded exactly like a page that OMITS the field
    (#350 review round 11) — an unknown ``cacheScope`` (``"internal"``) or a
    non-numeric/non-finite ``ttlMs`` grants no more caching permission than
    silence does, so letting it be "ignored" would leave another page's
    laxer value (``"public"``) standing in the merged result, failing OPEN
    on exactly the conservative-security semantics the round-3 merge rule
    exists to protect. ``bool`` is rejected for ``ttlMs`` despite being an
    ``int`` subclass (``True`` is not a millisecond count a compliant
    server would send); non-finite floats are rejected because ``NaN``
    poisons the min() comparison in ``_merge_cacheable_field`` (NaN < x is
    always False, so a NaN would silently survive as the merged value).
    """
    if key == "ttlMs":
        # ``>= 0`` because 0 is the spec's own floor ("If ttlMs is absent,
        # clients SHOULD assume a default of 0") — a negative value has no
        # defined meaning, and accepting it would let a malformed page
        # BEAT the conservative default in the min() merge, emitting an
        # invalid cache policy downstream (#350 review round 13).
        # ``math.isfinite`` is applied to FLOATS ONLY (#350 review round
        # 15): it converts an int argument to float first, and an
        # arbitrarily large JSON integer (``10**400`` parses fine as a
        # Python int) makes that conversion raise OverflowError — a crash
        # on untrusted response data instead of the conservative degrade
        # this function exists to deliver. Python ints are always finite,
        # so ``>= 0`` alone is the complete check for them.
        if isinstance(value, bool):
            return False
        if isinstance(value, int):
            return value >= 0
        return isinstance(value, float) and math.isfinite(value) and value >= 0
    if key == "cacheScope":
        # The isinstance gate is not a type nicety: dict membership with an
        # UNHASHABLE value (a JSON array/object — ``"cacheScope": []`` is
        # valid JSON a malformed page can carry) raises TypeError instead
        # of returning False, turning the page into a failed request rather
        # than the conservative degrade this function exists to deliver
        # (#350 review round 12).
        return isinstance(value, str) and value in _CACHE_SCOPE_RESTRICTIVENESS
    return False


def _merge_cacheable_field(merged_result: dict[str, Any], key: str, value: Any) -> None:
    """Merge one page's ``ttlMs``/``cacheScope`` into ``merged_result`` in place.

    ``ttlMs``: keep the MINIMUM seen across pages — the merged list's true
    freshness bound is set by its least-fresh member, not by whichever page
    happened to be merged last. ``cacheScope``: keep the MOST RESTRICTIVE
    value seen (``"private"`` wins over ``"public"``) — a merged list that
    combines a private-scoped page with a public-scoped one must not be
    reported as publicly cacheable, or a shared intermediary could legally
    cache and leak the private page's items.

    A value of the wrong type (a non-compliant server) is ignored rather
    than raising or silently adopted — same "degrade, don't guess" posture
    as ``_extract_protocol_version``. This function itself has no notion of
    "the field was absent" — it only ever sees a VALUE, never a missing key.
    The caller (``_paginate_and_stream``) decides what value to pass for a
    page that omits the field: the conservative default
    (``_CACHEABLE_FIELD_CONSERVATIVE_DEFAULT``, #350 review round 3) when at
    least one OTHER page in the same merge did supply a value, or nothing at
    all (no call, field left absent) when the field is missing on every page
    seen — see that function for the bookkeeping.
    """
    if key == "ttlMs":
        if not isinstance(value, (int, float)):
            return
        existing = merged_result.get("ttlMs")
        if not isinstance(existing, (int, float)) or value < existing:
            merged_result["ttlMs"] = value
        return
    if key == "cacheScope":
        # Both isinstance gates guard hashability, not just type (#350
        # review round 12): ``.get()`` on an UNHASHABLE value raises
        # TypeError. ``value`` can be a JSON array/object from a malformed
        # page; ``existing`` can be the same garbage when page 1's
        # dict-copy put it into merged_result unvetted (the finalization
        # degrades it afterwards, but THIS call happens first).
        if not isinstance(value, str):
            return
        new_rank = _CACHE_SCOPE_RESTRICTIVENESS.get(value)
        if new_rank is None:
            return
        existing = merged_result.get("cacheScope")
        existing_rank = (
            _CACHE_SCOPE_RESTRICTIVENESS.get(existing, -1)
            if isinstance(existing, str)
            else -1
        )
        if new_rank > existing_rank:
            merged_result["cacheScope"] = value


def _detect_paginated_list(line: str) -> tuple[str, str] | None:
    """Return ``(method, result_key)`` if the request should auto-paginate.

    A request auto-paginates when the method is one of the spec's
    paginated list endpoints and the client did not supply ``cursor``.
    If the client already supplies ``cursor`` we pass through: they are
    driving pagination themselves and should receive the raw response.
    """
    try:
        request = json.loads(line)
    except _JSON_PARSE_ERRORS:
        return None
    if not isinstance(request, dict):
        return None
    method = request.get("method")
    if method not in PAGINATED_LIST_METHODS:
        return None
    params = request.get("params")
    if isinstance(params, dict) and "cursor" in params:
        return None
    return method, PAGINATED_LIST_METHODS[method]


def _paginate_and_stream(
    client: httpx.Client,
    url: str,
    line: str,
    headers: dict[str, str],
    req_id: Any,
    result_key: str,
    tracker: _CancelTracker | None = None,
    *,
    has_id: bool = True,
    tool_cache: _ToolHeaderCache | None = None,
    tools_list_hook: Callable[[str], str] | None = None,
    observe: Callable[[str], None] | None = None,
) -> _StreamResult | None:
    """Transparently follow ``result.nextCursor`` and emit one merged response.

    Issues up to ``MAX_LIST_PAGES`` POSTs, threading each response's
    ``nextCursor`` into the next request's ``params.cursor``. The final
    response written to stdout contains the concatenated list items and
    no ``nextCursor``.

    Non-200 on page 1 is propagated to the caller so the outer loop can
    handle 401 / 404 recovery just like a non-paginated request. Errors
    on page 2+ return the accumulated partial result rather than losing
    items already collected.

    #459, when ``x-mcp-header`` mirroring is on: ``tool_cache`` learns the
    merged ``tools`` list (``replace`` when complete, ``update`` when
    truncated, which never forgets unseen tools) and drops tools with an
    invalid annotation from what is emitted. ``tools_list_hook`` does the
    same on both ``_post_and_stream`` fallbacks, and ``observe`` sees every
    interleaved frame (``tools/list_changed`` invalidation).
    """
    try:
        request = json.loads(line)
    except _JSON_PARSE_ERRORS:
        return _post_and_stream(
            client,
            url,
            line,
            headers,
            req_id,
            tracker,
            has_id=has_id,
            input_required_hook=tools_list_hook,
            observe=observe,
        )

    base_params = request.get("params")
    params: dict[str, Any] = dict(base_params) if isinstance(base_params, dict) else {}
    merged_result: dict[str, Any] | None = None
    last_session: str | None = None
    truncated = False
    # The cursor for the page we could NOT fetch (set on a mid-pagination
    # failure or the page-cap). Re-exposed as ``nextCursor`` on the merged
    # result so a truncated list is resumable instead of silently complete.
    pending_cursor: str | None = None
    # Per-CacheableResult-field bookkeeping (#350 review round 3): True once
    # ANY page seen so far omitted the field entirely. Checked after the
    # loop (below) against whether the field ended up present in
    # merged_result at all — present-and-missing-somewhere degrades to the
    # conservative default (_CACHEABLE_FIELD_CONSERVATIVE_DEFAULT); missing
    # everywhere leaves the field absent, matching a fully cache-unaware
    # (e.g. legacy) server's existing behavior unchanged.
    cacheable_missing: dict[str, bool] = dict.fromkeys(_CACHEABLE_MERGE_FIELDS, False)
    # #459: a tools/list_changed seen while paging (``observe``) means the
    # pages may predate the change; ``learn`` then filters without committing.
    cache_generation = tool_cache.generation if tool_cache is not None else None

    for page in range(1, MAX_LIST_PAGES + 1):
        page_request = dict(request)
        page_request["params"] = params
        page_content = json.dumps(page_request)

        parsed, stream = _post_parsed(
            client,
            url,
            page_content,
            headers,
            req_id,
            tracker=tracker,
            has_id=has_id,
            # Page 1 has no partial to flush, so its exhaustion error IS the
            # response. Page>=2 flushes the partial below, so suppress the error
            # here to avoid a duplicate JSON-RPC response for the same id.
            emit_error_on_failure=(page == 1),
            observe=observe,
        )
        if stream is None:
            if page == 1:
                return None  # error already printed
            log(f"pagination: page {page} exhausted retries, returning partial result")
            truncated = True
            pending_cursor = params.get("cursor")
            break

        if stream.session_id:
            last_session = stream.session_id

        if stream.status_code != 200:
            if page == 1:
                return stream  # let outer 401/404 recovery run
            log(
                f"pagination: page {page} returned HTTP {stream.status_code}, "
                f"returning partial result"
            )
            truncated = True
            pending_cursor = params.get("cursor")
            break

        if parsed is None:
            if page == 1:
                # Page-1 body was a 200 that did not parse: fall back to a plain
                # streamed POST so the client still gets the raw response. This
                # re-POSTs the request (the first body was buffered by
                # _post_parsed and discarded), which is only safe because
                # PAGINATED_LIST_METHODS holds idempotent reads only — keep that
                # invariant (mirrors the capture-init note in run()'s _dispatch)
                # if the table ever grows to a non-idempotent method.
                return _post_and_stream(
                    client,
                    url,
                    line,
                    headers,
                    req_id,
                    tracker,
                    has_id=has_id,
                    input_required_hook=tools_list_hook,
                    observe=observe,
                )
            log(
                f"pagination: page {page} response not parseable, "
                f"returning partial result"
            )
            truncated = True
            pending_cursor = params.get("cursor")
            break

        page_result = parsed.get("result")
        if not isinstance(page_result, dict):
            # Error response or unexpected shape — forward as-is from page 1,
            # otherwise stop and flush what we have.
            if page == 1:
                _emit(json.dumps(parsed), tracker)
                return stream
            truncated = True
            pending_cursor = params.get("cursor")
            break

        if merged_result is None:
            merged_result = {k: v for k, v in page_result.items() if k != "nextCursor"}
            if not isinstance(merged_result.get(result_key), list):
                merged_result[result_key] = []
            # Present-but-INVALID counts as missing (#350 review round 11):
            # page 1's values enter merged_result via the dict-copy above
            # WITHOUT passing _merge_cacheable_field's type guards, so an
            # invalid first-page value would otherwise ride through to the
            # merged output verbatim — and an invalid later-page value would
            # be "ignored", leaving a laxer prior value standing. Both fail
            # open; both now degrade via the same finalization as omission.
            for field in _CACHEABLE_MERGE_FIELDS:
                if not _is_valid_cacheable_value(field, page_result.get(field)):
                    cacheable_missing[field] = True
        else:
            items = page_result.get(result_key)
            if isinstance(items, list):
                merged_result[result_key].extend(items)
            # Preserve top-level result fields (e.g. a late ``_meta``) that arrive
            # only on a later page — last-write-wins. The accumulated list and the
            # ``nextCursor`` are managed explicitly above, so skip them here.
            #
            # ``ttlMs``/``cacheScope`` (``CacheableResult``, spec rev 2026-07-28)
            # are excluded from last-write-wins and merged via
            # ``_merge_cacheable_field`` instead: last-write-wins can UNDERSTATE
            # the true constraint on the combined list — e.g. page 1 says
            # cacheScope="private" (must not be shared-cached) but page 2 says
            # "public", and naive last-write-wins would report the merged list
            # (whose page-1-derived items are still private-scoped data) as
            # publicly cacheable, which a shared intermediary could then legally
            # cache and leak. ``ttlMs`` has the same shape of bug: the merged
            # list's true freshness bound is its LEAST fresh member, not
            # whichever page happened to arrive last.
            #
            # Handled UNCONDITIONALLY (not gated on the key being present in
            # THIS page's result, #350 review round 3): a page that OMITS
            # ttlMs/cacheScope entirely is not silence to skip over — it is
            # itself the non-compliant condition _CACHEABLE_FIELD_CONSERVATIVE_
            # DEFAULT exists to fail closed on (see cacheable_missing's
            # finalization after this loop). A page whose field is present
            # but INVALID (unknown scope, non-numeric ttlMs) is recorded the
            # same way (#350 review round 11) — an unusable value grants no
            # more caching permission than an absent one, and merely
            # "ignoring" it would leave another page's laxer value standing.
            for field in _CACHEABLE_MERGE_FIELDS:
                if not _is_valid_cacheable_value(field, page_result.get(field)):
                    cacheable_missing[field] = True
            for k, v in page_result.items():
                if k in (result_key, "nextCursor"):
                    continue
                if k in _CACHEABLE_MERGE_FIELDS:
                    _merge_cacheable_field(merged_result, k, v)
                    continue
                merged_result[k] = v

        next_cursor = page_result.get("nextCursor")
        # An empty-string nextCursor is treated as terminal alongside null /
        # absent: the MCP spec models a continuation token whose ABSENCE ends the
        # list, and an empty cursor cannot be round-tripped (it is indistinct from
        # "no cursor / first page"), so it is a degenerate, not a real, next page.
        if not next_cursor:
            break
        params["cursor"] = next_cursor
    else:
        truncated = True
        pending_cursor = params.get("cursor")
        log(f"pagination: reached MAX_LIST_PAGES={MAX_LIST_PAGES}, truncating results")

    # Defensive only / unreachable in practice: the loop always
    # runs page 1, and every path that reaches here either early-returned or
    # merged page 1's dict into merged_result first, so it is never None. Kept as
    # a belt-and-suspenders guard; intentionally not covered by a test (the state
    # cannot be constructed).
    if merged_result is None:
        merged_result = {result_key: []}

    # Finalize ttlMs/cacheScope (#350 review round 3): a field missing on AT
    # LEAST ONE processed page but present (from some OTHER page) cannot be
    # trusted at whatever value the present page(s) supplied — degrade the
    # WHOLE merged result to the conservative default. A field missing on
    # EVERY processed page is left untouched (never fabricated from nothing
    # — see test_cacheable_fields_absent_on_every_page_are_not_fabricated).
    for field, conservative in _CACHEABLE_FIELD_CONSERVATIVE_DEFAULT.items():
        if cacheable_missing[field] and field in merged_result:
            merged_result[field] = conservative

    # A truncated list (a later page failed, or the page cap was hit) must NOT be
    # reported as complete: re-expose the cursor for the unfetched page so the
    # client can RESUME pagination itself instead of silently losing the tail.
    if truncated and pending_cursor:
        merged_result["nextCursor"] = pending_cursor

    if tool_cache is not None and isinstance(merged_result.get(result_key), list):
        merged_result[result_key], _ = tool_cache.learn(
            merged_result[result_key],
            complete=not truncated,
            generation=cache_generation,
        )

    merged_response: dict[str, Any] = {
        "jsonrpc": request.get("jsonrpc", "2.0"),
        # Reuse the id run() already parsed (and tracks/discards in the cancel
        # filter) rather than re-deriving it from this second parse.
        # They are provably identical today, but keying the emitted id off req_id
        # removes a latent divergence point — _emit's cancel filter matches on the
        # BODY id, so any future drift would both mis-correlate the response and
        # defeat cancellation filtering for paginated responses.
        "id": req_id,
        "result": merged_result,
    }
    # Gate the synthesized response on has_id: a JSON-RPC notification
    # (no id key) MUST never receive a response. _detect_paginated_list keys only
    # off method + cursor-absence, so a `tools/list` sent as a notification reaches
    # here with has_id=False; emitting the merged response would deliver a spurious
    # `{"id":null,...}` frame to a strict client — the exact violation every other
    # synthesized-write path (_post_and_stream's empty-200 / interrupted / retry-
    # exhausted writes) already guards. The _StreamResult return stays unconditional
    # so session-id adoption still works for a notification.
    if has_id:
        _emit(json.dumps(merged_response), tracker)
    return _StreamResult(last_session, 200)


# --- cold-start: answer initialize locally while OAuth runs in the background ---
#
# An interactive OAuth flow (browser -> SSO -> MFA -> consent -> redirect) takes
# 30-180 s, but a client's `initialize` typically times out in ~60 s, so a cold
# (no/expired token) --oauth start fails to attach. With --oauth-eager the relay
# answers `initialize` locally (advertising listChanged so the client honours a
# later refresh), gates the other methods, and runs OAuth on a background thread;
# when it completes the gate lifts and `notifications/.../list_changed` tells the
# client to fetch the now-available lists. Streamable HTTP only (#296 / #59-adj).
_COLD_START_NOT_READY_CODE = -32002  # "server busy / not ready" (used by tools/call)

# list-method -> the empty result body returned while gated, so a client that
# fetches before OAuth completes sees an empty (not failed) list and re-fetches
# on the list_changed notification.
_COLD_START_EMPTY_LIST = {
    "tools/list": {"tools": []},
    "resources/list": {"resources": []},
    "resources/templates/list": {"resourceTemplates": []},
    "prompts/list": {"prompts": []},
}
_COLD_START_LIST_CHANGED = (
    "notifications/tools/list_changed",
    "notifications/resources/list_changed",
    "notifications/prompts/list_changed",
)


def _cold_start_response(line: str, req_id: Any, has_id: bool) -> str | None:
    """Synthesize a local reply for a pre-OAuth (gated) stdin line, or None.

    Returns the JSON-RPC line to emit to stdout, or ``None`` when the line should
    be swallowed silently (a notification that must not reach the unauthorized
    upstream). The caller never forwards a gated line upstream.

    - ``initialize`` -> a local InitializeResult echoing the client's requested
      protocolVersion (floor 2024-11-05 if absent) and advertising listChanged
      on tools/resources/prompts, so the client honours the later list_changed.
    - a list method -> an empty list result (the client re-fetches on
      list_changed once OAuth completes).
    - ``ping`` -> an empty result.
    - any other request (tools/call, resources/read, …) -> a ``-32002`` error
      ("authorizing, retry shortly").
    - any notification (incl. ``notifications/initialized``) -> swallowed.
    """
    try:
        msg = json.loads(line)
    except _JSON_PARSE_ERRORS:
        msg = None
    method = msg.get("method") if isinstance(msg, dict) else None

    if method == "initialize":
        requested = None
        if isinstance(msg, dict):
            params = msg.get("params")
            if isinstance(params, dict):
                pv = params.get("protocolVersion")
                if isinstance(pv, str) and pv:
                    requested = pv
        result = {
            "protocolVersion": requested or "2024-11-05",
            "capabilities": {
                "tools": {"listChanged": True},
                "resources": {"listChanged": True},
                "prompts": {"listChanged": True},
            },
            "serverInfo": {"name": "mcp-stdio", "version": __version__},
        }
        return json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result})

    if not has_id:
        # A notification (including notifications/initialized) gets no reply and
        # must not be forwarded to the not-yet-authorized upstream — swallow it.
        return None

    if method in _COLD_START_EMPTY_LIST:
        return json.dumps(
            {"jsonrpc": "2.0", "id": req_id, "result": _COLD_START_EMPTY_LIST[method]}
        )
    if method == "ping":
        return json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {}})
    # Any other request needs the upstream, which is not reachable until OAuth
    # completes. Tell the client to retry shortly rather than hang.
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": _COLD_START_NOT_READY_CODE,
                "message": "authorizing with the upstream server, please retry shortly",
            },
        }
    )


def _cold_start_loop(
    *,
    login: Callable[[], dict[str, str] | None],
    client: httpx.Client,
    url: str,
    headers: dict[str, str],
    headers_lock: threading.Lock,
    tracker: "_CancelTracker | None",
    state: dict[str, Any],
    state_lock: threading.Lock,
    ready: threading.Event,
) -> None:
    """Background daemon: run interactive OAuth, then open the upstream session.

    On success: merge the auth headers (under ``headers_lock``), perform the
    upstream initialize handshake (``_reinitialize`` -> session id + protocol
    version), publish them in ``state`` (under ``state_lock``), set ``ready`` so
    the main loop lifts the gate, and emit ``list_changed`` notifications so the
    client fetches the now-available lists. Any failure leaves the gate closed
    (gated requests keep returning -32002); the thread never crashes the relay.
    """
    try:
        new_headers = login()
        if not new_headers:
            log("cold-start OAuth did not complete; gate stays closed")
            return
        with headers_lock:
            headers.update(new_headers)
            snapshot = dict(headers)
        sid, pv = _reinitialize(client, url, snapshot, None)
        if sid is None:
            log("cold-start: upstream initialize failed after OAuth")
            return
        with state_lock:
            state["session_id"] = sid
            state["protocol_version"] = pv
        ready.set()
        log("cold-start ready: OAuth complete, upstream session established")
        for method in _COLD_START_LIST_CHANGED:
            _emit(json.dumps({"jsonrpc": "2.0", "method": method}), tracker)
    except Exception as e:  # noqa: BLE001 — the daemon must never crash the relay
        log(f"cold-start background error: {e}")


# --- mid-session re-authorization when the refresh token is dead (#471) ---
#
# A 401 whose refresh fails because the grant is DEAD (refresh token revoked or
# expired, none issued, client_secret expired) used to leave the relay answering
# "authentication failed" until a restart. _Reauthorizer runs the same
# interactive flow --oauth-eager uses on a background thread instead; the line
# that hit the 401 is answered -32002 ("finish signing in and retry"), and once
# the flow completes the Authorization header is swapped so the next request
# goes through. Never re-dispatches inside the 401 rung (that would block the
# stdin loop for the length of a browser sign-in).
_REAUTH_COOLDOWN_SECS = 60.0
_REAUTH_MESSAGE = (
    "the upstream authorization expired; re-authorizing: finish signing in "
    "(browser, or the device code in the mcp-stdio log), then retry"
)


class _Reauthorizer:
    """At most one background re-authorization per process (#471).

    ``login(rejected_authorization)`` returns the new headers, or None. It
    gets the ``Authorization`` value the server rejected and owns all of the
    sign-in policy, which runs on this class's thread and may block: cli's
    ``_build_reauth_login`` adopts a stored token that differs from the
    rejected one without signing in, waits (bounded) for a sibling relay
    already signing in for the same server and then adopts its token, and
    only otherwise runs the interactive flow -- returning None when the
    sign-in fails or the sibling is still busy after the wait. ``refresh_was_dead`` says
    whether the refresher's LAST failure proved the grant dead; only then is
    a re-authorization worth a browser. Call ``maybe_start`` while still
    holding the relay's ``refresh_lock`` right after the failed refresh, so
    no other refresh can overwrite that verdict in between.

    After a failed attempt a new one is not started for
    ``_REAUTH_COOLDOWN_SECS``, so a client that keeps retrying does not keep
    opening browser tabs. ``now`` is injectable for tests.
    """

    def __init__(
        self,
        *,
        login: Callable[[str | None], dict[str, str] | None],
        refresh_was_dead: Callable[[], bool],
        headers: dict[str, str],
        headers_lock: threading.Lock,
        now: Callable[[], float] = time.monotonic,
    ) -> None:
        self._login = login
        self._refresh_was_dead = refresh_was_dead
        self._headers = headers
        self._headers_lock = headers_lock
        self._now = now
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._retry_after = 0.0

    def maybe_start(self, rejected_authorization: str | None) -> bool:
        """True when the caller should answer -32002 ("retry"): a
        re-authorization is running (started now or already in flight), or
        the credentials were already replaced after the 401'd request was
        sent (a sign-in finished meanwhile; a retry uses the new ones). False
        when the refresh failure was transient or the cooldown is on (the
        caller keeps its ordinary error).

        ``rejected_authorization`` is the ``Authorization`` value the 401'd
        request ACTUALLY carried -- None when it carried none, never a
        stand-in for "the current one", which may already be a fresh token
        installed after that request was sent."""
        if not self._refresh_was_dead():
            return False
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return True
            with self._headers_lock:
                current = self._headers.get("Authorization")
            if rejected_authorization != current:
                return True
            if self._now() < self._retry_after:
                return False
            log("refresh token is no longer valid; re-authorizing in the background")
            self._thread = threading.Thread(
                target=self._run,
                args=(rejected_authorization,),
                name="oauth-reauth",
                daemon=True,
            )
            self._thread.start()
            return True

    def _run(self, rejected_authorization: str | None) -> None:
        try:
            new_headers = self._login(rejected_authorization)
        except Exception as e:  # noqa: BLE001 -- the daemon must never crash the relay
            log(f"re-authorization error: {e}")
            new_headers = None
        if new_headers:
            with self._headers_lock:
                self._headers.update(new_headers)
            log("re-authorization complete; new requests use the new token")
            return
        log(
            "re-authorization did not complete; the next attempt starts no "
            f"sooner than {_REAUTH_COOLDOWN_SECS:g}s from now"
        )
        with self._lock:
            self._retry_after = self._now() + _REAUTH_COOLDOWN_SECS

    def join(self, timeout: float | None = None) -> None:
        """Wait for a running attempt (tests)."""
        thread = self._thread
        if thread is not None:
            thread.join(timeout)


# --- modern era: relay-originated subscriptions/listen stream (#270 Phase 2 PR A) ---
#
# Spec rev 2026-07-28 removed the legacy long-lived GET stream, so on the
# modern era NO server-initiated notification can reach the stdio client
# unless the relay opens a ``subscriptions/listen`` POST stream itself
# (subscriptions pattern). A legacy stdio client never sends
# ``subscriptions/listen`` — it does not know the method — so the relay
# ORIGINATES the request once the client's ``notifications/initialized``
# confirms the handshake is complete (#352 review finding 1; the body
# snapshot is seeded earlier, at ``initialize`` interception —
# ``_handle_modern_special_method`` -> run()'s ``_start_listen_stream``)
# and forwards ONLY the three ``list_changed`` notification kinds
# downstream — and only for capability families the synthesized
# InitializeResult actually advertised (the C8 narrowing, #352 round-3
# finding 2; see ``_listen_advertised_families``). The MRTR bridge is PR
# C (#270 Phase 2 phasing).
#
# PR B adds a SECOND, dedicated listen stream for resource subscriptions
# (base change 1): "Clients MAY have multiple concurrent listen requests"
# and every notification is demultiplexed by its
# ``io.modelcontextprotocol/subscriptionId``, so the churn a changing URI
# set forces (a stdio reconnect MUST resend the CURRENT
# ``resourceSubscriptions`` — there is no in-band filter mutation) is
# confined to its own stream. The list_changed stream above therefore
# keeps PR A's C1/established/terminal invariants VERBATIM and never has
# a reopen gap. The two streams share ``_listen_stream_loop`` and
# ``_handle_listen_message``, parameterized rather than forked, so the
# hard-won reconnect/terminal/ack arms cannot drift apart; the resource
# stream's extras are its own id prefix (``_LISTEN_RES_ID_PREFIX``), a
# per-attempt body provider (whose notification filter asks for
# ``resourceSubscriptions`` and nothing else — Design A9), a ``restart``
# event, and the
# ``state["resource_stream"]`` role flag that keeps the two streams from
# both forwarding the same ``list_changed`` (see
# ``_handle_listen_message``).
_LISTEN_METHOD = "subscriptions/listen"
_LISTEN_ACK_METHOD = "notifications/subscriptions/acknowledged"
# Relay-minted JSON-RPC id prefix for the listen request (C10), under the
# relay's reserved ``_RELAY_ID_NAMESPACE``: _emit's cancel tracker compares
# ids by exact value (and `"1" == 1` is False in Python, so even a numeric
# suffix can never alias an int id) — and the listen request's own terminal
# result is swallowed here, never emitted, so a listen id never reaches
# stdout at all and no client response can ever be keyed to one. The intake
# rejection that closes the modern era's namespace (#356 review R2F1)
# therefore adds nothing this prefix needed; it covers the whole namespace
# for uniformity, which is cheaper to reason about than a per-prefix
# argument.
_LISTEN_ID_PREFIX = f"{_RELAY_ID_NAMESPACE}listen/"
# The resource-subscription stream's own attempt-id prefix (#270 Phase 2
# PR B, Design A2). DERIVED from ``_RELAY_ID_NAMESPACE`` rather than
# hardcoded, exactly like its sibling above: the modern era's intake
# rejection (#356 review R2F1) refuses any CLIENT request whose id falls
# inside that namespace, so deriving the prefix buys collision immunity
# for free and no per-stream defensive id check is needed. A DISTINCT
# prefix from ``_LISTEN_ID_PREFIX`` so the two concurrent streams can
# never mistake each other's graceful-end signals for their own
# (``_handle_listen_message`` compares the attempt id by exact value).
_LISTEN_RES_ID_PREFIX = f"{_RELAY_ID_NAMESPACE}listen-res/"
# The notification filter of the LIST_CHANGED stream's listen POST: all
# three list_changed booleans. Also the
# reference set the ack's honored subset is compared against.
# DELIBERATELY broader than what may be forwarded (#352 round-3 finding
# 2): over-requesting these three is spec-safe (the server merely sends
# kinds the relay may then drop), and three distinct layers do three
# distinct jobs
# — this REQUEST filter over-asks, the server's ack narrows what ARRIVES,
# and the advertised-family set frozen at seed time
# (``_listen_advertised_families``) gates what the relay FORWARDS.
#
# The RESOURCE stream (#270 Phase 2 PR B) does NOT reuse this filter: it
# requests ``resourceSubscriptions`` and nothing else (Design A9, see
# ``_with_resource_subscriptions``). "The server MUST NOT send
# notification types the client has not explicitly requested", so asking
# each stream for exactly what it consumes is both the narrowest reading
# and the only way two concurrent streams cannot be sent — and forward —
# the same ``list_changed`` twice.
_LISTEN_REQUESTED_NOTIFICATIONS = {
    "toolsListChanged": True,
    "promptsListChanged": True,
    "resourcesListChanged": True,
}
# Field name of the resource-subscription filter, INSIDE the
# ``notifications`` object of both the request and the acknowledgement
# (Design A9). The spec's Notification Filter table lists
# ``resourceSubscriptions: string[]`` as the fourth field of that filter,
# beside the three listChanged booleans, and its verbatim
# ``subscriptions/listen`` example nests it there — as does the
# acknowledgement example (``params.notifications.resourceSubscriptions``).
# Named once so the request builder and both echo readers cannot drift:
# a top-level placement is not an ERROR on a compliant server, it is
# silently IGNORED (the reference SDK models the filter with
# ``extra="ignore"``), which would leave the relay subscribed to nothing
# while every URI read back as unhonored — two silent no-ops that cancel
# out into "no updates, no diagnosis".
_LISTEN_RESOURCE_SUBSCRIPTIONS_KEY = "resourceSubscriptions"
# The only methods a listen stream may forward downstream (whitelist
# semantics — everything else, including the ack, the terminal result and
# ``notifications/cancelled``, is relay-internal and swallowed). Same
# three methods the cold-start gate emits, shared so they can never drift.
_LISTEN_FORWARDED_NOTIFICATIONS = frozenset(_COLD_START_LIST_CHANGED)
# The three capability families whose list_changed kinds the listen
# stream can carry — the family is the middle segment of each
# _LISTEN_FORWARDED_NOTIFICATIONS method name.
_LISTEN_FAMILIES = ("tools", "resources", "prompts")
# The resource-subscription notification (#270 Phase 2 PR B, base change
# 4). DELIBERATELY NOT added to ``_LISTEN_FORWARDED_NOTIFICATIONS``: that
# set is SHARED with the cold-start gate (``_COLD_START_LIST_CHANGED``,
# which the gate both advertises and emits), and a
# ``notifications/resources/updated`` synthesized there would name no
# resource the client ever subscribed to. It gets its own branch in
# ``_handle_listen_message`` with its own gates instead.
_RESOURCE_UPDATED_METHOD = "notifications/resources/updated"
# The two client methods PR B intercepts and answers locally. Neither
# exists on the wire to a modern remote — spec rev 2026-07-28 replaced
# them with the ``resourceSubscriptions`` filter on
# ``subscriptions/listen`` — so forwarding them upstream can only earn a
# -32601 the legacy stdio client was never prepared for.
_SUBSCRIBE_METHOD = "resources/subscribe"
_UNSUBSCRIBE_METHOD = "resources/unsubscribe"
# Hard cap on subscribed resource URIs (base change 3; owner call: 256).
# Same semantics as ``_MRTR_MAX_TXNS`` and for the same reason — a cap,
# never a TTL: at the cap the NEW URI is refused (logged once) while
# every already-subscribed URI keeps working, and the client still gets
# its ``EmptyResult`` because erroring here would invent wire behavior
# the legacy ``resources/subscribe`` never had. Bounds both the
# per-attempt request body and the state a hostile client can pin.
_LISTEN_MAX_SUBSCRIPTIONS = 256


def _listen_advertised_families(capabilities: dict[str, Any]) -> frozenset[str]:
    """Families among tools/resources/prompts PRESENT in ``capabilities``.

    The single source of truth for the C8 narrowing (#352 round-3 finding
    2): ``_handle_modern_special_method`` sets ``listChanged: true`` on
    exactly these families in the synthesized ``InitializeResult``, and
    run()'s ``_seed_listen_snapshot`` records the same set (frozen
    alongside the C1 body snapshot) for ``_handle_listen_message`` to gate
    forwarding on — one helper, so the advertisement and the gate can
    never drift. Presence-based like every MCP capabilities object: a
    present-but-malformed family value still advertises the family (the
    synthesis coerces it to an object it can flag).

    Deliberate consequence (#352 round-4 finding, WONTFIX): with an empty
    discover seed this set is empty, nothing is advertised, and every
    ``list_changed`` from a nonetheless-working stream is swallowed. That
    is the conservative side of a real trade-off, chosen on the spec's
    authority: a compliant modern server MUST advertise its supported
    families in ``server/discover`` capabilities, so "supports
    subscriptions yet advertised no families (and the one-shot reseed
    also got nothing)" describes a NON-compliant server — and forwarding
    for families the synthesized ``InitializeResult`` never advertised
    would violate the 2025-06-18 lifecycle MUST ("only use capabilities
    that were successfully negotiated") for every COMPLIANT client, which
    #350/#352 established twice as the binding rule. Possible future
    widening if real-world servers need it: union the listen ACK's
    honored subset into the forwarding gate (the ack is a legitimate
    relay-to-upstream negotiation artifact) — but the client-side
    advertisement can never be widened retroactively, so a strict client
    would still be within its rights to drop those notifications.
    """
    return frozenset(k for k in _LISTEN_FAMILIES if k in capabilities)


# Error codes that prove the remote will NEVER accept subscriptions/listen
# (C6): -32601 Method not found, plus the modern reserved codes -32020
# HeaderMismatch / -32021 MissingRequiredClientCapability / -32022
# UnsupportedProtocolVersion — all deterministic rejections of this exact
# request, so retrying at 1 Hz forever would hammer a server that will
# never say yes. One loud stderr line, then the thread exits for good.
_LISTEN_TERMINAL_ERROR_CODES = frozenset({-32601, -32020, -32021, -32022})


def _build_listen_params(modern_state: "_ModernState") -> dict[str, Any]:
    """Build the FROZEN ``subscriptions/listen`` request params (C1).

    Snapshotted at ``initialize`` interception time (re-seeded by a
    re-``initialize`` only until the thread starts on
    ``notifications/initialized`` — see ``_handle_modern_special_method``)
    and reused verbatim on every reconnect — only the JSON-RPC id is
    re-minted per attempt. ``modern_state.log_level`` is rewritten on every
    ``logging/setLevel`` stdin line and a repeat ``initialize`` rewrites
    capabilities/version, so re-deriving the body per attempt would let it
    drift mid-session; headers, by contrast, ARE re-read fresh per attempt
    (C2) so token refreshes reach the stream. ``logLevel`` is deliberately
    absent from this ``_meta`` for the same reason.

    ``_meta`` nests INSIDE ``params`` — the established MCP convention
    (``params._meta``) that ``_inject_modern_meta`` follows for every other
    modern request. ``protocolVersion`` uses the exact expression
    ``_prepare_headers``' modern branch uses for ``MCP-Protocol-Version``,
    so the two byte-match at snapshot time — and ``_listen_stream_loop``
    pins every attempt's header to THIS frozen value (#352 review finding
    2), so they keep byte-matching even after a re-``initialize``
    renegotiates the mutable state. ``clientCapabilities`` may be
    ``{}`` (presence-based, like every modern request); ``clientInfo`` only
    when the client supplied one (SHOULD, never fabricated). Nested values
    are deep-copied so later mutations of ``modern_state`` can never reach
    the frozen snapshot.

    The ``notifications`` filter built here is the LIST_CHANGED stream's
    (#270 Phase 2 PR B): three booleans and no
    ``resourceSubscriptions``. The resource stream shares this function
    for ``_meta`` — its version must be pinned identically (base change
    4: "version pinned as PR A") — and then REPLACES the filter per
    attempt in ``_with_resource_subscriptions``, because its URI list
    must be CURRENT on every attempt ("To modify the subscription
    filter, the client MUST send a new subscriptions/listen request")
    while everything else here must stay FROZEN. One call cannot be both.
    """
    meta: dict[str, Any] = {
        _META_PROTOCOL_VERSION: (
            modern_state.negotiated_version or _MODERN_PROTOCOL_VERSION_DEFAULT
        ),
        _META_CLIENT_CAPABILITIES: copy.deepcopy(modern_state.client_capabilities)
        or {},
    }
    if modern_state.client_info:
        meta[_META_CLIENT_INFO] = copy.deepcopy(modern_state.client_info)
    return {
        "_meta": meta,
        "notifications": dict(_LISTEN_REQUESTED_NOTIFICATIONS),
    }


def _with_resource_subscriptions(
    params: dict[str, Any], uris: frozenset[str]
) -> dict[str, Any]:
    """The resource stream's per-attempt body: frozen ``_meta``, live URIs.

    #270 Phase 2 PR B, base changes 2 and 4 ("snapshot-per-open body, not
    frozen ... C1 stays frozen only on the listChanged stream"). Spec rev
    2026-07-28 defines no in-band way to mutate a live subscription
    filter — "To modify the subscription filter, the client MUST send a
    new subscriptions/listen request" and, on stdio, a reconnect re-sends
    the CURRENT filter — so the resource stream rebuilds its body per
    attempt.

    PLACEMENT (Design A9, spec-verified): ``resourceSubscriptions`` is a
    field of the ``notifications`` FILTER OBJECT, not a sibling of it.
    The Notification Filter table lists it as that object's fourth field
    (``resourceSubscriptions: string[]``) beside the three listChanged
    booleans, and the spec's own ``subscriptions/listen`` example nests
    it there. Getting this wrong is not a visible failure: a compliant
    server ignores unknown top-level params keys, so the relay would
    subscribe to nothing, receive nothing, and read every URI back as
    unhonored — a silent no-op that only a wire-shape assertion catches.

    The filter is REPLACED, not merged: this stream requests
    ``resourceSubscriptions`` and NOTHING else. "The server MUST NOT
    send notification types the client has not explicitly requested", so
    each of the two concurrent streams asks for exactly what it
    consumes — the list_changed kinds are the first stream's job, and
    requesting them here would invite the server to send (and this relay
    to have to drop) every one of them twice.

    ``_meta`` is carried over from the frozen ``_build_listen_params``
    snapshot BY REFERENCE (never mutated: every level of the return
    value is a fresh dict), because ``_listen_stream_loop`` pins every
    attempt's ``MCP-Protocol-Version`` header to the version inside that
    frozen ``_meta`` (#352 review finding 2). Re-deriving ``_meta``
    from the live ``modern_state`` would let a client-driven
    re-``initialize`` renegotiate the body version out from under the
    pinned header — a HeaderMismatch (-32020) on a compliant server,
    which is in ``_LISTEN_TERMINAL_ERROR_CODES`` and would permanently
    disable the stream over a mere renegotiation.

    ``sorted()``, not the set's iteration order: a stable body makes the
    generation counter the only thing that decides whether a reopen is
    needed, and makes the wire bytes reproducible in tests.
    """
    return {
        **params,
        "notifications": {_LISTEN_RESOURCE_SUBSCRIPTIONS_KEY: sorted(uris)},
    }


def _listen_resource_subscriptions(params: Any) -> Any:
    """``params.notifications.resourceSubscriptions``, or ``None``.

    ONE reader for both directions (Design A9), because the field sits at
    the same nested path in a ``subscriptions/listen`` REQUEST and in the
    ``notifications/subscriptions/acknowledged`` echo — so what the relay
    asked for and what the server honored can never be read from
    different places. Returned RAW: base change 5's defensive reading
    ("an absent field means the feature is unsupported, not everything
    honored") belongs to the caller, and a non-object ``notifications``
    reads the same way as an absent one.
    """
    notifications = params.get("notifications") if isinstance(params, dict) else None
    if not isinstance(notifications, dict):
        return None
    return notifications.get(_LISTEN_RESOURCE_SUBSCRIPTIONS_KEY)


def _strip_listen_subscription_id(msg: dict[str, Any]) -> dict[str, Any]:
    """Return ``msg`` with ``params._meta``'s subscriptionId key removed.

    ``io.modelcontextprotocol/subscriptionId`` correlates a notification to
    the listen request that subscribed to it — relay-internal state that is
    meaningless to the legacy stdio client downstream. A ``_meta`` left
    empty by the strip is dropped entirely: an empty ``_meta`` object the
    upstream never sent carries no information and would only differ from
    the legacy wire shape for nothing. Every other ``_meta`` key (e.g. a
    server-stamped ``serverInfo``) passes through untouched. Copies are
    shallow-per-level rebuilds, so the caller's parsed message is never
    mutated in place.
    """
    params = msg.get("params")
    if not isinstance(params, dict):
        return msg
    meta = params.get("_meta")
    if not isinstance(meta, dict) or _META_SUBSCRIPTION_ID not in meta:
        return msg
    meta = {k: v for k, v in meta.items() if k != _META_SUBSCRIPTION_ID}
    if meta:
        params = {**params, "_meta": meta}
    else:
        params = {k: v for k, v in params.items() if k != "_meta"}
    return {**msg, "params": params}


def _handle_listen_message(
    payload: str,
    listen_id: str,
    tracker: "_CancelTracker | None",
    state: dict[str, Any] | None,
    *,
    acked: bool,
) -> str | None:
    """Dispatch one JSON-RPC message from the listen stream.

    Returns ``"graceful"`` (server ended the stream on purpose — stop, no
    reconnect, nothing on stdout), ``"terminal"`` (the remote will never
    accept ``subscriptions/listen`` — C6: logged loudly once, stop, no
    reconnect), ``"ack"`` (the acknowledgement — consumed like ``None``,
    keep reading, but it is the protocol-valid establishment evidence
    ``_listen_stream_loop`` records; #352 round-5 finding 2), or ``None``
    (message consumed; keep reading).

    Whitelist semantics: only the three ``list_changed`` notification
    kinds are forwarded (subscriptionId stripped first) — and only those
    whose capability family the synthesized ``InitializeResult`` actually
    advertised (#352 round-3 finding 2: the advertised-family set rides
    ``state["advertised"]``, frozen at listen-seed time; an unadvertised
    family's notification is swallowed, ALL of them when the discover
    seed was empty) — and only as TRUE
    notifications — a whitelisted method carrying an ``id`` is a JSON-RPC
    request, not a notification, and is swallowed (#352 round-2 finding
    3: a hostile upstream must not solicit a response from the legacy
    client through the listen stream) — and only AFTER this attempt's
    ack (``acked``, #352 round-7 finding): the spec makes the
    acknowledgement the MANDATORY first stream message, so a pre-ack
    ``list_changed`` is a protocol violation, and forwarding it would
    write to stdout from a stream the loop may immediately afterwards
    declare "never established" (a misrouted endpoint emitting a
    matching method then closing). The caller passes ``acked`` per
    ATTEMPT — each reconnect's stream must re-ack before anything is
    forwarded again. The ack records
    the honored subset into ``state`` and logs one line iff it differs
    from the requested set. There are TWO graceful-end signals — a result
    bearing the listen id (SHOULD) and ``notifications/cancelled``
    referencing it (MUST) — and either alone counts: a server honoring
    only the MUST would otherwise look like an abrupt drop and be
    reconnect-looped forever. Everything else is swallowed. Id compares
    are type-aware by construction: the listen id is a namespaced STRING
    (``_LISTEN_ID_PREFIX`` / ``_LISTEN_RES_ID_PREFIX``), and ``==``
    between an int and a str is always
    False, so a client-style numeric id can never alias it.

    Shared by BOTH listen streams (#270 Phase 2 PR B, base change 1),
    told apart by ``state["resource_stream"]``: the list_changed stream
    forwards the three ``list_changed`` kinds, and the resource stream
    forwards ``notifications/resources/updated`` (its own branch, base
    change 4) and no ``list_changed`` at all. One handler, so the
    graceful / terminal / ack classification can never drift between the
    two — and so a duplicate ``list_changed`` cannot reach stdout from
    the stream that reopens on every subscribe.

    ``_emit`` may raise ``OSError``/``BrokenPipeError`` (stdout closed);
    that propagates to ``_listen_stream_loop``'s terminal handler (C12).
    """
    try:
        msg = json.loads(payload)
    except _JSON_PARSE_ERRORS:
        return None
    if not isinstance(msg, dict):
        return None
    if msg.get("jsonrpc") != "2.0":
        # #352 round-8 finding 1: everything this handler ACTS on —
        # establishment evidence, graceful/terminal classification, and
        # above all messages FORWARDED verbatim to the legacy client —
        # must be a well-formed JSON-RPC 2.0 object. A misrouted endpoint
        # emitting envelope-less JSON could otherwise establish the
        # stream or put an invalid object on the stdio wire, which a
        # strict client may reject or treat as a transport error. A
        # compliant server always sends the member, so this swallows only
        # protocol-invalid traffic.
        return None
    method = msg.get("method")
    if method == _LISTEN_ACK_METHOD:
        # #352 round-6 finding: establishment evidence must be a REAL ack.
        # Since round 5, returning "ack" is what flips `established` and
        # thereby earns C7's infinite reconnect patience — so a malformed
        # look-alike from a broken/unsupported endpoint must not qualify.
        # Two checks, same rules the rest of this function already applies:
        # a true notification (id ABSENT — an id makes it a JSON-RPC
        # request, the round-2 rule the forwarding branch below enforces)
        # that actually CARRIES the honored subset (`params.notifications`,
        # an object, per the ack's spec shape — an honored subset of {} is
        # a valid "nothing honored" ack and still establishes). Anything
        # else is swallowed, leaving the round-5 pre-establishment
        # fail-fast in charge.
        params = msg.get("params")
        honored = params.get("notifications") if isinstance(params, dict) else None
        if "id" in msg or not isinstance(honored, dict):
            return None
        resource_stream = bool(state.get("resource_stream")) if state else False
        if state is not None:
            state["honored"] = honored
            # The honored-subset echo for resource subscriptions (#270
            # Phase 2 PR B, base change 5): "the server MUST include the
            # subscriptions it has honored". Read from INSIDE the
            # ``notifications`` filter — the same nested path the REQUEST
            # uses (Design A9) — through the one shared reader, so what
            # was asked and what was honored cannot be read from
            # different places. SANITIZED here, not stored raw (#358
            # review R2F1): a malformed echo — e.g.
            # ``resourceSubscriptions: [["file:///a"]]`` (a non-string
            # element) — used to be stored verbatim, and
            # ``_log_unhonored_subscriptions``'s ``set(honored)`` then
            # raised ``TypeError: unhashable type: 'list'`` on the nested
            # list, killing this daemon thread (none of
            # ``_listen_stream_loop``'s except arms catches a
            # ``TypeError``). ``_listen_resource_subscriptions`` itself
            # still returns the field RAW — its docstring deliberately
            # leaves defensive reading to the caller — so the sanitizing
            # belongs HERE, the one place both consumers
            # (``_log_unhonored_subscriptions``'s ``set(honored)`` and the
            # forwarding gate's ``uri in honored_uris``) read from.
            # Invariant enforced from here on: ``state["honored_resources"]``
            # is always ``list[str] | None``. A list keeps only its
            # ``str`` elements, order preserved (a malformed element
            # narrows the honored set instead of poisoning the whole
            # read); anything that is not a list — including a bare
            # string, which would otherwise let ``uri in honored`` do
            # substring matching instead of membership — stores ``None``
            # and reads as "nothing honored" (feature unsupported) by the
            # forwarding gate below, the defensive reading base change 5
            # mandates: the spec only defines type-level omission, so a
            # per-URI narrowing is not something the relay may assume
            # away. A malformed echo must degrade exactly like an absent
            # field, never crash the thread. Overwritten by every
            # reconnect's fresh ack, exactly like ``honored``.
            raw_honored_resources = _listen_resource_subscriptions(params)
            state["honored_resources"] = (
                [uri for uri in raw_honored_resources if isinstance(uri, str)]
                if isinstance(raw_honored_resources, list)
                else None
            )
        # The resource stream requests ONLY resourceSubscriptions (Design
        # A9), so its ack legitimately honors none of the three
        # list_changed booleans this compares against — not news worth a
        # stderr line on every reopen, and reopens happen on every
        # subscribe.
        if honored != _LISTEN_REQUESTED_NOTIFICATIONS and not resource_stream:
            log(
                "listen stream: server honored a subset of the requested "
                f"notifications: {honored}"
            )
        return "ack"
    if method == _RESOURCE_UPDATED_METHOD:
        # #270 Phase 2 PR B, base change 6 — its OWN branch, deliberately
        # not a member of ``_LISTEN_FORWARDED_NOTIFICATIONS`` (base change
        # 4: that set is shared with the cold-start gate). Five gates, all
        # of which must hold:
        #
        # - ``acked``: the acknowledgement is the spec-mandated FIRST
        #   stream message, so a pre-ack notification is a protocol
        #   violation (the same per-ATTEMPT rule the list_changed branch
        #   applies, #352 round-7 finding).
        # - ``"id" not in msg``: an id makes it a JSON-RPC request, which
        #   the legacy client may answer — #352 round-2 finding 3.
        # - the ``resources`` family was advertised in the synthesized
        #   InitializeResult (the C8 narrowing, #352 round-3 finding 2):
        #   the client only ever saw ``subscribe: true`` under a family
        #   the discover seed actually reported.
        # - the URI appears in the ack's echoed ``resourceSubscriptions``
        #   (base change 5). An ABSENT echo means the feature is
        #   unsupported, so nothing is forwarded — which is also what
        #   makes this branch inert on the list_changed stream, where the
        #   key is never recorded.
        # - the URI is STILL in the client's live subscription set
        #   (``state["uris"]``, republished by the stdin thread on every
        #   subscribe/unsubscribe): an ``updated`` racing an unsubscribe
        #   must not reach a client that already forgot the resource.
        advertised = state.get("advertised") if state is not None else None
        honored_uris = state.get("honored_resources") if state is not None else None
        subscribed = state.get("uris") if state is not None else None
        params = msg.get("params")
        uri = params.get("uri") if isinstance(params, dict) else None
        if (
            acked
            and "id" not in msg
            and isinstance(uri, str)
            and (advertised is None or "resources" in advertised)
            and isinstance(honored_uris, list)
            and uri in honored_uris
            and subscribed is not None
            and uri in subscribed
        ):
            _emit(json.dumps(_strip_listen_subscription_id(msg)), tracker)
        return None
    if method in _LISTEN_FORWARDED_NOTIFICATIONS:
        # #352 round-2 finding 3: JSON-RPC 2.0 defines any message that
        # CARRIES an "id" member as a request — the sender expects a
        # response. A hostile or malformed upstream could stamp an id onto
        # a whitelisted method to smuggle a live request onto the stdio
        # wire, and the legacy client may answer it — leaking a
        # relay-internal interaction into the ordinary request path. Only a
        # true notification (id absent) is forwarded; anything else is
        # swallowed like every other non-whitelisted message.
        #
        # #352 round-3 finding 2 (the C8 narrowing's forwarding side):
        # forward only when the notification's family was actually
        # advertised (listChanged) in the synthesized InitializeResult —
        # the advertised set is frozen into ``state`` at listen-seed time
        # (run()'s ``_seed_listen_snapshot``). A family the discover seed
        # never contained was never advertised downstream, so forwarding
        # its list_changed would be exactly the un-negotiated-capability
        # notification C8 exists to prevent; swallowed instead. With an
        # empty discover seed ALL three are swallowed — the documented
        # degraded mode. An unseeded carrier (``state`` is None or never
        # saw a seed — direct callers in tests) keeps the permissive
        # pre-narrowing behavior; run() always seeds before the thread
        # starts.
        # #352 round-8 finding 2: the ack's honored subset is the listen
        # NEGOTIATION RESULT — a server that acknowledged
        # ``{"toolsListChanged": false}`` (or omitted the flag) declared
        # it will not send that kind, so one arriving anyway is malformed
        # or misrouted traffic and must not be forwarded. The honored
        # subset rides ``state["honored"]`` (recorded by the ack branch
        # above, overwritten by each reconnect's fresh ack); an unseeded
        # carrier keeps the permissive behavior like the advertised gate.
        #
        # #270 Phase 2 PR B: with TWO concurrent listen streams up, only
        # the list_changed stream may forward these. The primary defense
        # is on the REQUEST side — the resource stream's filter asks for
        # ``resourceSubscriptions`` and nothing else (Design A9), and
        # "the server MUST NOT send notification types the client has not
        # explicitly requested" — so a compliant server never sends a
        # list_changed on that stream at all. This gate is the second
        # layer, for the server that sends one anyway: forwarding it would
        # put every list_changed on stdout TWICE, and the resource stream
        # reopens on every subscribe, which would multiply it further. An
        # unseeded carrier (``state`` is None, direct callers in tests)
        # keeps the permissive pre-PR-B behavior.
        advertised = state.get("advertised") if state is not None else None
        honored = state.get("honored") if state is not None else None
        resource_stream = bool(state.get("resource_stream")) if state else False
        family = method.split("/")[1]
        if (
            acked
            and "id" not in msg
            and not resource_stream
            and (advertised is None or family in advertised)
            and (
                not isinstance(honored, dict)
                or bool(honored.get(f"{family}ListChanged"))
            )
        ):
            _emit(json.dumps(_strip_listen_subscription_id(msg)), tracker)
        return None
    if method == "notifications/cancelled":
        params = msg.get("params")
        rid = params.get("requestId") if isinstance(params, dict) else None
        if rid == listen_id:
            log("listen stream: closed gracefully (notifications/cancelled)")
            return "graceful"
        return None
    if "method" not in msg and ("result" in msg or "error" in msg):
        if "error" in msg:
            error = msg.get("error")
            code = error.get("code") if isinstance(error, dict) else None
            # Any error for our id, or a deterministic-rejection code under
            # ANY id (a server may reject an unknown method with id null).
            if msg.get("id") == listen_id or code in _LISTEN_TERMINAL_ERROR_CODES:
                # Name what actually stops working (#270 Phase 2 PR B):
                # this branch is reachable on BOTH streams, and telling an
                # operator that list_changed forwarding died when the
                # resource stream is the one that gave up would send them
                # after the wrong thing. Mirrors the loop's own `label` /
                # `disabled` split.
                resource_stream = bool(state.get("resource_stream")) if state else False
                log(
                    f"{'resource listen' if resource_stream else 'listen'} "
                    f"stream: server rejected subscriptions/listen "
                    f"({error}); "
                    f"{'resources/updated' if resource_stream else 'list_changed'} "
                    "forwarding disabled for this session"
                )
                return "terminal"
            return None
        if msg.get("id") == listen_id:
            result = msg.get("result")
            result_type = result.get("resultType") if isinstance(result, dict) else None
            if result_type == "input_required":
                # Design A3 (#270 Phase 2 PR B). ``subscriptions/listen``
                # is NOT one of the three MRTR-eligible methods (the spec
                # lists prompts/get, resources/read and tools/call), so an
                # ``InputRequiredResult`` here is a server-side spec
                # violation — never an invitation to open an MRTR
                # transaction. The listen loops deliberately do not go
                # through ``_post_and_stream``, so no bridge hook exists
                # on this path and none may be added; this branch only
                # makes sure the violation is not ALSO misread as the
                # graceful end below, which would silently stop listening
                # for the rest of the session. Swallowed instead: the
                # stream then ends without a signal, and what happens next
                # is NOT uniformly "the ordinary reconnect path" (#358
                # review R1F2) — it depends on C7's ``established`` split,
                # exactly like every other signal-less stream end.
                # PRE-establishment (this is the very first attempt's
                # answer) the no-ack fail-fast below finds ``established``
                # still ``False`` and returns, permanently disabling the
                # thread with no reconnect — correctly: a server that
                # violates this spec rule on attempt 1 will violate it on
                # every attempt, exactly the 1 Hz hammering C7 exists to
                # stop. POST-establishment it is an ordinary
                # end-without-signal and does take the usual reconnect
                # path. Logged once per stream, because a server that does
                # this once will do it on every attempt.
                if not (state is not None and state.get("input_required_logged")):
                    if state is not None:
                        state["input_required_logged"] = True
                    log(
                        "listen stream: server answered subscriptions/listen "
                        "with an input_required result (spec violation); "
                        "ignoring it — fails fast here on a first attempt "
                        "(no prior acknowledgement), otherwise reconnects "
                        "as usual"
                    )
                return None
            log("listen stream: closed gracefully (result for the listen request)")
            return "graceful"
        return None
    return None


class _ListenStream:
    """One background ``subscriptions/listen`` stream owned by run().

    Design A5, partially adopted: the two loose dict holders become two
    instances of one holder, but ``state`` stays a plain ``dict`` because
    that is ``_handle_listen_message``'s published contract (its unit
    tests pass ``{}`` / ``{"advertised": ...}`` directly, and an unseeded
    carrier is a documented permissive mode). ``__slots__`` rather than a
    dataclass follows ``_SseState``'s idiom in this file. MRTR
    transaction state is deliberately NOT folded in — different owner,
    different lifecycle (Design A5).

    ``thread`` doubles as the one-shot never-respawn latch (Design A6):
    a client-driven re-``initialize``, a repeated ``initialized`` or a
    subscribe arriving after the stream terminated must never spawn a
    second thread. ``params`` is the frozen C1 body snapshot, seeded at
    ``initialize`` interception; ``None`` means no ``initialize`` was
    intercepted, so an orphan ``initialized`` starts nothing.
    ``restart`` is the resource stream's reopen signal and stays ``None``
    on the list_changed stream, which never reopens on demand.
    """

    __slots__ = ("stop", "restart", "thread", "client", "params", "state")

    def __init__(self, *, restart: threading.Event | None = None) -> None:
        self.stop = threading.Event()
        self.restart = restart
        self.thread: threading.Thread | None = None
        self.client: httpx.Client | None = None
        self.params: dict[str, Any] | None = None
        # "honored" records the server-acknowledged notification subset;
        # "advertised" the capability families the synthesized
        # InitializeResult flagged (#352 round-3 finding 2); PR B adds
        # "resource_stream" (the role flag that keeps the two streams
        # from both forwarding list_changed), "honored_resources" (the
        # ack's resourceSubscriptions echo) and "uris" (the live
        # subscription set, republished by the stdin thread).
        self.state: dict[str, Any] = {"honored": None, "advertised": None}


class _ResourceSubscriptions:
    """The client's live ``resources/subscribe`` URI set (base change 3).

    Written by the stdin thread, read by the resource listen thread. The
    set itself is published WHOLESALE as an immutable ``frozenset`` under
    ``lock`` and republished into the stream's state dict, where the
    reader picks it up with a single GIL-atomic attribute read — the
    ``_SseState.endpoint_url`` precedent, and the reason the reader never
    contends with the stdin loop. ``generation`` is bumped only by a real
    change, which is what makes a subscribe storm collapse into one
    reopen: N sets of the same event coalesce, and the next attempt's
    snapshot sees every URI at once.

    ``response`` is the in-flight ``httpx.Response`` of the current
    attempt, published by the reader and closed by the stdin thread to
    end that attempt (base change 5 — the DEDICATED CLIENT is never
    closed here: run()'s teardown owns that, and a closed client makes
    every later attempt raise). Closing a response the reader has already
    finished with is harmless; ``httpx`` makes it idempotent.

    ``refusal_logged`` is the once-latch the ``_LISTEN_MAX_SUBSCRIPTIONS``
    comment already promises ("logged once"), added by #367. GLOBAL, not
    per-URI: a per-URI latch would let a hostile client spam the log with
    distinct URIs, which is the very thing the cap exists to bound. It
    needs no lock — the only reader/writer is the stdin thread's
    ``_handle_resource_subscription`` (single writer, and the listen
    thread never looks at it), unlike ``_uris``/``_response``, which are
    genuinely shared.
    """

    __slots__ = ("_lock", "_uris", "generation", "_response", "refusal_logged")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._uris: frozenset[str] = frozenset()
        # Read lock-free by the listen thread (GIL-atomic single read).
        self.generation = 0
        self._response: httpx.Response | None = None
        # Stdin-thread-only (see the docstring): no lock, no publication.
        self.refusal_logged = False

    def snapshot(self) -> tuple[frozenset[str], int]:
        with self._lock:
            return self._uris, self.generation

    def add(self, uri: str) -> str:
        """``"added"`` / ``"duplicate"`` / ``"refused"`` (at the cap).

        Three outcomes, not two: only ``"added"`` bumps the generation
        and earns a reopen — a duplicate subscribe must not restart the
        stream (it would break the coalescing guarantee for nothing) and
        a cap refusal must be logged rather than silently swallowed. All
        three still answer the client ``{}`` (base change 7).
        """
        with self._lock:
            if uri in self._uris:
                return "duplicate"
            if len(self._uris) >= _LISTEN_MAX_SUBSCRIPTIONS:
                return "refused"
            self._uris = self._uris | {uri}
            self.generation += 1
            return "added"

    def discard(self, uri: str) -> bool:
        """True when the URI was actually removed (and the gen bumped)."""
        with self._lock:
            if uri not in self._uris:
                return False
            self._uris = self._uris - {uri}
            self.generation += 1
            return True

    def publish_response(self, resp: "httpx.Response | None") -> None:
        with self._lock:
            self._response = resp

    def close_response(self) -> None:
        """End the in-flight attempt, if any, without closing the client."""
        with self._lock:
            resp = self._response
            self._response = None
        if resp is not None:
            try:
                resp.close()
            except Exception as e:  # noqa: BLE001 — best-effort wake-up
                # The reader may have finished with it concurrently; the
                # reopen still happens through the restart event, so a
                # failure here must never reach the stdin loop's request
                # handling.
                log(f"resource listen stream: closing the in-flight response: {e}")


def _log_unhonored_subscriptions(
    state: dict[str, Any] | None, attempt_params: dict[str, Any], label: str
) -> None:
    """Log every resource URI this attempt's ack did not honor, ONCE.

    #270 Phase 2 PR B, base changes 5 and 7. "The server MUST include the
    subscriptions it has honored" in the acknowledgement, and the spec
    only defines type-level omission — so the relay reads the echo
    DEFENSIVELY: any requested URI missing from it is unhonored, and an
    absent field means the feature is unsupported outright. Either way
    the client keeps getting its ``EmptyResult`` (base change 7:
    reply-then-degrade) and the stream keeps running, so the operator's
    only signal that a subscription is silently dead is this line.

    Once per URI for the LIFE of the stream, not once per attempt: the
    resource stream re-opens on every subscribe, and a per-attempt log
    would turn one unsupported server into a stderr flood. The
    already-reported set lives in ``state`` and is touched only by this
    thread. A no-op on the list_changed stream, which never requests
    subscriptions.
    """
    if state is None:
        return
    # Same nested reader as the ack echo (Design A9): comparing a request
    # read one way against an echo read another is how a placement bug
    # hides as "the server honored nothing".
    requested = _listen_resource_subscriptions(attempt_params)
    if not requested:
        return
    honored = state.get("honored_resources")
    honored_set = set(honored) if isinstance(honored, list) else set()
    reported = state.setdefault("unhonored_logged", set())
    missing = [
        uri for uri in requested if uri not in honored_set and uri not in reported
    ]
    if not missing:
        return
    reported.update(missing)
    log(
        f"{label}: server did not honor {len(missing)} resource "
        f"subscription(s); no updates will arrive for them: {missing}"
    )


def _consume_restart(stop: threading.Event, restart: threading.Event | None) -> bool:
    """True when a pending reopen may be consumed — STOP ALWAYS WINS.

    Design A4, the rule every reopen-continue arm in
    ``_listen_stream_loop`` funnels through: run()'s teardown sets the
    stop event, then closes the thread's dedicated client, then sets the
    restart event to wake a PARKED thread. A thread that read ``restart``
    without checking ``stop`` first would take a mid-teardown client
    close for a subscription change and reopen against a closed client,
    raising in a dying daemon thread. Clearing the event here (and only
    here) also makes the coalescing rule single-sourced: N subscribes
    that arrive while one attempt is open collapse into ONE reopen,
    because ``Event.set`` is idempotent and the next attempt's snapshot
    sees all of them.
    """
    if stop.is_set() or restart is None or not restart.is_set():
        return False
    restart.clear()
    return True


def _listen_stream_loop(
    *,
    client: httpx.Client,
    url: str,
    params: dict[str, Any],
    prepare_headers: Callable[[str], dict[str, str]],
    tracker: "_CancelTracker | None",
    stop: threading.Event,
    timeout: httpx.Timeout,
    state: dict[str, Any] | None = None,
    id_prefix: str = _LISTEN_ID_PREFIX,
    body_provider: Callable[[], tuple[dict[str, Any], int]] | None = None,
    generation_reader: Callable[[], int] | None = None,
    publish_response: Callable[[httpx.Response | None], None] | None = None,
    restart: threading.Event | None = None,
    label: str = "listen stream",
    observe: Callable[[str], None] | None = None,
) -> None:
    """Reader thread: maintain the modern ``subscriptions/listen`` stream.

    ``observe`` (#459) sees every message frame before it is handled —
    including a ``tools/list_changed`` the forwarding gates then hold back,
    which still means the catalog changed — so the ``x-mcp-header`` cache
    is invalidated from this thread (``_ToolHeaderCache`` locks for it).

    ``client`` is this thread's own DEDICATED httpx client (#352 round-2
    finding 2) — never run()'s shared one. A read parked in
    ``iter_text()`` can outlive any bounded join by up to
    ``--listen-read-timeout`` (300 s default), so run()'s shutdown
    ACTIVELY closes this client from the main thread: the parked read
    raises a mapped ``httpx.TransportError`` at once (httpcore's pool
    close is lock-guarded and its connection close is documented as
    deliberately unilateral), the stop-set drop arm below exits silently,
    the join then succeeds fast, and only afterwards does run() close the
    shared client. The thread itself never closes this client — run()'s
    finally owns that unconditionally (``httpx.Client.close`` is
    idempotent), covering the natural exit arms too so no connection
    leaks until process exit.

    Opened once per session by run()'s ``_start_listen_stream`` on the
    client's ``notifications/initialized`` (#352 review finding 1 — never
    before the synthesized InitializeResult reached stdout). Per attempt:
    re-mint the id (``mcp-stdio/listen/1``, ``/2``, ...) into the FROZEN
    ``params`` snapshot (C1), take a FRESH ``prepare_headers`` snapshot
    (C2 — it locks internally, so token refreshes from the main loop /
    proactive daemon are picked up on reconnect) with its
    ``MCP-Protocol-Version`` re-pinned to the snapshot's frozen version
    (#352 review finding 2 — see the comment at the pin), plus this
    request's own ``Mcp-Method`` and a dual ``Accept``, and stream the
    POST with the dedicated read timeout (``--listen-read-timeout``;
    per-request override, like ``run_sse``'s ``post_timeout``).

    Raw ``client.stream`` + the shared SSE decoders — deliberately NOT
    ``_post_and_stream`` (its retry ladder and stdout plumbing must not
    run) and NOT ``_first_response_message`` (it returns at the first
    response; this stream must keep reading). A JSON (non-SSE) 200 is a
    legal immediate end, judged by its content like any stream message.

    Outcome arms:

    - graceful (either signal — see ``_handle_listen_message``): stop, no
      reconnect, nothing on stdout.
    - non-support (C6): ANY non-200 whose body is a JSON-RPC error with a
      terminal code (#352 round-3 finding 1 — a ``-32601``-bodied 404 is
      the canonical case, but a reconnect answered 400 + ``-32020`` must
      not be retried forever either; see ``_listen_error_code``), or a
      terminal error result on-stream — one loud stderr line, stop, NEVER
      retry (retrying would POST forever at 1 Hz against a server that
      will never accept).
    - abrupt drop: stream end without a signal, a non-200 without a
      terminal-code body, or any
      ``httpx.HTTPError`` — after a first successful establishment,
      reconnect forever on a fixed ``stop.wait(RETRY_DELAY)`` backoff;
      BEFORE any success, fail fast instead (C7's ``established`` split —
      the first attempt runs moments after a successful probe/initialize,
      so a first-attempt failure is far more likely non-support than a
      blip). "Established" means the acknowledgement — the spec-mandated
      FIRST stream message — was observed, NOT that some attempt got an
      HTTP 200 (#352 round-5 finding 2: a misrouted endpoint answering a
      generic empty/HTML 200, or a 200 SSE closing before any ack, must
      hit this same fail-fast, not reconnect forever). It is deliberately
      once-per-THREAD, not per-attempt: a server that once proved it
      speaks the protocol has earned C7's infinite patience, so a
      reconnect answered with ack-less junk is treated as the
      transient blip (LB flap, mid-deploy proxy page) it almost certainly
      is and retried — sudden genuine non-support still terminates via
      the C6 terminal arms. 401/403 are EXEMPT from the fail-fast (#352 round-2
      finding 1): an auth challenge is always a retryable drop (C3),
      established or not — NO auth recovery runs on this thread
      (``_probe_auth_recovery``'s lock ordering is not safe from a
      third concurrent caller; ``_sse_reader_loop`` sets the precedent
      that a reader owns no recovery), the next attempt's fresh header
      snapshot picks up whatever the main loop / daemon refreshed.
    - dead stdout (C12): ``OSError``/``BrokenPipeError`` from ``_emit`` is
      terminal — reconnecting into a closed stdout would spin forever.
    - shutdown race (#352 round-5 finding 1): a ``RuntimeError`` from an
      attempt that raced run()'s teardown (stop set, dedicated client
      closed, but this thread had already passed the loop-top stop check)
      exits silently iff stop is set; with stop UNSET it re-raises — see
      the handler's comment.

    RESOURCE-SUBSCRIPTION MODE (#270 Phase 2 PR B, base changes 1-2 and
    4-5) — every default below leaves the list_changed stream's behavior
    BYTE-IDENTICAL to PR A; the second instance run() starts passes:

    - ``id_prefix=_LISTEN_RES_ID_PREFIX`` (Design A2), so two concurrent
      streams never see each other's graceful-end signals.
    - ``body_provider``: rebuilds the body per ATTEMPT (Design A8) and
      returns ``(params, generation)``. There is no in-band way to change
      a live subscription filter, so a changed URI set means a new
      request — the loop simply re-opens with what the provider now
      returns. The body it returns carries a
      ``resourceSubscriptions``-ONLY notification filter (Design A9), so
      a compliant server sends this stream no ``list_changed`` at all.
      ``None`` keeps the frozen ``params`` of PR A (C1).
      ``params`` is still required either way: the ``MCP-Protocol-Version``
      pin below reads its frozen ``_meta``, which the provider's overlay
      preserves (``_with_resource_subscriptions``).
    - ``generation_reader``: the live counter, read WITHOUT rebuilding a
      body (the ``_SseState.endpoint_url`` GIL-atomic-publish precedent).
    - ``publish_response``: hands the in-flight ``httpx.Response`` to the
      stdin thread — stored under the URI-set lock — so a subscribe can
      close THIS stream without touching the dedicated client, which the
      teardown owns and whose close would make every later attempt raise
      (base change 5). Always re-published as ``None`` when the attempt
      ends, so a stale handle is never closed.
    - ``restart``: set by the stdin thread after a subscribe/unsubscribe,
      together with a ``close()`` on the in-flight response handle the
      loop publishes under the URI-set lock. The close makes the parked
      read raise (or end), and every arm that could otherwise treat that
      as a drop consumes the restart and re-opens IMMEDIATELY — no
      ``RETRY_DELAY``, no drop counted, and C7's pre-establishment
      fail-fast bypassed, because this close is the relay's OWN doing.
      Design A4: every one of those arms goes through
      ``_consume_restart``, which lets ``stop`` win. An EMPTY URI set
      parks the thread on the same event instead of POSTing a
      subscription-less request; teardown sets ``restart`` after ``stop``
      to wake it.
    - ``label``: stderr prefix, so two streams' logs are tellable apart.

    Reopen races are settled by the generation counter: the attempt
    snapshots ``(body, generation)`` at the top and re-checks the live
    generation right after the ack. A change that landed between the
    snapshot and the response handle being published would otherwise be
    lost until the next unrelated reopen — the ack is the earliest point
    at which the server has definitely seen this attempt's filter.

    Documented gap (base change 7): while the resource stream re-opens,
    ``resources/updated`` notifications are not being received. The
    list_changed stream is untouched by that churn, which is exactly why
    PR B uses a second stream (base change 1) instead of reopening the
    only one.
    """
    # C1 x C2 interaction guard (#352 review finding 2): the body is
    # FROZEN (C1) but prepare_headers (the modern _prepare_headers) reads
    # the MUTABLE modern_state.negotiated_version — a client-driven
    # re-initialize can renegotiate it mid-session, and a reconnect would
    # then send an MCP-Protocol-Version header disagreeing with the frozen
    # params._meta protocolVersion. A compliant server rejects that as
    # HeaderMismatch (-32020), which sits in _LISTEN_TERMINAL_ERROR_CODES:
    # the C6 terminal arm would permanently disable listening over a mere
    # renegotiation. Pin every attempt's header to the version frozen
    # inside the snapshot; everything ELSE in the fresh snapshot — the
    # credentials above all — stays fresh, which is C2's actual point.
    frozen_version = params["_meta"][_META_PROTOCOL_VERSION]
    # What stops working when this stream gives up for good — the two
    # streams carry different payloads (#270 Phase 2 PR B). The default
    # keeps PR A's wording byte-identical.
    disabled = (
        "resources/updated forwarding disabled for this session"
        if body_provider is not None
        else "list_changed forwarding disabled for this session"
    )
    attempt = 0
    established = False
    while not stop.is_set():
        # Per-attempt body (Design A8). Without a provider this is PR A's
        # frozen snapshot verbatim, re-serialized exactly as before.
        generation = 0
        attempt_params = params
        if body_provider is not None:
            attempt_params, generation = body_provider()
            if not _listen_resource_subscriptions(attempt_params):
                # Nothing subscribed: park rather than POST a listen whose
                # filter requests nothing at all (Design A9 — this stream
                # asks for `resourceSubscriptions` and nothing else, so an
                # empty set leaves it with no reason to exist). Woken by
                # the stdin thread's next subscribe — or
                # by teardown, which sets `restart` AFTER `stop` precisely
                # so this wait cannot outlive run() (Design A4); an
                # `Event.wait()` is deaf to both `stop.set()` and the
                # client close that unblocks a parked READ.
                if restart is None:
                    return
                log(f"{label}: no resource subscriptions; parking")
                restart.wait()
                if not _consume_restart(stop, restart):
                    return
                continue
        attempt += 1
        listen_id = f"{id_prefix}{attempt}"
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": listen_id,
                "method": _LISTEN_METHOD,
                "params": attempt_params,
            }
        )
        req_headers = prepare_headers(body)
        # prepare_headers (the modern _prepare_headers) already derives
        # Mcp-Method from the body; set it explicitly so this thread's
        # request is correct even against a stub/legacy-shaped callable.
        # No Mcp-Name: subscriptions/listen is not a name-bearing method.
        req_headers = {k: v for k, v in req_headers.items() if k.lower() != "accept"}
        req_headers["Accept"] = "application/json, text/event-stream"
        req_headers["Mcp-Method"] = _LISTEN_METHOD
        # Frozen-version pin (#352 review finding 2, comment above the
        # loop): strip any case-variant first — the file's strip-then-set
        # discipline — so httpx never serialises two header lines.
        req_headers = {
            k: v for k, v in req_headers.items() if k.lower() != "mcp-protocol-version"
        }
        req_headers["MCP-Protocol-Version"] = frozen_version
        # Set when THIS attempt must be re-opened at once rather than
        # counted as a drop (#270 Phase 2 PR B): the subscription filter
        # moved on while the attempt was in flight.
        reopen = False
        # True while _handle_listen_message may be writing to stdout, so
        # the OSError arm can tell a dead stdout (stop) from the stdin
        # thread's restart close surfacing on the read (reopen). It stays
        # True when the write raises, which is the case it marks.
        writing = False
        try:
            with client.stream(
                "POST", url, content=body, headers=req_headers, timeout=timeout
            ) as resp:
                # Publish the in-flight handle so a subscribe/unsubscribe
                # on the stdin thread can end THIS attempt without closing
                # the dedicated client (base change 5). Un-published in
                # the finally below, on every arm including the returns.
                if publish_response is not None:
                    publish_response(resp)
                if resp.status_code != 200:
                    _read_bounded(resp, client)
                    # #352 round-3 finding 1: classify the BODY before the
                    # status split. Round 2 read only a 404 body, so a
                    # reconnect answered e.g. HTTP 400 with a -32020
                    # JSON-RPC body was treated as an abrupt drop and
                    # retried at 1 Hz forever — against a server rejecting
                    # THIS exact request deterministically, exactly what
                    # the C6 terminal arm exists to prevent. ANY non-200
                    # whose body parses to a terminal JSON-RPC error code
                    # (the same _LISTEN_TERMINAL_ERROR_CODES set
                    # _handle_listen_message classifies on-stream) now
                    # stops for good, established or not — and BEFORE the
                    # 401/403 exemption: a body carrying one of the
                    # reserved deterministic-rejection codes is the
                    # remote's own verdict on this request, more specific
                    # than the transport status around it. An absent or
                    # unparseable body keeps the round-2 split below
                    # exactly as it was.
                    code = _listen_error_code(resp)
                    if code in _LISTEN_TERMINAL_ERROR_CODES:
                        log(
                            f"{label}: server rejected "
                            f"subscriptions/listen (HTTP {resp.status_code}, "
                            f"JSON-RPC {code}); {disabled}"
                        )
                        return
                    # Three-way split (#352 round-2 finding 1): terminal
                    # codes (C6 — classified from the body above, and the
                    # terminal error results _handle_listen_message
                    # classifies) stop for good; auth challenges 401/403
                    # are ALWAYS retryable drops (C3), even before the
                    # stream was ever established — they heal EXTERNALLY
                    # (the main loop / proactive-refresh daemon refreshes
                    # credentials, and the next attempt's fresh
                    # _prepare_headers snapshot picks them up), so the
                    # fail-fast below must never eat them or a token
                    # expiring between initialize and the first listen
                    # POST would disable the stream permanently; every
                    # OTHER pre-establishment failure fails fast (C7 — a
                    # server that will never say yes must not be hammered
                    # at 1 Hz, a rationale that fits -32601/404/4xx
                    # generally but NOT auth challenges).
                    if resp.status_code in (401, 403):
                        log(
                            f"{label}: HTTP {resp.status_code}; "
                            "reconnecting with a fresh header snapshot"
                        )
                    elif not established:
                        log(
                            f"{label}: HTTP {resp.status_code} before the "
                            f"stream was ever established; {disabled}"
                        )
                        return
                    else:
                        log(f"{label}: HTTP {resp.status_code}; reconnecting")
                else:
                    # #352 round-5 finding 2: an HTTP 200 alone is NOT
                    # establishment. Establishment is recorded only on the
                    # acknowledgement — the spec-mandated FIRST stream
                    # message, the protocol-valid evidence the endpoint
                    # actually speaks subscriptions/listen. Recording it
                    # on any 200 let an unsupported/misrouted endpoint
                    # answering a generic empty/HTML 200 (or a 200 SSE
                    # that closes before any ack) flip the loop into the
                    # post-establishment reconnect-forever arm — POSTing
                    # at 1 Hz forever against an endpoint that never spoke
                    # the protocol, exactly what C7's fail-fast exists to
                    # prevent. Graceful/terminal classifications still win
                    # over the no-ack fail-fast below: they return from
                    # inside the message handling, before stream end is
                    # ever reached.
                    if _is_sse_response(resp):
                        # Per-ATTEMPT ack gate (#352 round-7 finding): the
                        # spec makes the ack the mandatory FIRST stream
                        # message, so nothing is forwarded until THIS
                        # attempt's stream has acked — `established` is
                        # once-per-thread (C7's reconnect patience) and
                        # cannot serve as the forwarding gate.
                        acked = False
                        for event_type, data in _iter_sse_events(
                            _iter_sse_lines(_iter_text_bounded(resp, client))
                        ):
                            if stop.is_set():
                                return
                            if event_type != "message":
                                continue
                            if observe is not None:
                                observe(data)
                            writing = True
                            outcome = _handle_listen_message(
                                data, listen_id, tracker, state, acked=acked
                            )
                            writing = False
                            if outcome == "ack":
                                established = True
                                acked = True
                                _log_unhonored_subscriptions(
                                    state, attempt_params, label
                                )
                                # Stale-filter check (#270 Phase 2 PR B):
                                # the ack is the earliest proof the server
                                # has seen THIS attempt's filter, so it is
                                # where a change that landed after the
                                # snapshot must force a re-open — the
                                # stdin thread's restart/close may have
                                # raced the publish above and been lost.
                                if (
                                    generation_reader is not None
                                    and generation_reader() != generation
                                ):
                                    reopen = True
                                    break
                            elif outcome is not None:
                                return
                        if not reopen:
                            # Stream ended with neither graceful signal.
                            if not established:
                                # A restart close that ENDS the read
                                # cleanly instead of raising is the
                                # relay's own doing, not a server that
                                # never acked: reopen with the new filter
                                # rather than disable the stream.
                                if stop.is_set():
                                    return
                                if _consume_restart(stop, restart):
                                    log(
                                        f"{label}: subscription filter "
                                        "changed; reopening"
                                    )
                                    continue
                                log(
                                    f"{label}: 200 stream ended without the "
                                    "acknowledgement before the stream was "
                                    f"ever established; {disabled}"
                                )
                                return
                            log(f"{label} ended without a signal; reconnecting")
                    else:
                        _read_bounded(resp, client)
                        text = resp.text.strip()
                        if text and observe is not None:
                            observe(text)
                        # acked=False: a single-JSON-body 200 carries at
                        # most one message, which cannot have been preceded
                        # by an ack on the same attempt — so a list_changed
                        # here is never forwarded (#352 round-7 finding);
                        # an ack/graceful/terminal still classifies.
                        writing = True
                        outcome = (
                            _handle_listen_message(
                                text, listen_id, tracker, state, acked=False
                            )
                            if text
                            else None
                        )
                        writing = False
                        if outcome == "ack":
                            established = True
                            _log_unhonored_subscriptions(state, attempt_params, label)
                        elif outcome is not None:
                            return
                        if not established:
                            if stop.is_set():
                                return
                            if _consume_restart(stop, restart):
                                log(f"{label}: subscription filter changed; reopening")
                                continue
                            log(
                                f"{label}: 200 response carried no "
                                "acknowledgement before the stream was ever "
                                f"established; {disabled}"
                            )
                            return
                        log(
                            f"{label}: JSON 200 carried no terminal signal; reconnecting"
                        )
        except httpx.HTTPError as e:
            if stop.is_set():
                return
            if _consume_restart(stop, restart):
                # The stdin thread closed the published handle for a
                # subscription change — the relay's OWN doing, so this is
                # not a drop: no delay, no drop count, and C7's
                # pre-establishment fail-fast below is bypassed (base
                # change 5).
                log(f"{label}: subscription filter changed; reopening")
                continue
            if not established:
                log(f"{label} failed before it was ever established ({e}); {disabled}")
                return
            log(f"{label} dropped ({e}); reconnecting")
        except OSError as e:
            if stop.is_set():
                # Shutdown teardown (#352 round-2 finding 2): run()'s
                # finally closed THIS thread's dedicated client to yank a
                # parked read, so a raw OSError surfacing now is that
                # teardown, not a stdout failure — exit silently, exactly
                # like the HTTPError stop-set arm above.
                return
            if not writing and _consume_restart(stop, restart):
                # The stdin thread's close of the published response can
                # surface as a raw OSError on the READ too (the teardown
                # note above); with a restart pending that is a
                # subscription change, not a dead stdout. A failed stdout
                # write still stops, restart pending or not.
                log(f"{label}: subscription filter changed; reopening")
                continue
            # C12: _emit's stdout write failed (BrokenPipeError is an
            # OSError) — the downstream reader is gone; reconnecting the
            # upstream stream would spin against a dead stdout.
            log(f"{label}: stdout write failed ({e}); stopping")
            return
        except RuntimeError:
            # Shutdown race (#352 round-5 finding 1): run()'s finally sets
            # the stop event and THEN closes this thread's dedicated
            # client, but an attempt that passed the loop-top stop check
            # just before can still reach client.stream() afterwards —
            # httpx (0.28.1: Client.send's ClientState.CLOSED guard)
            # raises a plain RuntimeError("Cannot send a request, as the
            # client has been closed."), not an HTTPError/OSError, so
            # without this arm an ordinary shutdown smeared an unhandled
            # daemon-thread traceback across stderr. httpx's StreamError
            # family (e.g. StreamClosed, when the close lands mid-read)
            # subclasses RuntimeError too and is covered by the same
            # reasoning. stop set → this is the teardown's own doing (the
            # set() happens-before the close() this thread just observed):
            # exit silently, exactly like the stop-set arms above. stop
            # NOT set → nothing legitimate produces this (run()'s finally
            # is the ONLY closer of the dedicated client, and it sets stop
            # first), so re-raise loudly: swallowing would mask a real
            # logic bug as a quiet thread death.
            #
            # #270 Phase 2 PR B adds a SECOND legitimate producer on the
            # resource stream: the stdin thread closes the published
            # RESPONSE (never the client) on a subscription change, and
            # httpx raises StreamClosed — a RuntimeError subclass — when
            # that lands mid-read. Consuming the pending restart tells the
            # two apart without weakening the re-raise for anything else;
            # stop still wins (Design A4).
            if stop.is_set():
                return
            if _consume_restart(stop, restart):
                log(f"{label}: subscription filter changed; reopening")
                continue
            raise
        finally:
            # Never leave a finished attempt's handle published: closing a
            # stale response would be a no-op at best and would consume a
            # restart meant for the NEXT attempt at worst.
            if publish_response is not None:
                publish_response(None)
        # `_consume_restart` FIRST, deliberately (#367, PR B sub-threshold
        # advisory). `or` evaluates both arms for the reopen decision
        # either way, but only the left one runs unconditionally — and
        # this arm is the only place a restart set DURING a completed
        # attempt gets consumed. With `reopen` on the left, a stale-filter
        # reopen short-circuits and leaves the event SET, so an unrelated
        # `RuntimeError` on the next attempt (stop unset — the "nothing
        # legitimate produces this" case) finds a pending restart in the
        # `except RuntimeError` arm above, takes it for a subscription
        # change and continues quietly instead of re-raising as #352 R5F1
        # intends. Consuming
        # first costs nothing else: coalescing still holds (the next
        # attempt's `body_provider` snapshot sees the newest URI set, and
        # the ack-time generation check covers the race), and stop still
        # wins (`_consume_restart` checks `stop` internally, and the
        # `stop.is_set()` return below is unchanged).
        if _consume_restart(stop, restart) or reopen:
            if stop.is_set():
                return
            log(f"{label}: subscription filter changed; reopening")
            continue
        if stop.wait(RETRY_DELAY):
            return


def _listen_error_code(resp: httpx.Response) -> int | None:
    """JSON-RPC error code carried by a (fully-read) response body, or None.

    Generalized from a 404-only ``-32601`` probe by #352 round-3 finding
    1: ANY non-200 the listen POST gets back may carry the remote's real
    JSON-RPC verdict (e.g. HTTP 400 with a ``-32020`` body), and only the
    code decides whether the rejection is one of the deterministic
    ``_LISTEN_TERMINAL_ERROR_CODES``. HTTP status alone stays ambiguous
    (a legacy proxy, a wrong path, a transient 5xx) — an unparseable,
    absent, or code-less body returns ``None`` and the caller falls back
    to the status-based drop/fail-fast split.
    """
    try:
        parsed = json.loads(resp.text)
    except _JSON_PARSE_ERRORS:
        return None
    if not isinstance(parsed, dict):
        return None
    error = parsed.get("error")
    code = error.get("code") if isinstance(error, dict) else None
    return code if isinstance(code, int) else None


def _reinitialize(
    client: httpx.Client,
    url: str,
    headers: dict[str, str],
    protocol_version: str | None = None,
) -> tuple[str | None, str | None]:
    """Send an initialize handshake to establish a new MCP session.

    Used to recover after a session expires (server returns 404 on the
    next request). Performs the full MCP initialize handshake:

    1. POST an ``initialize`` request to get a new session ID
    2. POST a ``notifications/initialized`` notification to signal
       readiness (required by the MCP spec before any other requests)

    The re-handshake may renegotiate a different protocol version than the
    one originally captured (e.g. a downgrade), so the InitializeResult is
    parsed for ``result.protocolVersion`` and the freshly negotiated value is
    used for the ``notifications/initialized`` header and returned to the
    caller. ``notifications/initialized`` is the first "subsequent request"
    of the recovered session, so it carries ``MCP-Protocol-Version``; the
    initialize POST itself omits it — it is the (re)negotiation and predates
    a known version.

    Returns ``(new_session_id, negotiated_protocol_version)``. The session id
    is ``None`` on failure; the protocol version falls back to the passed-in
    ``protocol_version`` when the response omits ``result.protocolVersion``.

    The initialize request advertises the previously-negotiated
    ``protocol_version`` when known, rather than the 2024-11-05 floor: this
    is a *recovery* handshake, so a higher version was already in force and
    volunteering the floor would invite a silent downgrade. A first-contact
    probe (``check_connection``) legitimately requests the floor; recovery
    must not. The re-capture below still adopts whatever the server actually
    returns, so a server that genuinely dropped support degrades gracefully.
    """
    initialize_msg = json.dumps(
        {
            "jsonrpc": "2.0",
            "method": "initialize",
            "id": 0,
            "params": {
                "protocolVersion": protocol_version or "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "mcp-stdio", "version": __version__},
            },
        }
    )
    # An initialize request IS the (re)negotiation, so it must not advertise a
    # prior protocol version. The relay-injected MCP-Protocol-Version never
    # reaches here (the caller passes the base headers, not _prepare_headers
    # output), but an operator who pinned `-H MCP-Protocol-Version: <x>` would
    # otherwise have it ride this initialize POST — inconsistent with the
    # dispatch path, which strips it from a real initialize (see).
    # Mirror that strip so both initialize paths behave identically. Also drop a
    # pinned case-variant Mcp-Session-Id: an initialize POST establishes a FRESH
    # session, so a stale operator-pinned session id must not ride it.
    init_headers = {
        k: v
        for k, v in headers.items()
        if k.lower() not in ("mcp-protocol-version", "mcp-session-id")
    }
    try:
        resp = client.post(url, content=initialize_msg, headers=init_headers)
    except httpx.HTTPError as e:
        log(f"re-initialize request failed: {e}")
        return None, protocol_version
    if resp.status_code != 200:
        log(f"re-initialize returned HTTP {resp.status_code}")
        return None, protocol_version
    new_session_id = resp.headers.get("mcp-session-id")
    if not new_session_id:
        log("re-initialize response missing mcp-session-id header")
        return None, protocol_version

    # Re-capture the negotiated protocol version from the InitializeResult so
    # the recovered session's header matches the version actually in force.
    negotiated = protocol_version
    if _is_sse_response(resp):
        for event_type, payload in _iter_sse_events(_split_sse_text(resp.text)):
            if event_type == "message":
                pv = _extract_protocol_version(payload)
                if pv:
                    negotiated = pv
                    break
    else:
        pv = _extract_protocol_version(resp.text.strip())
        if pv:
            negotiated = pv

    # MCP spec: send notifications/initialized before any other requests
    initialized_msg = json.dumps(
        {"jsonrpc": "2.0", "method": "notifications/initialized"}
    )
    # Drop any operator-pinned case-variant before injecting, mirroring
    # _prepare_headers' strip discipline, so the notifications/initialized POST
    # never serialises two Mcp-Session-Id / MCP-Protocol-Version lines that a
    # strict 2025-06-18 server treats as a singleton field. The
    # protocol-version strip is gated on `negotiated` (only stripped when set),
    # so an operator pin still rides through if the relay negotiated none.
    initialized_headers = {
        k: v for k, v in headers.items() if k.lower() != "mcp-session-id"
    }
    initialized_headers["Mcp-Session-Id"] = new_session_id
    if negotiated:
        initialized_headers = {
            k: v
            for k, v in initialized_headers.items()
            if k.lower() != "mcp-protocol-version"
        }
        initialized_headers["MCP-Protocol-Version"] = negotiated
    try:
        resp = client.post(url, content=initialized_msg, headers=initialized_headers)
    except httpx.HTTPError as e:
        log(f"notifications/initialized failed: {e}")
        return None, protocol_version
    if resp.status_code not in (200, 202):
        log(f"notifications/initialized returned HTTP {resp.status_code}")
        return None, protocol_version
    return new_session_id, negotiated


def _format_jsonrpc_error(err: Any) -> str:
    """Render a JSON-RPC ``error`` value for a ``--check`` diagnostic log.

    The spec guarantees ``error`` is an object with a ``message`` field, but
    a non-compliant server could send anything valid-JSON there (a bare
    string, a number, ``null``...). ``.get`` on a non-dict would raise
    ``AttributeError`` — degrade instead of crashing (#350 review round
    2/3): fall back to stringifying the raw value when it is not the
    object the spec promises.
    """
    return str(err.get("message", err)) if isinstance(err, dict) else str(err)


def _report_initialize(result_data: dict[str, Any] | None) -> bool:
    """Log a parsed ``initialize`` response and return the probe verdict.

    Shared by the Streamable HTTP and SSE ``--check`` paths. Returns False
    only when the response is a JSON-RPC error; an unparseable / missing
    result still counts as "the server responded" (True).

    ``result_data`` is guarded with ``isinstance(..., dict)`` at both branch
    entries below — not just ``if result_data`` — because a non-compliant
    fallback response can be ANY valid JSON value (a bare ``1``, ``"oops"``,
    ``[]``...), which is truthy but not a mapping: ``"result" in result_data``
    on a scalar raises ``TypeError`` (#350 review round 2/3). Falling through
    to the final "could not parse" log/``True`` for a non-dict is the
    correct degrade — this function's whole contract is "never crash on
    malformed-but-JSON-valid input, only report a genuine JSON-RPC error as
    False."
    """
    if isinstance(result_data, dict) and "result" in result_data:
        result = result_data["result"]
        if not isinstance(result, dict):
            # Spec guarantees an object, but a malformed server could send a
            # scalar/array — treat as "responded" rather than crashing on .get.
            log("✓ Server responded (initialize result is not an object)")
            return True
        server_info = result.get("serverInfo") or {}
        name = server_info.get("name", "unknown")
        version = server_info.get("version", "?")
        protocol = result.get("protocolVersion", "?")
        log(f"✓ MCP initialize: server={name} v{version}, protocol={protocol}")

        caps = result.get("capabilities") or {}
        # MCP capabilities are presence-based: ``"tools": {}`` means tools ARE
        # supported (an empty object, not "disabled"). Test membership, not
        # truthiness, so an empty-but-present capability reports "yes".
        tools = "yes" if "tools" in caps else "no"
        resources = "yes" if "resources" in caps else "no"
        prompts = "yes" if "prompts" in caps else "no"
        log(f"✓ Capabilities: tools={tools}, resources={resources}, prompts={prompts}")
        return True
    if isinstance(result_data, dict) and "error" in result_data:
        log(f"✗ MCP error: {_format_jsonrpc_error(result_data['error'])}")
        return False
    log("✓ Server responded (could not parse initialize result)")
    return True


def _parse_streamable_response(resp: httpx.Response) -> dict[str, Any] | None:
    """Parse a BUFFERED Streamable HTTP POST response body (JSON or SSE).

    The probes reach this only through ``_post_probe`` (#350 review round
    5), which streams an SSE body incrementally and stops at the first
    JSON-RPC response — buffering an SSE body here would block until the
    read timeout on a server that keeps the stream open after answering, as
    the spec allows (the final response only SHOULD terminate the stream).
    ``_post_probe`` therefore only calls this on an already-read non-SSE
    body; the SSE branch below (via the shared ``_first_response_message``
    gate, so both paths skip interleaved notifications identically) is kept
    for parsing any fully-buffered response a caller already holds.

    Returns ``None`` — never a non-dict — for a body that parses as valid
    JSON but is not an object (a bare ``1``, ``"oops"``, ``[]``...): the
    return type is declared ``dict[str, Any] | None``, and the report
    helpers (``_report_initialize``/``_report_discover``) are written
    against that contract. The SSE branch already enforced this (its own
    ``isinstance`` gate); the plain-JSON branch used not to (#350 review
    round 2/3).
    """
    if _is_sse_response(resp):
        return _first_response_message(_iter_sse_events(_split_sse_text(resp.text)))
    try:
        parsed = json.loads(resp.text)
    except _JSON_PARSE_ERRORS:
        return None
    return parsed if isinstance(parsed, dict) else None


def _report_discover(result_data: dict[str, Any] | None) -> bool:
    """Log a parsed ``server/discover`` response and return the probe verdict.

    Mirrors ``_report_initialize``'s verdict rule: False only for a JSON-RPC
    error; a missing/unparseable result still counts as "the server
    responded" (spec rev 2026-07-28, ``server/discover``'s ``DiscoverResult``,
    whose ``serverInfo`` lives at ``_meta["io.modelcontextprotocol/serverInfo"]``
    rather than as a top-level field — see the verified research fetched
    directly from the spec's own worked example).

    ``result_data`` is guarded with ``isinstance(..., dict)`` for the same
    reason as ``_report_initialize``'s identical guard: a non-compliant
    fallback response can be any valid-JSON scalar/array, which is truthy
    but not a mapping (#350 review round 2/3).
    """
    if isinstance(result_data, dict) and "result" in result_data:
        result = result_data["result"]
        if not isinstance(result, dict):
            log("✓ Server responded (discover result is not an object)")
            return True
        meta = result.get("_meta")
        server_info = (
            meta.get("io.modelcontextprotocol/serverInfo", {})
            if isinstance(meta, dict)
            else {}
        )
        name = (
            server_info.get("name", "unknown")
            if isinstance(server_info, dict)
            else "unknown"
        )
        version = (
            server_info.get("version", "?") if isinstance(server_info, dict) else "?"
        )
        versions = result.get("supportedVersions")
        versions_str = versions if isinstance(versions, list) else "?"
        log(
            f"✓ MCP server/discover: server={name} v{version}, "
            f"supportedVersions={versions_str}"
        )
        caps = result.get("capabilities")
        caps = caps if isinstance(caps, dict) else {}
        tools = "yes" if "tools" in caps else "no"
        resources = "yes" if "resources" in caps else "no"
        prompts = "yes" if "prompts" in caps else "no"
        log(f"✓ Capabilities: tools={tools}, resources={resources}, prompts={prompts}")
        return True
    if isinstance(result_data, dict) and "error" in result_data:
        log(f"✗ MCP error: {_format_jsonrpc_error(result_data['error'])}")
        return False
    log("✓ Server responded (could not parse discover result)")
    return True


# HTTP statuses on which the legacy `initialize` probe in check_connection()
# falls back to a `server/discover` retry (spec rev 2026-07-28, "Backward
# Compatibility" / "Protocol Version Header"): 404 is what the transport spec
# mandates for an unrecognized method, which `initialize` now IS on a server
# that has fully removed the legacy handshake; 400 is what the same server
# returns when the request is also missing required per-request
# `_meta`/headers a modern-only server demands. Neither code is unique to
# "server doesn't speak legacy" — a 400/404 can equally mean a genuinely
# broken/misconfigured endpoint — so this is a best-effort diagnostic
# heuristic, not a protocol requirement: worst case, a broken endpoint gets
# one extra POST before check_connection reports it down. Every OTHER
# status (500, 503, ...) is left alone deliberately: retrying those with a
# different method would not distinguish "legacy-dropped" from "broken" any
# better, and would cost every genuinely-broken endpoint a second round-trip
# for no diagnostic gain.
_DISCOVER_FALLBACK_STATUSES = (400, 404)


def _check_connection_sse(
    url: str,
    headers: dict[str, str],
    *,
    timeout_connect: float,
    timeout_read: float,
    max_message_size: int = _DEFAULT_MAX_MESSAGE_SIZE,
) -> bool:
    """Check legacy SSE (2024-11-05) connectivity via the full handshake.

    Streamable HTTP can be probed with a single POST, but the legacy SSE
    transport delivers JSON-RPC responses asynchronously over the long-lived
    GET stream — a bare POST to the SSE URL would not work. This mirrors
    ``run_sse``'s bootstrap as a one-shot: open the GET stream, wait for the
    ``endpoint`` event, POST ``initialize`` to that endpoint, and read the
    response off the stream. Returns True if the server completes the
    handshake.

    ``max_message_size`` (#417 review R1F3) applies the same
    ``--max-message-size`` cap the user configured to this one-shot probe
    too, so the flag's documented behavior is unqualified — there is no
    carve-out for ``--check`` a user would have to discover the hard way.
    """
    initialize_msg = json.dumps(
        {
            "jsonrpc": "2.0",
            "method": "initialize",
            "id": 1,
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "mcp-stdio", "version": __version__},
            },
        }
    )

    client = httpx.Client(
        headers=_ACCEPT_ENCODING_IDENTITY,
        timeout=httpx.Timeout(
            connect=timeout_connect, read=timeout_read, write=30, pool=10
        ),
    )
    setattr(client, _MAX_MESSAGE_SIZE_ATTR, max_message_size)

    # The GET stream read blocks in the main thread; the POST runs in a helper
    # thread. On a POST failure the helper closes the stream so the probe fails
    # fast instead of hanging until the read timeout for a response that will
    # never arrive.
    #
    # ``holder`` is shared between the two threads WITHOUT a lock, relying on
    # CPython dict item get/set being atomic under the GIL (the same convention
    # _SseState documents). ``resp`` is published before the POST thread spawns,
    # so its read is ordered. ``post_error`` is only used to pick which of two
    # diagnostic strings to log on a probe failure; a benign read-before-write
    # race there can mis-pick the message but never affects the bool verdict and
    # never touches stdout — this is the one-shot --check path, not the relay.
    holder: dict[str, Any] = {"resp": None, "post_error": None}

    def do_post(endpoint: str) -> None:
        try:
            # Streamed (not the buffered client.post() convenience method) so
            # _read_bounded can enforce --max-message-size on this response
            # too (#417 review R1F3) — status_code is available before the
            # body is read either way, same as every other streamed POST in
            # this module.
            with client.stream(
                "POST", endpoint, content=initialize_msg, headers=headers
            ) as r:
                _read_bounded(r, client)
                if r.status_code not in (200, 202):
                    holder["post_error"] = f"HTTP {r.status_code}"
        except Exception as e:  # noqa: BLE001 — surfaced via holder below
            holder["post_error"] = str(e)
        if holder["post_error"] is not None:
            stream = holder["resp"]
            if stream is not None:
                # this closes the GET stream from the POST helper
                # thread while the MAIN thread may be mid-iter_text(). It is the
                # intended fast-fail (don't block the read until timeout for a
                # reply that will never come), confined to the one-shot --check
                # path — never the relay loop. A cross-thread close during an
                # active read can surface as an exception rather than a clean
                # StopIteration on some httpx/httpcore versions; that is caught by
                # the outer `except Exception` and the verdict stays False, so it
                # is best-effort by design.
                try:
                    stream.close()
                except Exception:  # noqa: BLE001
                    pass

    try:
        log(f"testing SSE connection to {redact_url(url)}")
        with client.stream("GET", url, headers=headers) as resp:
            holder["resp"] = resp
            if resp.status_code != 200:
                log(f"✗ HTTP {resp.status_code}")
                return False
            log(f"✓ SSE stream open (HTTP {resp.status_code})")

            endpoint_seen = False
            for event_type, data in _iter_sse_events(
                _iter_sse_lines(_iter_text_bounded(resp, client))
            ):
                if event_type == "endpoint":
                    resolved = urljoin(url, data)
                    # Same cross-origin credential guard as the relay reader:
                    # never POST an Authorization header to a different origin.
                    has_auth = any(k.lower() == "authorization" for k in headers)
                    if has_auth and not _same_origin(resolved, url):
                        log(
                            f"✗ refusing cross-origin SSE endpoint {resolved!r} "
                            f"(differs from {url!r})"
                        )
                        return False
                    log(f"✓ SSE endpoint: {resolved}")
                    endpoint_seen = True
                    threading.Thread(
                        target=do_post, args=(resolved,), daemon=True
                    ).start()
                elif event_type == "message":
                    if not endpoint_seen:
                        continue
                    try:
                        result_data = json.loads(data)
                    except _JSON_PARSE_ERRORS:
                        continue
                    if isinstance(result_data, dict) and (
                        "result" in result_data or "error" in result_data
                    ):
                        return _report_initialize(result_data)
                    # A server-initiated notification, not our response — keep
                    # reading until the initialize result arrives.

            # Stream ended (or was closed by the POST helper) before a response.
            if holder["post_error"] is not None:
                log(f"✗ POST to SSE endpoint failed: {holder['post_error']}")
            else:
                log("✗ SSE stream ended before initialize response")
            return False
    except Exception as e:  # noqa: BLE001
        if holder["post_error"] is not None:
            log(f"✗ POST to SSE endpoint failed: {holder['post_error']}")
        else:
            log(f"✗ Connection failed: {e}")
        return False
    finally:
        client.close()


def check_connection(
    url: str,
    headers: dict[str, str],
    *,
    timeout_connect: float = 10,
    timeout_read: float = 120,
    transport: str = "streamable-http",
    max_message_size: int = _DEFAULT_MAX_MESSAGE_SIZE,
) -> bool:
    """Check MCP server connectivity by sending an initialize request.

    Returns True if the server responds successfully. ``transport`` selects
    the probe: ``"streamable-http"`` (default) POSTs ``initialize`` directly,
    while ``"sse"`` runs the legacy GET/endpoint/POST handshake so the probe
    matches what ``run_sse`` would actually do.

    ``max_message_size`` applies the same ``--max-message-size`` cap the
    relay would use to this one-shot probe (#417 review R1F3) — the flag's
    help text makes no ``--check``-specific exception, so this diagnostic
    must not be the one path where it silently does nothing.

    On the Streamable HTTP path, a 400/404 response to the ``initialize``
    probe retries once with ``server/discover`` (spec rev 2026-07-28,
    ``_DISCOVER_FALLBACK_STATUSES``) before reporting the connection down —
    a server that has dropped the legacy handshake entirely no longer
    recognizes ``initialize`` at all, and would otherwise be misreported as
    unreachable rather than "alive, modern-only". The retry is built by
    ``_build_discover_probe_request`` — the SAME modern-shaped body/headers
    (``Mcp-Method``, ``MCP-Protocol-Version``, ``params._meta``) that
    ``_probe_protocol_era`` sends, not the bare ``initialize`` probe's
    unmodified ``headers`` (#350 review finding 1: a strict modern-only
    server can reject a discovery request missing its own required
    metadata, which would make THIS retry itself misreport a live modern
    server as down).

    Both probes stream their responses via ``_post_probe`` and stop at the
    first JSON-RPC response message (#350 review round 5) — see that
    helper's docstring for why a buffered read would hang the --check until
    the read timeout on a server that SSE-frames the response and keeps the
    stream open.
    """
    if transport == "sse":
        return _check_connection_sse(
            url,
            headers,
            timeout_connect=timeout_connect,
            timeout_read=timeout_read,
            max_message_size=max_message_size,
        )

    initialize_msg = json.dumps(
        {
            "jsonrpc": "2.0",
            "method": "initialize",
            "id": 1,
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "mcp-stdio", "version": __version__},
            },
        }
    )

    client = httpx.Client(
        headers=_ACCEPT_ENCODING_IDENTITY,
        timeout=httpx.Timeout(
            connect=timeout_connect, read=timeout_read, write=30, pool=10
        ),
    )
    setattr(client, _MAX_MESSAGE_SIZE_ATTR, max_message_size)

    try:
        log(f"testing connection to {redact_url(url)}")
        # _post_probe streams both probes and stops at the first JSON-RPC
        # response message (#350 review round 5): the final response only
        # SHOULD terminate an SSE stream, so a server that keeps the POST
        # stream open after answering must report ✓ promptly, not hang the
        # --check until the read timeout.
        resp, parsed = _post_probe(client, url, initialize_msg, headers)

        if resp.status_code != 200:
            if resp.status_code in _DISCOVER_FALLBACK_STATUSES:
                log(
                    f"initialize probe got HTTP {resp.status_code}; retrying "
                    "with server/discover in case the server dropped the "
                    "legacy handshake (spec rev 2026-07-28)"
                )
                discover_msg, discover_headers = _build_discover_probe_request(
                    headers, request_id=2
                )
                try:
                    discover_resp, discover_parsed = _post_probe(
                        client, url, discover_msg, discover_headers
                    )
                except httpx.HTTPError as e:
                    log(f"✗ server/discover retry failed: {e}")
                    log(f"✗ HTTP {resp.status_code}")
                    return False
                if discover_resp.status_code != 200:
                    log(
                        f"✗ server/discover retry also failed: HTTP {discover_resp.status_code}"
                    )
                    log(f"✗ HTTP {resp.status_code}")
                    return False
                log(
                    f"✓ Connected via server/discover (HTTP {discover_resp.status_code})"
                )
                ok = _report_discover(discover_parsed)
                if "mcp-session-id" in discover_resp.headers:
                    log(f"✓ Session ID: {discover_resp.headers['mcp-session-id']}")
                return ok
            # Do not surface the response body — server error responses
            # commonly carry session IDs, stack traces, or echoed request
            # data. The status code alone is the right operational signal
            # for the --check probe. See #16.
            log(f"✗ HTTP {resp.status_code}")
            return False

        log(f"✓ Connected (HTTP {resp.status_code})")

        ok = _report_initialize(parsed)

        if "mcp-session-id" in resp.headers:
            log(f"✓ Session ID: {resp.headers['mcp-session-id']}")

        return ok
    except Exception as e:
        log(f"✗ Connection failed: {e}")
        return False
    finally:
        client.close()


# Proactive token refresh — a background timer that refreshes the OAuth access
# token shortly before it expires, independent of the request flow. Reactive
# refresh only fires on a transport-level HTTP 401; some gateways (notably
# Atlassian's MCP gateway) signal an expired token as an HTTP 200 tool-result
# error (``isError: true``) instead, so neither reactive refresh nor the
# startup-only proactive ``ensure_token`` ever fires and a long-lived --oauth
# session cannot recover until the process restarts. The timer closes that gap
# generically, without ever parsing a tool-result body (#242).
_PROACTIVE_REFRESH_RECHECK_SECONDS = 60.0
_PROACTIVE_REFRESH_MAX_SLEEP = 300.0


def _proactive_refresh_loop(
    *,
    refresher: Callable[[], dict[str, str] | None],
    expiry_getter: Callable[[], float | None],
    leeway: float,
    headers: dict[str, str],
    headers_lock: threading.Lock,
    refresh_lock: threading.Lock,
    stop: threading.Event,
    now: Any = time.time,
    recheck: float = _PROACTIVE_REFRESH_RECHECK_SECONDS,
    max_sleep: float = _PROACTIVE_REFRESH_MAX_SLEEP,
) -> None:
    """Refresh the OAuth token shortly before it expires, off the request path.

    Wakes at ``expires_at - leeway`` (the expiry is read fresh each loop via
    ``expiry_getter``, which the caller backs with ``token_store.load_token``),
    calls ``refresher`` under ``refresh_lock`` to serialise against the main
    loop's reactive 401 refresh (a concurrent refresh would race the AS's
    refresh-token rotation), and merges the returned headers under
    ``headers_lock``. The thread must never die: any exception is logged and
    retried after a ``recheck`` backoff (mirrors the structural #11 safety net).
    A ``None`` expiry (no cached token / non-expiring token) or a ``refresher``
    that returns ``None`` (no refresh_token, refresh failed) degrades to a quiet
    ``recheck``-interval poll rather than a hot loop. ``now`` is injectable for
    deterministic tests, mirroring ``_CancelTracker``.
    """
    while not stop.is_set():
        try:
            exp = expiry_getter()
            if exp is None:
                # No cached token yet, or a token with no expiry — nothing to
                # schedule against, so poll on the recheck interval and stay idle.
                wait_for = recheck
            else:
                wait_for = exp - leeway - now()
            if wait_for > 0:
                # Interruptible sleep, capped at max_sleep so a token whose
                # expires_at moved out-of-band (another refresher wrote a new
                # value) is re-evaluated promptly instead of oversleeping to a
                # stale deadline. stop.wait returns True when signalled.
                if stop.wait(min(wait_for, max_sleep)):
                    return
                continue
            # Past the refresh deadline — refresh now, serialised with the
            # reactive 401 path so the two never race the refresh-token rotation.
            with refresh_lock:
                new_headers = refresher()
                if new_headers:
                    with headers_lock:
                        headers.update(new_headers)
            if not new_headers:
                # Refresh unavailable (no refresh_token) or failed (the refresher
                # swallows network errors and returns None). Back off before
                # retrying so a persistently-failing refresh never hot-loops.
                if stop.wait(recheck):
                    return
                continue
            # A token issued with a lifetime no longer than the leeway is
            # already past its refresh deadline when it arrives, so the loop
            # top would refresh again at once, hammering the token endpoint
            # for as long as the relay runs (#515). Wait half its remaining
            # life instead, which still replaces it while it is valid and
            # keeps the rate at two refreshes per lifetime the server chose;
            # wait the recheck interval when it reports as already expired
            # (a stale store), where the reactive 401 path takes over.
            exp = expiry_getter()
            if exp is not None and exp - leeway - now() <= 0:
                remaining = exp - now()
                if stop.wait(remaining / 2 if remaining > 0 else recheck):
                    return
        except Exception as e:  # noqa: BLE001 — the daemon must never die
            log(f"proactive token refresh error: {e}")
            if stop.wait(recheck):
                return


def _start_proactive_refresh(
    *,
    refresher: Callable[[], dict[str, str] | None] | None,
    expiry_getter: Callable[[], float | None] | None,
    proactive_refresh: bool,
    leeway: float,
    headers: dict[str, str],
    headers_lock: threading.Lock,
    refresh_lock: threading.Lock,
) -> tuple[threading.Thread | None, threading.Event | None]:
    """Start the proactive-refresh daemon, or no-op when not applicable.

    Returns ``(thread, stop_event)`` so the caller can stop and join it in its
    ``finally``, or ``(None, None)`` when disabled (``--no-proactive-refresh``)
    or when there is nothing to refresh (no OAuth: the refresher / expiry getter
    is ``None``).
    """
    if not (proactive_refresh and refresher is not None and expiry_getter is not None):
        return None, None
    stop = threading.Event()
    thread = threading.Thread(
        target=_proactive_refresh_loop,
        kwargs={
            "refresher": refresher,
            "expiry_getter": expiry_getter,
            "leeway": leeway,
            "headers": headers,
            "headers_lock": headers_lock,
            "refresh_lock": refresh_lock,
            "stop": stop,
        },
        daemon=True,
    )
    thread.start()
    return thread, stop


def _stop_proactive_refresh(
    thread: threading.Thread | None, stop: threading.Event | None
) -> None:
    """Signal and briefly join the proactive-refresh daemon in a relay finally.

    Mirrors ``_start_proactive_refresh``; a ``(None, None)`` pair (timer never
    started) is a no-op. The daemon flag guarantees process exit is never blocked
    even if the join times out (the thread may be parked in ``stop.wait`` for up
    to its recheck interval).
    """
    if stop is not None:
        stop.set()
        if thread is not None:
            thread.join(timeout=1.0)


class _ClientListens:
    """Open ``subscriptions/listen`` streams the stdio CLIENT started (#446).

    A modern stdio client (Claude Code 2.1.281+) sends its own
    ``subscriptions/listen``. Its response stream never ends on its own, so
    it cannot go through run()'s single-dispatch consumer, which would then
    never reach the next request. Each one runs on its own daemon thread
    with a dedicated ``httpx.Client``; this registry is how a cancel (the
    stdin reader's out-of-band one, and the consumer's for a listen that
    started after the reader saw the cancel) and run()'s teardown reach it.

    Kept apart from ``_InFlightPost``, which is by design the ONE request a
    cancel may abort. Here closing the CLIENT is correct: it belongs to the
    stream alone and is discarded with it.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[
            Any, tuple[httpx.Client, threading.Event, threading.Thread]
        ] = {}

    def open(
        self,
        req_id: Any,
        client: httpx.Client,
        aborted: threading.Event,
        thread: threading.Thread,
    ) -> bool:
        """Register a stream; False when ``req_id`` already has one open."""
        with self._lock:
            if req_id in self._entries:
                return False
            self._entries[req_id] = (client, aborted, thread)
            return True

    def release(self, req_id: Any, client: httpx.Client) -> None:
        """Drop ``req_id``'s entry if it is still the one ``client`` owns."""
        with self._lock:
            entry = self._entries.get(req_id)
            if entry is not None and entry[0] is client:
                del self._entries[req_id]

    def abort(self, req_id: Any) -> bool:
        """End ``req_id``'s stream (a client cancel); True on a match."""
        with self._lock:
            entry = self._entries.pop(req_id, None)
        if entry is None:
            return False
        entry[1].set()
        entry[0].close()
        return True

    def abort_all(self) -> list[threading.Thread]:
        """End every stream (teardown); returns the threads to join."""
        with self._lock:
            entries = list(self._entries.values())
            self._entries.clear()
        for _client, aborted, _thread in entries:
            aborted.set()
        for client, _aborted, _thread in entries:
            client.close()
        return [thread for _client, _aborted, thread in entries]


def _client_listen_loop(
    client: httpx.Client,
    url: str,
    content: str,
    headers: dict[str, str],
    req_id: Any,
    tracker: "_CancelTracker | None",
    timeout: httpx.Timeout,
    aborted: threading.Event,
    on_exit: Callable[[], None],
    observe: Callable[[str], None] | None = None,
) -> None:
    """Pass one client-originated ``subscriptions/listen`` through (#446).

    Every frame goes to stdout via ``_emit`` unchanged: the ack, the
    notifications and the final response all belong to the client, which
    matches them by its own subscription id. No retry and no reconnect —
    re-listening is the client's decision ("clients MUST re-issue with a
    new request ID" after a broken stream).

    Once ``aborted`` is set (a cancel or teardown) nothing more is
    forwarded. Otherwise exactly one answer under ``req_id`` reaches the
    client: the server's own
    final response, or a synthesized ``-32000`` when the stream ends
    without one (a non-200 status, a transport error, or an abrupt close).
    Synthesized errors skip an id the client already cancelled through the
    non-consuming tracker check ``_drain_pending`` uses.
    """

    def _fail(message: str) -> None:
        if aborted.is_set() or (tracker is not None and tracker.contains(req_id)):
            return
        _write_line(_error_response(message, req_id))

    answered = False
    try:
        with client.stream(
            "POST", url, content=content, headers=headers, timeout=timeout
        ) as resp:
            if resp.status_code != 200:
                _read_bounded(resp, client)
                body = resp.text.strip()
                if aborted.is_set():
                    return
                if body and _is_pure_response_for(body, req_id):
                    _emit(body, tracker)
                else:
                    _fail(f"subscriptions/listen failed: HTTP {resp.status_code}")
                return
            if _is_sse_response(resp):
                for event_type, payload in _iter_sse_events(
                    _iter_sse_lines(_iter_text_bounded(resp, client))
                ):
                    if event_type != "message":
                        continue
                    # A cancel sets ``aborted`` on the reader thread before
                    # the consumer records it in the tracker, so the event
                    # is the only gate that closes that window for frames
                    # already buffered when the stream was closed.
                    if aborted.is_set():
                        return
                    if observe is not None:
                        observe(payload)  # #459: list_changed invalidation
                    _emit(payload, tracker)
                    if _is_pure_response_for(payload, req_id):
                        # The final response ends the listen: stop reading,
                        # so a non-compliant second one is never forwarded.
                        answered = True
                        break
            else:
                _read_bounded(resp, client)
                body = resp.text.strip()
                if body and not aborted.is_set():
                    _emit(body, tracker)
                    answered = _is_pure_response_for(body, req_id)
        if not answered:
            _fail("subscriptions/listen stream ended without a final response")
    except (httpx.HTTPError, RuntimeError) as e:
        # RuntimeError covers httpx.StreamClosed: a cancel or teardown closed
        # this stream's client mid-read, which ``_fail`` then keeps silent.
        if not answered:
            _fail(f"subscriptions/listen stream interrupted: {e}")
    except Exception as e:  # noqa: BLE001 — never crash the gateway
        log(f"internal relay error on client listen {req_id!r}: {e}")
        if not answered:
            _fail("internal relay error")
    finally:
        client.close()
        on_exit()


def run(
    url: str,
    headers: dict[str, str],
    *,
    timeout_connect: float = 10,
    timeout_read: float = 120,
    timeout_write: float = 30,
    tcp_keepalive: bool = True,
    cancel_filter: bool = True,
    normalize_arguments: bool = True,
    token_refresher: Any = None,
    scope_upgrader: Any = None,
    token_expiry_getter: Any = None,
    proactive_refresh: bool = True,
    refresh_leeway: float = 60.0,
    cold_start_login: Any = None,
    reauth_login: Any = None,
    refresh_was_dead: Any = None,
    protocol_era: str = "legacy",
    listen_read_timeout: float = 300.0,
    max_message_size: int = _DEFAULT_MAX_MESSAGE_SIZE,
    mcp_param_headers: str = "modern",
) -> None:
    """Run the stdio-to-HTTP relay loop.

    Reads JSON-RPC messages from stdin, sends them as HTTP POST to the
    remote MCP server, and writes responses to stdout.

    Args:
        url: Remote MCP server URL
        headers: HTTP headers to send with each request
        timeout_connect: Connection timeout in seconds
        timeout_read: Read timeout in seconds
        timeout_write: Write timeout in seconds
        tcp_keepalive: When True (default), enable TCP keepalive on the
            underlying socket to detect half-open connections at the
            network layer. See ``_tcp_keepalive_socket_options`` for
            platform-specific tuning (#9).
        cancel_filter: When True (default), track ids from
            ``notifications/cancelled`` seen on stdin and drop any late
            upstream JSON-RPC response carrying one of those ids before
            it reaches stdout. Enforces the MCP cancellation spec's
            receiver-side SHOULD on behalf of non-compliant servers and
            shields the downstream client from canceller-side bugs such
            as anthropics/claude-code#51073. Disable (``False``) only
            when debugging raw upstream traffic.
        normalize_arguments: When True (default), rewrite a ``tools/call``
            request whose ``params.arguments`` is ``null`` to ``{}`` before
            forwarding, so strict servers that reject the null form
            (modelcontextprotocol/typescript-sdk#2012) accept the call.
            Disable (``False``) to forward the client request verbatim.
        token_refresher: Optional callable that returns updated headers
            on successful token refresh, or None on failure. Called when
            the server returns HTTP 401.
        scope_upgrader: Optional callable invoked when the server
            returns HTTP 403 with a ``Bearer error="insufficient_scope"``
            challenge. It receives the scope string from the challenge
            and returns updated headers containing a broader-scope
            token, or None on failure (RFC 9470 step-up authorization;
            cf. anthropics/claude-code#44652).
        token_expiry_getter: Optional callable returning the cached
            token's ``expires_at`` (Unix seconds) or None. Drives the
            proactive-refresh timer's wake schedule; the caller backs it
            with ``token_store.load_token`` so each read picks up the
            latest persisted expiry.
        proactive_refresh: When True (default), run a background timer
            that refreshes the token at ``expires_at - refresh_leeway``
            using ``token_refresher``, independent of request flow. This
            keeps a long --oauth session alive against gateways that
            signal expiry as an HTTP 200 tool-error rather than a 401
            (e.g. Atlassian's MCP gateway; #242). No-op without
            ``token_refresher`` / ``token_expiry_getter`` (i.e. no OAuth).
        refresh_leeway: Seconds before ``expires_at`` at which the
            proactive timer refreshes (default 60).
        cold_start_login: Optional callable that runs the interactive OAuth
            flow and returns updated headers (with Authorization) on success,
            or None on failure. When set (``--oauth-eager`` with a cold cache),
            the relay answers ``initialize`` locally and gates other methods
            while ``cold_start_login`` runs on a background thread, then lifts
            the gate and emits ``list_changed`` so the client fetches the
            now-available lists — so a long OAuth flow does not blow the
            client's initialize timeout (#296). Streamable HTTP only.
            Ignored (a warning is logged and cold-start is disabled) when
            ``protocol_era`` resolves to ``"modern"``: cold-start's
            ``_reinitialize`` sends a legacy ``initialize`` handshake to
            establish a session, which is meaningless on a path with no
            sessions at all (#270 Phase 1).
        reauth_login: Optional callable like ``cold_start_login`` but taking
            the rejected ``Authorization`` value, run on a background thread
            when a 401's refresh fails because the grant is dead (#471; see
            ``_Reauthorizer``). Needs
            ``refresh_was_dead`` and ``token_refresher``; any of the three
            None keeps today's "authentication failed".
        refresh_was_dead: Optional callable: did ``token_refresher``'s last
            failure prove the grant dead (as opposed to transient)?
        protocol_era: One of ``"legacy"`` (default), ``"modern"``, or
            ``"auto"``. ``"legacy"`` is today's behaviour — the initialize
            handshake, ``Mcp-Session-Id`` tracking, and 401/403/404 recovery,
            completely unchanged (spec rev 2025-06-18 and earlier; this is
            the default specifically so an unmodified deployment's wire
            traffic never changes — see #270). ``"modern"`` forces the spec
            rev 2026-07-28 path unconditionally: no initialize handshake (the
            local stdio client's own ``initialize``/``notifications/initialized``
            are intercepted and answered/swallowed locally), no
            ``Mcp-Session-Id``, per-request ``Mcp-Method``/``Mcp-Name``
            headers and ``_meta`` (protocol version, client capabilities,
            optionally clientInfo/logLevel) on every POST. ``"auto"`` runs a
            one-shot ``server/discover`` probe before the stdin loop starts
            (``_probe_protocol_era``) and picks whichever path the probe
            indicates — this costs one extra HTTP request at startup
            compared to a pinned era, which is why it is NOT the default (see
            ``_probe_protocol_era``'s docstring for the exact classification
            rules per HTTP status).
        listen_read_timeout: Read timeout (seconds, > 0) for the modern
            era's relay-originated ``subscriptions/listen`` POST stream
            (#270 Phase 2 PR A — see ``_listen_stream_loop``). Applied as a
            per-request override on that stream only, so ``timeout_read``
            still governs every ordinary request; a quiet-but-healthy
            listen stream (servers are only encouraged to send keep-alive
            comments) must not be classified as dropped by the ordinary
            read timeout. No effect on the legacy era. Default 300, like
            ``run_sse``'s SSE read timeout — but 0 (= disable) is NOT
            honored here: the spec says clients SHOULD always enforce a
            maximum timeout, and the CLI flag (``--listen-read-timeout``)
            rejects 0 by construction.
        max_message_size: Cap in bytes on a single upstream response body
            (JSON or cumulative SSE stream) this relay will buffer before
            parsing it (#416, CWE-770) — a malicious or misbehaving MCP
            server otherwise has no limit on how much memory a single
            oversized response can make the relay allocate. Default 10 MiB
            (``_DEFAULT_MAX_MESSAGE_SIZE``); ``0`` disables the cap. On
            trip, the in-flight request gets one synthesized JSON-RPC error
            (never retried — an oversized response is deterministic, not
            transient) and long-lived streams (the legacy SSE reader, the
            modern era's ``subscriptions/listen``) reconnect like any other
            dropped connection. See ``--max-message-size``.
        mcp_param_headers: ``x-mcp-header`` → ``Mcp-Param-{Name}``
            mirroring (spec rev 2026-07-28, SEP-2243, #459). ``"modern"``
            (default) mirrors on a session that resolved to the modern era:
            ``tools/list`` responses teach a ``_ToolHeaderCache`` (tools with
            an invalid annotation are dropped from what the client sees),
            every ``tools/call`` carries the headers, and a ``-32020`` for
            the call triggers one re-list and one retry. ``"always"`` does
            the same on a legacy session too (opt-in; a server such as
            GitHub's hosted one requires the headers there). ``"off"``
            disables all of it.

    Limitation — JSON-RPC batches: a top-level array (a batch) is
    treated like a notification for error synthesis. ``_extract_id_and_presence``
    returns ``has_id=False`` for any non-object line, so if a batch's POST fails
    upstream (transport exhaustion, an empty 200, a >=400, or a non-compliant
    202), NO JSON-RPC error is synthesized and any requests-with-ids INSIDE the
    batch are left unanswered — a silent hang rather than a per-id error. This
    mirrors the cancel-filter's deliberate batch exemption: synthesizing an
    ``id:null`` error for a batch would itself violate JSON-RPC, and MCP removed
    batching in spec rev 2025-06-18, so the exposure is minimal. A single
    (non-batch) request always gets a synthesized error on the same failures.

    Limitation — modern discover state and the one-shot reseed retry (#350
    review rounds 3 + 4 + 9): the ``server/discover`` probe that seeds
    ``modern_state.server_info`` / ``capabilities`` / ``supported_versions``
    runs BEFORE the stdin loop starts (see above), which is necessarily
    before the local client has sent its own ``initialize`` — so the probe
    always advertises ``clientCapabilities: {}`` (see
    ``_build_discover_probe_request``). If the remote gates
    ``server/discover`` itself on a real client capability (returning the
    recognized-modern error ``-32021``
    ``MissingRequiredClientCapabilityError``), the probe still correctly
    classifies the era as ``modern`` (see ``_probe_protocol_era``) but
    seeds NOTHING — and a remote can just as well answer the probe
    successfully with ``serverInfo``/``supportedVersions`` while filtering
    ``capabilities`` down to ``{}`` against that placeholder (round 9,
    finding 9-2). Round 3 documented that outcome as a tolerable
    under-report; round 4 established it is NOT merely cosmetic — the
    lifecycle spec says both parties "MUST ... Only use capabilities that
    were successfully negotiated", so a compliant local client told
    ``capabilities: {}`` never issues ``tools/list``/``resources``/
    ``prompts`` requests at all. The fix is a NARROW retry the round-3
    analysis never evaluated (it rejected only an unconditional
    every-session second probe): when the local client's ``initialize``
    arrives with non-empty capabilities of its own and the startup probe
    left ``capabilities`` empty (round 4 required ALL discover state
    empty; round 9 widened the trigger to the one field the placeholder
    can plausibly distort), discovery is re-run
    exactly ONCE with the client's now-known real
    ``clientCapabilities``/``clientInfo`` in ``params._meta``, before the
    ``InitializeResult`` is synthesized (``_reseed_discover_probe``, hooked
    in via ``_handle_modern_special_method``'s ``discover_retry``) —
    preserving any identity/version state the startup probe already
    seeded (``_seed_modern_state_from_discover`` never erases). Cost:
    zero on the common already-seeded path; one extra round-trip only on
    the rare empty-capabilities path. It cannot loop
    (``modern_state.discover_retry_attempted`` is latched before the
    attempt, so a failed retry or a client re-``initialize`` never probes
    again) and cannot race (it runs synchronously on the stdin loop
    thread, before any other dispatch). RESIDUAL limitations: if the
    reseed retry ALSO fails, the synthesized result degrades exactly as
    round 3 documented — honest-unknown ``serverInfo`` placeholder, empty
    capabilities, an under-report that never over-claims — and the
    operator escapes remain fixing the upstream's discover-gating or
    pinning ``--protocol-era legacy``. And a remote that returns a
    NON-empty but capability-FILTERED subset against the placeholder is
    still not re-probed: from this side it is indistinguishable from a
    remote reporting its true capabilities, and detecting it would take
    exactly the unconditional every-session second probe round 3 rejected
    on cost — a knowingly-accepted under-report, never an over-claim.
    Acceptance criterion #3 (#270:
    headers/session/byte-identity) is unaffected: the legacy path never
    runs any of this.

    MRTR (``resultType: "input_required"``, SEP-2322) — #270 Phase 2 PR C:
    a modern upstream that needs client input mid-request replaces the
    real result with an ``InputRequiredResult`` the client must answer by
    re-issuing the request with ``inputResponses``. A 2025-era stdio
    client knows only the server-INITIATED sampling/elicitation/roots
    requests MRTR replaced, so Phase 1 forwarded such a result verbatim
    and the client misread it as an oddly-shaped success. The relay now
    BRIDGES the two patterns, on the three methods the spec allows the
    result on (``tools/call`` / ``resources/read`` / ``prompts/get``):
    the result is swallowed, its ``inputRequests`` entries are minted as
    ordinary server-initiated requests on stdout under
    ``mcp-stdio/mrtr/<seq>/<key>`` ids (``<seq>.<n>/<key>`` in a later
    round, n being the number of rounds before it), the client's answers are
    collected, and the ORIGINAL request is re-POSTed with
    ``inputResponses`` plus a value-exact ``requestState`` echo under a
    fresh id (the spec requires the retry id to differ). The final result
    is re-keyed to the client's own id on the way out. Multi-round works;
    a ``requestState``-only result re-POSTs immediately.

    Bounds and fallbacks, all of which answer the client rather than
    hanging it: 32 rounds per transaction (a ``requestState``-only loop
    needs no user involvement at all, so it is the hostile-server case),
    256 pending transactions (a hard count, never a TTL — a TTL races the
    human at the dialog), a clean JSON-RPC error for anything unbridgeable
    (an undeclared capability, ``mode: "url"``, tool-augmented sampling, an
    unknown request kind, a client error on a minted id), and rejection of
    a client id that still owns a pending transaction. A cancel for the
    client's id drops the transaction and cancels the outstanding minted
    requests downstream. On any method OTHER than the three above the spec
    forbids the result outright ("Servers MUST NOT send InputRequiredResult
    responses on any other client requests"), so it keeps the
    verbatim-forward behavior rather than being swallowed by a path that
    cannot legitimately see it. The ordinary tools/resources/prompts flows
    are unaffected (their 2026 result shapes are additive-only — see
    ``_handle_modern_special_method``).

    Cancelling an in-flight retry POST IS bridged (#270 Phase 2 PR D):
    the stdin reader thread closes the published response, which is the
    cancellation signal on this transport, and ``_mrtr_run_retry``
    returns without purging or answering so the queued cancel line drives
    the purge and the downstream minted cancels exactly once. Nothing is
    translated upstream — see ``_mrtr_handle_cancel``.

    ``MCP_STDIO_MRTR_STRIP=1`` restores the pre-bridge advertisement
    filter, withdrawing the relay's invitation for MRTR from a compliant
    server. It does not disable the bridge (see ``_MRTR_STRIP_ENV``).
    """

    # Graceful shutdown on SIGTERM/SIGINT
    def _shutdown(signum: int, _: Any) -> None:
        log(f"received signal {signum}, shutting down")
        sys.exit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    log(f"connecting to {redact_url(url)}")

    session_id: str | None = None
    # Negotiated MCP protocol version, captured from the InitializeResult and
    # injected as MCP-Protocol-Version on every subsequent request (spec rev
    # 2025-06-18). Streamable HTTP only — see _looks_like_initialize.
    protocol_version: str | None = None
    tracker: _CancelTracker | None = _CancelTracker() if cancel_filter else None
    client = httpx.Client(
        headers=_ACCEPT_ENCODING_IDENTITY,
        transport=_make_httpx_transport(tcp_keepalive=tcp_keepalive),
        timeout=httpx.Timeout(
            connect=timeout_connect,
            read=timeout_read,
            write=timeout_write,
            pool=10,
        ),
    )
    # See _MAX_MESSAGE_SIZE_ATTR: stashed on the client rather than
    # threaded as a parameter through every resp.read()/resp.iter_text()
    # call site between here and _post_and_stream/_post_probe/etc.
    setattr(client, _MAX_MESSAGE_SIZE_ATTR, max_message_size)

    # ``run``'s own request handling is single-threaded (the modern era's
    # stdin reader, #270 PR D, only enqueues — it never prepares or sends a
    # request), but the proactive-refresh daemon
    # (when enabled) mutates ``headers`` concurrently. ``headers_lock`` serialises
    # every read/write of the shared ``headers`` object; ``refresh_lock`` serialises
    # the timer's refresh against the reactive 401 refresh so the two never race
    # the AS's refresh-token rotation. Both are uncontended when the timer is off.
    headers_lock = threading.Lock()
    refresh_lock = threading.Lock()
    reauthorizer = (
        _Reauthorizer(
            login=reauth_login,
            refresh_was_dead=refresh_was_dead,
            headers=headers,
            headers_lock=headers_lock,
        )
        if reauth_login is not None
        and refresh_was_dead is not None
        and token_refresher is not None
        else None
    )

    # Resolve the protocol era BEFORE the stdin loop starts (#270 Phase 1).
    # "legacy" (the default) does NOTHING here — zero extra network traffic,
    # zero new state — so an unmodified deployment's wire bytes are
    # untouched (acceptance criterion #3). "modern" and "auto" both run the
    # server/discover probe: "modern" to SEED modern_state (serverInfo /
    # capabilities / supportedVersions for the synthesized InitializeResult)
    # while forcing the era regardless of what the probe reports; "auto" to
    # additionally CLASSIFY the era from the probe's outcome
    # (_probe_protocol_era). This is why "auto" is opt-in rather than the
    # default: it costs one extra POST at startup that a pinned era does not.
    modern_state = _ModernState()

    def _probe_auth_recovery(resp: httpx.Response) -> dict[str, str] | None:
        """Recover credentials for a 401/403 at PROBE time (#350 round 4).

        Mirrors the stdin loop's own recovery ladder — 401 -> token refresh,
        403 + parseable ``insufficient_scope`` challenge -> RFC 9470 step-up
        — so an auth challenge to the era-detection probe is repaired with
        the SAME machinery a real dispatch would use, instead of being
        misread as protocol evidence for "legacy". Returns the full updated
        header set on success (``_probe_protocol_era`` rebuilds the probe
        from it and retries once) or ``None`` to decline (probe falls back
        to the conservative legacy classification, unchanged behavior).

        Thread-safety: at STARTUP-probe time this runs before the
        proactive-refresh daemon and the cold-start thread are started
        (both are created further down), so nothing else can hold
        ``refresh_lock`` yet. But the same callback is ALSO invoked later
        in the session by the one-shot discover reseed (#350 review round
        8, finding 8-2 — ``_discover_reseed`` below, called from the stdin
        loop's ``initialize`` handling), at which point the daemon MAY be
        live: taking ``refresh_lock`` is then load-bearing, not stylistic.
        BOTH recovery stages serialise against the daemon's rotation under
        that one lock (#350 review round 10, finding 10-2 — round 8 locked
        only the 401 refresh; the 403 ``scope_upgrader`` ran bare, so a
        step-up racing the timer's refresh could fail the refresh
        mid-rotation, or let an old-scope refreshed token overwrite the
        just-upgraded credentials in the shared ``headers``). The recovered
        headers are merged into the SHARED ``headers`` dict (under
        ``headers_lock``) so the whole session (not just the probe retry)
        proceeds with the recovered credentials.
        """
        if resp.status_code == 401 and token_refresher is not None:
            log("protocol-era probe: 401, attempting token refresh")
            with refresh_lock:
                new_headers = token_refresher()
            if new_headers:
                with headers_lock:
                    headers.update(new_headers)
                    return dict(headers)
            log("protocol-era probe: token refresh failed")
            return None
        if resp.status_code == 403 and scope_upgrader is not None:
            required_scope = _parse_www_authenticate_scope(
                resp.headers.get("www-authenticate")
            )
            if required_scope is not None:
                log(
                    f"protocol-era probe: 403 insufficient_scope "
                    f"(required: {required_scope}), attempting step-up"
                )
                # Same lock as the 401 branch (#350 review round 10,
                # finding 10-2): the discover reseed can invoke this while
                # the proactive-refresh daemon is live, and an unserialised
                # step-up races the timer's token rotation — see the
                # docstring's thread-safety note.
                with refresh_lock:
                    new_headers = scope_upgrader(required_scope)
                if new_headers:
                    with headers_lock:
                        headers.update(new_headers)
                        return dict(headers)
                log("protocol-era probe: step-up authorization failed")
            return None
        return None

    if protocol_era == "modern":
        era = "modern"
        with headers_lock:
            probe_headers = dict(headers)
        _, discover_result = _probe_protocol_era(
            client, url, probe_headers, auth_recovery=_probe_auth_recovery
        )
        _seed_modern_state_from_discover(modern_state, discover_result)
        log("protocol era: modern (forced via --protocol-era)")
    elif protocol_era == "auto":
        with headers_lock:
            probe_headers = dict(headers)
        era, discover_result = _probe_protocol_era(
            client, url, probe_headers, auth_recovery=_probe_auth_recovery
        )
        _seed_modern_state_from_discover(modern_state, discover_result)
        log(f"protocol era: {era} (auto-detected)")
    else:
        era = "legacy"

    # #459: x-mcp-header -> Mcp-Param-{Name} mirroring. Resolved once, here,
    # after the era. `modern` (default) mirrors only on the modern era;
    # `always` also on a legacy session (servers such as GitHub's hosted one
    # require the headers there) — the one deliberate exception to the
    # legacy freeze, and opt-in. Otherwise None: every hook below stays
    # uninstalled and the legacy wire byte-identical.
    mirroring = mcp_param_headers == "always" or (
        mcp_param_headers == "modern" and era == "modern"
    )
    tool_cache = _ToolHeaderCache() if mirroring else None

    # --- modern era: true cancellation (#270 Phase 2 PR D) ---
    # The single cell a stdin cancel can act on, created ONLY on the modern
    # era: `None` on legacy means every `abort`/`publish_response` argument
    # below stays `None`, which restores `_post_and_stream` byte for byte
    # and leaves the legacy wire untouched (acceptance criterion #3). On
    # legacy a `notifications/cancelled` keeps being forwarded upstream as
    # an ordinary POST while the cancel tracker drops the late response —
    # spec-compliant with the 2025-06-18 SHOULDs and deliberately unchanged.
    in_flight = _InFlightPost() if era == "modern" else None
    # #446: subscriptions/listen streams a modern stdio client opened itself.
    client_listens = _ClientListens() if era == "modern" else None

    # The stdin handoff itself (§3.1/§3.2), started HERE — at era
    # resolution, before the loop's first iteration — and only on the
    # modern era. Early and once, so the whole session has ONE input
    # regime: a cancel of the FIRST request must already be observable,
    # and a direct-read -> queued transition state would multiply cases
    # for no benefit. Straight-line code executed once is the one-shot
    # spawn latch (PR A's `_ListenStream.thread` idiom, degenerate here).
    #
    # The era gate is not cosmetic. On legacy the loop below keeps the
    # literal synchronous `for line in sys.stdin:` — zero threads, zero
    # new per-line calls — so acceptance criterion #3 holds by
    # construction including TIMING: an eager legacy-side `tracker.add`
    # would make a cancel that today lands after a completed response
    # start dropping that response mid-stream, a real observable change.
    stdin_lines: "queue.SimpleQueue[Any] | None" = None
    stdin_reader: threading.Thread | None = None
    if era == "modern":
        # Unbounded by construction — `SimpleQueue` has no `maxsize`
        # parameter at all (§3.7). A cap that blocked the reader would
        # reinstate the exact deafness this PR removes; real clients await
        # their responses, and unlike `_MRTR_MAX_TXNS` there is no
        # two-responses-for-one-id hazard here to bound against.
        stdin_lines = queue.SimpleQueue()

        def _reader_cancel(cancel_id: Any) -> None:
            """Abort the in-flight POST a stdin cancel names (§3.1, step 2).

            The ONLY out-of-band action the reader thread ever takes, and
            the only thing on it that touches relay state at all: the
            line itself is still enqueued afterwards, unchanged and in
            order, so `tracker.add` and `_mrtr_handle_cancel` run on the
            consumer exactly as before.

            Closing the published response IS the cancellation on this
            transport — "Closing the SSE response stream MUST be treated
            by the server as cancellation of that request. … The server
            SHOULD stop work on the cancelled request as soon as
            practical and MUST NOT send any further messages for it."
            Nothing is POSTed upstream: a `notifications/cancelled` is
            neither "required or expected" here and a v2 server may
            legally reject it (python-sdk answers 400). Note the spec
            gives no rollback guarantee — abort means "stop waiting", not
            "undo".

            A miss is the common case (a cancel for a request that
            already finished, or for one that never blocked) and is a
            silent no-op: the queued line still reaches the tracker and
            the MRTR bridge, which is where a late-response drop and a
            transaction purge belong.
            """
            if in_flight is not None and in_flight.abort_if_matches(cancel_id):
                log(f"cancelling id {cancel_id!r}: closing the in-flight upstream POST")
            if client_listens is not None and client_listens.abort(cancel_id):
                log(f"cancelling id {cancel_id!r}: closing the client's listen stream")

        stdin_reader = threading.Thread(
            target=_stdin_reader_loop,
            kwargs={"lines": stdin_lines, "on_cancel": _reader_cancel},
            name=_STDIN_READER_THREAD_NAME,
            daemon=True,
        )
        stdin_reader.start()

    if era == "modern" and cold_start_login is not None:
        # _cold_start_loop's _reinitialize sends a legacy `initialize`
        # handshake to establish a session — meaningless on a path with no
        # sessions at all. Disable rather than silently sending a legacy
        # handshake to a modern remote.
        log(
            "cold-start (--oauth-eager) is not supported on the modern "
            "protocol era; disabling cold-start for this session"
        )
        cold_start_login = None

    param_seq = 0

    def _refresh_tool_header_cache(
        abort: "threading.Event | None", client_line: str | None
    ) -> bool:
        """Re-list tools for the -32020 rung (#459); True when committed.

        A relay-minted `tools/list` under `_PARAM_ID_PREFIX` — on the modern
        era `_meta`-carrying (a strict modern server rejects a body without
        it); on a legacy session (`--mcp-param-headers always`) a plain
        2025-era request with the session's headers, whose rotated
        `Mcp-Session-Id` is adopted like any other successful response —
        following
        `nextCursor` up to `MAX_LIST_PAGES`. `_post_parsed` returns the
        answer instead of emitting it, so the client never sees it; frames
        interleaved on that stream are the client's and are emitted as
        usual. The catalog is committed only if no `tools/list_changed`
        invalidated the cache meanwhile (`generation`); otherwise the cache
        stays empty and the caller does not retry.

        ``client_line`` is the rejected call of a #446 modern stdio client
        (None for a legacy client's): its `io.modelcontextprotocol/*` `_meta`
        (that client's own version and capabilities — a catalog may depend
        on them) rides the re-list; otherwise (modern era) the relay's own
        `_inject_modern_meta`.
        """
        nonlocal param_seq, session_id
        assert tool_cache is not None
        client_meta = _modern_client_meta(client_line) if client_line else None
        generation = tool_cache.generation
        tools: list[Any] = []
        cursor: Any = None
        complete = False
        for _page in range(MAX_LIST_PAGES):
            if _abort_requested(abort):
                return False
            param_seq += 1
            minted_id = f"{_PARAM_ID_PREFIX}{param_seq}"
            params: dict[str, Any] = {} if cursor is None else {"cursor": cursor}
            request = {
                "jsonrpc": "2.0",
                "id": minted_id,
                "method": "tools/list",
                "params": params,
            }
            if client_meta is not None:
                params["_meta"] = dict(client_meta)
                minted = json.dumps(request)
            elif era == "modern":
                minted = _inject_modern_meta(json.dumps(request), modern_state)
            else:  # a legacy session (`always`): a plain 2025-era request
                minted = json.dumps(request)
            parsed, stream = _post_parsed(
                client,
                url,
                minted,
                _prepare_headers(minted),
                minted_id,
                tracker=tracker,
                has_id=True,
                emit_error_on_failure=False,
                observe=tool_cache.observe,
            )
            # run()'s loop adopts a rotated id only from a non-error answer;
            # for this request (it has an id) that means a 200. The next page
            # and the retried call then carry it instead of a stale one.
            if (
                era == "legacy"
                and stream is not None
                and stream.status_code == 200
                and stream.session_id
            ):
                session_id = stream.session_id
            if stream is None or stream.status_code != 200 or parsed is None:
                log("re-list for Mcp-Param headers failed; not retrying the call")
                return False
            result = parsed.get("result")
            page = result.get("tools") if isinstance(result, dict) else None
            if not isinstance(page, list):
                log("re-list for Mcp-Param headers returned no tools; not retrying")
                return False
            tools.extend(page)
            cursor = result.get("nextCursor")
            if not cursor:
                complete = True
                break
        _, committed = tool_cache.learn(tools, complete=complete, generation=generation)
        if not committed:
            log("tool list changed during the Mcp-Param re-list; not retrying")
            return False
        return True

    def _make_tools_list_hook(
        rid: Any, *, from_start: bool = False
    ) -> Callable[[str], str]:
        """Hook for a streamed ``tools/list`` answer to ``rid`` (#459).

        Teaches ``tool_cache`` and drops tools whose ``x-mcp-header``
        annotations are invalid. A page is partial (``learn`` keeps unseen
        tools) unless ``from_start`` — the request carried no cursor — and
        the answer has no ``nextCursor``: then it is the whole catalog and
        replaces the cache. Returns the ORIGINAL payload whenever nothing
        was dropped, so a clean catalog reaches the client byte for byte;
        never returns None.
        """

        generation = tool_cache.generation if tool_cache is not None else None

        def hook(payload: str) -> str:
            if tool_cache is None or '"tools"' not in payload:
                return payload
            try:
                msg = json.loads(payload)
            except (json.JSONDecodeError, ValueError, RecursionError):
                return payload
            if not isinstance(msg, dict) or "id" not in msg:
                return payload
            if msg["id"] != rid or type(msg["id"]) is not type(rid):
                return payload
            result = msg.get("result")
            tools = result.get("tools") if isinstance(result, dict) else None
            if not isinstance(tools, list):
                return payload
            complete = from_start and not result.get("nextCursor")
            kept, _ = tool_cache.learn(tools, complete=complete, generation=generation)
            if kept is tools:
                return payload
            result["tools"] = kept
            return json.dumps(msg)

        return hook

    def _param_decls_for(line: str) -> tuple[_McpParamDecl, ...] | None:
        """The cached declarations for a ``tools/call`` line's tool (#459).

        None when mirroring is off or ``line`` is not a ``tools/call`` —
        ``_prepare_headers`` then falls back to its own lookup.
        """
        if tool_cache is None or not _is_method(line, "tools/call"):
            return None
        try:
            params = json.loads(line).get("params")
        except (json.JSONDecodeError, ValueError, RecursionError, AttributeError):
            return None
        name = params.get("name") if isinstance(params, dict) else None
        return tool_cache.declarations_for(name)

    def _mcp_param_headers_for(
        line: str, param_decls: tuple[_McpParamDecl, ...] | None
    ) -> dict[str, str]:
        """``Mcp-Param-*`` for a ``tools/call`` line (#459); ``{}`` otherwise.

        Parsed whenever mirroring is on: a substring pre-gate would miss a
        serializer that escapes ``/`` (``"tools\\/call"``).
        """
        # "call" survives JSON's "/" escaping; a line with any "\u" escape
        # (which could spell the method otherwise) is always parsed.
        if tool_cache is None or ("call" not in line and "\\u" not in line):
            return {}
        try:
            msg = json.loads(line)
        except (json.JSONDecodeError, ValueError, RecursionError):
            return {}
        if not isinstance(msg, dict) or msg.get("method") != "tools/call":
            return {}
        params = msg.get("params")
        if not isinstance(params, dict):
            return {}
        decls = (
            param_decls
            if param_decls is not None
            else tool_cache.declarations_for(params.get("name"))
        )
        return _build_mcp_param_headers(decls, params.get("arguments"))

    def _prepare_headers(
        line: str, *, param_decls: tuple[_McpParamDecl, ...] | None = None
    ) -> dict[str, str]:
        """Build per-request headers for ``line``.

        LEGACY era (the ``else`` branch below): session + protocol version,
        completely UNCHANGED from pre-#270 — this is the code that makes
        acceptance criterion #3 ("byte-identical" wire bytes against a
        legacy remote) hold structurally rather than by assertion. ``line``
        is ignored on this branch, except under ``--mcp-param-headers
        always`` (#459), which applies the same ``Mcp-Param-*`` block as the
        modern branch: opt-in, it ADDS headers only for a ``tools/call``
        whose tool declared ``x-mcp-header``, and — the one change on every
        request it forwards — drops any ``Mcp-Param-*`` pinned with ``-H``
        (a pinned value must not ride on a request that derives none;
        ``off`` keeps it). The relay's own re-initialize handshakes (404
        recovery, cold-start) do not go through here and are unchanged.

        MODERN era: per spec rev 2026-07-28 there is no ``Mcp-Session-Id`` at
        all (the relay's own ``session_id`` never gets set on this path — see
        run()'s three session-adoption sites, all additionally gated on
        ``era == "legacy"``); instead every request carries
        ``MCP-Protocol-Version`` (the negotiated modern version, from
        ``modern_state.negotiated_version``) plus THIS request's
        ``Mcp-Method``/``Mcp-Name`` (``_mcp_request_headers``, mirroring
        ``_extract_method_and_name``).

        Both branches drop any case-variant the operator pinned via ``-H``
        before re-adding the relay's own value, so httpx never serialises two
        header lines for the same field — a strict server treats these as
        singleton fields and would reject or mis-select. This unconditional
        strip-then-(maybe)-add applies to ``Mcp-Method``/``Mcp-Name`` exactly
        like it already does to ``Mcp-Session-Id``/``MCP-Protocol-Version``:
        an operator-pinned value is dropped regardless of whether THIS
        request derives a replacement (#350 review finding 3). Deriving no
        replacement — e.g. ``Mcp-Name`` on ``tools/list``, which has no
        ``params.name`` to mirror — must leave the header ABSENT, not
        leak a stale pinned value the request body no longer corroborates
        (Streamable HTTP "Server Validation": "Parameter not in arguments ->
        Client MUST omit the header"). A batch/methodless line similarly
        must not carry a stale pinned ``Mcp-Method`` — it ends up with NO
        ``Mcp-Method`` header at all, which is itself non-compliant with
        "Required For: All requests" (MCP removed batching in spec rev
        2025-06-18, so this is legacy-batch dead code territory; inventing
        a synthetic method value for a line with none would be worse than
        omitting the header).

        ``Mcp-Param-{Name}`` (#459, whenever mirroring is on: the modern era
        by default, a legacy session too under ``always``): every
        pinned ``mcp-param-*`` is dropped by the same rule, then a
        ``tools/call`` gets the headers its tool's ``x-mcp-header``
        declarations derive from its ``arguments`` — from
        ``tool_cache``, or from ``param_decls`` when the caller pins them
        (an MRTR continuation reuses the set its opening call was sent
        with). Under ``--mcp-param-headers off`` a pinned ``Mcp-Param-*``
        rides untouched.
        """
        with headers_lock:
            h = dict(headers)
        if era == "modern":
            h = {k: v for k, v in h.items() if k.lower() != "mcp-session-id"}
            h = {k: v for k, v in h.items() if k.lower() != "mcp-protocol-version"}
            # #446: a modern stdio client's own `_meta` version goes out
            # untouched, so the header must mirror it, not the relay's
            # negotiated one — a mismatch is a -32020 HeaderMismatch.
            _, client_version = _client_meta_protocol_version(line)
            if client_version is not None and _is_header_safe_ascii(client_version):
                h["MCP-Protocol-Version"] = client_version
            else:
                h["MCP-Protocol-Version"] = (
                    modern_state.negotiated_version or _MODERN_PROTOCOL_VERSION_DEFAULT
                )
            h = {k: v for k, v in h.items() if k.lower() != "mcp-method"}
            h = {k: v for k, v in h.items() if k.lower() != "mcp-name"}
            mcp_headers = _mcp_request_headers(line)
            if "Mcp-Method" in mcp_headers:
                h["Mcp-Method"] = mcp_headers["Mcp-Method"]
            if "Mcp-Name" in mcp_headers:
                h["Mcp-Name"] = mcp_headers["Mcp-Name"]
        else:
            # session_id / protocol_version are mutated only by this (main)
            # thread, so they need no lock; only the shared ``headers``
            # object is contended.
            if session_id:
                h = {k: v for k, v in h.items() if k.lower() != "mcp-session-id"}
                h["Mcp-Session-Id"] = session_id
            if protocol_version:
                h = {k: v for k, v in h.items() if k.lower() != "mcp-protocol-version"}
                h["MCP-Protocol-Version"] = protocol_version
        # #459, both eras: tool_cache exists on the modern era by default and
        # on a legacy session only under `--mcp-param-headers always`.
        if tool_cache is not None:
            h = {k: v for k, v in h.items() if not k.lower().startswith("mcp-param-")}
            h.update(_mcp_param_headers_for(line, param_decls))
        return h

    def _discover_reseed() -> None:
        """One-shot discover reseed hook for the modern initialize branch.

        Snapshots the SHARED ``headers`` fresh per invocation (under
        ``headers_lock``) so credentials refreshed since startup — by the
        probe-time recovery above or the proactive-refresh daemon — are
        honored, then delegates to ``_reseed_discover_probe`` (#350 review
        round 4) with the SAME ``_probe_auth_recovery`` the startup probe
        used (#350 review round 8, finding 8-2): a token that expired
        between the ``-32021``-gated startup probe and the local
        ``initialize`` would otherwise 401 this one-shot reseed and
        permanently synthesize empty capabilities. Once-only/never-loops is
        enforced by the caller (``_handle_modern_special_method`` latches
        ``modern_state.discover_retry_attempted`` first), and it runs
        synchronously on the stdin loop thread, so no dispatch can race it.
        """
        with headers_lock:
            snapshot = dict(headers)
        _reseed_discover_probe(
            client, url, snapshot, modern_state, auth_recovery=_probe_auth_recovery
        )

    # --- modern era: MRTR bridge (#270 Phase 2 PR C) ---
    # ARRANGED here (era-resolution scope) rather than inside the stdin
    # loop for the reason design change 7 names: a retry POST is fired
    # from a LATER stdin line (the one carrying the client's last minted
    # response), and the loop's own ``_dispatch`` closure would capture
    # THAT line's ``req_id`` — the minted id — instead of the id the
    # client is waiting on. Everything MRTR re-POSTs therefore goes
    # through this scope, with the client's original id passed
    # explicitly. The legacy era never reaches any of it: the only call
    # sites are inside `era == "modern"` branches (acceptance criterion
    # #3).
    # Pending transactions, keyed by the id the local client is waiting on
    # (N), plus a flat index from every outstanding minted id back to
    # ``(N, key)``. Two maps rather than one scan: the stdin hot path looks
    # a response id up once, and the id it carries is the ONLY correlation
    # the client sends back. Plain dicts, no lock — run()'s stdin loop
    # dispatches one line at a time on both eras (see ``_ModernState``'s
    # note: #270 PR D's reader thread enqueues lines, it never indexes
    # these maps) and the listen threads never touch them either.
    mrtr_txns: dict[Any, dict[str, Any]] = {}
    mrtr_minted: dict[Any, tuple[Any, str]] = {}
    # Monotonic transaction counter feeding the minted-id namespace. Never
    # reused within a session, so a stale client response for a dropped
    # transaction can never be mistaken for a live one.
    mrtr_seq = 0

    def _mrtr_purge(client_id: Any) -> dict[str, Any] | None:
        """Drop a transaction and every minted id it still owns.

        Returns the dropped transaction (or None). Purging BOTH maps in
        one place is what keeps a half-dropped transaction impossible: an
        orphan ``mrtr_minted`` entry would route a later client response
        into a transaction that no longer exists.
        """
        txn = mrtr_txns.pop(client_id, None)
        if txn is None:
            return None
        for minted_id in txn["minted"]:
            mrtr_minted.pop(minted_id, None)
        return txn

    def _mrtr_abort(client_id: Any, reason: str, code: int = -32600) -> None:
        """The single funnel for every unbridgeable MRTR outcome.

        One place so no path can leak a half-purged transaction or a
        differently-shaped error: an undeclared capability, an unknown
        request kind, a malformed ``inputRequests`` (missing entirely, or
        with neither ``inputRequests`` nor ``requestState`` present),
        ``mode: "url"``, a sampling request carrying ``tools``, both caps
        (transaction and round), a client JSON-RPC error on a minted id, a
        client cancelling a minted id, and an upstream stream interrupted
        after a swallow (via ``_make_input_required_abort``) all land here.

        Outstanding minted requests are cancelled downstream before the
        error goes out. The relay issued them and they ARE still in
        progress, which is exactly what the cancellation spec requires of
        a canceller ("Cancellation notifications MUST only reference
        requests that: were previously issued by the client; are believed
        to still be in-progress"), and without it the client sits on an
        elicitation dialog nobody will ever collect. ``-32600`` Invalid
        Request is the default because the usual fault is the shape of the
        server's MRTR message; callers pass ``-32000`` for every other
        reason the exchange could not be completed — not only the relay's
        own resource limits (the two caps), but also a client answer that
        cannot be used (a JSON-RPC error or a cancel on a minted id) and an
        interrupted upstream transport after a round was already opened.
        """
        txn = _mrtr_purge(client_id)
        if txn is not None:
            for minted_id in txn["minted"]:
                _emit(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "method": "notifications/cancelled",
                            "params": {
                                "requestId": minted_id,
                                "reason": "MRTR transaction aborted",
                            },
                        }
                    ),
                    tracker,
                )
        log(f"MRTR transaction for id {client_id!r} aborted: {reason}")
        _write_line(_error_response(f"MRTR bridge: {reason}", client_id, code=code))

    def _mrtr_translate(entry: Any) -> tuple[str | None, Any]:
        """Translate one ``inputRequests`` entry into a legacy request.

        Returns ``(capability_key, envelope_without_id)`` on success, or
        ``(None, reason)`` when the entry cannot be bridged — the caller
        aborts the transaction with that reason.

        An ``inputRequests`` value is a bare ``{method, params}`` object,
        NOT a JSON-RPC message — "values are request objects that MUST be
        one of ElicitRequest, CreateMessageRequest, or ListRootsRequest" —
        so the bridge mints the full envelope around it (design change 8).
        The method names are already the legacy ones a 2025-era client
        understands (``elicitation/create`` / ``sampling/createMessage`` /
        ``roots/list``); what MRTR changed is who sends them and how the
        answer travels back, which is precisely what this bridge restores.

        Params are otherwise passed VERBATIM. Spec rev 2026-07-28 adds
        fields to these request shapes (richer elicitation schemas) that a
        2025 client will not recognise, but every MCP request object is
        open/extensible and inventing a lossy down-translation would be
        worse than passing what the server actually said. ``roots/list``
        takes no params at all, so none are minted for it.
        """
        if not isinstance(entry, dict):
            return None, "server sent a malformed input request"
        method = entry.get("method")
        # isinstance first: a list or object here is unhashable, and the
        # TypeError would escape after the transaction was registered,
        # leaking its slot.
        capability = (
            _MRTR_REQUEST_CAPABILITY.get(method) if isinstance(method, str) else None
        )
        if capability is None:
            return None, "server requested an input kind the relay cannot bridge"
        envelope: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if method == "roots/list":
            # ListRootsRequest carries no params at all.
            return capability, envelope
        params = entry.get("params")
        if not isinstance(params, dict):
            return None, "server sent an input request with no params object"
        if method == "elicitation/create":
            mode = params.get("mode")
            if mode == "url":
                # Design change 10. URL-mode elicitation (introduced in rev
                # 2025-11-25) loads a pile of MUSTs onto the CLIENT that
                # this relay can neither perform nor verify: "MUST NOT
                # automatically pre-fetch the URL", "MUST NOT open the URL
                # without explicit consent from the user", "MUST show the
                # full URL to the user for examination before consent",
                # "MUST open the URL provided by the server in a secure
                # manner that does not enable the client or LLM to inspect
                # the content or user inputs" — and the spec devotes a
                # whole section to the phishing attack that follows when
                # they are not honored. A 2025-era stdio client predates
                # URL mode entirely and would render the request as a form,
                # so the bridge refuses rather than silently downgrading
                # what is usually a credential or payment flow. The
                # capability gate in the caller should normally have caught
                # this first: an ``elicitation: {}`` declaration "is
                # equivalent to declaring support for form mode only", and
                # "Servers MUST NOT send elicitation requests with modes
                # that are not supported by the client" — this arm is the
                # defensive backstop for a server that ignores that MUST.
                return None, (
                    "server requested URL-mode elicitation, which cannot "
                    "be bridged to a legacy client"
                )
            if "mode" in params:
                # Strip ``mode: "form"``: "For backwards compatibility,
                # servers MAY omit the mode field for form mode elicitation
                # requests. Clients MUST treat requests without a mode
                # field as form mode." Omitting it hands the 2025-era
                # client exactly the shape it has always known instead of
                # an unrecognised discriminator it might reject. Any other
                # value than "form"/"url" is unknown to this relay too, and
                # dropping it degrades to form mode — the same reading the
                # spec gives a client that sees no mode at all.
                params = {k: v for k, v in params.items() if k != "mode"}
        elif method == "sampling/createMessage" and "tools" in params:
            # Tool-augmented sampling is a 2026 addition whose answer a
            # 2025 client cannot produce: it would return a plain
            # CreateMessageResult with no tool calls and the server would
            # act on an answer that silently dropped half the request.
            # (The sampling leg as a whole is best-effort — SEP-2577
            # deprecates it — so this stays a hard abort rather than
            # growing a translation.)
            return None, (
                "server requested tool-augmented sampling, which cannot be "
                "bridged to a legacy client"
            )
        envelope["params"] = params
        return capability, envelope

    def _mrtr_open_round(
        client_id: Any,
        stored_line: str,
        result: dict[str, Any],
        param_decls: tuple[_McpParamDecl, ...] | None = None,
    ) -> None:
        """Record one ``InputRequiredResult`` and mint its requests.

        ``stored_line`` is the POST-form body of the client's ORIGINAL
        request (post ``_inject_modern_meta``), kept for the retry —
        re-deriving it later would pick up live state (a re-negotiated
        version, a changed log level) the server never saw on round 1.

        Validate-then-emit: every entry is translated and capability-gated
        BEFORE anything reaches stdout, so an abort never leaves a
        half-minted round the client is expected to answer.
        """
        nonlocal mrtr_seq
        requests = result.get("inputRequests", {})
        if requests is None:
            requests = {}
        if not isinstance(requests, dict):
            _mrtr_abort(client_id, "server sent a malformed inputRequests object")
            return
        has_state = "requestState" in result
        if not requests and not has_state:
            # Server requirement 6: "Servers MUST include at least one of
            # inputRequests or requestState in every InputRequiredResult
            # response." Neither means there is nothing to ask the client
            # and nothing to echo back — the retry would be byte-identical
            # to the request that just failed, i.e. an infinite loop.
            _mrtr_abort(
                client_id,
                "server sent an input_required result with neither "
                "inputRequests nor requestState",
            )
            return
        declared = modern_state.client_capabilities_declared or {}
        txn = mrtr_txns.get(client_id)
        if txn is None and len(mrtr_txns) >= _MRTR_MAX_TXNS:
            # Design change 5: a hard count cap, never a TTL. Fail the NEW
            # transaction rather than evicting an old one — the old ones
            # already have dialogs in front of a user, and never-hang beats
            # hang. -32000: the relay's own resource limit, not a malformed
            # message.
            _mrtr_abort(
                client_id,
                f"too many pending input-required transactions (cap {_MRTR_MAX_TXNS})",
                code=-32000,
            )
            return
        if txn is None:
            mrtr_seq += 1
            txn = {
                "seq": mrtr_seq,
                "stored_line": stored_line,
                # Pinned once (design change 7): the retry MUST NOT
                # renegotiate mid-transaction — a header/_meta version
                # mismatch is -32020 HeaderMismatch on a compliant server
                # (the same pinning PR A #352 applies to listen reconnects).
                "pinned_version": _mrtr_pinned_version(stored_line),
                # #459, same reasoning: every continuation carries the
                # Mcp-Param set the opening call was sent with (snapshotted
                # when it was POSTed), even if a tools/list_changed empties
                # the cache before or while the user answers — a
                # header-less retry would be a -32020 that throws their
                # answers away.
                "param_decls": param_decls,
                "request_state": None,
                "has_request_state": False,
                "expected_keys": set(),
                "responses": {},
                "minted": {},
                "rounds": 0,
                # Rounds committed so far; numbers minted ids (#537).
                "opened_rounds": 0,
                "retry_now": False,
                # Set by this function, cleared by the retry driver before
                # each POST: it is how the driver tells "the server opened
                # another round, wait for the client" apart from "the
                # server finally answered, the transaction is done".
                "round_opened": False,
                "retry_id": None,
                "retry_in_flight": False,
            }
            mrtr_txns[client_id] = txn
        # Translate and gate the WHOLE round before emitting any of it.
        minted: list[tuple[Any, str, dict[str, Any]]] = []
        for key, entry in requests.items():
            capability, translated = _mrtr_translate(entry)
            if capability is None:
                # `translated` is the failure reason on this branch.
                _mrtr_abort(client_id, f"{translated} (key {key!r})")
                return
            envelope = translated
            if capability not in declared:
                # MRTR server requirement 7: "Servers MUST NOT send an
                # inputRequests that the client has not declared support
                # for in its capabilities. For example, if a client does
                # not declare support for elicitation, the server MUST NOT
                # include any elicitation/create requests in the
                # inputRequests field." Minting it anyway would put a
                # request on stdout that the local client has no handler
                # for — an unanswerable question, and a hang.
                _mrtr_abort(
                    client_id,
                    f"server requested {capability!r} input, which the "
                    f"client never declared (key {key!r})",
                )
                return
            # The round goes into the id after round 1: keys are unique only
            # within one result, so a later round may reuse one, and a
            # request id MUST NOT be reused within the session (MCP base
            # protocol, Requests). Round 1 keeps the plain "<seq>/<key>".
            # Numbered by COMMITTED rounds, not retries, so even a second
            # round opened within one POST gets its own ids.
            opened = txn["opened_rounds"]
            stem = f"{txn['seq']}.{opened}" if opened else f"{txn['seq']}"
            minted.append((f"{_MRTR_ID_PREFIX}{stem}/{key}", key, envelope))
        # Commit the round: this round's keys REPLACE the previous
        # round's ("inputRequests keys ... MUST be unique within the scope
        # of the request" is a per-result guarantee, not a cross-round
        # one), and the latest requestState replaces the old one.
        txn["opened_rounds"] += 1
        txn["expected_keys"] = {key for _, key, _ in minted}
        txn["responses"] = {}
        # #356 deep-review finding (minted-orphan): retire the OLD round's
        # ids from the global `mrtr_minted` index here, before dropping
        # `txn["minted"]` — not just from the transaction's own dict below.
        # `_mrtr_purge` only ever walks the CURRENT `txn["minted"]`, and the
        # 256-txn cap bounds `mrtr_txns`, not this map, so an id left behind
        # here would live in `mrtr_minted` forever: a PERMANENT orphan that
        # a later, UNRELATED reuse of `client_id` could resolve a stale
        # cancel or answer into. In the normal cross-POST multi-round flow
        # this is a no-op (a retry only fires once every prior key has been
        # answered, which already pops it from both maps) — it only bites
        # when a non-compliant server streams a second `input_required`
        # under one upstream id within a single POST, a class of violation
        # this file elsewhere absorbs rather than trusts (cf.
        # `_SSE_PENDING_MAX`). The per-POST hook latch below normally keeps
        # that second frame from ever reaching this function at all; this
        # stays as defense in depth for `_mrtr_open_round` itself.
        for old_minted_id in txn["minted"]:
            mrtr_minted.pop(old_minted_id, None)
        txn["minted"] = {}
        txn["has_request_state"] = has_state
        txn["request_state"] = result.get("requestState") if has_state else None
        for minted_id, key, envelope in minted:
            envelope["id"] = minted_id
            mrtr_minted[minted_id] = (client_id, key)
            txn["minted"][minted_id] = key
            # _emit, not _write_line (design change 8, PR A's C4): the
            # U+2028/U+2029 escaping lives there, and a minted request
            # carries `method`, so the cancel filter passes it through by
            # construction.
            _emit(json.dumps(envelope), tracker)
        if not minted:
            # requestState-only round: "If the InputRequiredResult does
            # not contain the inputRequests field, the client MAY retry
            # the original request immediately." Nothing to ask the
            # client, so the retry is fired by the caller as soon as this
            # POST unwinds.
            txn["retry_now"] = True
        txn["round_opened"] = True
        log(
            f"MRTR round opened for id {client_id!r}: "
            f"{len(minted)} request(s) minted, "
            f"requestState {'present' if has_state else 'absent'}"
        )

    def _mrtr_build_retry(txn: dict[str, Any], retry_id: Any) -> str:
        """Build the retry body from the STORED original request.

        Design change 7: the retry is the stored POST-form line with a
        fresh id and two params added — never a re-derivation. Re-running
        ``_inject_modern_meta`` would refresh ``_meta`` from LIVE state (a
        client-driven re-``initialize``, a ``logging/setLevel`` between
        rounds), so the retry would carry a different protocol version or
        capability set than the round the server is holding state for.

        ``inputResponses`` carries the client's results verbatim under the
        server's own keys. ``requestState`` is echoed value-exactly and ONLY
        when the latest result carried one: "If an InputRequiredResult
        contains the requestState field, the client MUST echo back the
        exact value of that field when retrying the original request.
        Clients MUST NOT inspect, parse, modify, or make any assumptions
        about the requestState contents. If the InputRequiredResult does
        not contain a requestState field, the client MUST NOT include one
        in the retry." — hence the explicit presence flag rather than a
        truthiness test, and hence no type policing of the value.

        ``stored_line`` is parseable by construction: a line only becomes
        MRTR-eligible after ``_extract_method_and_name`` parsed a method
        out of it.
        """
        msg = json.loads(txn["stored_line"])
        # "The JSON-RPC id MUST be different between the initial request
        # and the retry, as they are independent requests."
        msg["id"] = retry_id
        params = msg.get("params")
        params = dict(params) if isinstance(params, dict) else {}
        if txn["responses"]:
            params["inputResponses"] = txn["responses"]
        if txn["has_request_state"]:
            params["requestState"] = txn["request_state"]
        msg["params"] = params
        return json.dumps(msg)

    def _mrtr_post_retry(
        client_id: Any, txn: dict[str, Any], retry_id: Any, retry_line: str
    ) -> _StreamResult | None:
        """POST one retry body: headers prepared, version re-pinned, hooked.

        Factored out because the retry may be sent TWICE for one round —
        once, and again after a 401 token refresh (#356 review R1F2) — and
        every part of this preparation has to be redone for the second POST:

        - ``_prepare_headers`` derives ``MCP-Protocol-Version`` from LIVE
          state, so re-preparing without re-applying ``pinned_version``
          would send a version disagreeing with the stored body's ``_meta``
          — ``-32020`` HeaderMismatch on a compliant server, the exact
          failure design change 7 exists to prevent (the same override PR A
          (#352) applies to every listen reconnect).
        - a FRESH interception hook and abort callback per POST, mirroring
          ``_dispatch``'s own rule: no state may leak between the attempts
          one logical dispatch makes.

        ``retry_in_flight`` is raised and lowered here so it stays truthful
        on every exit, including an exception unwinding to run()'s safety
        net. ``round_opened`` is cleared per POST for the same reason: it
        must describe THIS POST's outcome, never the previous attempt's.
        """
        retry_headers = _prepare_headers(retry_line, param_decls=txn.get("param_decls"))
        # #471: what this retry actually carried, for the 401 arm's
        # re-authorization trigger.
        txn["sent_authorization"] = retry_headers.get("Authorization")
        if txn["pinned_version"]:
            retry_headers = {
                k: v
                for k, v in retry_headers.items()
                if k.lower() != "mcp-protocol-version"
            }
            retry_headers["MCP-Protocol-Version"] = txn["pinned_version"]
        txn["round_opened"] = False
        txn["retry_in_flight"] = True
        try:
            return _post_and_stream(
                client,
                url,
                retry_line,
                retry_headers,
                # Every synthesized error inside belongs to the client's
                # request, not to the relay's retry id.
                client_id,
                tracker,
                has_id=True,
                input_required_hook=_make_input_required_hook(
                    client_id, retry_id, txn["stored_line"]
                ),
                input_required_abort=_make_input_required_abort(client_id),
                # #459: a tools/list_changed on a continuation stream still
                # invalidates the cache (the continuation's own Mcp-Param
                # set is pinned in `txn["param_decls"]` and unaffected).
                observe=tool_cache.observe if tool_cache is not None else None,
                # #270 Phase 2 PR D, §3.5: a cancel arriving while THIS
                # POST is in flight must disconnect it, never be
                # translated into an upstream `notifications/cancelled` —
                # "No notifications/cancelled message is required or
                # expected" on Streamable HTTP, and per MRTR client
                # requirement 3 the retry is an independent request the
                # server "MUST NOT assume that clients will ... retry"
                # (server requirement 8), so silent abandonment is
                # spec-legal. The cell is published under `client_id` by
                # the CONSUMER for the whole `_mrtr_run_retry` loop, so
                # this looks the event up rather than owning it.
                abort=(
                    in_flight.abort_event_for(client_id)
                    if in_flight is not None
                    else None
                ),
                publish_response=(
                    in_flight.publish_response if in_flight is not None else None
                ),
            )
        finally:
            txn["retry_in_flight"] = False

    def _mrtr_run_retry(client_id: Any) -> None:
        """Drive a transaction's retries until it needs the client again.

        Loops rather than recurses because a ``requestState``-only result
        means "retry immediately" with no client involvement at all, and a
        server may legitimately chain several of those.

        Defined at this scope, NOT inside the stdin loop (design change 7):
        a retry is fired from the stdin line carrying the client's LAST
        minted response, and the loop's ``_dispatch`` closure would capture
        that line's id — the minted one — instead of the id the client is
        waiting on. ``req_id`` is therefore passed explicitly as
        ``client_id`` all the way down, so every synthesized error
        ``_post_and_stream`` may write lands under the right id.

        AUTH RECOVERY is deliberately ONE stage wide (#356 review R1F2):
        a 401 gets a single bounded ``token_refresher`` refresh and one
        re-POST, and nothing else does. The original design took the
        no-recovery stance ("it self-heals on the client's next request"),
        which is true of an ordinary dispatch and false here: a retry is
        USER-WORK-BEARING. The human has already answered the elicitation
        dialogs this POST carries, and "self-heals next request" means the
        client re-asks them. A token expiring between the dialog going up
        and the answer coming back is the ordinary case, not an exotic one.

        Why it is safe to run here when the listen thread deliberately runs
        NO recovery at all: that exemption is about THREADS —
        ``_probe_auth_recovery``'s lock ordering "is not safe from a third
        concurrent caller", and the listen thread would be that third
        caller. A retry runs on the stdin loop thread, the FIRST caller,
        the one the loop's own 401 branch already refreshes from; and
        ``refresh_lock`` (serialising against the proactive-refresh daemon's
        rotation) and ``headers_lock`` are taken sequentially, never nested,
        exactly as they are there. So this adds no lock ordering.

        And why ONLY 401 -> refresh: a 403 step-up and a 404 re-initialize
        are session-era machinery. The 404 branch rebuilds a session this
        era does not have (every session adoption site in run() is gated on
        ``era == "legacy"``), and a step-up mid-transaction changes the
        scope the server granted the round it is holding state for. Both are
        wider than the user-work argument justifies. Everything else — a
        refresh that fails, a second 401, any other status — falls through
        to the single "upstream error on retry -> error under N, drop txn"
        arm below, which is the original design's stance and stays loud.
        """
        while True:
            if _abort_requested(
                in_flight.abort_event_for(client_id) if in_flight is not None else None
            ):
                # #270 Phase 2 PR D, §3.5. Checked at the TOP of the loop,
                # not merely around each POST: a `requestState`-only chain
                # re-POSTs with no client involvement at all, so a cancel
                # landing in the gap between two of those POSTs would
                # otherwise let the chain run to the round cap before the
                # QUEUED cancel line — which is stuck behind this very
                # frame on the consumer thread — ever got a chance to
                # unwind it. Return without purging and without answering:
                # the queued line drives `_mrtr_handle_cancel`, which
                # purges once and emits the downstream cancels that retire
                # the dialogs nobody will collect.
                log(f"MRTR retry chain for id {client_id!r} cancelled by the client")
                return
            txn = mrtr_txns.get(client_id)
            if txn is None or not txn["retry_now"]:
                return
            txn["retry_now"] = False
            txn["rounds"] += 1
            if txn["rounds"] > _MRTR_MAX_ROUNDS:
                # Design change 4. A ``requestState``-only result costs the
                # client nothing and the relay one POST, so a hostile or
                # merely looping server can spin this thread forever with
                # no user involvement. -32000: the relay's own resource
                # limit, not a malformed message.
                _mrtr_abort(
                    client_id,
                    f"upstream asked for more input more than {_MRTR_MAX_ROUNDS} times",
                    code=-32000,
                )
                return
            retry_id = f"{_MRTR_RETRY_ID_PREFIX}{txn['seq']}/{txn['rounds']}"
            retry_line = _mrtr_build_retry(txn, retry_id)
            txn["retry_id"] = retry_id
            log(f"MRTR retry {txn['rounds']} for id {client_id!r} as {retry_id!r}")
            result = _mrtr_post_retry(client_id, txn, retry_id, retry_line)
            if mrtr_txns.get(client_id) is not txn:
                # Either aborted from inside the hook (an unbridgeable
                # round; _mrtr_abort already answered the client) or the
                # hook already purged after emitting the terminal answer
                # (#356 review R5F1, see _make_input_required_hook) — the
                # common successful-retry case. Either way the transaction
                # is already gone and already answered; nothing left to do.
                return
            if (
                result is not None
                and result.status_code == 401
                and token_refresher is not None
            ):
                # ONE bounded refresh, then ONE re-POST (#356 review R1F2).
                # Same shape and same locks as the stdin loop's own 401
                # branch, on the same thread: `refresh_lock` serialises
                # against the proactive-refresh daemon so the two never race
                # the AS's refresh-token rotation (#242), `headers_lock`
                # guards the shared header dict, and the two are taken
                # sequentially, never nested.
                #
                # The round is NOT re-counted and the retry id is NOT
                # reissued: this is the same JSON-RPC request being re-sent
                # after a challenge the server answered without processing
                # it — precisely what the loop does when it re-dispatches
                # the same `line` under the same id. The MUST that binds
                # here is only "different between the INITIAL request and
                # the retry", which `retry_id` already satisfies. Charging a
                # round for an auth failure would also let a 401-happy
                # server burn the cap.
                log("MRTR retry received 401, attempting token refresh")
                with refresh_lock:
                    new_headers = token_refresher()
                    if not new_headers and reauthorizer is not None:
                        # #471: the dialog itself still ends in the
                        # terminal arm below, but a dead grant starts the
                        # background sign-in so the client's NEXT attempt
                        # works.
                        reauthorizer.maybe_start(txn.get("sent_authorization"))
                if new_headers:
                    with headers_lock:
                        headers.update(new_headers)
                    # Fresh headers, re-pinned version, fresh hook — see
                    # _mrtr_post_retry. Re-clearing `round_opened` there
                    # discards nothing: the hook runs only on a 200, and
                    # this arm is reached only on a 401, so the challenged
                    # POST cannot have opened a round. Keep that true if a
                    # future status ever joins this branch.
                    result = _mrtr_post_retry(client_id, txn, retry_id, retry_line)
                    if mrtr_txns.get(client_id) is not txn:
                        return
                else:
                    # Refresh declined/failed: fall through to the terminal
                    # arm below with the 401 intact, so the client gets a
                    # loud "HTTP 401" under its own id rather than a silent
                    # hang. (b)'s honesty half, kept.
                    log("MRTR retry token refresh failed")
            if result is not None and result.aborted:
                # #270 Phase 2 PR D, §3.5: the reader thread disconnected
                # this retry's POST. Placed AFTER the 401 arm so it covers
                # both POSTs this iteration can make — an aborted result
                # carries status 0, so it never enters that arm. Return
                # WITHOUT purging and WITHOUT answering: both are the
                # QUEUED cancel line's job, and deliberately NOT
                # `_mrtr_abort`'s, which writes an error under N — exactly
                # wrong for a cancel the client itself sent ("Not send a
                # response for the cancelled request"). Purging here would
                # additionally make the queued line's `_mrtr_handle_cancel`
                # a no-op and strand the outstanding minted requests as
                # dialogs nobody ever retires (required change 10). Falling
                # through instead would take the `status_code != 200` arm
                # below and answer the cancelled id with "HTTP 0".
                log(f"MRTR retry for id {client_id!r} aborted by the client's cancel")
                return
            if result is None:
                # Transport retries exhausted. _post_and_stream already
                # wrote the error under client_id — purge silently rather
                # than answering twice.
                _mrtr_purge(client_id)
                return
            if result.status_code != 200:
                _mrtr_purge(client_id)
                log(f"MRTR retry for id {client_id!r} got HTTP {result.status_code}")
                _write_line(_error_response(f"HTTP {result.status_code}", client_id))
                return
            if txn["retry_now"]:
                # requestState-only round: loop straight back into another
                # POST, which is what "the client MAY retry the original
                # request immediately" means — and why the round cap above
                # counts these too.
                continue
            if txn["round_opened"]:
                # A new round with real questions: the minted requests are
                # on stdout and the transaction now waits for the client.
                return
            # Nothing left to ask: _post_and_stream synthesized an
            # empty-response error for this id (the only way to reach here
            # with the transaction still registered — a genuine terminal
            # answer is purged by the hook itself at emit time, #356 review
            # R5F1, which short-circuits out via the `is not txn` check
            # above before this line is reached). Purge is otherwise a
            # harmless no-op here, kept as the defensive fallback for that
            # empty-response case.
            _mrtr_purge(client_id)
            return

    def _mrtr_record_client_response(msg: dict[str, Any]) -> Any:
        """Consume a client response to a relay-minted MRTR request.

        Every response-shaped line is either one of these or a spec
        violation on this era (rev 2026-07-28 removed server-initiated
        requests outright), so an unrecognised one is logged and DROPPED
        rather than POSTed upstream, which is what the pre-PR-C loop did.

        Returns the client id whose transaction is now ready to retry, or
        ``None``. The caller — not this function — fires the retry, so the
        POST happens on the stdin loop's own frame rather than nested
        inside the bookkeeping.
        """
        rid = msg["id"]
        entry = mrtr_minted.get(rid) if _is_scalar_id(rid) else None
        if entry is None:
            log(
                f"dropping client response for unknown id {rid!r}: the "
                f"modern era has no server-initiated requests to answer "
                f"(spec rev 2026-07-28 replaced them with MRTR)"
            )
            return None
        client_id, key = entry
        txn = mrtr_txns.get(client_id)
        if txn is None:
            # Defensive: _mrtr_purge clears both maps together, so this
            # cannot happen — log rather than KeyError if it ever does.
            mrtr_minted.pop(rid, None)
            log(f"dropping client response for orphaned MRTR id {rid!r}")
            return None
        if "error" in msg:
            # This key IS answered, badly — retire its minted id before
            # aborting. The abort cancels what is still OUTSTANDING, and a
            # cancellation for a request the client just replied to is
            # exactly what the spec calls invalid ("Cancellation
            # notifications MUST only reference requests that ... are
            # believed to still be in-progress").
            mrtr_minted.pop(rid, None)
            txn["minted"].pop(rid, None)
            # Design change 3: abort the whole transaction rather than
            # retrying with the remaining keys. A partial ``inputResponses``
            # IS spec-legal — "If the client fails to send all the
            # information requested in a previous InputRequests, and the
            # missing information is necessary for the server to process
            # the request, the server SHOULD respond with a new
            # InputRequiredResult requesting the missing information again,
            # rather than returning an error" — but a client that answers
            # an elicitation with a JSON-RPC error is telling us it cannot
            # answer it at all, so the partial retry would only burn a
            # round and come back asking for the same key. Abandoning the
            # transaction is equally legal: "Servers MUST NOT assume that
            # clients will fulfill the inputRequests or retry the original
            # request."
            _mrtr_abort(
                client_id,
                f"client returned a JSON-RPC error for input request {key!r}",
                code=-32000,
            )
            return None
        # The result object goes into inputResponses VERBATIM, with no
        # wrapper, under the server's OWN key: "InputResponses object is a
        # map of client responses to the server requests. Keys correspond
        # to the keys in the InputRequests map; values are the client's
        # result for each request (e.g. ElicitResult, CreateMessageResult,
        # or ListRootsResult)." An elicitation decline or cancel is one of
        # those results ({"action": "decline"} / {"action": "cancel"} —
        # the three-action model), not an error, so it rides this path
        # like any other answer and the server decides what to do.
        txn["responses"][key] = msg.get("result")
        mrtr_minted.pop(rid, None)
        txn["minted"].pop(rid, None)
        if txn["expected_keys"] <= set(txn["responses"]):
            txn["retry_now"] = True
            return client_id
        return None

    def _mrtr_handle_cancel(cancel_id: Any) -> None:
        """Drop a transaction the client just cancelled (design change 11).

        TWO kinds of id can arrive here, and both must be handled or the
        transaction hangs forever. They are tried in that order — the
        client's OWN transactions first, minted ids second (#356 review
        R2F1, defense in depth behind the intake rejection that now keeps a
        client id out of the relay's namespace entirely). A cancel names
        something the CLIENT sent, so the client's own id is the more
        authoritative reading of an ambiguous one; and this ordering is what
        keeps a collision from aborting a DIFFERENT transaction. The
        ``mrtr_txns`` probe is deliberately non-destructive: purging first
        and returning on a miss would send every minted-id cancel down the
        "unknown id" path and resurrect the hang the minted arm exists to
        fix.

        - the CLIENT's own id, handled first.
        - a MINTED id — the client giving up on an input request the
          bridge asked it. That answer is never coming, so the round can
          never complete, the retry can never fire, and the transaction
          would sit forever holding the client's OWN id hostage (the
          reuse check in the stdin loop rejects every new request under
          it). Abort the whole transaction instead. The client is still
          waiting on the original call — it cancelled a nested question,
          not the call — so this one DOES get an error under that id,
          which is the #11 never-hang contract. (The spec's own way to
          back out of an elicitation is the ``{"action": "decline"}`` /
          ``{"action": "cancel"}`` RESULT, which rides ``inputResponses``
          normally; this arm covers a client that reaches for
          cancellation instead.)

        For the client's own id: it cancelled the request it is waiting
        on, so per the
        cancellation spec's receiver SHOULD ("Not send a response for the
        cancelled request") nothing is answered for it. What DOES go out is
        one ``notifications/cancelled`` per still-outstanding minted
        request: the relay issued those, they are still in progress, and
        both conditions the spec puts on a canceller ("Cancellation
        notifications MUST only reference requests that: were previously
        issued by the client; are believed to still be in-progress") hold.
        Without them the client keeps an elicitation dialog open for an
        answer nobody will ever collect.

        Nothing is forwarded UPSTREAM, ever. ``notifications/cancelled``
        is not the mechanism on this transport — "Streamable HTTP:
        Closing the SSE response stream is the cancellation signal. The
        server MUST treat a client disconnect as cancellation of that
        request. No notifications/cancelled message is required or
        expected." — and a POSTed one may be legally rejected.

        Since #270 Phase 2 PR D there CAN be an upstream POST in flight
        when this runs, and it is already handled: the stdin reader
        thread set the abort event before enqueuing this line (closing
        the published response too when one was up — in the pre-headers
        window there is nothing to close yet), so the retry terminates as
        an aborted terminal — via the closed handle or the abort checks
        before every terminal return (D2) — and ``_mrtr_run_retry`` has
        bowed out without purging or answering, deliberately leaving both
        to this function. That is what keeps the purge and the downstream
        minted cancels happening exactly once, in order, on this thread.
        """
        hashable = _is_scalar_id(cancel_id)
        if hashable and cancel_id in mrtr_txns:
            # The client's OWN id, checked FIRST and non-destructively (see
            # the docstring): purging on a miss would swallow every
            # minted-id cancel below.
            txn = _mrtr_purge(cancel_id)
            if txn is None:  # pragma: no cover — membership was just checked
                return
            log(f"MRTR transaction for id {cancel_id!r} cancelled by the client")
            for minted_id in txn["minted"]:
                _emit(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "method": "notifications/cancelled",
                            "params": {
                                "requestId": minted_id,
                                "reason": "originating request cancelled",
                            },
                        }
                    ),
                    tracker,
                )
            return
        minted_entry = mrtr_minted.get(cancel_id) if hashable else None
        if minted_entry is not None:
            owner_id, key = minted_entry
            # Retire the cancelled request before the funnel runs, so the
            # abort's downstream cancels cover only what is still
            # outstanding — re-cancelling the one the client just
            # cancelled would violate "are believed to still be
            # in-progress".
            mrtr_minted.pop(cancel_id, None)
            owner = mrtr_txns.get(owner_id)
            if owner is None:
                # Defense in depth (#356 deep-review finding, minted-orphan):
                # the pop-before-reset fix in `_mrtr_open_round` and the
                # per-POST latch in the hook now keep `mrtr_minted` from
                # ever outliving the round that minted an id, so a resolved
                # `owner_id` with no live transaction here should no longer
                # be reachable. If it ever is — a future orphan source, or
                # this guard outliving whatever introduced it — `owner_id`
                # is either a live id doing something unrelated or an
                # already-answered one: either way the client already has
                # its answer, there is no transaction left to purge, and no
                # dialog left to cancel, so writing an error under it here
                # would be a stale or simply WRONG response under someone
                # else's id. Do nothing.
                log(
                    f"MRTR: dropping stale cancel for minted id {cancel_id!r}: "
                    f"owner {owner_id!r} has no live transaction"
                )
                return
            owner["minted"].pop(cancel_id, None)
            _mrtr_abort(
                owner_id,
                f"client cancelled input request {key!r}",
                code=-32000,
            )

    def _make_input_required_hook(
        client_id: Any,
        upstream_id: Any,
        stored_line: str,
        param_decls: tuple[_McpParamDecl, ...] | None = None,
    ) -> Callable[[str], str | None]:
        """Build the per-POST MRTR interception hook (design change 1).

        ``client_id`` is the id the local stdio client is waiting on (N);
        ``upstream_id`` is the id THIS POST carried, which differs from N
        on a retry ("The JSON-RPC ``id`` MUST be different between the
        initial request and the retry" — MRTR client requirement 3).
        A fresh hook per POST, so no state can leak between the up-to-five
        dispatches one stdin line may make (initial + 401 + 403 + 404 +
        the #459 -32020 retry).

        Returns the line to emit, or ``None`` to swallow it. Anything that
        is not an ``input_required`` result for ``upstream_id`` is returned
        untouched, so the hook is transparent to interleaved notifications,
        server-initiated requests, and ordinary results — except for the
        final answer on a retry, which arrives under the relay's own
        upstream id and is RE-KEYED to ``client_id`` before it goes out:
        the client correlates on the id it sent, and the spec MUST above
        guarantees those two differ.

        LATCHED per POST (#356 deep-review finding, minted-orphan): once a
        payload carrying ``upstream_id`` has been matched once — whether it
        opened/replaced a round (a swallow) or was the terminal answer
        (rekeyed and emitted) — every later payload in the SAME stream that
        still carries ``upstream_id`` is dropped instead of processed again.
        A compliant server sends exactly one response per request id; a
        server that streams a second one under an id already answered is
        the same class of hostile/non-compliant peer this file elsewhere
        absorbs rather than trusts (cf. ``_SSE_PENDING_MAX``). Without the
        latch, a second ``input_required`` would re-enter
        ``_mrtr_open_round`` for a still-live round — orphaning the first
        round's minted ids in ``mrtr_minted`` — and a second terminal result
        would double-emit under ``client_id``. The check is independent of
        ``_mrtr_rekey``'s own id comparison, which short-circuits on the
        INITIAL POST (``upstream_id == client_id``) before ever looking at
        the payload — see ``_is_pure_response_for``.

        PURGED AT EMIT (#356 review R5F1): the FIRST match that turns out to
        be the terminal answer (``is_match`` true, ``result`` is ``None`` —
        i.e. not another ``input_required``) purges ``client_id``'s
        transaction right here, before the rekeyed payload is even
        returned — not later, when ``_mrtr_run_retry`` notices after the
        whole retry POST/stream has finished. Without this, a duplicate
        terminal response arriving later in the SAME stream hits the
        "already matched" branch above and is dropped via ``return None`` —
        which ``_post_and_stream`` reads as a fresh swallow — and if the
        stream then breaks, ``_make_input_required_abort``'s membership
        check finds the transaction "still registered" (the late purge
        hasn't run yet) and answers a SECOND time under ``client_id``: an
        error, after the valid result was already emitted under that same
        id. Purging here closes that window: by the time the duplicate or a
        subsequent transport error is processed, the transaction is already
        gone, so the abort callback correctly no-ops. Never fires for a
        round-opening match (the ``result is not None`` branch below,
        returns early) — only for the one payload that actually finishes
        the transaction.
        """
        matched = False

        def hook(payload: str) -> str | None:
            nonlocal matched
            result = _extract_input_required(payload, upstream_id)
            is_match = result is not None or _is_pure_response_for(payload, upstream_id)
            if is_match:
                if matched:
                    log(
                        f"MRTR: dropping extra response for id {upstream_id!r} "
                        "already matched earlier in this POST (non-compliant "
                        "server streaming more than one response under one "
                        "id; #356 deep-review finding, minted-orphan)"
                    )
                    return None
                matched = True
            if result is not None:
                _mrtr_open_round(client_id, stored_line, result, param_decls)
                return None
            if is_match:
                # #356 review R5F1: this payload is the terminal answer —
                # purge NOW, at emit time, so a later duplicate or transport
                # error in this same stream sees an already-finished
                # transaction instead of one that only looks abandoned to
                # `_post_and_stream` but is still registered in `mrtr_txns`.
                _mrtr_purge(client_id)
            return _mrtr_rekey(payload, upstream_id, client_id)

        return hook

    def _make_input_required_abort(client_id: Any) -> Callable[[str], bool]:
        """Build the failure counterpart of the interception hook (R1F1).

        Handed to ``_post_and_stream`` alongside every hook and invoked on
        the ONE path that would otherwise answer the client twice: a stream
        that breaks after a payload was SWALLOWED. The swallow means a round
        was opened — minted requests are on the client's stdin and the
        transaction is waiting for them — so the generic
        "upstream stream interrupted" error would land under the client's id
        now, and the retry those answers eventually fire would land a result
        under the same id later. Funnelling through ``_mrtr_abort`` instead
        purges the transaction, cancels the outstanding minted requests
        downstream, and writes exactly one error under N.

        The membership check is what makes "exactly once" true rather than
        merely intended: a swallow does NOT imply a live transaction — an
        unbridgeable round (undeclared capability, ``mode: "url"``, a cap
        breach) is swallowed by the hook and aborted from inside
        ``_mrtr_open_round``, which has already answered and purged. Aborting
        again on the way out would put a second error on the wire for one id,
        which is the very failure this callback exists to prevent.

        ``-32000`` rather than the funnel's ``-32600`` default: the fault is
        an upstream transport failure, not a malformed MRTR message from the
        server, and the same code already covers the other "the exchange
        could not be completed" outcomes (cap breaches, a client error on a
        minted id).

        Returns whether it answered: ``False`` when no transaction is live,
        which is also the case for an initial request whose stream ended
        before any round opened (#475). The caller then owes the client
        the error itself.
        """

        def abort(reason: str) -> bool:
            if client_id not in mrtr_txns:
                log(
                    f"MRTR POST for id {client_id!r} failed with no live "
                    f"transaction: {reason}"
                )
                return False
            _mrtr_abort(client_id, reason, code=-32000)
            return True

        return abort

    # --- modern era: subscriptions/listen stream (#270 Phase 2 PR A) ---
    # ARRANGED here (era-resolution scope); the body snapshot is SEEDED by
    # each intercepted `initialize` (_handle_modern_special_method's
    # `listen_seed` hook — the snapshot needs the client's captured
    # capabilities and the negotiated version, which do not exist before
    # then) and the thread is STARTED by `notifications/initialized`
    # (`listen_start` hook, #352 review finding 1 — never before the
    # synthesized InitializeResult reached stdout). The legacy era gets NO
    # new call site (acceptance criterion #3): the only caller of either
    # hook is the era == "modern" branch in the stdin loop below, so
    # legacy wire bytes are untouched structurally.
    #
    # #270 Phase 2 PR B adds a SECOND stream (base change 1) for resource
    # subscriptions, arranged the same way: `res_stream` shares the
    # list_changed stream's seeded body but keeps its own thread,
    # dedicated client, stop event, restart event and state carrier, so
    # the churn a changing URI set forces never touches the list_changed
    # stream's C1/established/terminal invariants. It is started LAZILY —
    # on the first `resources/subscribe`, or alongside the list_changed
    # stream when subscribes arrived before the handshake completed —
    # because a client that never subscribes must not pay for a second
    # upstream connection.
    listen_stream = _ListenStream()
    subscriptions = _ResourceSubscriptions()
    res_stream = _ListenStream(restart=threading.Event())
    res_stream.state["resource_stream"] = True
    res_stream.state["honored_resources"] = None
    res_stream.state["uris"] = frozenset()

    def _publish_subscribed_uris() -> None:
        """Republish the live URI set for the resource reader's gate.

        Wholesale immutable publish, read by the reader with one
        GIL-atomic dict lookup — the ``_SseState.endpoint_url`` precedent.
        A racing read sees either the old or the new frozenset, never a
        half-mutated one, and a stale read only delays a forwarding
        decision by one notification.
        """
        res_stream.state["uris"] = subscriptions.snapshot()[0]

    def _seed_listen_snapshot() -> None:
        """Freeze the listen body snapshot (C1) at initialize time.

        Re-seeded by a re-``initialize`` only until the thread starts —
        the latest negotiation wins at start time; after that the running
        thread's snapshot stays frozen (C1). The advertised-family set
        (#352 round-3 finding 2) freezes on the same schedule, computed by
        the SAME helper the InitializeResult synthesis uses
        (``_listen_advertised_families``), so the gate and the
        advertisement cannot drift. A re-``initialize`` AFTER the thread
        started re-derives the synthesized result but never widens what
        the running thread forwards — the conservative direction: an
        over-advertised family merely gets no notifications (which
        ``listChanged`` never guarantees), never a forwarded notification
        for an unadvertised one.

        Both streams seed from the SAME call (#270 Phase 2 PR B) for the
        ``_meta`` half, which must stay frozen for the version pin (#352
        review finding 2) and identical on both. Their ``notifications``
        FILTERS differ and always did: the resource stream replaces it
        per attempt with a ``resourceSubscriptions``-only filter (Design
        A9, ``_with_resource_subscriptions``). One snapshot and one
        advertised set, so neither can drift.
        """
        if listen_stream.thread is not None:
            return
        listen_stream.params = _build_listen_params(modern_state)
        listen_stream.state["advertised"] = _listen_advertised_families(
            modern_state.capabilities
        )
        if res_stream.thread is None:
            res_stream.params = listen_stream.params
            res_stream.state["advertised"] = listen_stream.state["advertised"]

    def _new_listen_client() -> httpx.Client:
        """A DEDICATED httpx client for one listen thread.

        #352 round-2 finding 2, mirroring the shared client's
        construction above. A listen thread must never touch the shared
        client: shutdown interrupts a read parked for up to
        --listen-read-timeout by closing THIS client from the main thread
        (run()'s finally), which a bounded join alone cannot do — and a
        long-parked stream no longer holds one of the shared client's
        pool=10 connections either. One per stream (#270 Phase 2 PR B),
        so closing one at teardown cannot disturb the other.
        """
        listen_client = httpx.Client(
            headers=_ACCEPT_ENCODING_IDENTITY,
            transport=_make_httpx_transport(tcp_keepalive=tcp_keepalive),
            timeout=httpx.Timeout(
                connect=timeout_connect,
                read=timeout_read,
                write=timeout_write,
                pool=10,
            ),
        )
        # Same cap as the shared client above (closes over run()'s own
        # max_message_size parameter) — see _MAX_MESSAGE_SIZE_ATTR.
        setattr(listen_client, _MAX_MESSAGE_SIZE_ATTR, max_message_size)
        return listen_client

    # Per-request timeout override, built like run_sse's post_timeout:
    # same connect/write/pool, but the READ timeout is the dedicated
    # --listen-read-timeout (C9). Shared by both streams.
    listen_timeout = httpx.Timeout(
        connect=timeout_connect,
        read=listen_read_timeout,
        write=timeout_write,
        pool=10,
    )

    def _start_client_listen(line: str, req_id: Any) -> None:
        """Run a stdin ``subscriptions/listen`` on its own thread (#446)."""
        assert client_listens is not None  # modern era only
        listen_client = _new_listen_client()
        aborted = threading.Event()
        thread = threading.Thread(
            target=_client_listen_loop,
            kwargs={
                "client": listen_client,
                "url": url,
                "content": line,
                "headers": _prepare_headers(line),
                "req_id": req_id,
                "tracker": tracker,
                "timeout": listen_timeout,
                "aborted": aborted,
                "on_exit": lambda: client_listens.release(req_id, listen_client),
                "observe": tool_cache.observe if tool_cache is not None else None,
            },
            name="mcp-stdio-client-listen",
            daemon=True,
        )
        if not client_listens.open(req_id, listen_client, aborted, thread):
            listen_client.close()
            if tracker is not None and tracker.contains(req_id):
                return
            _write_line(
                _error_response(
                    "a subscriptions/listen with this id is already open",
                    req_id,
                    code=-32600,
                )
            )
            return
        thread.start()

    def _start_listen_stream() -> None:
        """Open the background subscriptions/listen stream, at most once.

        Invoked on ``notifications/initialized`` (#352 review finding 1).
        No seeded snapshot — an ``initialized`` with no prior
        ``initialize`` — starts nothing: the snapshot would carry an
        un-negotiated version and no captured client identity.

        Also the point where subscribes that arrived BEFORE the handshake
        completed ride their first open (#270 Phase 2 PR B, base change
        3): they accumulated in the URI set with nothing to open yet.
        """
        if listen_stream.thread is not None or listen_stream.params is None:
            return
        listen_client = _new_listen_client()
        listen_stream.client = listen_client
        listen_thread = threading.Thread(
            target=_listen_stream_loop,
            kwargs={
                "client": listen_client,
                "url": url,
                # Frozen body snapshot (C1) — seeded at initialize time.
                "params": listen_stream.params,
                # Fresh header snapshot per attempt (C2) — _prepare_headers
                # locks internally, so refreshed tokens reach reconnects.
                "prepare_headers": _prepare_headers,
                "tracker": tracker,
                "stop": listen_stream.stop,
                "timeout": listen_timeout,
                "state": listen_stream.state,
                "observe": tool_cache.observe if tool_cache is not None else None,
            },
            daemon=True,
        )
        listen_stream.thread = listen_thread
        listen_thread.start()
        _start_resource_listen_stream()

    def _resource_listen_body() -> tuple[dict[str, Any], int]:
        """This attempt's body plus the generation it was built from.

        Design A8. The seeded snapshot's FROZEN ``_meta`` (see
        ``_with_resource_subscriptions`` for why it must not be
        re-derived here) plus a fresh ``resourceSubscriptions``-only
        notification filter carrying the CURRENT URI set (Design A9).
        """
        uris, generation = subscriptions.snapshot()
        return _with_resource_subscriptions(res_stream.params or {}, uris), generation

    def _start_resource_listen_stream() -> None:
        """Open the dedicated resource listen stream, at most once.

        The never-respawn latch is ``thread`` (Design A6), exactly like
        the list_changed stream's: once this thread has exited — a
        graceful end, or the C6 terminal arm on a server that rejects
        ``subscriptions/listen`` — later subscribes still answer ``{}``
        but no updates arrive, which is the documented degraded mode.
        Nothing starts before ``_start_listen_stream`` has actually run
        (``listen_stream.thread is None`` in the guard below, #358 review
        R1F1) — covering the WHOLE pre-``initialized`` window, not merely
        pre-``initialize``. The body snapshot alone
        (``res_stream.params``) is seeded by ``initialize``, well before
        ``initialized`` — so gating on the snapshot alone let a
        ``resources/subscribe`` that arrived in exactly that window start
        THIS thread immediately, opening the upstream connection before
        the downstream handshake had even completed, while the
        list_changed stream correctly waited (``_start_listen_stream``
        itself only starts on ``notifications/initialized``, #352 review
        finding 1). A subscribe that beats the handshake now simply
        accumulates and rides ``_start_listen_stream``, which calls this
        function again at its own end, once the thread it gates on
        exists.

        And nothing starts on an EMPTY set: a client that never
        subscribes must not pay for a second upstream connection, which
        is the whole point of the lazy start. (Once running, an
        unsubscribe that empties the set PARKS the thread rather than
        ending it — re-opening is cheap, but the never-respawn latch is
        deliberately not re-armable.)
        """
        if (
            res_stream.thread is not None
            or res_stream.params is None
            or listen_stream.thread is None
        ):
            return
        if not subscriptions.snapshot()[0]:
            return
        res_client = _new_listen_client()
        res_stream.client = res_client
        res_thread = threading.Thread(
            target=_listen_stream_loop,
            kwargs={
                "client": res_client,
                # Seed body: the version pin reads its frozen _meta.
                "params": res_stream.params,
                "url": url,
                "prepare_headers": _prepare_headers,
                "tracker": tracker,
                "stop": res_stream.stop,
                "timeout": listen_timeout,
                "state": res_stream.state,
                "id_prefix": _LISTEN_RES_ID_PREFIX,
                "body_provider": _resource_listen_body,
                "generation_reader": lambda: subscriptions.generation,
                "publish_response": subscriptions.publish_response,
                "restart": res_stream.restart,
                "label": "resource listen stream",
                "observe": tool_cache.observe if tool_cache is not None else None,
            },
            daemon=True,
        )
        res_stream.thread = res_thread
        res_thread.start()

    def _wake_resource_listen_stream() -> None:
        """Make the resource stream pick up a changed URI set.

        Start it if this is the first subscribe; otherwise signal the
        reopen and end the in-flight attempt by closing the PUBLISHED
        RESPONSE — never the dedicated client, which run()'s teardown
        owns and whose close would make every later attempt raise (base
        change 5). Order matters: set the event first, so a reader that
        wakes from the close finds the restart already pending and takes
        the reopen arm instead of counting a drop.
        """
        if res_stream.thread is None:
            _start_resource_listen_stream()
            return
        if res_stream.restart is not None:
            res_stream.restart.set()
        subscriptions.close_response()

    def _handle_resource_subscription(method: str, uri: str, req_id: Any) -> bool:
        """Record a subscribe/unsubscribe; False declines the intercept.

        Design A1 — the ONLY reason this declines a well-formed request:
        the interception in ``_handle_modern_special_method`` runs BEFORE
        the stdin loop's id-intake guards (the relay's reserved
        ``mcp-stdio/`` namespace, #356 review R2F1, and an id that still
        owns a pending MRTR transaction). Answering ``{}`` here would put
        a SECOND response on the wire for an id those guards are about to
        reject. Declining lets the line fall through to them, so exactly
        one rejection goes out and no subscription state is touched — the
        checks are deliberately first, before any mutation.

        Everything else answers ``{}`` (base change 7): a duplicate
        subscribe, an unsubscribe for a URI that was never subscribed,
        and a subscribe refused by the ``_LISTEN_MAX_SUBSCRIPTIONS`` cap
        all succeed from the client's point of view, because the legacy
        methods define no error for them and inventing one would be a
        wire behavior no 2025-era client is prepared for.
        """
        if isinstance(req_id, str) and req_id.startswith(_RELAY_ID_NAMESPACE):
            return False
        if _is_scalar_id(req_id) and req_id in mrtr_txns:
            return False
        if method == _SUBSCRIBE_METHOD:
            outcome = subscriptions.add(uri)
            if outcome == "refused" and not subscriptions.refusal_logged:
                # Once for the life of the session (#367), as the
                # `_LISTEN_MAX_SUBSCRIPTIONS` comment already promised.
                # Check-and-set unlocked: this runs on the stdin thread
                # only. The `unhonored_logged` idiom, minus the per-URI
                # set — see `_ResourceSubscriptions` for why global.
                subscriptions.refusal_logged = True
                log(
                    f"resources/subscribe: refusing {uri!r}; already at the "
                    f"{_LISTEN_MAX_SUBSCRIPTIONS}-subscription cap (existing "
                    "subscriptions keep working; logged once)"
                )
        else:
            outcome = "added" if subscriptions.discard(uri) else "duplicate"
        if outcome != "added":
            # No state change, so no reopen: a duplicate must not restart
            # the stream, which would break the coalescing guarantee for
            # nothing.
            return True
        _publish_subscribed_uris()
        _wake_resource_listen_stream()
        return True

    refresh_timer, refresh_stop = _start_proactive_refresh(
        refresher=token_refresher,
        expiry_getter=token_expiry_getter,
        proactive_refresh=proactive_refresh,
        leeway=refresh_leeway,
        headers=headers,
        headers_lock=headers_lock,
        refresh_lock=refresh_lock,
    )

    # Cold-start (--oauth-eager): answer initialize locally while OAuth runs on a
    # background thread. ``cold_gated`` stays True until OAuth completes AND the
    # main loop has adopted the upstream session the daemon established; while
    # gated, the stdin loop synthesizes local replies instead of POSTing upstream.
    cold_ready = threading.Event() if cold_start_login is not None else None
    cold_state: dict[str, Any] = {"session_id": None, "protocol_version": None}
    cold_state_lock = threading.Lock()
    cold_gated = cold_start_login is not None
    cold_timer: threading.Thread | None = None
    if cold_start_login is not None:
        cold_timer = threading.Thread(
            target=_cold_start_loop,
            kwargs={
                "login": cold_start_login,
                "client": client,
                "url": url,
                "headers": headers,
                "headers_lock": headers_lock,
                "tracker": tracker,
                "state": cold_state,
                "state_lock": cold_state_lock,
                "ready": cold_ready,
            },
            daemon=True,
        )
        cold_timer.start()

    # #270 Phase 2 PR D, §3.2 — the ONE line that switches input regimes,
    # and the reason acceptance criterion #3 survives the handoff. On the
    # legacy era `stdin_source` IS `sys.stdin`, so the loop below is the
    # literal synchronous `for line in sys.stdin:` it has always been: the
    # same object, the same iteration protocol, zero threads and zero new
    # calls per line. On the modern era it is the reader thread's queue
    # drain instead. Duplicating the six-hundred-line loop body to keep
    # the legacy STATEMENT byte-identical would trade a real guarantee for
    # a cosmetic one and put the whole dispatch ladder in two places.
    stdin_source: Iterable[str] = (
        sys.stdin if stdin_lines is None else _iter_queued_stdin(stdin_lines)
    )
    try:
        for line in stdin_source:
            line = line.strip()
            if not line:
                continue

            req_id, req_has_id = None, False
            # Whether THIS line may legitimately be answered with an MRTR
            # InputRequiredResult (#270 PR C). Set only inside the modern
            # branch below; stays False on the legacy era, so `_dispatch`
            # passes no hook and `_post_and_stream` is byte-identical
            # there (acceptance criterion #3).
            mrtr_eligible = False
            try:
                if normalize_arguments:
                    line = _normalize_null_arguments(line)

                # The cancel id is extracted for TWO consumers now (#270 PR
                # C, design change 11): the cancel filter's tracker (only
                # when the filter is on) and the MRTR bridge (only on the
                # modern era, and regardless of `--no-cancel-filter` — a
                # transaction must be droppable either way). The outer
                # guard keeps the legacy era's work identical to pre-#270
                # when the filter is off: no extraction, no branch.
                if tracker is not None or era == "modern":
                    cid = _extract_cancel_id(line)
                    if cid is not None:
                        if tracker is not None:
                            tracker.add(cid)
                        if era == "modern":
                            _mrtr_handle_cancel(cid)
                        # #446: the reader's out-of-band abort misses a
                        # listen the consumer had not started yet (it was
                        # still queued behind a slow request); by the time
                        # this cancel line is dequeued it has started, so
                        # end it here. A no-op when the reader got it.
                        if client_listens is not None and client_listens.abort(cid):
                            log(
                                f"cancelling id {cid!r}: closing the client's listen stream"
                            )

                # Derive both the id value and its presence from one parse (the
                # hot path). A notification (no id) must never receive a response —
                # even when an upstream misbehaves and returns a 4xx/5xx to a POSTed
                # notification, synthesizing an `id:null` error to stdout would be a
                # JSON-RPC violation. Gate all synthesized error responses on
                # req_has_id.
                req_id, req_has_id = _extract_id_and_presence(line)
                if tracker is not None and req_id is not None:
                    # A request reusing a previously-cancelled id supersedes that
                    # cancel — untrack it so its response is delivered, not dropped.
                    tracker.discard(req_id)

                # Cold-start gate (--oauth-eager): until the background OAuth flow
                # completes, answer locally instead of POSTing to the not-yet-
                # authorized upstream. Once ready, adopt the upstream session the
                # daemon established and forward THIS line normally.
                if cold_gated:
                    if cold_ready.is_set():
                        with cold_state_lock:
                            session_id = cold_state["session_id"]
                            protocol_version = cold_state["protocol_version"]
                        cold_gated = False
                        log("cold-start gate lifted; forwarding to upstream")
                    else:
                        reply = _cold_start_response(line, req_id, req_has_id)
                        if reply is not None:
                            _emit(reply, tracker)
                        continue

                # Track a client-set logging level on BOTH eras (a cheap,
                # side-effect-free read — see _extract_log_level) so a level
                # set before/while still resolving is available if the modern
                # path later needs to mirror it into _meta.
                level = _extract_log_level(line)
                if level is not None:
                    modern_state.log_level = level

                # #459: set on the modern branch below; a legacy line never
                # comes from a #446 modern client.
                client_modern = False

                if era == "modern":
                    # initialize / notifications/initialized /
                    # notifications/cancelled do not exist on the wire to a
                    # modern remote — see _handle_modern_special_method.
                    # _discover_reseed (defined once, above the loop) gives
                    # the initialize branch its one-shot reseed retry
                    # (#350 review round 4).
                    # #459: a client (re)initializing starts over and will
                    # re-list; drop what the old session taught the cache.
                    if tool_cache is not None and _is_initialize_request(line):
                        tool_cache.invalidate()
                    handled, modern_reply = _handle_modern_special_method(
                        line,
                        req_id,
                        modern_state,
                        discover_retry=_discover_reseed,
                        listen_seed=_seed_listen_snapshot,
                        listen_start=_start_listen_stream,
                        resource_subscription=_handle_resource_subscription,
                    )
                    if handled:
                        if modern_reply is not None:
                            _emit(modern_reply, tracker)
                        continue
                    # MRTR interception point (b) (#270 PR C): a
                    # RESPONSE-shaped line — an id plus result/error and no
                    # method — is the client ANSWERING something. On this
                    # era the only thing it can be answering is a request
                    # the BRIDGE minted: rev 2026-07-28 states "Servers
                    # MUST send server-to-client requests ... using the
                    # MRTR pattern. The previous pattern of
                    # server-initiated requests is no longer supported."
                    # so nothing upstream ever asked the client anything.
                    # Consume it here; anything unrecognised is logged and
                    # dropped rather than POSTed (which is what the
                    # pre-PR-C loop did — a request with no `method`,
                    # hence no Mcp-Method header, which "Required For: All
                    # requests" already made non-compliant). Placed
                    # immediately after the special-method block and
                    # BEFORE the Mcp-Method safety check and
                    # `_inject_modern_meta`, both of which are about
                    # outbound requests this line will never become. The
                    # legacy era keeps forwarding such lines verbatim —
                    # there, server-initiated requests are still a real
                    # thing (pinned by
                    # test_legacy_response_shaped_stdin_line_is_posted_verbatim).
                    client_response = _parse_client_response(line)
                    if client_response is not None:
                        ready = _mrtr_record_client_response(client_response)
                        if ready is not None:
                            # The last answer this round was waiting on:
                            # re-POST the original request carrying every
                            # collected inputResponse. Driven from HERE,
                            # on the loop's own frame, with the client's
                            # id — never through `_dispatch`, whose
                            # closure would use THIS line's minted id.
                            #
                            # #270 Phase 2 PR D: publish the in-flight cell
                            # under the CLIENT's id for the whole retry
                            # chain, for the same reason the id is passed
                            # explicitly — a cancel names N, never this
                            # line's minted id, and a `requestState`-only
                            # chain must stay cancellable in the gaps
                            # between its POSTs. Released by the per-line
                            # `finally` below.
                            if in_flight is not None:
                                in_flight.publish(ready)
                            _mrtr_run_retry(ready)
                        continue
                    # The relay OWNS the "mcp-stdio/" id namespace on this
                    # era (#356 review R2F1). A client request whose own id
                    # is literally a minted id — say "mcp-stdio/mrtr/1/a" —
                    # is indistinguishable from the relay's own bookkeeping
                    # afterwards: a `notifications/cancelled` naming it
                    # matches `mrtr_minted` and aborts ANOTHER transaction
                    # instead of dropping this one, and its own response
                    # would be re-keyed or intercepted by whatever else
                    # holds that id. C10 argued a collision needs a client
                    # that "maliciously adopts the relay's prefix"; PR C
                    # made the consequence a misrouted abort rather than a
                    # curiosity, so the assumption is upgraded to a rule and
                    # enforced where the id ENTERS — one check, before any
                    # state can key on it, instead of a collision test in
                    # every consumer.
                    #
                    # Placed AFTER the response interception above, so the
                    # client's genuine answers to minted requests (which of
                    # course carry minted ids) are consumed first, and
                    # before the reuse check below, which this makes
                    # unreachable for a reserved id. Deliberately gated on
                    # `req_has_id` alone rather than on a parsed method: an
                    # id-bearing line that is neither a response nor a
                    # recognisable request must not be POSTed into the
                    # relay's own namespace either. Notifications carry no
                    # id and are untouched — including a
                    # `notifications/cancelled` whose params.requestId names
                    # a minted request, which is a legitimate thing for a
                    # client to send. The legacy era is untouched (AC #3):
                    # this whole block is inside `era == "modern"`, so a
                    # legacy client using such an id is forwarded exactly as
                    # before.
                    if (
                        req_has_id
                        and isinstance(req_id, str)
                        and req_id.startswith(_RELAY_ID_NAMESPACE)
                    ):
                        log(
                            f"rejecting request: id {req_id!r} is inside the "
                            f"relay's reserved {_RELAY_ID_NAMESPACE!r} namespace"
                        )
                        _write_line(
                            _error_response(
                                f"request id must not start with "
                                f"{_RELAY_ID_NAMESPACE!r}: that namespace is "
                                f"reserved for relay-minted requests",
                                req_id,
                                code=-32600,
                            )
                        )
                        continue
                    # Client id reuse while a transaction is pending
                    # (design change 6). JSON-RPC lets a client reuse an id
                    # once the prior call is DONE, and the cancel tracker's
                    # `discard` above encodes exactly that — but PR C makes
                    # the collision stateful: this id currently owns minted
                    # requests, a stored body and a round counter, and
                    # accepting a second request under it would either
                    # clobber that state or put two responses on the wire
                    # for one id. Reject the newcomer and leave the
                    # transaction alone; the client can cancel it (which
                    # frees the id) or answer it. `_is_scalar_id` guards
                    # the dict lookup against an unhashable id, and the
                    # comparison is type-aware by construction — `1` and
                    # `"1"` are different keys.
                    if req_has_id and _is_scalar_id(req_id) and req_id in mrtr_txns:
                        log(
                            f"rejecting request: id {req_id!r} still owns a "
                            f"pending MRTR transaction"
                        )
                        _write_line(
                            _error_response(
                                "request id is still awaiting input for an "
                                "earlier request (MRTR transaction pending)",
                                req_id,
                                code=-32600,
                            )
                        )
                        continue
                    # Reject a method that cannot ride the REQUIRED Mcp-Method
                    # header (#350 review round 5, finding 5-2). JSON-RPC 2.0
                    # allows ANY string as `method`, but Streamable HTTP
                    # ("Standard Request Headers") mirrors it into Mcp-Method,
                    # whose value must satisfy RFC 9110 field-value syntax —
                    # and unlike Mcp-Name, Mcp-Method has NO escape hatch: the
                    # Base64 sentinel is defined only for Mcp-Name /
                    # Mcp-Param-{Name} ("Server Validation": servers "MUST
                    # decode an encoded Mcp-Name or Mcp-Param-{Name} value
                    # before comparing" — Mcp-Method is pointedly absent), so
                    # an encoded Mcp-Method would fail header-body validation
                    # with -32020 HeaderMismatch on a compliant server.
                    # Sending it raw is no better: httpx raises
                    # UnicodeEncodeError at request construction for a
                    # non-ASCII header value (degrading to the opaque
                    # "internal relay error" via the safety net below — the
                    # #11 never-crash contract holds, but the failure tells
                    # the client nothing), and some control characters pass
                    # httpx/h11 validation onto the wire verbatim. Such a
                    # request is unsendable on this transport, so reject it
                    # through the normal error path: a request gets a JSON-RPC
                    # error, a notification (no id) is dropped silently, and
                    # the legacy path — which mirrors nothing into headers —
                    # stays byte-identical (AC #3).
                    unsafe_method, _ = _extract_method_and_name(line)
                    if unsafe_method is not None and not _is_header_safe_ascii(
                        unsafe_method
                    ):
                        log(
                            "rejecting request: method is not a header-safe "
                            "ASCII string and cannot be mirrored into the "
                            "required Mcp-Method header (spec rev 2026-07-28)"
                        )
                        if req_has_id:
                            _write_line(
                                _error_response(
                                    "method cannot be represented in the "
                                    "required Mcp-Method header (spec rev "
                                    "2026-07-28, Request Metadata)",
                                    req_id,
                                )
                            )
                        continue
                    # MRTR eligibility (#270 PR C): only the three methods
                    # the spec allows an InputRequiredResult on, and only
                    # when the line is a real request whose id can key a
                    # transaction. ``unsafe_method`` was just parsed above
                    # and is the same value `_inject_modern_meta` leaves
                    # untouched, so no second parse is needed.
                    # #446: a modern stdio client handles `input_required`
                    # itself and already sends the full per-request `_meta`,
                    # so its lines skip both the MRTR bridge and the
                    # injection below, which would otherwise replace its
                    # declared capabilities with the (never captured,
                    # hence empty) legacy-handshake ones.
                    client_modern, _ = _client_meta_protocol_version(line)
                    mrtr_eligible = (
                        req_has_id
                        and _is_scalar_id(req_id)
                        and unsafe_method in _MRTR_SUPPORTED_METHODS
                        and not client_modern
                    )
                    # Every other request/notification carries the modern
                    # per-request _meta block (protocol version, client
                    # capabilities, optionally clientInfo/logLevel). Reassigning
                    # `line` here means every dispatch call site below (initial
                    # + the 401/403 retry branches, which all re-read the SAME
                    # `line` variable) automatically sends the meta-injected
                    # body — no separate threading of the injected content
                    # through the recovery branches.
                    if not client_modern:
                        line = _inject_modern_meta(line, modern_state)
                    # #446: a client-originated subscriptions/listen never
                    # ends on its own, so it runs on its own thread and the
                    # loop moves straight on to the next stdin line.
                    if (
                        unsafe_method == _LISTEN_METHOD
                        and req_has_id
                        and _is_scalar_id(req_id)
                    ):
                        _start_client_listen(line, req_id)
                        continue
                    # #270 Phase 2 PR D: this line has survived every
                    # id-intake guard and is about to go upstream, so it
                    # is now the one request a cancel may abort. Published
                    # HERE — after the guards, not before — so a cancel can
                    # never match an id the loop is about to reject, and
                    # kept published across the WHOLE dispatch window
                    # (initial POST, the 401/403/404 recovery ladder, and
                    # the trailing `_mrtr_run_retry`) so no gap in that
                    # window is deaf. Only an id a cancel can actually name
                    # is publishable: a notification carries none, and a
                    # non-scalar id can never match one
                    # (`_extract_cancel_id` drops those on the reader
                    # thread). Released by the per-line `finally` below.
                    if in_flight is not None and req_has_id and _is_scalar_id(req_id):
                        in_flight.publish(req_id)

                # #459: the Mcp-Param declarations for THIS line, looked up
                # once and used for both the headers and the MRTR snapshot,
                # so a listen-thread invalidation in between cannot make the
                # transaction remember a set the POST did not carry.
                line_param_decls = _param_decls_for(line)
                req_headers = _prepare_headers(line, param_decls=line_param_decls)

                def _dispatch(content: str, h: dict[str, str]) -> _StreamResult | None:
                    nonlocal protocol_version
                    detected = _detect_paginated_list(content)
                    if detected:
                        # The pagination branch never captures protocol_version.
                        # That is correct because `initialize` is not in
                        # PAGINATED_LIST_METHODS, so an initialize request can never
                        # take this branch — keep that invariant if the table grows.
                        #
                        # It is also not abortable (#270 Phase 2 PR D, owner
                        # question 2, recorded as a KNOWN GAP rather than
                        # implemented). Continuations go through
                        # `_post_parsed`, a sibling that buffers instead of
                        # streaming and publishes no response handle, so
                        # wiring the abort here would mean new machinery
                        # rather than the free ride the shared path gives
                        # every other request. The consequence is benign and
                        # bounded: a cancel for a paginating id sets the
                        # abort event, finds no handle to close, and the
                        # merged list still goes out — exactly the pre-PR-D
                        # behaviour — after which the per-line `finally`
                        # clears the cell. These are list methods; they are
                        # rarely the long calls a user reaches for escape on.
                        # #459: only a TOOLS list feeds the x-mcp-header
                        # cache; every list still lets `observe` see frames.
                        learns = tool_cache is not None and detected[1] == "tools"
                        return _paginate_and_stream(
                            client,
                            url,
                            content,
                            h,
                            req_id,
                            detected[1],
                            tracker,
                            has_id=req_has_id,
                            tool_cache=tool_cache if learns else None,
                            tools_list_hook=(
                                _make_tools_list_hook(req_id, from_start=True)
                                if learns
                                else None
                            ),
                            observe=(
                                tool_cache.observe if tool_cache is not None else None
                            ),
                        )
                    # Any `initialize` request is a capture point — not just the
                    # first. A client-driven re-initialize that renegotiates a
                    # different version is adopted so the injected
                    # MCP-Protocol-Version header stays equal to the version in
                    # force (the 2025-06-18 spec requires the header to match the
                    # negotiated version). The heavier `_extract_protocol_version`
                    # still runs only inside `_post_and_stream` for lines that are
                    # actually initializes.
                    #
                    # Response-only: the version comes from the server's
                    # InitializeResult, not the client's requested version. If a
                    # (non-compliant) server omits result.protocolVersion, no
                    # header is sent rather than guessing — a server that both
                    # omits it and enforces the header would be self-contradictory.
                    #
                    # Classify the line ONCE, PARSE-authoritatively. Gating the
                    # protocol-version CAPTURE on _is_initialize_request (not the
                    # _looks_like_initialize substring) stops a tools/call whose
                    # `arguments` merely contains a "method":"initialize" key from
                    # capturing a spurious result.protocolVersion out of its tool
                    # response and then injecting a never-negotiated version on
                    # every later request. The cheap
                    # _INITIALIZE_METHOD_RE inside _is_initialize_request still
                    # short-circuits the common non-matching line without a parse.
                    capture_init = _is_initialize_request(content)
                    if protocol_version is not None and capture_init:
                        # An initialize request IS the (re)negotiation and predates a
                        # known version, so it must not advertise the prior one
                        # (2025-06-18: the header carries the negotiated version and
                        # applies to requests AFTER initialization). Strip the value
                        # _prepare_headers injected, matching _reinitialize. The gate
                        # on ``protocol_version is not None`` means we only drop the
                        # relay's OWN injected header — on a cold-start initialize
                        # (no version yet) a user-pinned ``-H MCP-Protocol-Version``
                        # is left intact. Mcp-Session-Id is untouched. Both capture
                        # and strip now share the parse-authoritative gate, so a
                        # tools/call whose arguments contains a "method":"initialize"
                        # key keeps its header.
                        h = {
                            k: v
                            for k, v in h.items()
                            if k.lower() != "mcp-protocol-version"
                        }
                    result = _post_and_stream(
                        client,
                        url,
                        content,
                        h,
                        req_id,
                        tracker,
                        capture_init=capture_init,
                        has_id=req_has_id,
                        # Fresh hook per POST (#270 PR C) — one stdin line
                        # can dispatch up to five times through the
                        # recovery ladder, and each POST must intercept
                        # under its own id with no state carried over.
                        # None on every non-eligible line and on the whole
                        # legacy era (except the #459 tools/list hook below,
                        # which `--mcp-param-headers always` installs there).
                        # #459: a client `tools/list` that carries its own
                        # cursor reaches here, not the pagination branch; its
                        # page teaches the x-mcp-header cache through the
                        # same slot (never MRTR-eligible: `tools/list` is not
                        # in _MRTR_SUPPORTED_METHODS, and the hook never
                        # returns None, so it never swallows).
                        input_required_hook=(
                            _make_input_required_hook(
                                req_id,
                                req_id,
                                content,
                                # #459: the Mcp-Param set THIS POST carries,
                                # for the transaction it may open.
                                param_decls=line_param_decls,
                            )
                            if mrtr_eligible
                            else (
                                _make_tools_list_hook(req_id)
                                if tool_cache is not None
                                and _is_method(content, "tools/list")
                                else None
                            )
                        ),
                        # Always paired with the MRTR hook (#356 review R1F1;
                        # the #459 tools/list hook never swallows and needs
                        # none): a stream that breaks after a swallow must answer
                        # through the transaction's abort funnel, not with a
                        # bare error that leaves the transaction alive to
                        # answer a second time.
                        input_required_abort=(
                            _make_input_required_abort(req_id)
                            if mrtr_eligible
                            else None
                        ),
                        # #270 Phase 2 PR D. Both None unless this line was
                        # published above — i.e. never on the legacy era,
                        # never for a notification — which is what keeps
                        # `_post_and_stream` byte-identical there (AC #3).
                        # Looked up rather than closed over: the SAME
                        # `_dispatch` is re-invoked by each recovery branch,
                        # and every attempt must publish its own handle
                        # under the one cell the reader watches.
                        abort=(
                            in_flight.abort_event_for(req_id)
                            if in_flight is not None
                            else None
                        ),
                        publish_response=(
                            in_flight.publish_response
                            if in_flight is not None
                            else None
                        ),
                        # #459: the -32020 rung needs the JSON-RPC error a
                        # 400 carried; parsed only with mirroring on.
                        capture_error=tool_cache is not None,
                        observe=(
                            tool_cache.observe if tool_cache is not None else None
                        ),
                    )
                    if result is not None and result.protocol_version:
                        if result.protocol_version != protocol_version:
                            log(
                                f"negotiated MCP protocol version: "
                                f"{result.protocol_version}"
                            )
                        protocol_version = result.protocol_version
                    return result

                result = _dispatch(line, req_headers)
                if result is None:
                    # All retries exhausted on a TRANSPORT error (the error was
                    # already printed). ``None`` is never a 4xx — every non-200
                    # status returns a _StreamResult — so the server-side session was
                    # NOT invalidated; only the network blipped. KEEP session_id so
                    # the next request still carries it and can trigger 404 self-heal
                    # if the session truly expired. Clearing it here would instead
                    # defeat that recovery on a mere blip (the next 404 could not
                    # fire its recovery branch, which is gated on session_id).
                    continue
                if result.aborted:
                    # #270 Phase 2 PR D, required change 2: a DELIBERATE
                    # abort, not a failure. Short-circuited FIRST, before
                    # the session adoption, the whole 401/403/404 recovery
                    # ladder and the trailing `_mrtr_run_retry` — each of
                    # which would otherwise re-POST or answer a request the
                    # client has withdrawn. Nothing is written: the
                    # cancellation spec's receiver SHOULD is "Not send a
                    # response for the cancelled request". Always False on
                    # the legacy era, where `abort` is never passed.
                    continue

                # Adopt a server-rotated session id from THIS response before the
                # 401/403 recovery branches rebuild their retry headers, so a server
                # that rotates/assigns Mcp-Session-Id alongside an auth challenge is
                # honoured on the retry rather than re-sending the stale one. (The
                # 404 branch re-establishes its own fresh session below.)
                #
                # Gate it: adopt only when this response is a SUCCESS
                # or a 401/403 whose recovery retry actually needs the rotated id.
                # A terminal 4xx/5xx with no recovery (e.g. a bare 500) that merely
                # echoes a session id must NOT poison session_id for the next stdin
                # line — the relay would otherwise send the next request an id the
                # server just rejected.
                # The 403 disjunct mirrors its CONSUMER at line ~1853: step-up only
                # fires when _parse_www_authenticate_scope returns a scope, so adopt
                # the rotated id only when the challenge is a PARSEABLE
                # insufficient_scope one. A generic/malformed/absent-WWW-Authenticate
                # 403 (a plain authorization denial) does NOT feed a retry that
                # consumes the id — adopting it would poison session_id for the next
                # stdin line for nothing (one wasted round-trip until 404 self-heal).
                feeds_recovery = (
                    result.status_code == 401 and token_refresher is not None
                ) or (
                    result.status_code == 403
                    and scope_upgrader is not None
                    and _parse_www_authenticate_scope(result.www_authenticate)
                    is not None
                )
                # A 202-to-request is classified as an error below (req_202_hang)
                # and synthesized into a JSON-RPC error, so — like a 4xx/5xx — its
                # echoed (possibly rotated) session id must NOT be adopted: it is an
                # id the server is about to reject. The `< 400` predicate alone
                # admits 202, so exclude a 202-to-request explicitly, matching the
                # authoritative post-recovery gate's `not is_error`.
                if (
                    era == "legacy"
                    and result.session_id
                    and not (result.status_code == 202 and req_has_id)
                    and (result.status_code < 400 or feeds_recovery)
                ):
                    session_id = result.session_id

                # Recovery is single-pass and ordered auth-before-session: the three
                # branches below are sequential `if`s (not `elif`), each firing at
                # most once per stdin line. A 401/403 whose retry returns 404 flows
                # into the 404 branch and recovers ONLY when a session_id was
                # already established — the 404 branch is gated on `and session_id`
                # . A COLD 404 (no session ever existed, e.g. the
                # initialize itself 401'd) is a genuine not-found, not a session
                # expiry, so it correctly surfaces as a JSON-RPC error rather than
                # re-initializing a session that never was. The converse does NOT
                # recover either — a 404 retry that comes back 401/403 (token
                # expired during the reinit window), or a 401/403 retry that fails
                # the same way again, surfaces as a JSON-RPC error (never a hang, #11).
                # The downstream client retries at its own level. This bounded
                # single attempt is deliberate: it avoids unbounded recovery loops.
                #
                # Worst case the same line is dispatched up to 5 times in one
                # iteration (initial + 401-refresh + 403-step-up + 404-reinit +
                # the #459 -32020 retry, when each retry returns the next
                # branch's status). That is safe only
                # because each prior dispatch returned a non-200 with NO body
                # delivered to stdout — the at-most-once guard in _post_and_stream
                # covers replay after a partial 200, not these distinct non-200
                # recovery dispatches, which a server is not expected to have
                # executed for side effects.

                # Token expired (401) — refresh and retry once
                if result.status_code == 401 and token_refresher:
                    log("received 401, attempting token refresh")
                    # Serialise with the proactive timer's refresh so the two
                    # never race the AS's refresh-token rotation (#242).
                    with refresh_lock:
                        new_headers = token_refresher()
                        # #471: decided under the same lock, so the
                        # timer's refresh cannot overwrite the verdict.
                        reauthorizing = (
                            not new_headers
                            and reauthorizer is not None
                            and reauthorizer.maybe_start(
                                req_headers.get("Authorization")
                            )
                        )
                    if new_headers:
                        with headers_lock:
                            headers.update(new_headers)
                        req_headers = _prepare_headers(
                            line, param_decls=line_param_decls
                        )
                        result = _dispatch(line, req_headers)
                        if result is None:
                            # Transport exhaustion on the refreshed retry (None is
                            # never a 4xx). Keep session_id — see the top-level None
                            # handling: a transient blip must not defeat 404 recovery.
                            continue
                        if result.aborted:
                            # PR D: a cancel that landed during the token
                            # refresh window. Same rule as the top-level
                            # arm — stop, write nothing.
                            continue
                        # Re-adopt a session id the server rotated alongside this 401
                        # retry's response, so a chained 403 step-up below rebuilds
                        # its retry headers from the fresh id, not the stale one.
                        # Gate it like the pre-recovery adoption (/26): adopt
                        # only when the retry SUCCEEDED, or returned a 403 that the
                        # step-up branch below will actually CONSUME — i.e. a PARSEABLE
                        # insufficient_scope challenge. A terminal status (bare 500/400,
                        # a 403 with no scope_upgrader, or a 403 whose challenge does
                        # not parse so step-up never fires) that merely echoes a session
                        # id must NOT poison session_id for the next stdin line — that
                        # id was just rejected. The parseable-scope conjunct mirrors the
                        # top-level feeds_recovery gate exactly. (A 404 is
                        # excluded: its branch reinitializes from scratch, ignoring any
                        # rotated id, and a cold 404 must stay a terminal error.)
                        if (
                            era == "legacy"
                            and result.session_id
                            and not (
                                result.status_code == 202 and req_has_id
                            )  #: a 202-to-request is errored, not adopted
                            and (
                                result.status_code < 400
                                or (
                                    result.status_code == 403
                                    and scope_upgrader is not None
                                    and _parse_www_authenticate_scope(
                                        result.www_authenticate
                                    )
                                    is not None
                                )
                            )
                        ):
                            session_id = result.session_id
                    elif reauthorizing:
                        # #471: the grant is dead and a background sign-in
                        # is running. Not re-dispatched here (that would
                        # block the stdin loop for the whole sign-in); the
                        # client retries, and a stale legacy session then
                        # recovers through the 404 rung.
                        if req_has_id:
                            _emit(
                                _error_response(
                                    _REAUTH_MESSAGE,
                                    req_id,
                                    code=_COLD_START_NOT_READY_CODE,
                                ),
                                tracker,
                            )
                        continue
                    else:
                        log("token refresh failed, returning error")
                        if req_has_id:
                            _write_line(
                                _error_response("authentication failed", req_id)
                            )
                        continue

                # Insufficient scope (403) — step-up authorization and retry once
                if result.status_code == 403 and scope_upgrader:
                    required_scope = _parse_www_authenticate_scope(
                        result.www_authenticate
                    )
                    if required_scope is not None:
                        log(
                            f"received 403 insufficient_scope "
                            f"(required: {required_scope}), attempting step-up"
                        )
                        new_headers = scope_upgrader(required_scope)
                        if new_headers:
                            with headers_lock:
                                headers.update(new_headers)
                            req_headers = _prepare_headers(
                                line, param_decls=line_param_decls
                            )
                            result = _dispatch(line, req_headers)
                            if result is None:
                                # Transport exhaustion on the stepped-up retry (None
                                # is never a 4xx). Keep session_id — see the top-level
                                # None handling.
                                continue
                            if result.aborted:
                                # PR D: cancelled during the step-up window.
                                continue
                            # Re-adopt a session id rotated alongside this step-up
                            # retry's response. Gate it like the 401 branch: adopt only on SUCCESS. After the step-up the
                            # only downstream branch is 404, which reinitializes from
                            # scratch (ignoring any rotated id), so a terminal status
                            # echoing a session id must not poison the next line.
                            if (
                                era == "legacy"
                                and result.session_id
                                and not (result.status_code == 202 and req_has_id)
                                and result.status_code < 400
                            ):  #: a 202-to-request is errored, not adopted
                                session_id = result.session_id
                        else:
                            log("step-up authorization failed, returning error")
                            if req_has_id:
                                _write_line(
                                    _error_response("authorization failed", req_id)
                                )
                            continue

                # Session expired (404) — reset, re-initialize, then retry.
                # LEGACY ONLY: this is dead code on the modern era regardless
                # (session_id can never be set there — every adoption site
                # above is gated on era == "legacy" — but the explicit
                # conjunct documents that a 404 on the modern path is a
                # genuine "not found", never a session recovery trigger).
                if era == "legacy" and result.status_code == 404 and session_id:
                    log("session expired, re-initializing and retrying")
                    session_id = None
                    with headers_lock:
                        headers_snapshot = dict(headers)
                    new_session_id, renegotiated = _reinitialize(
                        client, url, headers_snapshot, protocol_version
                    )
                    if new_session_id is None:
                        log("re-initialize failed, dropping request")
                        if req_has_id:
                            _write_line(_error_response("session lost", req_id))
                        continue
                    session_id = new_session_id
                    # Track the re-negotiated version so the MCP-Protocol-Version
                    # header on the retried request matches the recovered session.
                    if renegotiated and renegotiated != protocol_version:
                        log(f"re-negotiated MCP protocol version: {renegotiated}")
                        protocol_version = renegotiated
                    req_headers = _prepare_headers(line, param_decls=line_param_decls)
                    result = _dispatch(line, req_headers)
                    if result is None:
                        continue
                    if result.aborted:  # PR D — see the top-level arm.
                        continue

                # Fall-through error for any unhandled 4xx/5xx so the MCP client
                # never hangs waiting for a response. 200 bodies were already
                # streamed by _post_and_stream. 202 is reserved for the client's own
                # responses/notifications (MCP Streamable HTTP "Sending Messages"
                # rule 4); a compliant server answers a REQUEST with 200 + an SSE /
                # JSON body (rule 5). So a 202 to a request-WITH-id is non-compliant
                # and would leave the client hanging forever (no body now, no async
                # reply on Streamable HTTP) — synthesize an error for it too, matching
                # the empty-200 guard in _post_and_stream. A 202 to a NOTIFICATION
                # (no id) stays correctly silent. See #11 and.
                # #459: Mcp-Param HeaderMismatch — re-list once, retry once.
                # A `tools/call` the server rejected with -32020 for THIS id
                # (``error_response`` is only set for a pure JSON-RPC error
                # envelope carrying this exact id) was refused by the
                # endpoint's header validation BEFORE dispatch (python-sdk v2
                # rejects before the handler; serve's ladder before
                # `_dispatch_modern`), so re-POSTing it is safe although
                # `tools/call` is not replay-safe (#444) — the same "non-200,
                # nothing delivered" guarantee the 401/403 rungs rely on,
                # plus the id correlation. Any 400 alone would NOT prove it:
                # an intermediary could answer 400 after the origin ran the
                # tool. A -32020 for an unrelated header (a modern client's
                # own `_meta` mismatch) also lands here and costs one wasted
                # re-list and retry, bounded to once per line. A 401/403 on
                # the retry is not recovered (the "converse" rule above). The
                # re-list publishes no response handle (`_post_parsed`, the
                # `_InFlightPost` gap), so a cancel cannot cut a page short;
                # it is honoured before each page and before the retry.
                if (
                    tool_cache is not None
                    and req_has_id
                    and result.status_code == 400
                    and result.error_code == _HEADER_MISMATCH
                    and _is_method(line, "tools/call")
                ):
                    param_abort = (
                        in_flight.abort_event_for(req_id)
                        if in_flight is not None
                        else None
                    )
                    if _abort_requested(param_abort):
                        continue
                    log(
                        "upstream rejected Mcp-Param headers (-32020); re-listing tools"
                    )
                    # `line` here already carries injected `_meta`, so only a
                    # #446 modern client's own line lends its metadata.
                    relisted = _refresh_tool_header_cache(
                        param_abort, line if client_modern else None
                    )
                    fresh_decls = _param_decls_for(line) if relisted else None
                    if relisted and fresh_decls == line_param_decls:
                        # The re-list changed nothing for this tool, so the
                        # same headers would be rejected the same way.
                        log("re-listed Mcp-Param declarations unchanged; not retrying")
                    elif relisted:
                        if _abort_requested(param_abort):
                            continue
                        line_param_decls = fresh_decls
                        req_headers = _prepare_headers(
                            line, param_decls=line_param_decls
                        )
                        result = _dispatch(line, req_headers)
                        if result is None:
                            continue
                        if result.aborted:  # PR D — see the top-level arm.
                            continue
                    # A cancel can land during the re-list (the reader sets
                    # the event at once; the tracker learns of it only when
                    # this consumer dequeues the cancel), or right after the
                    # retry: honour it before answering at all.
                    if _abort_requested(param_abort):
                        continue
                    if (
                        result.status_code == 400
                        and result.error_code == _HEADER_MISMATCH
                        and result.error_response is not None
                    ):
                        # Hand the client the server's own -32020 (one line,
                        # re-serialised; cancel-gated through `_emit`) rather
                        # than an opaque "HTTP 400".
                        _emit(json.dumps(result.error_response), tracker)
                        continue

                req_202_hang = result.status_code == 202 and req_has_id
                is_error = result.status_code >= 400 or req_202_hang
                # #459 (`always`): a legacy client's SUCCESSFUL (re)initialize
                # starts a session that will re-list; drop what the old one
                # taught. After the ladder, not before dispatch, so a failed
                # re-initialize leaves the live session's cache intact. (The
                # modern era clears before dispatch instead: its initialize
                # is answered locally and never reaches here.)
                if (
                    tool_cache is not None
                    and era == "legacy"
                    and not is_error
                    and result.protocol_version  # an InitializeResult, not an error
                    and _is_initialize_request(line)
                ):
                    tool_cache.invalidate()

                # Adopt a server-rotated session id only from a NON-error response.
                # A 4xx/5xx (or a non-compliant 202-to-request we are about to
                # error) can still echo an mcp-session-id header; carrying that
                # into the next request would send an id the server JUST rejected.
                # The next line's 404 recovery would self-heal it, but don't carry
                # known-bad state forward. The inline 401/403 re-adoptions above
                # stay unconditional — they feed the very next chained recovery
                # dispatch, not the next stdin line.
                if era == "legacy" and result.session_id and not is_error:
                    session_id = result.session_id

                if is_error:
                    log(f"upstream returned HTTP {result.status_code}")
                    if req_has_id:
                        # On a 429/503 whose retries were exhausted / over-cap,
                        # surface the server's Retry-After (when present) as
                        # error.data so a client can back off intelligently. See #8.
                        err_data = (
                            {"retryAfter": result.retry_after}
                            if result.status_code in _RETRYABLE_RATE_LIMIT_STATUSES
                            and result.retry_after is not None
                            else None
                        )
                        msg = (
                            f"HTTP {result.status_code} (no response body for request)"
                            if req_202_hang
                            else f"HTTP {result.status_code}"
                        )
                        _write_line(_error_response(msg, req_id, data=err_data))

                # A ``requestState``-only round opened on THIS dispatch has
                # nothing to ask the client ("If the InputRequiredResult
                # does not contain the inputRequests field, the client MAY
                # retry the original request immediately"), so it must be
                # re-POSTed now rather than waiting for a stdin line that
                # will never come. A no-op for every other line: the driver
                # returns immediately unless a transaction is flagged.
                if mrtr_eligible:
                    _mrtr_run_retry(req_id)
            except Exception as e:  # noqa: BLE001 — never crash the gateway
                # The #11 contract is structural here, not just per-helper: an
                # unexpected non-httpx exception escaping _dispatch / the recovery
                # branches (e.g. a future parsing helper, a BrokenPipeError from
                # _write_line) must degrade THIS request to a JSON-RPC error and
                # keep the session alive, mirroring the SSE reader's own safety
                # net. A request gets one error; a notification (no id) stays silent.
                log(f"internal relay error handling request: {e}")
                if req_has_id:
                    try:
                        _write_line(_error_response("internal relay error", req_id))
                    except OSError:
                        # the original exception may itself be a
                        # BrokenPipeError from _write_line (client closed stdout).
                        # The recovery write would then re-raise it and crash out
                        # of the loop — breaking the "keep the session alive"
                        # guarantee this handler names. Swallow a second write
                        # failure (nothing can reach a dead stdout anyway); the
                        # stderr log above already recorded it.
                        pass
                continue
            finally:
                # #270 Phase 2 PR D, required change 8 — the un-publish
                # half, on the ONE construct that covers every exit from a
                # stdin line: the dozen `continue`s above, the normal fall
                # off the end, and the never-crash net's own `continue`.
                # An abort arriving after this point finds an unpublished
                # cell and does nothing, which is precisely the guarantee
                # that a late cancel for request N can never close request
                # N+1's stream. Idempotent, and a no-op when this line
                # published nothing.
                if in_flight is not None:
                    in_flight.clear()
    finally:
        _stop_proactive_refresh(refresh_timer, refresh_stop)
        # Modern listen thread teardown (C11 + #352 round-2 finding 2), in
        # this exact order: set the stop event, CLOSE the thread's
        # dedicated client from here — a read parked in iter_text() can
        # outlast any bounded join by up to --listen-read-timeout, and
        # closing the client makes it raise immediately (httpcore's pool
        # close is lock-guarded, its connection close deliberately
        # unilateral), upon which the loop's stop-set arms exit silently —
        # THEN join (now fast; the bound stays as a belt for a thread
        # parked in connection setup, where close cannot interrupt), and
        # only after that close the shared client, which the thread never
        # touches. Closing here unconditionally also covers the thread's
        # natural exits (graceful/terminal arms) so the dedicated client
        # never leaks until process exit; httpx.Client.close is idempotent.
        #
        # Design A4, with TWO threads: BOTH stop events first, then both
        # dedicated clients, then both joins (~2 s additive worst case,
        # which is the price of the second stream and is bounded), and
        # only then the shared client. Setting both stops before either
        # close is what makes the loops' stop-set arms unambiguous — a
        # thread must never see a peer's teardown as a live restart. The
        # restart events are set LAST of the signals, because a resource
        # thread PARKED on `restart.wait()` (empty URI set) is deaf to
        # both the stop event and the client close; `_consume_restart`
        # then sees stop already set and the thread exits at once.
        for stream in (listen_stream, res_stream):
            stream.stop.set()
        for stream in (listen_stream, res_stream):
            if stream.restart is not None:
                stream.restart.set()
        for stream in (listen_stream, res_stream):
            if stream.client is not None:
                stream.client.close()
        for stream in (listen_stream, res_stream):
            if stream.thread is not None:
                stream.thread.join(timeout=1.0)
        # #446: the client's own listen streams, the same stop-then-close-
        # then-join order (their `aborted` event is the stop).
        if client_listens is not None:
            for thread in client_listens.abort_all():
                thread.join(timeout=1.0)
        # The cold-start daemon self-exits after one OAuth attempt; briefly join
        # it so a clean shutdown does not race its final emit. daemon=True keeps
        # process exit unblocked if it is still parked in the interactive flow.
        if cold_timer is not None:
            cold_timer.join(timeout=1.0)
        # #270 Phase 2 PR D, §3.8. The stdin reader is the one thread here
        # that CANNOT be woken: a read parked in the C-level `readline()`
        # is not portably interruptible (the same Windows constraint that
        # forced a blocking reader in the first place — a blocked
        # `ReadFile` cannot be cancelled from Python), and there is no
        # dedicated client to close out from under it the way the listen
        # threads get. So the contract is `daemon=True` plus a TINY bounded
        # join: it reaps a reader that already saw EOF and costs a tenth of
        # a second at most for one that has not, after which process exit
        # takes it. Reaching this point at all means the consumer already
        # drained the queue to the sentinel or is unwinding on an
        # exception, so nothing is lost by not waiting longer.
        if stdin_reader is not None:
            stdin_reader.join(timeout=0.1)
        client.close()


# Upper bound on tracked in-flight request ids awaiting a response on the SSE
# GET stream (see _SseState.track): at the cap a NEW id is simply not tracked
# (it reverts to the pre-#272 hang-on-disconnect behavior — no new failure
# mode) so the oldest, longest-running calls keep their protection. A TTL is
# deliberately NOT used: tool calls legitimately run for many minutes, and a
# TTL-fired synthesized error followed by the real response would put TWO
# responses on the wire for one id — the framing-error class this relay
# exists to absorb.
_SSE_PENDING_MAX = 4096


class _SseState:
    """Shared state between SSE reader thread and main stdin loop.

    ``endpoint_url`` is written by the reader thread (set on the ``endpoint``
    event, cleared to ``None`` on stream end / disconnect) and read by the main
    loop. It is deliberately a plain single-word attribute relied upon to be
    atomically published under the CPython GIL — no lock — because the only
    consumer re-checks it after a local capture and emits "SSE endpoint
    unavailable" if it raced to ``None``. A stale-after-reconnect read is
    acceptable in practice: legacy SSE reconnect endpoints are stable. ``ready``
    / ``stop`` are ``threading.Event``s, which carry their own synchronization.

    ``pending`` is an insertion-ordered set (a dict with ``None`` values) of
    request ids POSTed and awaiting their async reply on the GET stream. The
    main loop ``track()``s an id BEFORE the POST — the reply can arrive on
    the GET stream before ``client.post()`` even returns, so adding
    afterwards would let the reader's pop no-op and the answered id linger
    until the next drop, where the drain would synthesize a second response
    for it — and ``untrack()``s it on every path that synthesizes an inline
    error instead. The reader thread ``untrack()``s on response delivery and
    drains on disconnect (#272). ``lock`` guards ``pending`` ONLY —
    ``endpoint_url``'s lock-free contract above is unchanged.
    """

    __slots__ = ("endpoint_url", "ready", "stop", "lock", "pending", "busy")

    def __init__(self) -> None:
        self.endpoint_url: str | None = None
        self.ready = threading.Event()
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.pending: dict[Any, None] = {}
        # The id the main thread is CURRENTLY settling (between track() and
        # clear_busy()). A disconnect drain leaves it alone: the POST path
        # owns its outcome — an inline error on failure, or a ride to the
        # next drop on a POST that succeeded concurrently with the drain —
        # so the drain and the inline synthesis can never both answer it.
        self.busy: Any = None

    def track(self, rid: Any) -> bool:
        """Track an id awaiting its reply; False when the cap refused it.

        At ``_SSE_PENDING_MAX`` a NEW id is refused (left untracked — it
        merely reverts to the pre-#272 hang-on-disconnect) rather than
        evicting the oldest: the oldest entries are the longest-running
        calls, exactly the ones a stream drop hurts most (claude-code#60061),
        so they keep their protection. A re-POST of an already-tracked id is
        always accepted (it refreshes nothing; one drain error per id).

        The tracked id is also marked busy until :meth:`clear_busy`.
        """
        with self.lock:
            if rid not in self.pending and len(self.pending) >= _SSE_PENDING_MAX:
                return False
            self.pending[rid] = None
            self.busy = rid
            return True

    def clear_busy(self) -> None:
        with self.lock:
            self.busy = None

    def untrack(self, rid: Any) -> bool:
        """Remove ``rid``; True when it was still tracked.

        False means the id was already settled elsewhere — the reader
        delivered its real reply, or a disconnect drain synthesized an error
        for it — so the caller must NOT put another response on the wire.
        """
        with self.lock:
            if rid in self.pending:
                del self.pending[rid]
                return True
            return False


def _drain_pending(state: _SseState, tracker: _CancelTracker | None) -> None:
    """Synthesize error responses for requests orphaned by a stream drop.

    Requests POSTed on the SSE transport get their responses ONLY on the
    long-lived GET stream; when that stream drops, the reconnected (typically
    fresh) session never re-sends them, so without this the stdio client
    waits forever on those ids (#272, the claude-code#60061 hang class).

    Ids the client already cancelled are skipped via the NON-consuming
    ``tracker.contains`` — synthesizing a response for a cancelled id would
    hand the client the exact unsolicited-late-response it may treat as a
    framing error (claude-code#51073), and ``consume`` here would disarm the
    gate for a residual real late response. This is consistent with the
    ``_emit`` bypass convention: that protects synchronous request-reply
    synthesis for a line the client just sent, whereas this drain fires
    arbitrarily later for an id the client may have long abandoned.

    Two accepted residual windows, both narrow and self-limiting: (a) a real
    reply that still surfaces AFTER the drain (buffered on the dead socket,
    or a server that keeps the session across reconnect) is delivered as a
    second response for that id — the same undeduplicated two-responses
    window already documented at the non-2xx POST branch, made observable
    where it previously was a silent hang; (b) a cancel whose stdin line has
    not yet been processed when the drain snapshots is indistinguishable
    from a response crossing the cancel in flight — the MCP cancellation
    spec's crossing case, which the canceller ignores.

    Locking discipline: ``state.lock`` is held only for the snapshot-and-clear
    — never across stdout I/O or the tracker's internal lock. The write loop
    swallows ``OSError`` (mirroring run()'s second-write handling) because two
    call sites are inside ``except`` handlers where a ``BrokenPipeError``
    would kill the reader thread for good. The per-iteration ``stop`` check
    bounds how long a drain can keep writing after run_sse begins shutdown
    (the reader is a daemon; a clean exit should not flush errors into a
    stdout the process is abandoning).
    """
    if state.stop.is_set():
        return
    with state.lock:
        if not state.pending:
            return
        # The busy id (actively being settled by the main thread's POST
        # path) is left tracked: its owner writes the inline error on
        # failure, and a POST that succeeds concurrently with this drain
        # rides until the next drop — either way, exactly one response.
        ids = [rid for rid in state.pending if rid != state.busy]
        for rid in ids:
            del state.pending[rid]
    for rid in ids:
        if state.stop.is_set():
            return
        if tracker is not None and tracker.contains(rid):
            log(f"not synthesizing disconnect error for cancelled id {rid!r}")
            continue
        try:
            _write_line(
                _error_response(
                    "SSE stream disconnected before response arrived; please retry",
                    rid,
                )
            )
        except OSError:
            pass


def _sse_reader_loop(
    client: httpx.Client,
    url: str,
    headers: dict[str, str],
    state: _SseState,
    tracker: _CancelTracker | None = None,
    headers_lock: threading.Lock | None = None,
) -> None:
    """Reader thread: maintain SSE GET stream and dispatch events.

    Parses the SSE event stream per the WHATWG Server-Sent Events
    specification (via the shared ``_iter_sse_events`` decoder). The first
    ``endpoint`` event provides the POST URL (which may be relative —
    resolved with urljoin). Subsequent ``message`` events are JSON-RPC
    responses written to stdout.

    ``headers`` is shared with the main stdin loop, which may mutate it on a
    401/403 token refresh. ``headers_lock`` (when provided) serialises the
    per-reconnect snapshot taken here against those mutations so the request
    build never iterates a dict that is changing under it.

    Refresh-propagation timing (#3): a token refresh driven by the POST path
    reaches THIS already-open GET stream only on its NEXT reconnect — the
    snapshot above is re-taken per connect, so the fresh credential is picked
    up then, but a refresh does NOT forcibly tear down a healthy live stream.
    No forced-reconnect signal is wired, by design: a token expiry severe
    enough to 401 the POST uses the SAME credential as the GET, so the server
    closes (401s) the long-lived GET too, and the resulting reconnect snapshots
    the refreshed headers. Adding a cross-thread reconnect kick for the narrow
    window where a server keeps the GET alive on an expired token would be
    over-engineering for no observed failure mode.

    The cross-origin credential guard on the endpoint event
    evaluates ``has_auth`` against this SAME per-connect snapshot, so it is only
    as fresh as the current GET connection — acceptable because Authorization is
    established at startup, not introduced mid-session: a refresh that ADDED an
    Authorization header where none existed would not reach an already-open
    stream's snapshot until reconnect, but that flow does not occur (auth is set
    once at startup), so the guard never evaluates a stale has_auth=False.

    Reconnects automatically on disconnect.
    """

    def stream_lost() -> None:
        """The shared disconnect sequence, identical at every reconnect site.

        Ordering invariant: clear ``ready`` BEFORE nulling ``endpoint_url``
        so the main loop's ready.wait() blocks out the in-progress reconnect
        instead of returning immediately on a stale set() and surfacing a
        spurious "SSE endpoint unavailable"; then drain the ids orphaned on
        the dropped stream. One definition so a future fifth reconnect path
        cannot get the order wrong or forget the drain.
        """
        state.ready.clear()
        state.endpoint_url = None
        _drain_pending(state, tracker)

    # Whether a usable endpoint was EVER established. A non-200 on the very
    # first connect is fatal (the server is unusable — fail startup fast); a
    # non-200 on a later RECONNECT is treated as a transient outage and retried,
    # so a momentary 5xx/redirect during a reconnect does not leave the reader
    # dead and the gateway unable to ever recover.
    established = False
    while not state.stop.is_set():
        try:
            if headers_lock is not None:
                with headers_lock:
                    req_headers = dict(headers)
            else:
                req_headers = dict(headers)
            with client.stream("GET", url, headers=req_headers) as resp:
                if resp.status_code != 200:
                    log(f"SSE connection failed: HTTP {resp.status_code}")
                    if not established:
                        # First connect never succeeded — unblock startup
                        # (endpoint stays None so run_sse exits) and stop.
                        state.ready.set()
                        return
                    # Reconnect failure: keep trying rather than dying.
                    stream_lost()
                    if state.stop.wait(RETRY_DELAY):
                        return
                    continue

                for event_type, data in _iter_sse_events(
                    _iter_sse_lines(_iter_text_bounded(resp, client))
                ):
                    if state.stop.is_set():
                        return
                    if event_type == "endpoint":
                        resolved = urljoin(url, data)
                        # The endpoint event may be a relative path (resolved
                        # against the GET url) or absolute. A compromised / MITM'd
                        # stream that injects an absolute cross-origin endpoint
                        # would otherwise redirect every authenticated POST — and
                        # its Authorization header — to a different origin. Refuse
                        # a cross-origin endpoint when credentials would be sent.
                        has_auth = any(
                            k.lower() == "authorization" for k in req_headers
                        )
                        if has_auth and not _same_origin(resolved, url):
                            log(
                                f"warning: refusing cross-origin SSE endpoint "
                                f"{resolved!r} (differs from {url!r}) — would leak "
                                f"credentials. Ignoring. See #13."
                            )
                            state.ready.set()  # unblock startup; endpoint stays None
                            continue
                        state.endpoint_url = resolved
                        state.ready.set()
                        established = True
                        log(f"SSE endpoint: {resolved}")
                    elif event_type == "message":
                        # A delivered response settles its pending entry —
                        # untrack BEFORE _emit (and regardless of whether the
                        # cancel gate then drops the line: the response
                        # arrived; it will never come again), so an emit
                        # failure cannot later produce a duplicate
                        # synthesized error for an already-answered id.
                        rid = _extract_response_id(data)
                        if rid is not None:
                            state.untrack(rid)
                        elif _exceeds_json_decoder_limits(data):
                            # _emit would drop it, and on this long-lived
                            # GET stream nothing else would ever answer
                            # its request. Treat it as a broken stream:
                            # the safety net below reconnects and
                            # stream_lost() answers every pending id.
                            raise ValueError(
                                "SSE message exceeds the JSON decoder's limits"
                            )
                        _emit(data, tracker)

                if state.stop.is_set():
                    return
                log("SSE stream ended, reconnecting")
                stream_lost()
                # Responsive reconnect delay: exits immediately on stop.
                if state.stop.wait(RETRY_DELAY):
                    return
        except httpx.HTTPError as e:
            if state.stop.is_set():
                return
            log(f"SSE disconnected, reconnecting: {e}")
            stream_lost()
            if state.stop.wait(RETRY_DELAY):
                return
        except Exception as e:  # noqa: BLE001 — thread safety net
            if state.stop.is_set():
                return
            # An UNEXPECTED (non-HTTPError) exception — e.g. a decode bug in
            # _iter_sse_events on a single server-controlled malformed event, or
            # a _write_line failure surfacing through _emit. Split on `established`
            # exactly like the non-200 path above:
            if not established:
                # First connect never succeeded — fail fast: unblock run_sse's
                # startup wait() (endpoint stays None so run_sse exits) rather than
                # spin reconnecting on a deterministic startup-time bug.
                log(f"SSE reader unexpected error before first connect: {e}")
                state.ready.set()
                return
            # Established mid-session: do NOT permanently die. The earlier
            # unconditional "set ready; return" left endpoint_url non-None, so the
            # main loop's `endpoint = state.endpoint_url` stayed truthy and it kept
            # POSTing requests whose async JSON-RPC replies arrive ONLY on this
            # now-dead GET stream — every later request-with-id then hung forever
            # (silent, permanent). Mirror the disconnect paths: clear ready + null
            # endpoint_url so in-flight ids surface "SSE endpoint unavailable"
            # instead of hanging, then reconnect — a one-off bad event should not be
            # fatal (cf. the loop's stated intent above).
            log(f"SSE reader unexpected error, reconnecting: {e}")
            stream_lost()
            if state.stop.wait(RETRY_DELAY):
                return


def run_sse(
    url: str,
    headers: dict[str, str],
    *,
    timeout_connect: float = 10,
    timeout_read: float = 120,
    timeout_write: float = 30,
    sse_read_timeout: float | None = 300,
    tcp_keepalive: bool = True,
    cancel_filter: bool = True,
    normalize_arguments: bool = True,
    token_refresher: Any = None,
    reauth_login: Any = None,
    refresh_was_dead: Any = None,
    scope_upgrader: Any = None,
    token_expiry_getter: Any = None,
    proactive_refresh: bool = True,
    refresh_leeway: float = 60.0,
    max_message_size: int = _DEFAULT_MAX_MESSAGE_SIZE,
) -> None:
    """Run the stdio-to-SSE relay loop (MCP 2024-11-05 legacy transport).

    This implements the legacy SSE transport from the MCP 2024-11-05 spec:

    1. Open a persistent ``GET`` connection to the SSE endpoint
    2. Receive the first ``endpoint`` event containing the POST URL
    3. For each stdin line, POST the JSON-RPC message to that URL
    4. Receive responses via ``message`` events on the SSE stream

    Spec references:
    - WHATWG HTML — Server-Sent Events
      https://html.spec.whatwg.org/multipage/server-sent-events.html
    - MCP 2024-11-05 — HTTP with SSE Transport
      https://modelcontextprotocol.io/specification/2024-11-05/basic/transports

    Args:
        url: Remote MCP server SSE endpoint URL
        headers: HTTP headers to send with each request
        timeout_connect: Connection timeout in seconds
        timeout_read: Read timeout for the POST request
        timeout_write: Write timeout in seconds
        sse_read_timeout: Idle read timeout (seconds) on the long-lived
            SSE GET stream. A silent half-open TCP connection (dropped by
            a proxy, NAT, or firewall during a long-running tool call)
            will raise ``httpx.ReadTimeout`` after this interval and
            trigger an automatic reconnect instead of hanging forever.
            Set to ``None`` or ``0`` to opt out of the timeout and
            restore the previous unbounded-read behaviour. Defaults to
            300 seconds, matching the MCP Python SDK (#9).
        tcp_keepalive: When True (default), enable TCP keepalive at the
            socket layer in addition to ``sse_read_timeout``. Keepalive
            detects half-open TCP faster (≈120 s on Linux/macOS/BSD) and
            works regardless of whether the server sends SSE keepalive
            comments. See ``_tcp_keepalive_socket_options`` for the
            platform-specific tuning, and #9 for the upstream context.
        cancel_filter: When True (default), track ids from
            ``notifications/cancelled`` seen on stdin and drop any late
            upstream response carrying one of those ids on the SSE
            stream before it reaches stdout. See ``run`` for the full
            rationale.
        normalize_arguments: When True (default), rewrite a ``tools/call``
            request whose ``params.arguments`` is ``null`` to ``{}`` before
            forwarding. See ``run`` for the full rationale.
        token_refresher: Optional callable that returns updated headers
            on successful token refresh, or None on failure. Called when
            the server returns HTTP 401 on POST.
        reauth_login / refresh_was_dead: as for :func:`run` (#471): a dead
            grant on a 401 starts a background sign-in and the request gets
            ``-32002`` instead of "authentication failed".
        scope_upgrader: Optional callable invoked when the server returns
            HTTP 403 with a ``Bearer error="insufficient_scope"``
            challenge on POST. Receives the scope string from the
            challenge and returns updated headers containing a
            broader-scope token, or None on failure. See #17.
        max_message_size: Cap in bytes on a single upstream response body
            (the POST reply, or the cumulative SSE GET stream) this relay
            will buffer before parsing it (#416, CWE-770). Default 10 MiB
            (``_DEFAULT_MAX_MESSAGE_SIZE``); ``0`` disables the cap. See
            ``run``'s matching parameter for the full rationale.
    """

    def _shutdown(signum: int, _: Any) -> None:
        log(f"received signal {signum}, shutting down")
        sys.exit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    log(f"connecting to {redact_url(url)} (SSE transport)")

    # SSE GET is long-lived. Give it its own read timeout so a half-open
    # TCP connection (silent mid-tool-call) surfaces as a ReadTimeout
    # rather than a forever-hang; the reader loop then reconnects on
    # its own. Both ``None`` and ``0`` mean "disabled" — ``0`` is the CLI
    # escape hatch and ``None`` is the programmatic one. POST requests
    # use the separate timeout_read below.
    effective_sse_read = None if sse_read_timeout in (None, 0) else sse_read_timeout
    client = httpx.Client(
        headers=_ACCEPT_ENCODING_IDENTITY,
        transport=_make_httpx_transport(tcp_keepalive=tcp_keepalive),
        timeout=httpx.Timeout(
            connect=timeout_connect,
            read=effective_sse_read,
            write=timeout_write,
            pool=10,
        ),
    )
    # See _MAX_MESSAGE_SIZE_ATTR: stashed on the client rather than
    # threaded as a parameter through every resp.iter_text() call site.
    setattr(client, _MAX_MESSAGE_SIZE_ATTR, max_message_size)

    tracker: _CancelTracker | None = _CancelTracker() if cancel_filter else None
    state = _SseState()
    # The reader thread snapshots ``headers`` on every (re)connect while the
    # main loop below may mutate it on a 401/403 token refresh. Serialise the
    # two so the GET request build never iterates a dict mid-mutation.
    headers_lock = threading.Lock()
    # Serialises the proactive-refresh timer's refresh against the reactive 401
    # refresh below so the two never race the AS's refresh-token rotation (#242).
    refresh_lock = threading.Lock()
    reauthorizer = (
        _Reauthorizer(
            login=reauth_login,
            refresh_was_dead=refresh_was_dead,
            headers=headers,
            headers_lock=headers_lock,
        )
        if reauth_login is not None
        and refresh_was_dead is not None
        and token_refresher is not None
        else None
    )
    reader = threading.Thread(
        target=_sse_reader_loop,
        args=(client, url, headers, state, tracker, headers_lock),
        daemon=True,
    )
    reader.start()

    if not state.ready.wait(timeout=timeout_connect):
        log("timed out waiting for SSE endpoint event")
        state.stop.set()
        client.close()
        sys.exit(1)

    if state.endpoint_url is None:
        log("SSE reader terminated before endpoint event")
        state.stop.set()
        client.close()
        sys.exit(1)

    def _snapshot_headers() -> dict[str, str]:
        """Take a consistent copy of ``headers`` under the lock for a POST.

        Symmetric with the reader thread's snapshot and the 401/403 mutations
        so every cross-thread access to the shared ``headers`` object is
        serialised — no POST ever iterates the dict while a refresh is updating
        it. The token_refresher / scope_upgrader callbacks do NOT count as a
        cross-thread access: they layer a fresh Authorization onto a build-time
        frozen copy of the base headers (see cli.py _build_token_refresher),
        never touching this live object, so the serialisation claim holds.
        """
        with headers_lock:
            return dict(headers)

    refresh_timer, refresh_stop = _start_proactive_refresh(
        refresher=token_refresher,
        expiry_getter=token_expiry_getter,
        proactive_refresh=proactive_refresh,
        leeway=refresh_leeway,
        headers=headers,
        headers_lock=headers_lock,
        refresh_lock=refresh_lock,
    )

    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue

            req_id, req_has_id = None, False
            tracked = False
            try:
                if normalize_arguments:
                    line = _normalize_null_arguments(line)

                cid = _extract_cancel_id(line)
                if cid is not None:
                    if tracker is not None:
                        tracker.add(cid)
                    # A cancelled id has no waiter — untrack it so a later
                    # stream drop does not synthesize an unsolicited error for
                    # it (done regardless of the cancel filter: the in-flight
                    # tracker is independent of response filtering). This is
                    # the primary path; the drain's tracker.contains() check
                    # narrows the drop-concurrent-with-cancel window but a
                    # drain that snapshots before this line is processed is
                    # inherently the spec's crossing case (a response passing
                    # the cancel in flight, which the canceller ignores).
                    state.untrack(cid)

                # Derive both the id value and its presence from one parse (the
                # hot path). A notification (no id) must never receive a response —
                # even when an upstream misbehaves and returns a 4xx/5xx to a POSTed
                # notification, synthesizing an `id:null` error to stdout would be a
                # JSON-RPC violation. Gate all synthesized error responses on
                # req_has_id.
                req_id, req_has_id = _extract_id_and_presence(line)
                if tracker is not None and req_id is not None:
                    # A request reusing a previously-cancelled id supersedes that
                    # cancel — untrack it so its response is delivered, not dropped.
                    tracker.discard(req_id)
                # Resolve the POST endpoint, waiting out a reconnect in progress.
                # endpoint_url is published lock-free, so a reconnect may clear it in
                # the TOCTOU window between this check and the read below; if the
                # capture comes back None, wait on ``ready`` (up to timeout_read) and
                # re-read once before giving up, rather than failing an otherwise
                # recoverable in-flight request with a spurious error.
                #
                # NOTE: ``ready`` is a LATCHED Event. The reconnect
                # paths clear it before nulling endpoint_url, but the fail-fast
                # branches (cross-origin endpoint refusal, first-connect failure)
                # deliberately set it with endpoint_url still None to unblock this
                # wait EARLY instead of hanging the full timeout_read. So a stale
                # latched set can make the wait below return immediately with
                # endpoint still None — by design: there is genuinely no usable
                # endpoint, and "SSE endpoint unavailable" is the correct answer.
                # The wait is a best-effort grace period, not a strict barrier.
                endpoint = state.endpoint_url
                if endpoint is None:
                    if state.ready.wait(timeout=timeout_read):
                        endpoint = state.endpoint_url
                    if endpoint is None:
                        if req_has_id:
                            _write_line(
                                _error_response("SSE endpoint unavailable", req_id)
                            )
                        continue

                # Track BEFORE the POST: on this transport the reply rides the
                # GET stream and can be delivered by the reader thread before
                # client.post() even returns (a fast server) or during a
                # 401/403 refresh round-trip below — tracking afterwards would
                # let the reader's untrack no-op and the already-answered id
                # linger until the next drop, where the drain would put a
                # spurious second response on the wire. Every failure path
                # that synthesizes an inline error below untracks instead. A
                # POST that completes concurrently with a drain snapshot
                # lands after the clear and rides until the NEXT disconnect —
                # narrow and self-healing, same spirit as the endpoint TOCTOU
                # window documented above. `id:null` stays untracked
                # (uncorrelatable; a null-id response also fails
                # _extract_response_id, so it could never be untracked).
                if req_has_id and _is_scalar_id(req_id):
                    tracked = state.track(req_id)
                    if not tracked:
                        log(
                            f"in-flight tracker at cap {_SSE_PENDING_MAX}; "
                            f"not tracking id {req_id!r}"
                        )
                try:
                    post_timeout = httpx.Timeout(
                        connect=timeout_connect,
                        read=timeout_read,
                        write=timeout_write,
                        pool=10,
                    )
                    # Honour Retry-After on 429/503 up to the cap; over-cap or
                    # retries-exhausted falls through with the final status and
                    # is surfaced to the caller by the generic 4xx/5xx branch
                    # below (typescript-sdk#1892).
                    #
                    # NOTE: this time.sleep runs on the STDIN thread,
                    # so while parked here (up to the 60 s cap) the loop cannot
                    # read the next stdin line — a notifications/cancelled for the
                    # very request being rate-limit-retried sits unprocessed until
                    # the sleep ends. Accepted: the cancel only delays, never
                    # corrupts; the reader thread keeps delivering replies; and an
                    # interruptible sleep would add cross-thread signalling the
                    # project deliberately avoids. The Retry-After cap bounds it.
                    for attempt in range(1, MAX_RETRIES + 1):
                        resp = client.post(
                            endpoint,
                            content=line,
                            headers=_snapshot_headers(),
                            timeout=post_timeout,
                        )
                        if resp.status_code not in _RETRYABLE_RATE_LIMIT_STATUSES:
                            break
                        sleep_secs = _handle_rate_limit(resp.headers, attempt)
                        if sleep_secs is None:
                            break
                        log(
                            f"attempt {attempt}/{MAX_RETRIES} got HTTP "
                            f"{resp.status_code}, sleeping {sleep_secs:.1f}s before retry"
                        )
                        time.sleep(sleep_secs)

                    # NOTE: the re-POST below resends the same JSON-RPC
                    # id after a refresh/step-up. Unlike a non-2xx (which reliably
                    # means "not accepted"), a 401/403 does NOT guarantee the origin
                    # rejected the request — an edge proxy can inject the 401 while
                    # the origin already accepted and enqueued a reply. The re-POST
                    # then makes the server push a SECOND async reply for the same id
                    # on the GET stream, and the reader's _emit writes both (the same
                    # no-shared-de-dup-map window documented at the non-2xx branch
                    # below). Left undeduplicated by design — a shared seen-id set
                    # would be heavier than the project's minimalism warrants.
                    if resp.status_code == 401 and token_refresher:
                        log("received 401, attempting token refresh")
                        # Serialise with the proactive timer's refresh so the two
                        # never race the AS's refresh-token rotation (#242).
                        with refresh_lock:
                            new_headers = token_refresher()
                            reauthorizing = (
                                not new_headers
                                and reauthorizer is not None
                                and reauthorizer.maybe_start(
                                    resp.request.headers.get("authorization")
                                )
                            )
                        if new_headers:
                            with headers_lock:
                                headers.update(new_headers)
                            # Re-read the endpoint: if the reader thread reconnected
                            # between the first POST and this retry it may have
                            # published a fresh endpoint; honour it rather than the
                            # stale capture (fall back to the captured one if the
                            # reader has it momentarily nulled mid-reconnect).
                            endpoint = state.endpoint_url or endpoint
                            resp = client.post(
                                endpoint,
                                content=line,
                                headers=_snapshot_headers(),
                                timeout=httpx.Timeout(
                                    connect=timeout_connect,
                                    read=timeout_read,
                                    write=timeout_write,
                                    pool=10,
                                ),
                            )
                        else:
                            log("token refresh failed, returning error")
                            # Skip the inline error when the id was already
                            # settled elsewhere (reader delivered the real
                            # reply mid-refresh, or a drain answered it) — a
                            # second response for one id is the framing-error
                            # class this transport works around.
                            settled = tracked and not state.untrack(req_id)
                            if req_has_id and not settled:
                                if reauthorizing:
                                    # #471: see run()'s 401 rung.
                                    _emit(
                                        _error_response(
                                            _REAUTH_MESSAGE,
                                            req_id,
                                            code=_COLD_START_NOT_READY_CODE,
                                        ),
                                        tracker,
                                    )
                                else:
                                    _write_line(
                                        _error_response("authentication failed", req_id)
                                    )
                            continue

                    if resp.status_code == 403 and scope_upgrader:
                        required_scope = _parse_www_authenticate_scope(
                            resp.headers.get("www-authenticate")
                        )
                        if required_scope is not None:
                            log(
                                f"received 403 insufficient_scope "
                                f"(required: {required_scope}), attempting step-up"
                            )
                            new_headers = scope_upgrader(required_scope)
                            if new_headers:
                                with headers_lock:
                                    headers.update(new_headers)
                                # Honour a fresh endpoint if the reader reconnected
                                # since the first POST (see the 401 retry above).
                                endpoint = state.endpoint_url or endpoint
                                resp = client.post(
                                    endpoint,
                                    content=line,
                                    headers=_snapshot_headers(),
                                    timeout=httpx.Timeout(
                                        connect=timeout_connect,
                                        read=timeout_read,
                                        write=timeout_write,
                                        pool=10,
                                    ),
                                )
                            else:
                                log("step-up authorization failed, returning error")
                                settled = tracked and not state.untrack(req_id)
                                if req_has_id and not settled:
                                    _write_line(
                                        _error_response("authorization failed", req_id)
                                    )
                                continue

                    if resp.status_code not in (200, 202):
                        log(f"POST returned HTTP {resp.status_code}")
                        # NOTE (#1): on the legacy SSE transport the POST only
                        # carries an HTTP ack; the JSON-RPC reply arrives async on
                        # the GET stream (written by the reader via _emit). These two
                        # threads do not share a per-id de-dup map, so if a server
                        # both non-2xx's the POST AND later pushes a reply for the
                        # same id, the client can receive two responses for one id.
                        # In practice a non-2xx POST means the request was not
                        # accepted and no reply follows, so the window is narrow;
                        # mcp-stdio deliberately does not de-duplicate it (consistent
                        # with the cancel filter's narrow scope).
                        settled = tracked and not state.untrack(req_id)
                        if req_has_id and not settled:
                            err_data = None
                            if resp.status_code in _RETRYABLE_RATE_LIMIT_STATUSES:
                                secs = _parse_retry_after(
                                    resp.headers.get("retry-after")
                                )
                                if secs is not None:
                                    err_data = {"retryAfter": secs}  # See #8.
                            _write_line(
                                _error_response(
                                    f"HTTP {resp.status_code}", req_id, data=err_data
                                )
                            )
                except httpx.HTTPError as e:
                    log(f"POST failed: {e}")
                    settled = tracked and not state.untrack(req_id)
                    if req_has_id and not settled:
                        _write_line(_error_response(str(e), req_id))
            except Exception as e:  # noqa: BLE001 — never crash the gateway
                # Structural #11 guard, mirroring run() and the SSE reader: an
                # unexpected non-httpx exception (a future helper, a _write_line
                # BrokenPipeError on the endpoint-unavailable path) degrades THIS
                # request to an error and keeps the loop alive, never crashing.
                log(f"internal relay error handling request: {e}")
                settled = tracked and not state.untrack(req_id)
                if req_has_id and not settled:
                    try:
                        _write_line(_error_response("internal relay error", req_id))
                    except OSError:
                        # swallow a second write failure when the
                        # original exception was a BrokenPipeError from
                        # _write_line — mirrors run(); a dead stdout can receive
                        # nothing, and the stderr log above already recorded it.
                        pass
                continue
            finally:
                # This request is no longer being actively settled: hand the
                # id (if still pending — POST accepted, reply outstanding)
                # back to the drain's jurisdiction.
                state.clear_busy()
    finally:
        state.stop.set()
        # Set stop first, then briefly join so the reader can exit its own
        # stream context when it next reaches a checkpoint. An *idle* GET (the
        # steady state — the reader is parked in iter_text() between events)
        # never reaches a checkpoint within the join, so client.close() below
        # then tears down the pool under it; that is safe — the reader catches
        # the resulting HTTPError and, because stop is already set, returns
        # without logging a reconnect. The daemon flag guarantees process exit
        # is never blocked regardless.
        _stop_proactive_refresh(refresh_timer, refresh_stop)
        reader.join(timeout=1.0)
        client.close()
