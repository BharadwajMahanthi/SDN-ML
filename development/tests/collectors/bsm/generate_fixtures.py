"""Generate golden BSM fixtures using Apple's own libbsm.

Run on macOS to regenerate ``development/tests/fixtures/bsm/``:

    python development/tests/collectors/bsm/generate_fixtures.py

Why this exists. ``annulon.collectors.bsm.records`` is a parser we wrote
for a kernel wire format, which AGENTS.md puts under the higher test bar
for self-implemented protocol code: golden fixtures required. A fixture
*we* hand-assembled would only prove the parser agrees with our own
reading of the format -- if we misread a token layout, the fixture would
encode the same mistake and the test would pass. So the fixtures are
produced by ``libbsm``'s own token constructors, through
``au_close_token`` and ``au_close_buffer``. Apple's writer checks our
reader.

Each fixture is accompanied by the values we asked libbsm to encode, so
the test asserts semantic round-trip -- "this pid came back out" -- and
not merely that the bytes parsed without raising.

No privilege is needed: ``au_close_token`` and ``au_close_buffer`` render
into a user buffer rather than the audit trail. That is what makes the
whole parser testable on an unaudited machine, and in CI.

Two honest gaps, recorded in the manifest rather than papered over:

* ``AUT_ATTR32`` / ``AUT_ATTR64`` have no exported constructor in
  ``libbsm``, so their fixtures are hand-built and carry lower assurance
  than the rest.
* ``au_close_buffer`` always frames a record with ``AUT_HEADER32`` and
  ``AUT_TRAILER``, so the ``HEADER32_EX``, ``HEADER64`` and
  ``HEADER64_EX`` variants are likewise hand-built.

Both are marked ``provenance: "hand-built"`` in the manifest, and the
test suite reports the split rather than averaging it away.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import json
import socket
import struct
import sys
from pathlib import Path

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "bsm"

AUE_CONNECT = 32
AUE_EXECVE = 23
AUE_POSIX_SPAWN = 43190
AUE_EXIT = 1
AUE_SETUID = 200


class au_tid_t(ctypes.Structure):
    _fields_ = [("port", ctypes.c_uint32), ("machine", ctypes.c_uint32)]


class au_tid_addr_t(ctypes.Structure):
    _fields_ = [("at_port", ctypes.c_int32), ("at_type", ctypes.c_uint32),
                ("at_addr", ctypes.c_uint32 * 4)]


class sockaddr_in(ctypes.Structure):
    _fields_ = [("sin_len", ctypes.c_uint8), ("sin_family", ctypes.c_uint8),
                ("sin_port", ctypes.c_uint16), ("sin_addr", ctypes.c_uint32),
                ("sin_zero", ctypes.c_char * 8)]


class sockaddr_in6(ctypes.Structure):
    _fields_ = [("sin6_len", ctypes.c_uint8), ("sin6_family", ctypes.c_uint8),
                ("sin6_port", ctypes.c_uint16), ("sin6_flowinfo", ctypes.c_uint32),
                ("sin6_addr", ctypes.c_ubyte * 16), ("sin6_scope_id", ctypes.c_uint32)]


class sockaddr_un(ctypes.Structure):
    _fields_ = [("sun_len", ctypes.c_uint8), ("sun_family", ctypes.c_uint8),
                ("sun_path", ctypes.c_char * 104)]


class in_addr(ctypes.Structure):
    _fields_ = [("s_addr", ctypes.c_uint32)]


class in6_addr(ctypes.Structure):
    _fields_ = [("s6_addr", ctypes.c_ubyte * 16)]


def _load():
    path = ctypes.util.find_library("bsm")
    if not path:
        raise SystemExit("libbsm not found; this generator requires macOS")
    lib = ctypes.CDLL(path)
    void = ctypes.c_void_p
    lib.au_open.restype = ctypes.c_int
    lib.au_write.argtypes = [ctypes.c_int, void]
    lib.au_close_buffer.argtypes = [
        ctypes.c_int, ctypes.c_short,
        ctypes.POINTER(ctypes.c_ubyte), ctypes.POINTER(ctypes.c_size_t)]
    lib.au_close_buffer.restype = ctypes.c_int
    lib.au_close_token.argtypes = [
        void, ctypes.POINTER(ctypes.c_ubyte), ctypes.POINTER(ctypes.c_size_t)]
    lib.au_close_token.restype = ctypes.c_int

    lib.au_to_subject32.restype = void
    lib.au_to_subject32.argtypes = [
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
        ctypes.c_uint32, ctypes.c_int32, ctypes.c_uint32,
        ctypes.POINTER(au_tid_t)]
    lib.au_to_subject32_ex.restype = void
    lib.au_to_subject32_ex.argtypes = [
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
        ctypes.c_uint32, ctypes.c_int32, ctypes.c_uint32,
        ctypes.POINTER(au_tid_addr_t)]
    lib.au_to_process32.restype = void
    lib.au_to_process32.argtypes = lib.au_to_subject32.argtypes
    lib.au_to_sock_inet32.restype = void
    lib.au_to_sock_inet32.argtypes = [ctypes.POINTER(sockaddr_in)]
    lib.au_to_sock_inet128.restype = void
    lib.au_to_sock_inet128.argtypes = [ctypes.POINTER(sockaddr_in6)]
    lib.au_to_sock_unix.restype = void
    lib.au_to_sock_unix.argtypes = [ctypes.POINTER(sockaddr_un)]
    lib.au_to_socket_ex.restype = void
    lib.au_to_socket_ex.argtypes = [
        ctypes.c_ushort, ctypes.c_ushort, void, void]
    lib.au_to_data.restype = void
    lib.au_to_data.argtypes = [ctypes.c_char, ctypes.c_char, ctypes.c_char,
                               ctypes.c_char_p]
    lib.au_to_return32.restype = void
    lib.au_to_return32.argtypes = [ctypes.c_char, ctypes.c_uint32]
    lib.au_to_return64.restype = void
    lib.au_to_return64.argtypes = [ctypes.c_char, ctypes.c_uint64]
    lib.au_to_exit.restype = void
    lib.au_to_exit.argtypes = [ctypes.c_int, ctypes.c_int]
    lib.au_to_path.restype = void
    lib.au_to_path.argtypes = [ctypes.c_char_p]
    lib.au_to_text.restype = void
    lib.au_to_text.argtypes = [ctypes.c_char_p]
    lib.au_to_opaque.restype = void
    lib.au_to_opaque.argtypes = [ctypes.c_char_p, ctypes.c_uint16]
    lib.au_to_arg32.restype = void
    lib.au_to_arg32.argtypes = [ctypes.c_char, ctypes.c_char_p, ctypes.c_uint32]
    lib.au_to_arg64.restype = void
    lib.au_to_arg64.argtypes = [ctypes.c_char, ctypes.c_char_p, ctypes.c_uint64]
    lib.au_to_exec_args.restype = void
    lib.au_to_exec_args.argtypes = [ctypes.POINTER(ctypes.c_char_p)]
    lib.au_to_in_addr.restype = void
    lib.au_to_in_addr.argtypes = [ctypes.POINTER(in_addr)]
    lib.au_to_in_addr_ex.restype = void
    lib.au_to_in_addr_ex.argtypes = [ctypes.POINTER(in6_addr)]
    lib.au_to_iport.restype = void
    lib.au_to_iport.argtypes = [ctypes.c_uint16]
    lib.au_to_seq.restype = void
    lib.au_to_seq.argtypes = [ctypes.c_long]
    lib.au_to_identity.restype = void
    lib.au_to_identity.argtypes = [
        ctypes.c_uint32, ctypes.c_char_p, ctypes.c_ubyte,
        ctypes.c_char_p, ctypes.c_ubyte,
        ctypes.POINTER(ctypes.c_ubyte), ctypes.c_uint16]
    return lib


def _token_bytes(lib, tok) -> bytes:
    """Render one token to bytes with Apple's own serialiser."""
    if not tok:
        raise SystemExit("libbsm returned a NULL token")
    buf = (ctypes.c_ubyte * 8192)()
    blen = ctypes.c_size_t(8192)
    rc = lib.au_close_token(tok, buf, ctypes.byref(blen))
    if rc != 0:
        raise SystemExit(f"au_close_token failed: rc={rc}")
    return bytes(buf[:blen.value])


def _record_bytes(lib, event: int, tokens) -> bytes:
    """Frame tokens into a complete record (header32 + trailer)."""
    d = lib.au_open()
    if d < 0:
        raise SystemExit("au_open failed")
    for tok in tokens:
        lib.au_write(d, tok)
    buf = (ctypes.c_ubyte * 32768)()
    blen = ctypes.c_size_t(32768)
    rc = lib.au_close_buffer(d, ctypes.c_short(event), buf, ctypes.byref(blen))
    if rc != 0:
        raise SystemExit(f"au_close_buffer failed: rc={rc}")
    return bytes(buf[:blen.value])


def _ipv4(text: str) -> int:
    return struct.unpack("<I", socket.inet_aton(text))[0]


def _subject(lib, pid=4242, auid=501, euid=501, egid=20, ruid=501, rgid=20,
             sid=100001):
    tid = au_tid_t(0, 0)
    return lib.au_to_subject32(auid, euid, egid, ruid, rgid, pid, sid,
                               ctypes.byref(tid))


def build(lib) -> list[dict]:
    """Every token the parser claims to understand, encoded by libbsm."""
    cases: list[dict] = []

    def token(name, tok, expect, note=""):
        cases.append({"name": name, "kind": "token",
                      "provenance": "libbsm", "expect": expect,
                      "note": note, "hex": _token_bytes(lib, tok).hex()})

    def record(name, event, tokens, expect, note=""):
        cases.append({"name": name, "kind": "record",
                      "provenance": "libbsm", "event": event,
                      "expect": expect, "note": note,
                      "hex": _record_bytes(lib, event, tokens).hex()})

    # --- subject and process identity -------------------------------
    token("subject32", _subject(lib),
          {"token": 0x24, "pid": 4242, "audit_uid": 501,
           "effective_uid": 501, "effective_gid": 20, "real_uid": 501,
           "real_gid": 20, "session_id": 100001})

    tid6 = au_tid_addr_t()
    tid6.at_port = 0
    tid6.at_type = 16
    raw6 = socket.inet_pton(socket.AF_INET6, "2001:db8::1")
    for i, word in enumerate(struct.unpack(">4I", raw6)):
        tid6.at_addr[i] = socket.htonl(word)
    token("subject32_ex_ipv6",
          lib.au_to_subject32_ex(501, 501, 20, 501, 20, 777, 100001,
                                 ctypes.byref(tid6)),
          {"token": 0x7A, "pid": 777, "audit_uid": 501,
           "terminal_address": "2001:db8::1"},
          "the _EX variants carry the address length in-stream; this is the "
          "token a hostile writer would use to walk a parser off the record")

    token("subject32_unset_auid",
          _subject(lib, pid=9, auid=0xFFFFFFFF),
          {"token": 0x24, "pid": 9, "audit_uid": 4294967295,
           "unset_audit_uid": True},
          "-1 is BSM's 'no audit identity'. It must not normalise to 0, "
          "which is root.")

    token("process32", lib.au_to_process32(0, 0, 0, 0, 0, 1234, 0,
                                           ctypes.byref(au_tid_t(0, 0))),
          {"token": 0x26, "sets_subject": False},
          "a PROCESS token is the target of an action, not its actor; it "
          "must never become the attribution")

    # --- destinations ------------------------------------------------
    sa = sockaddr_in(16, socket.AF_INET, socket.htons(8080),
                     _ipv4("192.0.2.77"), b"\0" * 8)
    token("sockinet32", lib.au_to_sock_inet32(ctypes.byref(sa)),
          {"token": 0x80, "address": "192.0.2.77", "port": 8080})

    sa6 = sockaddr_in6(28, socket.AF_INET6, socket.htons(443), 0,
                       (ctypes.c_ubyte * 16)(*socket.inet_pton(
                           socket.AF_INET6, "2001:db8::dead:beef")), 0)
    # The port here is deliberately NOT asserted. libbsm's
    # au_to_sock_inet128 copies sin6_port without the byte-order
    # conversion that au_to_sock_inet32 and au_to_socket_ex both apply, so
    # for port 443 it emits 0xbb01 where every other socket token would
    # emit 0x01bb. libbsm is userland; the kernel writes its own records
    # from audit_bsm.c. Encoding either reading as "expected" would be
    # asserting a guess, so the address is asserted (unambiguous) and the
    # port is recorded as disputed until a real kernel IPv6 connect record
    # settles it. See KF-107.
    token("sockinet128", lib.au_to_sock_inet128(ctypes.byref(sa6)),
          {"token": 0x81, "address": "2001:db8::dead:beef",
           "port_disputed": {"big_endian": 47873, "byte_swapped": 443,
                             "intended": 443}},
          "libbsm omits the port byte-order conversion here that it "
          "applies to sock_inet32 and socket_ex; unresolved until a "
          "kernel record arbitrates (KF-107)")

    sun = sockaddr_un(106, socket.AF_UNIX, b"/var/run/annulon.sock")
    token("sockunix", lib.au_to_sock_unix(ctypes.byref(sun)),
          {"token": 0x82, "path": "/var/run/annulon.sock",
           "is_unix_domain": True})

    local = sockaddr_in(16, socket.AF_INET, socket.htons(51000),
                        _ipv4("10.0.0.5"), b"\0" * 8)
    remote = sockaddr_in(16, socket.AF_INET, socket.htons(9000),
                         _ipv4("198.51.100.3"), b"\0" * 8)
    token("socket_ex_ipv4",
          lib.au_to_socket_ex(socket.AF_INET, socket.SOCK_STREAM,
                              ctypes.cast(ctypes.byref(local), ctypes.c_void_p),
                              ctypes.cast(ctypes.byref(remote), ctypes.c_void_p)),
          {"token": 0x7F, "address": "198.51.100.3", "port": 9000,
           "local_address": "10.0.0.5", "local_port": 51000,
           "socket_type": 2},
          "carries both ends of the flow in one token")

    token("socket_ex_dgram",
          lib.au_to_socket_ex(socket.AF_INET, socket.SOCK_DGRAM,
                              ctypes.cast(ctypes.byref(local), ctypes.c_void_p),
                              ctypes.cast(ctypes.byref(remote), ctypes.c_void_p)),
          {"token": 0x7F, "address": "198.51.100.3", "port": 9000,
           "socket_type": 1},
          "BSM socket types are not the platform's SOCK_* values; libbsm "
          "maps SOCK_DGRAM (2 on Darwin) to BSM 1")

    # IPv6 over the same token. Added when mutation testing showed the
    # address-version derivation for this token was asserted by nothing:
    # only IPv4 fixtures existed, so a decoder that called every
    # extended socket IPv4 would have passed.
    local6 = sockaddr_in6(28, socket.AF_INET6, socket.htons(51001), 0,
                          (ctypes.c_ubyte * 16)(*socket.inet_pton(
                              socket.AF_INET6, "2001:db8::5")), 0)
    remote6 = sockaddr_in6(28, socket.AF_INET6, socket.htons(9001), 0,
                           (ctypes.c_ubyte * 16)(*socket.inet_pton(
                               socket.AF_INET6, "2001:db8::feed")), 0)
    tok6 = lib.au_to_socket_ex(
        socket.AF_INET6, socket.SOCK_STREAM,
        ctypes.cast(ctypes.byref(local6), ctypes.c_void_p),
        ctypes.cast(ctypes.byref(remote6), ctypes.c_void_p))
    if not tok6:
        raise SystemExit("libbsm returned no token for an IPv6 "
                         "au_to_socket_ex; the fixture cannot be made")
    token("socket_ex_ipv6", tok6,
          {"token": 0x7F, "address": "2001:db8::feed", "port": 9001,
           "socket_type": 2, "address_version": 6})

    # --- outcomes ----------------------------------------------------
    token("return32_ok", lib.au_to_return32(b"\x00", 0),
          {"token": 0x27, "return_status": 0, "succeeded": True})
    token("return32_refused", lib.au_to_return32(b"\x0d", 13),
          {"token": 0x27, "return_status": 13, "succeeded": False},
          "a refused connect is still an observation and must not be "
          "filtered out")
    token("return64_ok", lib.au_to_return64(b"\x00", 0),
          {"token": 0x72, "return_status": 0, "succeeded": True})
    token("exit_token", lib.au_to_exit(0, 0), {"token": 0x52,
                                               "exit_status": 0})

    # --- strings and arguments ---------------------------------------
    token("path", lib.au_to_path(b"/usr/bin/curl"),
          {"token": 0x23, "record_path": "/usr/bin/curl"})
    token("text", lib.au_to_text(b"annulon-test"),
          {"token": 0x28, "texts": ["annulon-test"]})
    token("opaque", lib.au_to_opaque(b"\x01\x02\x03\x04", 4),
          {"token": 0x29})
    token("arg32", lib.au_to_arg32(b"\x01", b"fd", 7),
          {"token": 0x2D, "arguments": [[1, 7, "fd"]]})
    token("arg64", lib.au_to_arg64(b"\x02", b"addr", 0xDEADBEEF),
          {"token": 0x71, "arguments": [[2, 3735928559, "addr"]]})
    token("iport", lib.au_to_iport(socket.htons(8443)), {"token": 0x2C})
    token("seq", lib.au_to_seq(99), {"token": 0x2F})
    token("in_addr", lib.au_to_in_addr(ctypes.byref(in_addr(_ipv4("203.0.113.5")))),
          {"token": 0x2A})
    token("in_addr_ex",
          lib.au_to_in_addr_ex(ctypes.byref(in6_addr(
              (ctypes.c_ubyte * 16)(*socket.inet_pton(
                  socket.AF_INET6, "2001:db8::2"))))),
          {"token": 0x7E})

    argv = (ctypes.c_char_p * 4)(b"curl", b"-s", b"http://example.test", None)
    token("exec_args", lib.au_to_exec_args(argv),
          {"token": 0x3C, "exec_args": ["curl", "-s",
                                        "http://example.test"]})

    cdhash = (ctypes.c_ubyte * 20)(*range(20))
    token("identity",
          lib.au_to_identity(1, b"com.apple.curl", 0, b"TEAMID1234", 0,
                             cdhash, 20),
          {"token": 0xED, "signing_id": "com.apple.curl",
           "team_id": "TEAMID1234"},
          "a signing id is a claim the record carries, never a "
          "verification this parser performed")

    # --- arbitrary data (AUT_DATA, 0x21) ----------------------------
    # REF-MAC run 5: the kernel puts this token in exec records, the
    # parser did not know it, and one refusal discarded the 138 records
    # read with it. One fixture per unit type, because the unit type is
    # what determines the token's length. (print, type, count) are
    # AUP_HEX=3 and AUR_BYTE=0 / SHORT=1 / INT32=2 / INT64=3.
    for unit_name, unit_type, unit_size, count in (
            ("byte", 0, 1, 20), ("short", 1, 2, 3),
            ("int32", 2, 4, 2), ("int64", 3, 8, 1)):
        payload = bytes(range(1, unit_size * count + 1))
        token(f"data_{unit_name}",
              lib.au_to_data(bytes([3]), bytes([unit_type]), bytes([count]),
                             payload),
              {"token": 0x21, "unit_type": unit_type, "unit_count": count,
               "data_length": unit_size * count},
              "the length is unit size times count; neither is a byte "
              "length on its own")

    # --- whole records, as the kernel frames them --------------------
    record("record_execve_with_data", AUE_EXECVE,
           [_subject(lib, pid=5154),
            lib.au_to_path(b"/usr/bin/true"),
            lib.au_to_data(bytes([3]), bytes([0]), bytes([20]),
                           bytes(range(1, 21))),
            lib.au_to_return32(b"\x00", 0)],
           {"event": 23, "event_name": "EXECVE", "pid": 5154,
            "path": "/usr/bin/true"},
           "the shape that broke run 5: an exec record carrying AUT_DATA")

    record("record_connect_ipv4", AUE_CONNECT,
           [_subject(lib, pid=4242),
            lib.au_to_sock_inet32(ctypes.byref(sa)),
            lib.au_to_return32(b"\x00", 0)],
           {"event": 32, "event_name": "CONNECT", "pid": 4242,
            "effective_uid": 501, "address": "192.0.2.77", "port": 8080,
            "attributable": True, "succeeded": True},
           "the record this whole tier exists to produce: identity bound "
           "to a destination, by the kernel, at the connect")

    record("record_connect_ipv6_refused", AUE_CONNECT,
           [_subject(lib, pid=4243),
            lib.au_to_sock_inet128(ctypes.byref(sa6)),
            lib.au_to_return32(b"\x0d", 13)],
           {"event": 32, "pid": 4243, "address": "2001:db8::dead:beef",
            "attributable": True, "succeeded": False},
           "port omitted deliberately: see the sockinet128 token case and "
           "KF-107")

    record("record_execve", AUE_EXECVE,
           [_subject(lib, pid=5150),
            lib.au_to_path(b"/usr/bin/curl"),
            lib.au_to_exec_args((ctypes.c_char_p * 3)(
                b"curl", b"http://example.test", None)),
            lib.au_to_return32(b"\x00", 0)],
           {"event": 23, "event_name": "EXECVE", "pid": 5150,
            "path": "/usr/bin/curl",
            "exec_args": ["curl", "http://example.test"]})

    record("record_posix_spawn", AUE_POSIX_SPAWN,
           [_subject(lib, pid=5151),
            lib.au_to_path(b"/bin/sh"),
            lib.au_to_return32(b"\x00", 0)],
           {"event": 43190, "event_name": "POSIX_SPAWN", "pid": 5151,
            "path": "/bin/sh"},
           "the dominant process-creation path on macOS; an adapter that "
           "handles only fork and exec misses most creation while "
           "reporting healthy (ADR-062)")

    record("record_setuid", AUE_SETUID,
           [_subject(lib, pid=5152, auid=501, euid=0, ruid=0),
            lib.au_to_arg32(b"\x01", b"uid", 0),
            lib.au_to_return32(b"\x00", 0)],
           {"event": 200, "event_name": "SETUID", "pid": 5152,
            "audit_uid": 501, "effective_uid": 0},
           "audit_uid survives the transition and effective_uid does not; "
           "collapsing them would erase the escalation")

    record("record_exit", AUE_EXIT,
           [_subject(lib, pid=5153), lib.au_to_exit(0, 0),
            lib.au_to_return32(b"\x00", 0)],
           {"event": 1, "event_name": "EXIT", "pid": 5153})

    # The structural floor: an 18-byte header and a 7-byte trailer with no
    # tokens between them. 25 bytes is therefore a *valid* size, and the
    # parser's minimum-size check must accept it rather than reject at the
    # boundary. Mutation testing found that boundary untested.
    record("record_minimal_no_tokens", AUE_CONNECT, [],
           {"event": 32, "attributable": False, "size": 25},
           "the smallest well-formed record; 18-byte header + 7-byte "
           "trailer, which is exactly the parser's minimum")

    record("record_no_subject", AUE_CONNECT,
           [lib.au_to_sock_inet32(ctypes.byref(sa)),
            lib.au_to_return32(b"\x00", 0)],
           {"event": 32, "attributable": False},
           "a record with no subject token yields no attribution and says "
           "so, rather than guessing")

    return cases


def main() -> int:
    if sys.platform != "darwin":
        print("this generator only runs on macOS (libbsm)", file=sys.stderr)
        return 2
    lib = _load()
    cases = build(lib)
    FIXTURES.mkdir(parents=True, exist_ok=True)
    manifest = {
        "$comment": (
            "Golden BSM fixtures. Bytes under provenance 'libbsm' were "
            "produced by Apple's own token serialisers via au_close_token "
            "and au_close_buffer, so they test our parser against the "
            "platform's writer rather than against our reading of the "
            "format. Regenerate with "
            "development/tests/collectors/bsm/generate_fixtures.py on "
            "macOS. Do not hand-edit the hex."
        ),
        "generated_on": sys.platform,
        "cases": cases,
    }
    out = FIXTURES / "golden.json"
    out.write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"wrote {len(cases)} fixtures to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
