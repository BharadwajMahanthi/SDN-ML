"""Authenticated local IPC between the unprivileged core and the broker.

Each constraint here answers a specific way this boundary gets broken.

* **Unix domain socket, never TCP on loopback.** A loopback port is reachable
  by every local process and carries no identity, so a broker behind one
  authorizes whoever connects first. A Unix socket carries peer credentials,
  which means the broker learns the caller's uid and pid from the *kernel*
  rather than from anything the caller said about itself.
* **Filesystem permissions are necessary but not sufficient.** A 0660 socket
  in a 0750 directory narrows who can connect; it does not establish who
  did. Both are used, and the credential check is the one that decides.
* **The caller's identity comes from the transport, not the payload.** A
  request body naming its own sender is a claim. ``SO_PEERCRED`` is evidence.
  Nothing in this module reads an identity out of a message.
* **Length-prefixed JSON with a hard cap.** No pickle and no arbitrary
  deserialisation, and a message that *declares* itself enormous is refused
  before a single byte of its body is read.

Linux is the deployment target and uses ``SO_PEERCRED``. macOS is supported
because development happens there, via ``LOCAL_PEERCRED``/``LOCAL_PEERPID``;
it is not a deployment platform. Anywhere else, credential lookup raises
rather than returning a guess, and the broker refuses the connection.
"""

from __future__ import annotations

import array
import json
import os
import socket
import stat
import struct
import sys
from dataclasses import dataclass

__all__ = [
    "PeerCredentials", "IpcError", "MessageTooLarge", "PeerIdentityUnavailable",
    "MAX_MESSAGE_BYTES", "MAX_JSON_DEPTH", "read_message", "write_message",
    "peer_credentials", "peer_credentials_supported", "bind_listener",
    "connect", "SOCKET_MODE", "DIRECTORY_MODE",
    "DescriptorError", "MAX_DESCRIPTORS", "write_message_with_descriptor",
    "read_message_with_descriptors",
]

#: 64 KiB. Comfortably above any legitimate request -- the largest one this
#: contract can express is a few hundred bytes -- and small enough that a
#: hostile sender cannot make the broker allocate meaningfully.
MAX_MESSAGE_BYTES = 64 * 1024
#: Nesting beyond this is refused. ``json`` recurses while parsing, so a
#: deeply nested document is a stack-exhaustion primitive; the contract's
#: deepest legitimate structure is three levels.
MAX_JSON_DEPTH = 8
#: The socket is readable and writable by owner and group only. The group is
#: the mechanism by which exactly one unprivileged core account is allowed to
#: reach a root-owned broker.
SOCKET_MODE = 0o660
DIRECTORY_MODE = 0o750

#: How many descriptors one message may carry. One: the telemetry stream.
#: A receiver that would accept "however many arrived" lets its peer spend
#: the receiver's descriptor table.
MAX_DESCRIPTORS = 1
#: Room offered to the kernel for attached rights where the kernel
#: installs them whether or not there is room to report them.
#:
#: Kernels disagree about rights the receiver made no room for, and the
#: disagreement was measured, not read (KF-127):
#:
#: * **Darwin 27.2** installs every attached descriptor in the receiving
#:   process regardless -- with a plain ``recv``, with no control buffer,
#:   with one too small -- and reports only what fits. What is not
#:   reported cannot be closed. The only safe reader has room for
#:   everything. One message carries at most 254; a read never spans two
#:   messages that carry rights; so 1024 is four times the most one read
#:   can deliver.
#: * **Linux 6.8** installs only what there is room to report and closes
#:   the rest, setting ``MSG_CTRUNC``. Offering room there is harmful:
#:   it makes the kernel install up to 253 descriptors that a reader
#:   offering none would never receive, for the instant before they are
#:   closed -- inside a service limited to 256.
#:
#: So the room is chosen per platform by :func:`_rights_room`. A platform
#: that has not been measured is treated like Darwin: being able to
#: close what arrives matters more than a transient.
RIGHTS_ROOM = 1024
_INT_SIZE = array.array("i").itemsize

_LENGTH = struct.Struct("!I")
_LINUX_PEERCRED = struct.Struct("3i")            # pid, uid, gid
_SOL_LOCAL, _LOCAL_PEERCRED, _LOCAL_PEERPID = 0, 1, 2
_XUCRED_HEAD = struct.Struct("IIh")              # version, uid, ngroups
_XUCRED_SIZE = 4 + 4 + 2 + 2 + 16 * 4            # + padding + groups[16]


class IpcError(Exception):
    """The message could not be read, or is not usable as one."""


class MessageTooLarge(IpcError):
    """A declared length beyond the cap. Refused before the body is read."""


class DescriptorError(IpcError):
    """A message carried descriptors it should not have, or lost some."""


class PeerIdentityUnavailable(IpcError):
    """The kernel will not say who the caller is.

    Raised rather than defaulted. A broker that cannot identify its callers
    has no boundary to enforce, so this is fatal to the connection.
    """


@dataclass(frozen=True)
class PeerCredentials:
    """Who is on the other end of the socket, according to the kernel."""

    pid: int
    uid: int
    gid: int

    def __str__(self) -> str:
        return f"uid={self.uid} gid={self.gid} pid={self.pid}"


def peer_credentials_supported() -> bool:
    """Whether this platform can identify a local peer at all."""
    return sys.platform.startswith("linux") or sys.platform == "darwin"


def peer_credentials(connection: socket.socket) -> PeerCredentials:
    """Read the connected peer's credentials from the kernel.

    The returned uid is the value the kernel recorded for the peer process,
    not a value the peer transmitted, which is the entire point.
    """
    if sys.platform.startswith("linux"):
        raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                    _LINUX_PEERCRED.size)
        pid, uid, gid = _LINUX_PEERCRED.unpack(raw)
        return PeerCredentials(pid=pid, uid=uid, gid=gid)
    if sys.platform == "darwin":
        try:
            raw = connection.getsockopt(_SOL_LOCAL, _LOCAL_PEERCRED, _XUCRED_SIZE)
            _version, uid, ngroups = _XUCRED_HEAD.unpack(raw[:10])
            # groups[] starts after two bytes of alignment padding; group 0 is
            # the peer's effective gid.
            gid = struct.unpack("I", raw[12:16])[0] if ngroups > 0 else -1
            pid = struct.unpack(
                "i", connection.getsockopt(_SOL_LOCAL, _LOCAL_PEERPID, 4))[0]
        except (OSError, struct.error) as exc:
            raise PeerIdentityUnavailable(
                f"LOCAL_PEERCRED failed: {exc}") from exc
        return PeerCredentials(pid=pid, uid=uid, gid=gid)
    raise PeerIdentityUnavailable(
        f"no peer credential mechanism on {sys.platform!r}: the caller's "
        f"identity cannot be established, so the connection is refused")


def bind_listener(path: str, *, backlog: int = 8,
                  group: int | None = None) -> socket.socket:
    """Create the broker's listening socket with restrictive permissions.

    ``group`` is the gid allowed to *reach* the socket: the directory and
    the socket are given that group and keep their modes (0750, 0660), so
    nobody else can connect. Reaching the socket is not authorization --
    the broker still decides on the peer's kernel-reported uid. Without
    it both stay in the broker's own group, which is what made the
    shipped pair of units unable to talk: a core running as its own
    user could not enter a ``root:root 0750`` directory (KF-139).

    The socket is created with a restrictive umask and chmod'ed before it is
    listened on, so there is no window in which it is world-writable. A stale
    socket file from a previous run is removed; a *live* one is not, because
    unlinking it would silently steal another broker's endpoint.
    """
    if group is not None and (type(group) is not int or group < 0):
        raise IpcError("the socket group must be a gid")
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, mode=DIRECTORY_MODE, exist_ok=True)
    if group is not None:
        # Only a directory that is really a directory and really ours is
        # handed to a group. A symlink here would move the chown to
        # wherever it points.
        found = os.lstat(directory)
        if not stat.S_ISDIR(found.st_mode):
            raise IpcError(f"{directory} is not a directory")
        if found.st_uid != os.geteuid():
            raise IpcError(
                f"{directory} is owned by uid {found.st_uid}, not by this "
                f"broker; refusing to give a group access to it")
        if found.st_mode & 0o002:
            raise IpcError(f"{directory} is world-writable")
        os.chown(directory, -1, group, follow_symlinks=False)
        os.chmod(directory, DIRECTORY_MODE)
    if os.path.exists(path):
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            probe.connect(path)
        except OSError:
            os.unlink(path)              # stale: nothing is listening
        else:
            probe.close()
            raise IpcError(f"a broker is already listening on {path}")
        finally:
            probe.close()
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    previous = os.umask(0o177)
    try:
        listener.bind(path)
    finally:
        os.umask(previous)
    if group is not None:
        os.chown(path, -1, group, follow_symlinks=False)
    os.chmod(path, SOCKET_MODE)
    listener.listen(backlog)
    return listener


def connect(path: str, *, timeout: float = 5.0) -> socket.socket:
    """Open a client connection to the broker."""
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(timeout)
    client.connect(path)
    return client


def write_message(connection: socket.socket, payload: dict) -> None:
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True,
                      allow_nan=False).encode("utf-8")
    if len(body) > MAX_MESSAGE_BYTES:
        raise MessageTooLarge(f"{len(body)} bytes exceeds the {MAX_MESSAGE_BYTES} cap")
    connection.sendall(_LENGTH.pack(len(body)) + body)


def read_message(connection: socket.socket, *,
                 max_bytes: int = MAX_MESSAGE_BYTES) -> dict:
    """Read exactly one length-prefixed JSON object, and no descriptors.

    The declared length is validated *before* the body is read, so a sender
    cannot make the broker wait on, or allocate for, a message it would
    reject anyway.

    This is the broker's reader. The broker hands descriptors out and
    does not take them in (ADR-065), so any that arrive with a request
    are closed and the request is refused. They have to be *received*
    to be closed -- see :data:`RIGHTS_ROOM` -- which is why this does
    not simply call ``recv``.
    """
    payload, _ = read_message_with_descriptors(connection, expected=0,
                                               max_bytes=max_bytes)
    return payload


def _check_length(length: int, max_bytes: int) -> None:
    if length == 0:
        raise IpcError("empty message")
    if length > max_bytes:
        raise MessageTooLarge(f"declared {length} bytes, cap is {max_bytes}")


def _decode(body: bytes) -> dict:
    try:
        # ``json`` accepts the non-standard tokens NaN, Infinity and
        # -Infinity by default. They are not JSON, nothing in this contract
        # can represent them, and a float that compares false against itself
        # has no business inside a privileged decision. Rejected outright.
        text = body.decode("utf-8")
        # Depth is rejected before parsing, not after.
        #
        # ``_check_depth`` below runs on the parsed object, which is too
        # late: ``json.loads`` recurses as it parses, so a sufficiently
        # nested message raises ``RecursionError`` inside the parser. That is
        # a ``RuntimeError``, not a ``ValueError``, so it was not caught here
        # and not caught by the server loop either -- which wraps this call
        # in ``except ipc.IpcError`` under a comment promising that a decode
        # failure is answered rather than crashed on. 20000 levels fits in
        # 40000 bytes, well inside MAX_MESSAGE_BYTES, so a caller could kill
        # the privileged broker with a message the depth limit exists to
        # refuse. Scanning the bytes costs one pass and cannot recurse.
        _reject_deep_text(text)
        payload = json.loads(text, parse_constant=_reject_constant)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        raise IpcError(f"undecodable message: {type(exc).__name__}") from exc
    except RecursionError as exc:
        # Belt and braces. The scan above should make this unreachable, but
        # the parser must never be able to take the broker down.
        raise IpcError("message too deeply nested to parse") from exc
    if not isinstance(payload, dict):
        raise IpcError("message must be a JSON object")
    _check_depth(payload)
    return payload


def write_message_with_descriptor(connection: socket.socket, payload: dict,
                                  descriptor: int) -> None:
    """Send one message with one descriptor attached (``SCM_RIGHTS``).

    The descriptor rides on the first bytes of the message. The caller
    keeps its own copy and is responsible for closing it; the receiver
    gets a duplicate that refers to the same open file.
    """
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True,
                      allow_nan=False).encode("utf-8")
    if len(body) > MAX_MESSAGE_BYTES:
        raise MessageTooLarge(f"{len(body)} bytes exceeds the {MAX_MESSAGE_BYTES} cap")
    data = _LENGTH.pack(len(body)) + body
    sent = socket.send_fds(connection, [data], [descriptor])
    # The descriptor went with the first bytes. A stream socket may take
    # only part of the message; the remainder follows as ordinary data.
    connection.sendall(data[sent:])


def read_message_with_descriptors(
        connection: socket.socket, *, expected: int = MAX_DESCRIPTORS,
        max_bytes: int = MAX_MESSAGE_BYTES) -> tuple[dict, tuple[int, ...]]:
    """Read one message and the descriptors that came with it.

    This is the *core's* reader. It returns at most ``expected``
    descriptors, and returns them only with a message that decoded: on
    any failure every descriptor that arrived is closed before the
    exception leaves, so a refused response cannot leave descriptors
    behind in the receiver.

    More descriptors than ``expected`` is a refusal, not a truncation to
    the first few, and everything that arrived is closed.
    """
    if isinstance(expected, bool) or not isinstance(expected, int) \
            or not 0 <= expected <= MAX_DESCRIPTORS:
        raise ValueError(f"expected must be 0..{MAX_DESCRIPTORS}")
    received: list[int] = []
    try:
        head = _recv_with_rights(connection, _LENGTH.size, received, expected)
        (length,) = _LENGTH.unpack(head)
        _check_length(length, max_bytes)
        body = _recv_with_rights(connection, length, received, expected)
        payload = _decode(body)
        for descriptor in received:
            os.set_inheritable(descriptor, False)
    except BaseException:
        for descriptor in received:
            try:
                os.close(descriptor)
            except OSError:
                pass
        raise
    return payload, tuple(received)


def _rights_room(expected: int) -> int:
    """Bytes of control buffer to offer for a read expecting ``expected``
    descriptors. See :data:`RIGHTS_ROOM` for why this is per platform."""
    if sys.platform.startswith("linux"):
        # One more than expected, so an excess is reported (and closed)
        # rather than only flagged; nothing at all when none is expected.
        return socket.CMSG_LEN((expected + 1) * _INT_SIZE) if expected else 0
    return socket.CMSG_SPACE(RIGHTS_ROOM * _INT_SIZE)


def _recv_with_rights(connection: socket.socket, count: int,
                      received: list[int], expected: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    room = _rights_room(expected)
    while remaining:
        try:
            data, ancillary, flags, _ = connection.recvmsg(remaining, room)
        except (TimeoutError, socket.timeout) as exc:
            raise IpcError("timed out mid-message") from exc
        except OSError as exc:
            raise IpcError(f"socket error mid-message: {exc}") from exc
        # Recorded before anything can raise, so the caller can close them.
        for level, kind, payload in ancillary:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                whole = len(payload) - (len(payload) % _INT_SIZE)
                descriptors = array.array("i")
                descriptors.frombytes(payload[:whole])
                received.extend(descriptors)
        if flags & socket.MSG_CTRUNC:
            # More arrived than there was room for. Whatever did not fit
            # may be open in this process with no number to close it by.
            raise DescriptorError(
                "control data was truncated: rights were attached that "
                "this reader had no room for")
        if len(received) > expected:
            # Refused as soon as it is known, without reading the rest of
            # a message that will not be honoured.
            raise DescriptorError(
                f"{len(received)} descriptors arrived, at most {expected} "
                f"are accepted")
        if not data:
            raise IpcError("connection closed mid-message")
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def _reject_deep_text(text: str) -> None:
    """Refuse over-nested JSON by scanning, without building anything.

    Brackets inside string literals are not structure, so strings and their
    escapes are tracked. Anything else about the text is the parser's
    business; this only counts depth.
    """
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise IpcError(
                    f"message nested deeper than {MAX_JSON_DEPTH} levels")
        elif char in "]}":
            depth -= 1


def _reject_constant(name: str) -> None:
    raise ValueError(f"non-standard JSON constant {name!r}")


def _check_depth(value: object, depth: int = 1) -> None:
    if depth > MAX_JSON_DEPTH:
        raise IpcError(f"message nested deeper than {MAX_JSON_DEPTH} levels")
    if isinstance(value, dict):
        for item in value.values():
            _check_depth(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _check_depth(item, depth + 1)
