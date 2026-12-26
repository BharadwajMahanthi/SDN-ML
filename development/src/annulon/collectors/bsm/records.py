"""BSM audit record parsing: pure, privilege-free, and deliberately strict.

This module is the trust boundary for everything the macOS in-kernel flow
tier claims (ADR-062). It turns bytes the Darwin kernel wrote into typed
records, and it is the only place those bytes are interpreted.

Three properties are load-bearing, and the tests exist to attack them
rather than to confirm them.

**1. A record is parsed completely or not at all.**
BSM tokens are not length-prefixed. Each one's length is implied by its
type, so where the next begins is only known once the current one has
been fully understood. An unrecognised token id therefore does not mean "skip
this field" -- it means the remainder of the record is at an unknown
offset and cannot be located. Guessing would be worse than useless here:
the next bytes could decode as a plausible ``AUT_SUBJECT32`` and attribute
a connection to the wrong process. So an unknown or malformed token aborts
the whole record, which is counted and reported as a decode error.

**2. A partially understood record never yields an attribution.**
:class:`AuditRecord` is only constructed after the trailer has been reached
and validated, so there is no intermediate state a caller could read a pid
out of.

**3. Bounds come from the platform, not from this author's judgement.**
``MAX_RECORD_SIZE`` is Apple's ``MAXAUDITDATA`` and the token ids are
Apple's ``AUT_*`` values, both taken from ``bsm/audit_record.h`` and
``bsm/audit.h`` in the macOS SDK rather than from memory. The trailer
magic is checked against Apple's ``AUT_TRAILER_MAGIC``.

The format is big-endian throughout: BSM is network byte order.
"""

from __future__ import annotations

import enum
import socket
import struct
from dataclasses import dataclass, field

__all__ = [
    "Token", "AuditEvent", "BsmParseError", "BsmTruncated",
    "BsmUnsupportedRecord",
    "Subject", "SocketEndpoint", "AuditRecord",
    "MAX_RECORD_SIZE", "TRAILER_MAGIC", "BSM_SOCK_DGRAM", "BSM_SOCK_STREAM",
    "parse_record", "iter_records",
]


#: Apple's ``MAXAUDITDATA`` (bsm/audit.h): ``0x8000 - 1``. The kernel will
#: not emit a record larger than this, so a declared size above it is
#: corruption or a hostile writer, never a big-but-valid record.
MAX_RECORD_SIZE = 0x8000 - 1

#: Apple's ``AUT_TRAILER_MAGIC`` (bsm/audit_record.h).
TRAILER_MAGIC = 0xB105

#: A trailer is one token id, a 2-byte magic and a 4-byte count. Every
#: well-formed record still owes this many bytes until it reaches one, so
#: it is the reserve that NUL-scanning decoders must not spend.
_TRAILER_SIZE = 7

#: Bytes per unit for AUT_DATA, by Apple's AUR_* unit type
#: (bsm/audit_record.h): BYTE 0, SHORT 1, INT32 2, INT64 3.
_DATA_UNIT_SIZES = {0: 1, 1: 2, 2: 4, 3: 8}

#: BSM socket types, which are *not* the platform's ``SOCK_*`` values --
#: libbsm maps them on the way in. Confirmed empirically against
#: ``au_to_socket_ex``: ``SOCK_STREAM`` (1) is written as 2.
BSM_SOCK_DGRAM = 1
BSM_SOCK_STREAM = 2

#: Apple's ``AU_IPv4`` / ``AU_IPv6`` (bsm/audit.h) -- an address *length*
#: used as a discriminator in the ``_EX`` token variants.
_AU_IPV4 = 4
_AU_IPV6 = 16


class Token(enum.IntEnum):
    """Token ids, transcribed from Apple's ``bsm/audit_record.h``.

    Only tokens this parser can locate the end of are listed. That is the
    point: membership here means "the length of this token is known", and
    anything absent aborts its record by design rather than by oversight.
    """

    TRAILER = 0x13
    HEADER32 = 0x14
    HEADER32_EX = 0x15
    PATH = 0x23
    SUBJECT32 = 0x24
    PROCESS32 = 0x26
    RETURN32 = 0x27
    TEXT = 0x28
    OPAQUE = 0x29
    DATA = 0x21
    IN_ADDR = 0x2A
    IPORT = 0x2C
    ARG32 = 0x2D
    SOCKET = 0x2E
    SEQ = 0x2F
    EXEC_ARGS = 0x3C
    EXEC_ENV = 0x3D
    ATTR32 = 0x3E
    EXIT = 0x52
    ARG64 = 0x71
    RETURN64 = 0x72
    ATTR64 = 0x73
    HEADER64 = 0x74
    SUBJECT64 = 0x75
    PROCESS64 = 0x77
    HEADER64_EX = 0x79
    SUBJECT32_EX = 0x7A
    PROCESS32_EX = 0x7B
    SUBJECT64_EX = 0x7C
    PROCESS64_EX = 0x7D
    IN_ADDR_EX = 0x7E
    SOCKET_EX = 0x7F
    SOCKINET32 = 0x80
    SOCKINET128 = 0x81
    SOCKUNIX = 0x82
    IDENTITY = 0xED


class AuditEvent(enum.IntEnum):
    """The audit event ids this tier cares about, from
    ``/etc/security/audit_event``.

    ``POSIX_SPAWN`` is not an afterthought. It is the dominant
    process-creation path on macOS, so an adapter that handled only
    ``FORK`` and ``EXECVE`` would silently miss most process creation
    while reporting itself healthy (ADR-062, the KF-102 family).
    """

    EXIT = 1
    FORK = 2
    EXEC = 7
    EXECVE = 23
    VFORK = 25
    CONNECT = 32
    SETREUID = 40
    SOCKET = 183
    SETUID = 200
    SETEUID = 215
    POSIX_SPAWN = 43190


class BsmParseError(ValueError):
    """A record could not be parsed, so none of it may be trusted.

    Carries ``offset`` and ``reason`` for diagnosis. It never carries a
    partially decoded record: see this module's docstring, property 2.
    """

    def __init__(self, reason: str, offset: int = -1) -> None:
        super().__init__(f"{reason} (at offset {offset})")
        self.reason = reason
        self.offset = offset


class _UnknownToken(BsmParseError):
    """Internal: a token id whose length this parser does not know."""


class BsmUnsupportedRecord(BsmParseError):
    """A well-framed record containing a token this parser does not know.

    Still a refusal: nothing from the record is returned, so it can never
    yield an attribution. But it carries ``next_offset``, because the
    record's extent is known from two independent kernel-written fields
    -- the header's size, and a trailer with Apple's magic repeating that
    size at exactly that position. A caller may step over this one record
    instead of discarding everything read with it (ADR-064).

    This is not resynchronisation. Nothing is searched for and no byte of
    the refused record is interpreted. Where the trailer does not confirm
    the header, this is not raised and the plain :class:`BsmParseError`
    stands, which ends the buffer as before.

    Measured need: on REF-MAC run 5 one unknown token in the third record
    of a read discarded the 138 records behind it, every connect among
    them (KF-125).
    """

    def __init__(self, reason: str, offset: int, next_offset: int,
                 event: int) -> None:
        super().__init__(reason, offset)
        self.next_offset = next_offset
        self.event = event


class BsmTruncated(BsmParseError):
    """The buffer ended mid-record.

    Distinct from :class:`BsmParseError` because it is the one failure that
    is *not* evidence of corruption: a stream read can legitimately split a
    record. A caller reading a device may retry with more bytes; a caller
    parsing a fixed buffer must treat it as a defect.
    """


@dataclass(frozen=True)
class Subject(object):
    """The process identity the kernel recorded for this event.

    ``audit_uid`` is the login/audit identity, which survives ``setuid``
    and is therefore the field that answers "who is ultimately
    responsible". ``effective_uid`` answers "what privilege was in force".
    They are kept separate because collapsing them loses exactly the
    distinction a privilege-escalation finding rests on.
    """

    audit_uid: int
    effective_uid: int
    effective_gid: int
    real_uid: int
    real_gid: int
    pid: int
    session_id: int
    terminal_port: int = 0
    terminal_address: str = ""

    @property
    def unset_audit_uid(self) -> bool:
        """True when the kernel had no audit identity for this subject.

        ``-1`` as unsigned (``4294967295``) is BSM's "unset". It is
        reported rather than normalised to 0, because 0 is root and
        silently turning "unknown" into "root" would manufacture a
        privilege claim out of missing data.
        """
        return self.audit_uid == 0xFFFFFFFF


@dataclass(frozen=True)
class SocketEndpoint(object):
    """A destination the kernel recorded, as recorded.

    ``family`` is the raw BSM value and ``address`` the textual form. A
    unix-domain destination has a ``path`` and no address, which is why
    this is one type with optional fields rather than a union the caller
    must narrow before it can log anything.
    """

    family: int
    port: int = 0
    address: str = ""
    path: str = ""
    local_port: int = 0
    local_address: str = ""
    #: BSM socket type, when the record carried one. ``None`` means the
    #: record did not say -- which is the common case, because
    #: ``AUT_SOCKINET32`` has no type field. It must stay ``None`` rather
    #: than defaulting to stream: an egress rule written for TCP and
    #: silently applied to a UDP flow is a wrong decision, not a
    #: conservative one.
    socket_type: int | None = None
    #: ``4``, ``6``, or ``0`` for unix-domain/unknown. Derived from the
    #: *form of the address* -- which token carried it and how many bytes
    #: it occupied -- and not from :attr:`family`.
    #:
    #: :attr:`family` is the number the writer put in the record, and it
    #: is not dependable: libbsm writes the platform's ``AF_INET6`` (30
    #: on Darwin) where a BSM constant would be 26, and the kernel writes
    #: these records with a different implementation. The address length
    #: cannot disagree with itself, so it is what callers get. Same
    #: reasoning as KF-107.
    address_version: int = 0

    @property
    def is_unix_domain(self) -> bool:
        return bool(self.path)


@dataclass
class AuditRecord(object):
    """One fully parsed BSM record.

    Constructed only after the trailer validates, so its presence is
    itself the evidence that the record was understood end to end.
    """

    event: int
    version: int
    modifier: int
    seconds: int
    nanoseconds: int
    size: int
    subject: Subject | None = None
    socket_endpoint: SocketEndpoint | None = None
    return_status: int | None = None
    return_value: int | None = None
    exit_status: int | None = None
    path: str = ""
    texts: tuple[str, ...] = ()
    exec_args: tuple[str, ...] = ()
    arguments: tuple[tuple[int, int, str], ...] = ()
    signing_id: str = ""
    team_id: str = ""
    tokens_seen: tuple[int, ...] = ()
    host_address: str = ""

    @property
    def event_name(self) -> str:
        try:
            return AuditEvent(self.event).name
        except ValueError:
            return f"UNKNOWN_{self.event}"

    @property
    def succeeded(self) -> bool:
        """Whether the audited syscall itself succeeded.

        A *failed* connect is still a real observation -- an attempt is
        evidence -- so this is reported, never used to filter. Dropping
        failed attempts would be the §53 family: discarding a finding
        class to control noise.
        """
        return self.return_status == 0

    @property
    def attributable(self) -> bool:
        """Whether this record binds an identity to the event.

        The whole purpose of the tier. False means the record arrived
        without a subject token, which is reported rather than guessed at.
        """
        return self.subject is not None


class _Reader(object):
    """A bounds-checked cursor over one buffer.

    Every read goes through :meth:`_take`, so there is exactly one place
    where "is there enough left?" is answered. Hand-inlining the slicing
    is how off-by-one reads into adjacent records happen, and an
    out-of-bounds read here would be a confused-attribution bug rather
    than a crash.
    """

    __slots__ = ("buf", "pos", "limit")

    def __init__(self, buf: bytes, pos: int = 0, limit: int | None = None) -> None:
        self.buf = buf
        self.pos = pos
        self.limit = len(buf) if limit is None else min(limit, len(buf))

    @property
    def remaining(self) -> int:
        return max(0, self.limit - self.pos)

    def _take(self, count: int) -> bytes:
        if count < 0:
            raise BsmParseError("negative read length", self.pos)
        if self.remaining < count:
            raise BsmTruncated(
                f"need {count} bytes, {self.remaining} remain", self.pos)
        chunk = self.buf[self.pos:self.pos + count]
        self.pos += count
        return chunk

    def u8(self) -> int:
        return self._take(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self._take(2))[0]

    def u32(self) -> int:
        return struct.unpack(">I", self._take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self._take(8))[0]

    def raw(self, count: int) -> bytes:
        return self._take(count)

    def counted_text(self) -> str:
        """A ``u16``-length-prefixed string, as BSM writes them.

        The length includes the terminating NUL, which is stripped. The
        text is decoded with ``errors="replace"`` because a filename is
        attacker-controlled and need not be valid UTF-8; refusing the
        whole record over an undecodable byte in a *path* would let an
        attacker suppress their own audit record by naming a file
        badly.
        """
        length = self.u16()
        return self.raw(length).split(b"\x00", 1)[0].decode(
            "utf-8", errors="replace")


def _address(raw: bytes) -> str:
    """Render a BSM address field, whose length is its discriminator."""
    if len(raw) == _AU_IPV4:
        return socket.inet_ntop(socket.AF_INET, raw)
    if len(raw) == _AU_IPV6:
        return socket.inet_ntop(socket.AF_INET6, raw)
    return raw.hex()


def _version(raw_length: int) -> int:
    """IP version from an address length. The one unambiguous source."""
    if raw_length == _AU_IPV4:
        return 4
    if raw_length == _AU_IPV6:
        return 6
    return 0


def _ex_address(reader: _Reader) -> str:
    """Read a ``u32`` address type followed by that many address bytes.

    The ``_EX`` token variants carry the length in the stream, so a
    hostile value here is the obvious way to make a parser read into the
    next record. Only Apple's two declared lengths are accepted.
    """
    kind = reader.u32()
    if kind not in (_AU_IPV4, _AU_IPV6):
        raise BsmParseError(f"invalid address type {kind}", reader.pos)
    return _address(reader.raw(kind))


def _read_subject(reader: _Reader, wide: bool, extended: bool) -> Subject:
    """``AUT_SUBJECT{32,64}[_EX]`` and the ``PROCESS`` tokens, which share
    this layout exactly."""
    audit_uid = reader.u32()
    effective_uid = reader.u32()
    effective_gid = reader.u32()
    real_uid = reader.u32()
    real_gid = reader.u32()
    pid = reader.u32()
    session_id = reader.u32()
    port = reader.u64() if wide else reader.u32()
    if extended:
        address = _ex_address(reader)
    else:
        address = _address(reader.raw(4))
    return Subject(
        audit_uid=audit_uid, effective_uid=effective_uid,
        effective_gid=effective_gid, real_uid=real_uid, real_gid=real_gid,
        pid=pid, session_id=session_id, terminal_port=port,
        terminal_address=address,
    )


def _read_header(reader: _Reader, token: int) -> dict:
    """The four header variants. Width and address presence are the only
    differences, so they share one body rather than four near-copies that
    could drift apart."""
    wide = token in (Token.HEADER64, Token.HEADER64_EX)
    extended = token in (Token.HEADER32_EX, Token.HEADER64_EX)
    size = reader.u32()
    version = reader.u8()
    event = reader.u16()
    modifier = reader.u16()
    host = _ex_address(reader) if extended else ""
    seconds = reader.u64() if wide else reader.u32()
    nanoseconds = reader.u64() if wide else reader.u32()
    return {"size": size, "version": version, "event": event,
            "modifier": modifier, "seconds": seconds,
            "nanoseconds": nanoseconds, "host_address": host}


def _read_sockunix(reader: _Reader) -> SocketEndpoint:
    """``AUT_SOCKUNIX``: a family then a NUL-terminated path, 104 bytes max.

    The bound is the kernel's, and it is enforced rather than trusted: a
    record whose path never terminates is refused instead of consuming
    the rest of the buffer.
    """
    family = reader.u16()
    out = bytearray()
    for _ in range(104):
        byte = reader.u8()
        if byte == 0:
            break
        out.append(byte)
    else:
        raise BsmParseError("unterminated unix socket path", reader.pos)
    return SocketEndpoint(
        family=family,
        path=bytes(out).decode("utf-8", errors="replace") or "/",
    )


def _read_socket_ex(reader: _Reader) -> SocketEndpoint:
    """``AUT_SOCKET_EX``: both ends of the flow in one token.

    The address length is carried in the stream as ``atype``, which makes
    it the natural place to try to walk a parser off the end of a record.
    Only Apple's two declared lengths are accepted.
    """
    domain = reader.u16()
    socket_type = reader.u16()
    atype = reader.u16()
    if atype not in (_AU_IPV4, _AU_IPV6):
        raise BsmParseError(f"invalid socket address type {atype}", reader.pos)
    local_port = reader.u16()
    local_address = _address(reader.raw(atype))
    remote_port = reader.u16()
    remote_address = _address(reader.raw(atype))
    return SocketEndpoint(
        family=domain, port=remote_port, address=remote_address,
        local_port=local_port, local_address=local_address,
        socket_type=socket_type, address_version=_version(atype),
    )


def _read_socket(reader: _Reader) -> SocketEndpoint:
    """``AUT_SOCKET``, the legacy fixed-width socket token."""
    socket_type = reader.u16()
    local_port = reader.u16()
    local_address = _address(reader.raw(4))
    remote_port = reader.u16()
    remote_address = _address(reader.raw(4))
    return SocketEndpoint(
        family=socket.AF_INET, port=remote_port, address=remote_address,
        local_port=local_port, local_address=local_address,
        socket_type=socket_type, address_version=4,
    )


def _read_identity(reader: _Reader) -> tuple[str, str]:
    """``AUT_IDENTITY``: code-signing identity of the subject.

    Returned but never trusted as an authorisation input. A signing id is
    a claim the record carries, not a verification this parser performed.
    """
    reader.u32()               # signer type
    signing_id = reader.counted_text()
    reader.u8()                # signing id truncated flag
    team_id = reader.counted_text()
    reader.u8()                # team id truncated flag
    reader.raw(reader.u16())   # cdhash
    return signing_id, team_id


def _read_exec_args(reader: _Reader) -> tuple[str, ...]:
    """``AUT_EXEC_ARGS`` / ``AUT_EXEC_ENV``: a count then that many
    NUL-terminated strings.

    The count is attacker-influenced, so it is checked against the bytes
    actually remaining before any allocation is sized from it. A declared
    count of four billion must cost nothing.
    """
    count = reader.u32()
    # Each string costs at least its terminating NUL, and a well-formed
    # record always still owes a 7-byte trailer. Bounding against
    # `remaining` alone was too loose: `remaining` runs to the end of the
    # record, trailer included, so a crafted count could consume the
    # trailer as string content and leave the loop to resume inside it.
    # The record was still refused -- as an unknown token, several bytes
    # later -- but the check was narrower than its own description, which
    # is the §52 family, and the diagnostic pointed at the wrong byte.
    budget = reader.remaining - _TRAILER_SIZE
    if count > budget:
        raise BsmParseError(
            f"exec arg count {count} exceeds {budget} bytes available "
            f"before the trailer", reader.pos)
    out: list[str] = []
    for _ in range(count):
        chunk = bytearray()
        while True:
            byte = reader.u8()
            if byte == 0:
                break
            chunk.append(byte)
        out.append(bytes(chunk).decode("utf-8", errors="replace"))
    return tuple(out)


_HEADER_TOKENS = frozenset({
    Token.HEADER32, Token.HEADER32_EX, Token.HEADER64, Token.HEADER64_EX,
})

#: Tokens whose entire content is a fixed byte count we can skip once read.
#: Kept as data so that "do we know this token's length?" has exactly one
#: answer, and adding a token cannot accidentally change the dispatch.
_FIXED_WIDTH = {
    Token.RETURN32: 5,      # status u8 + return u32
    Token.RETURN64: 9,      # status u8 + return u64
    Token.EXIT: 8,          # status u32 + return u32
    Token.IN_ADDR: 4,
    Token.IPORT: 2,
    Token.SEQ: 4,
    Token.ATTR32: 28,       # mode,uid,gid,fsid u32 + nodeid u64 + device u32
    Token.ATTR64: 32,       # as above with a u64 device
}


def _consume_token(reader: _Reader, token: int, record: AuditRecord) -> bool:
    """Decode one token into ``record``. Returns True at the trailer.

    Raises for any token whose length is unknown. That refusal is the
    module's first property and the reason this function has no
    ``else: pass``.
    """
    if token == Token.TRAILER:
        magic = reader.u16()
        if magic != TRAILER_MAGIC:
            raise BsmParseError(
                f"trailer magic {magic:#06x} != {TRAILER_MAGIC:#06x}",
                reader.pos)
        count = reader.u32()
        if count != record.size:
            raise BsmParseError(
                f"trailer length {count} disagrees with header {record.size}",
                reader.pos)
        return True

    if token in (Token.SUBJECT32, Token.SUBJECT64, Token.SUBJECT32_EX,
                 Token.SUBJECT64_EX, Token.PROCESS32, Token.PROCESS64,
                 Token.PROCESS32_EX, Token.PROCESS64_EX):
        wide = token in (Token.SUBJECT64, Token.SUBJECT64_EX,
                         Token.PROCESS64, Token.PROCESS64_EX)
        extended = token in (Token.SUBJECT32_EX, Token.SUBJECT64_EX,
                             Token.PROCESS32_EX, Token.PROCESS64_EX)
        subject = _read_subject(reader, wide=wide, extended=extended)
        # A PROCESS token describes a *different* process than the
        # subject -- the target of an action, not its actor. It must never
        # overwrite the actor, or an attribution would name the victim.
        if record.subject is None and token in (
                Token.SUBJECT32, Token.SUBJECT64,
                Token.SUBJECT32_EX, Token.SUBJECT64_EX):
            record.subject = subject
        return False

    if token == Token.SOCKINET32:
        family = reader.u16()
        port = reader.u16()
        record.socket_endpoint = SocketEndpoint(
            family=family, port=port, address=_address(reader.raw(4)),
            address_version=4)
        return False

    if token == Token.SOCKINET128:
        family = reader.u16()
        # The one port in this format that is NOT big-endian on the
        # wire, and this is measured, not inferred. The writer copies
        # sin6_port -- already in network order -- through a host-order
        # 16-bit store, so on a little-endian host the two bytes arrive
        # reversed. libbsm does it (the golden fixture), and REF-MAC
        # run 6 showed the kernel does too: a listener on port 61227
        # was reported as 11247, which is 61227 with its bytes swapped
        # (KF-107, resolved). Every Darwin architecture this adapter
        # supports is little-endian. AUT_SOCKINET32 and AUT_SOCKET_EX
        # do not have this property; run 6 read an IPv4 port correctly.
        port = int.from_bytes(reader.raw(2), "little")
        record.socket_endpoint = SocketEndpoint(
            family=family, port=port, address=_address(reader.raw(16)),
            address_version=6)
        return False

    if token == Token.SOCKUNIX:
        record.socket_endpoint = _read_sockunix(reader)
        return False

    if token == Token.SOCKET_EX:
        record.socket_endpoint = _read_socket_ex(reader)
        return False

    if token == Token.SOCKET:
        record.socket_endpoint = _read_socket(reader)
        return False

    if token == Token.IN_ADDR_EX:
        _ex_address(reader)
        return False

    if token == Token.PATH:
        record.path = reader.counted_text()
        return False

    if token == Token.TEXT:
        record.texts = record.texts + (reader.counted_text(),)
        return False

    if token == Token.OPAQUE:
        reader.raw(reader.u16())
        return False

    if token == Token.DATA:
        # AUT_DATA: how-to-print, unit type, unit count, then
        # count * unit-size bytes. The kernel puts this in exec records,
        # and not knowing it cost REF-MAC run 5 every record that shared
        # a read with one (KF-125). The length is derived from the unit
        # type, so an unknown unit type has an unknowable length and is
        # refused like an unknown token. The payload is skipped and never
        # kept: nothing in this adapter needs it.
        reader.u8()
        unit_type = reader.u8()
        unit_size = _DATA_UNIT_SIZES.get(unit_type)
        if unit_size is None:
            raise BsmParseError(
                f"data token with unknown unit type {unit_type}",
                reader.pos - 1)
        reader.raw(reader.u8() * unit_size)
        return False

    if token in (Token.ARG32, Token.ARG64):
        number = reader.u8()
        value = reader.u64() if token == Token.ARG64 else reader.u32()
        label = reader.counted_text()
        record.arguments = record.arguments + ((number, value, label),)
        return False

    if token in (Token.EXEC_ARGS, Token.EXEC_ENV):
        args = _read_exec_args(reader)
        if token == Token.EXEC_ARGS:
            record.exec_args = args
        return False

    if token == Token.IDENTITY:
        record.signing_id, record.team_id = _read_identity(reader)
        return False

    width = _FIXED_WIDTH.get(token)  # type: ignore[arg-type]
    if width is not None:
        raw = reader.raw(width)
        if token == Token.RETURN32:
            record.return_status = raw[0]
            record.return_value = struct.unpack(">I", raw[1:5])[0]
        elif token == Token.RETURN64:
            record.return_status = raw[0]
            record.return_value = struct.unpack(">Q", raw[1:9])[0]
        elif token == Token.EXIT:
            record.exit_status = struct.unpack(">i", raw[0:4])[0]
        return False

    raise _UnknownToken(f"unknown token id {token:#04x}", reader.pos - 1)


def _frame_is_confirmed(buf: bytes, offset: int, size: int) -> bool:
    """Whether a trailer sits exactly where the header says the record
    ends, carrying Apple's magic and the same size. The caller has
    already established that ``offset + size`` lies within ``buf``."""
    tail = buf[offset + size - _TRAILER_SIZE:offset + size]
    if len(tail) != _TRAILER_SIZE or tail[0] != Token.TRAILER:
        return False
    magic, repeated = struct.unpack(">HI", tail[1:])
    return magic == TRAILER_MAGIC and repeated == size


def parse_record(buf: bytes, offset: int = 0) -> tuple[AuditRecord, int]:
    """Parse one record from ``buf`` at ``offset``.

    Returns the record and the absolute offset just past it. Raises
    :class:`BsmTruncated` if the buffer ends mid-record and
    :class:`BsmParseError` for anything else.

    The size agreement checks are not redundant paperwork. The header
    declares a length, the trailer repeats it, and the tokens imply a
    third. Requiring all three to agree is what stops a crafted record
    from hiding bytes that a later read would interpret as a fresh
    record with a subject of the writer's choosing.
    """
    if not isinstance(buf, (bytes, bytearray, memoryview)):
        raise TypeError(f"expected bytes, got {type(buf).__name__}")
    buf = bytes(buf)
    if offset < 0:
        raise BsmParseError("negative offset", offset)
    if offset >= len(buf):
        raise BsmTruncated("no bytes at offset", offset)

    reader = _Reader(buf, offset)
    token = reader.u8()
    if token not in _HEADER_TOKENS:
        raise BsmParseError(
            f"record does not begin with a header token ({token:#04x})",
            offset)

    fields = _read_header(reader, token)
    size = fields["size"]
    # 18 bytes is the shortest possible header plus a 7-byte trailer; a
    # record below that cannot be well-formed whatever it claims.
    if size < 18 + _TRAILER_SIZE:
        raise BsmParseError(f"declared size {size} below minimum", offset)
    if size > MAX_RECORD_SIZE:
        raise BsmParseError(
            f"declared size {size} exceeds kernel maximum "
            f"{MAX_RECORD_SIZE}", offset)
    if offset + size > len(buf):
        raise BsmTruncated(
            f"declared size {size} exceeds {len(buf) - offset} available",
            offset)

    record = AuditRecord(
        event=fields["event"], version=fields["version"],
        modifier=fields["modifier"], seconds=fields["seconds"],
        nanoseconds=fields["nanoseconds"], size=size,
        host_address=fields["host_address"],
    )

    # The record's own declared length is the limit, not the buffer's, so
    # a short record cannot read into the one behind it.
    reader.limit = offset + size
    seen: list[int] = []
    while True:
        if reader.remaining == 0:
            # Corruption, not truncation: the record ran out of bytes
            # inside its own declared length. BsmTruncated would tell a
            # device reader to wait for more bytes that are never coming,
            # so the distinction is kept deliberately.
            raise BsmParseError("record ended without a trailer", reader.pos)
        next_token = reader.u8()
        seen.append(next_token)
        # Termination needs no forward-progress guard: the token id above
        # consumes a byte on every iteration, and `remaining` is checked
        # at the top, so the loop advances whatever a decoder does. An
        # explicit `if reader.pos <= before` guard used to sit here. It
        # could never fire -- mutation testing deleted it with no test
        # failing -- and a loop-safety check that cannot trigger is worse
        # than none, because it claims the invariant is enforced here
        # when it is actually structural (KF-108, the KF-56 family).
        try:
            done = _consume_token(reader, next_token, record)
        except _UnknownToken as exc:
            if _frame_is_confirmed(buf, offset, size):
                raise BsmUnsupportedRecord(
                    f"unknown token id {next_token:#04x}", reader.pos - 1,
                    offset + size, fields["event"]) from None
            raise BsmParseError(
                f"unknown token id {next_token:#04x}",
                reader.pos - 1) from None
        if done:
            break

    if reader.pos != offset + size:
        raise BsmParseError(
            f"trailer at {reader.pos - offset} but size is {size}", offset)

    record.tokens_seen = tuple(seen)
    return record, offset + size


def iter_records(buf: bytes):
    """Yield every complete record in ``buf``, then stop.

    Stops at the first truncation rather than scanning forward for
    something header-shaped. Resynchronisation by searching for a
    plausible token id is how a parser gets steered: an attacker who can
    influence any audited string could embed bytes that look like a
    header and have them read as a record. A caller that wants the tail
    keeps the remainder and prepends it to the next read; that is the
    sensor's job, and it is why this returns the consumed offset.
    """
    offset = 0
    while offset < len(buf):
        try:
            record, offset = parse_record(buf, offset)
        except BsmTruncated:
            return
        yield record
