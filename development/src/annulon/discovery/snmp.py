"""Ask one device, over SNMPv3 with authentication and encryption, for fixed tables.

The protocol and its cryptography are net-snmp's; this module chooses the
arguments and distrusts the answer. Three decisions matter:

* **Only authPriv.** SNMPv1/v2c send the credential in clear and let anyone
  on the path answer. A device that offers nothing better is reported as
  unanswered, not queried more weakly.
* **Secrets never appear in argv**, which every local user can read. They go
  in a 0600 file in a private directory that net-snmp reads by environment.
* **The answer is hostile input.** Strings are requested in hex, so a device
  name containing newlines or quotes cannot forge another row. Output is
  bounded in bytes, rows and time, and an incomplete walk is an error rather
  than a short table.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

__all__ = ["Credential", "SnmpClient", "SnmpError", "Unanswered", "parse_walk",
           "MAX_ROWS", "MAX_BYTES"]

MAX_ROWS = 8192
MAX_BYTES = 4 * 1024 * 1024
WALK_SECONDS = 15.0
#: Before 5.8 net-snmp does not know SHA-2. It prints an error about the
#: configuration and carries on with MD5. macOS ships 5.6.2 (KF-159).
OLDEST_TOOL = (5, 8)
#: Homebrew keeps its net-snmp off PATH because macOS has its own.
KEG_ONLY = "/opt/homebrew/opt/net-snmp/bin:/usr/local/opt/net-snmp/bin"

_OID = re.compile(r"\A\.?\d{1,10}(?:\.\d{1,10}){1,127}\Z")
_SECRET = re.compile(r"\A[A-Za-z0-9._~+/=-]{16,128}\Z")
_USER = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,31}\Z")
_ROW = re.compile(r"\A\.(\d+(?:\.\d+)+) = (.*)\Z")
_HEX = re.compile(r"\A(?:[0-9A-Fa-f]{2}(?: |\Z))*\Z")


class SnmpError(Exception):
    """The device answered with something that cannot be used."""


class Unanswered(SnmpError):
    """No authenticated answer. This says nothing about what is there."""


@dataclass(frozen=True)
class Credential:
    """A read-only SNMPv3 user. The secrets are excluded from repr."""

    user: str
    auth_secret: str = field(repr=False)
    priv_secret: str = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.user, str) or not _USER.match(self.user):
            raise ValueError("invalid SNMPv3 user name")
        for secret in (self.auth_secret, self.priv_secret):
            # Whoever answers at an in-scope address can record our signed
            # request and guess the passphrase offline, hence the length.
            # The configuration file is whitespace-delimited, so a secret that
            # needs quoting could change its meaning. The value is not echoed.
            if not isinstance(secret, str) or not _SECRET.match(secret):
                raise ValueError("SNMPv3 secrets must be 16..128 plain characters")

    def config(self) -> str:
        return ("defVersion 3\ndefSecurityLevel authPriv\n"
                f"defSecurityName {self.user}\n"
                "defAuthType SHA-256\ndefPrivType AES\n"
                f"defAuthPassphrase {self.auth_secret}\n"
                f"defPrivPassphrase {self.priv_secret}\n")


Value = int | bytes | str
Table = dict[tuple[int, ...], Value]


def _value(text: str) -> Value | None:
    """One value in the ``-Oenxt`` rendering, or None when there is no object."""
    if text.startswith(("No Such", "No more variables")):
        return None
    if text == '""':
        return b""
    kind, sep, raw = text.partition(": ")
    if not sep:
        kind, raw = text.rstrip(":"), ""
    if kind in ("INTEGER", "Counter32", "Gauge32", "Counter64"):
        if not re.fullmatch(r"-?\d{1,20}", raw):
            raise SnmpError("malformed number")
        return int(raw)
    if kind in ("Hex-STRING", "BITS"):
        raw = raw.strip()
        if not _HEX.match(raw):
            raise SnmpError("malformed octets")
        return bytes.fromhex(raw)
    if kind == "STRING" and raw in ("", '""'):
        return b""
    if kind == "IpAddress" and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", raw):
        return raw
    if kind == "OID":
        return raw
    if re.fullmatch(r"\d{1,20}", text):          # -Ot renders TimeTicks bare
        return int(text)
    raise SnmpError(f"unexpected value type {kind[:24]!r}")


def parse_walk(output: str, base: str) -> Table:
    """Rows under ``base``, keyed by index. Any unreadable row fails the table."""
    prefix = tuple(int(p) for p in base.strip(".").split("."))
    table: Table = {}
    pending: list[str] = []

    def flush() -> None:
        if not pending:
            return
        match = _ROW.match(" ".join(part.strip() for part in pending))
        pending.clear()
        if not match:
            raise SnmpError("malformed row")
        value = _value(match[2])
        if value is None:
            return
        oid = tuple(int(p) for p in match[1].split("."))
        if oid[:len(prefix)] != prefix:
            raise SnmpError("answer outside the requested table")
        index = oid[len(prefix):]
        if index in table:
            raise SnmpError("repeated index")
        if len(table) >= MAX_ROWS:
            raise SnmpError("table exceeds the row limit")
        table[index] = value

    for line in output.split("\n"):
        if not line.strip():
            continue
        # Long octet strings wrap onto lines holding only hex pairs.
        if line.startswith("."):
            flush()
        elif not pending or not _HEX.match(line.strip()):
            raise SnmpError("malformed output")
        pending.append(line)
    flush()
    return table


def _run(argv: list[str], **options) -> int:
    """The one place this package starts a program. Fixed argv, no shell."""
    return subprocess.run(argv, stdin=subprocess.DEVNULL, check=False,  # noqa: S603
                          **options).returncode


def _version(tool: str) -> tuple[int, ...]:
    """(5, 9, 5) for net-snmp 5.9.5; (0,) for anything that does not say."""
    with tempfile.TemporaryFile() as answer:
        try:
            _run([tool, "-V"], stdout=answer, stderr=subprocess.STDOUT, timeout=5,
                 env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "MIBS": ""})
        except (OSError, subprocess.TimeoutExpired):
            return (0,)
        answer.seek(0)
        text = answer.read(4096).decode("ascii", "replace")
    match = re.search(r"NET-SNMP version:\s*(\d{1,4}(?:\.\d{1,4})+)", text)
    return tuple(map(int, match[1].split("."))) if match else (0,)


class SnmpClient:
    """Read-only by construction: it can start ``snmpbulkwalk`` and nothing else."""

    def __init__(self, credential: Credential, *, tool: str | None = None) -> None:
        candidates = [tool] if tool else [
            shutil.which("snmpbulkwalk"), shutil.which("snmpbulkwalk", path=KEG_ONLY)]
        usable = [c for c in candidates if c and _version(c) >= OLDEST_TOOL]
        if not usable:
            raise SnmpError("needs net-snmp's snmpbulkwalk 5.8 or later: older ones "
                            "silently replace SHA-256 with MD5")
        self._tool = usable[0]
        self._dir = tempfile.TemporaryDirectory(prefix="annulon-snmp-")   # 0700
        path = Path(self._dir.name) / "snmp.conf"
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(credential.config())

    def __enter__(self) -> "SnmpClient":
        return self

    def __exit__(self, *_: object) -> None:
        self._dir.cleanup()

    def walk(self, address: str, base: str) -> Table:
        """One table from one device. ``address`` must already be in scope."""
        if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", address) or not _OID.match(base):
            raise ValueError("expected an IPv4 address and a numeric OID")
        argv = [self._tool, "-Oenxt", "-t", "1", "-r", "1", f"udp:{address}:161", base]
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "MIBS": "",
               "SNMPCONFPATH": self._dir.name, "SNMP_PERSISTENT_DIR": self._dir.name,
               "HOME": self._dir.name}
        # To a file, not a pipe: the size is checked before any of it is loaded.
        with tempfile.TemporaryFile(dir=self._dir.name) as answer:
            try:
                status = _run(argv, env=env, stdout=answer,
                              stderr=subprocess.DEVNULL, timeout=WALK_SECONDS)
            except subprocess.TimeoutExpired as exc:
                raise Unanswered("no complete answer in time") from exc
            answer.seek(0)
            data = answer.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise SnmpError("answer exceeds the size limit")
        if status != 0:
            # Includes a walk cut short part-way: a partial forwarding table
            # would read as "those hosts are not there".
            raise Unanswered("no complete authenticated answer")
        try:
            return parse_walk(data.decode("ascii"), base)
        except UnicodeDecodeError as exc:
            raise SnmpError("non-ASCII output") from exc
