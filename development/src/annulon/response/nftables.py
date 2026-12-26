"""The first real privileged backend: Linux packet-filter containment.

This is the only module in the system that changes operating-system state,
and it is deliberately the narrowest thing that can do the job.

**Annulon owns one table and touches nothing else.** Every object it creates
lives in `inet annulon`. It never flushes the ruleset, never edits a table it
did not create, and never removes a rule whose ownership it cannot prove from
that rule's own metadata. The failure mode being avoided is a security tool
that, during an incident, deletes the operator's firewall.

**Commands are never assembled as text.** `nft` is driven through its JSON
interface (`nft -j -f -`) with a structure built from typed, already-validated
values. There is no string concatenation into a parser anywhere here, so a
hostile value cannot change the shape of a command -- at worst it is a bad
argument that the kernel rejects.

**Ownership is read from JSON, never from the text listing.** Measured: a
rule comment containing `"` renders `nft -a list` ambiguous, so the text
output can be forged by the very data being classified. `nft -j list` carries
the comment as a string field and is unaffected. Parsing the text output
would have been a way for a crafted comment to make a foreign rule look
owned, or an owned rule look foreign.

`meta skuid` is the scoping primitive: the rule matches packets originating
from one uid. Its limits are stated in `inspect_state` and in the ADR -- it
scopes by the socket's owning uid, which is precise for a dedicated service
account and meaningless for a shared one.
"""

from __future__ import annotations

import enum
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from annulon.response.contract import ActionRequest, ActionType
from annulon.response.enforcement import (
    EnforcementError, EnforcementOutcome, EnforcementResult,
)
from annulon.response.journal import OwnedResource

__all__ = ["NftablesEnforcer", "Ownership", "RuleRecord", "NftablesUnavailable",
           "Coverage", "coverage_for", "TABLE_FAMILY", "TABLE_NAME",
           "CHAIN_NAME", "COMMENT_PREFIX", "MAX_COMMENT_BYTES"]

TABLE_FAMILY = "inet"
TABLE_NAME = "annulon"
CHAIN_NAME = "egress"
COMMENT_PREFIX = "annulon"
COMMENT_VERSION = "1"
#: The kernel's limit on a rule comment. Exceeding it makes the whole apply
#: fail, which would be a containment outage caused by a long identifier.
MAX_COMMENT_BYTES = 128
#: Where the binary is allowed to be. An absolute path from a fixed list,
#: never something resolved out of PATH at call time.
_NFT_CANDIDATES = ("/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft")
_COMMAND_TIMEOUT = 15.0
_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
#: Everything that may appear in a comment we write. Anything else means the
#: value never came from a validated contract field.
_COMMENT_SAFE = re.compile(r"\A[A-Za-z0-9._:=;-]+\Z")


#: The longest lifetime handed to the kernel for one element, in seconds.
#: Broker policy caps a restriction far below this; it is here so that a
#: wrong deadline cannot become a restriction lasting years.
MAX_KERNEL_TIMEOUT_SECONDS = 7 * 24 * 3600


def _set_name(action_id: str) -> str:
    """The name of the set that holds one action's deadline.

    Derived by hashing, never by embedding the id: a set name has its own
    character rules, and the id is already carried, readable, in the
    rule's comment. Twenty-four hex digits of SHA-256.
    """
    return "x" + hashlib.sha256(action_id.encode("utf-8")).hexdigest()[:24]


class NftablesUnavailable(EnforcementError):
    """The backend cannot operate here. Never degraded into a no-op."""


class Coverage(enum.Enum):
    """Which address families a rule actually restricts.

    Reported on every result because an IPv4-scoped rule leaves IPv6 wide
    open, measured: with `ip daddr` matching a v4 destination, a v6
    connection from the same uid stayed OPEN. Calling that "egress
    restricted" would be false, so the backend names the coverage and the
    caller has to say what it really achieved (KF-38).
    """

    IPV4_ONLY = "ipv4_only"
    IPV6_ONLY = "ipv6_only"
    ALL_FAMILIES = "all_families"

    @property
    def is_complete_egress(self) -> bool:
        return self is Coverage.ALL_FAMILIES


def coverage_for(destination_cidr: str | None) -> Coverage:
    """What a rule for this destination will and will not restrict."""
    if not destination_cidr:
        # No address match at all: the inet family covers v4 and v6, which
        # the bypass experiment confirmed by observing a v6 connection from
        # the contained uid time out.
        return Coverage.ALL_FAMILIES
    import ipaddress
    network = ipaddress.ip_network(destination_cidr, strict=False)
    return Coverage.IPV4_ONLY if network.version == 4 else Coverage.IPV6_ONLY


class Ownership(enum.Enum):
    """Who a rule belongs to, decided from its own metadata.

    ``UNKNOWN`` is the important one. A rule sitting in Annulon's table whose
    comment does not parse is *not* assumed to be ours and is never removed
    automatically: deleting something we cannot prove we created is exactly
    the behaviour this module exists to avoid. It is reported instead.
    """

    OWNED = "owned"
    UNKNOWN = "unknown"        # in our table, unprovable -> report, never delete
    FOREIGN = "foreign"        # outside our table -> never touched at all


@dataclass(frozen=True)
class RuleRecord:
    """One rule as the kernel currently holds it."""

    handle: int
    ownership: Ownership
    action_id: str = ""
    uid: int | None = None
    expires_at: datetime | None = None
    comment: str = ""
    #: Whether the rule matches through a set, so that the kernel holds
    #: the deadline (ADR-066). False for a rule written before that.
    kernel_deadline: bool = False
    #: Seconds the kernel says remain. ``None`` when the element is gone:
    #: for a kernel-deadline rule that means the restriction has already
    #: ended, whatever this process believes.
    kernel_remaining: int | None = None

    @property
    def restricting(self) -> bool:
        """Is this rule still stopping traffic, as far as the kernel says?

        A rule written the old way restricts for as long as it exists. A
        kernel-deadline rule restricts only while its element does.
        """
        return (not self.kernel_deadline) or self.kernel_remaining is not None

    @property
    def resource(self) -> OwnedResource:
        return OwnedResource(NftablesEnforcer.backend_id,
                             _identifier(self.action_id))


def _identifier(action_id: str) -> str:
    """A stable name for an owned rule.

    Deliberately not the handle. Handles are reassigned across a ruleset
    reload, so a journal entry naming one could, after a restart, point at a
    different rule -- possibly somebody else's.
    """
    return f"{TABLE_FAMILY}/{TABLE_NAME}/{CHAIN_NAME}/{action_id}"


def _action_id_of(identifier: str) -> str:
    return identifier.rsplit("/", 1)[-1]


def _build_comment(action_id: str, uid: int, expires_at: datetime) -> str:
    comment = (f"{COMMENT_PREFIX};v={COMMENT_VERSION};a={action_id};"
               f"u={uid};x={int(expires_at.timestamp())}")
    if not _COMMENT_SAFE.match(comment):
        # Unreachable from a validated request; a guard against a future
        # field being added without the same validation.
        raise EnforcementError("refusing to write a comment with unexpected "
                               "characters")
    if len(comment.encode()) > MAX_COMMENT_BYTES:
        raise EnforcementError(
            f"ownership comment is {len(comment.encode())} bytes, over the "
            f"{MAX_COMMENT_BYTES}-byte kernel limit")
    return comment


def _parse_comment(comment: object) -> tuple[str, int | None, datetime | None]:
    """Read ownership out of a comment, trusting nothing about its shape."""
    if not isinstance(comment, str) or not comment.startswith(COMMENT_PREFIX + ";"):
        return "", None, None
    fields: dict[str, str] = {}
    for part in comment.split(";")[1:]:
        key, _, value = part.partition("=")
        if key:
            fields[key] = value
    if fields.get("v") != COMMENT_VERSION or not fields.get("a"):
        # A comment from a version we do not understand is not ours to
        # remove. Reported as UNKNOWN rather than guessed at.
        return "", None, None
    uid = int(fields["u"]) if fields.get("u", "").isdigit() else None
    expires = None
    if fields.get("x", "").isdigit():
        expires = datetime.fromtimestamp(int(fields["x"]), tz=timezone.utc)
    return fields["a"], uid, expires


class NftablesEnforcer:
    """Reversible, uid-scoped egress containment through nftables."""

    backend_id = "nftables"

    def __init__(self, *, binary: str | None = None,
                 timeout: float = _COMMAND_TIMEOUT,
                 clock: Callable[[], datetime] | None = None) -> None:
        self._binary = binary or self._locate()
        self._timeout = timeout
        #: Only used to turn a deadline into a remaining lifetime for the
        #: kernel. Injectable because a deadline computed on one clock
        #: and a lifetime on another would disagree in tests.
        self._clock = clock or _now

    @staticmethod
    def _locate() -> str:
        for candidate in _NFT_CANDIDATES:
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
        found = shutil.which("nft")
        if found:
            # Resolved once, at construction, and then fixed. Not looked up
            # again per call, so a later PATH change cannot redirect it.
            return os.path.realpath(found)
        raise NftablesUnavailable("nft is not installed; this backend refuses "
                                  "to pretend it can contain anything")

    @classmethod
    def available(cls) -> bool:
        try:
            cls._locate()
        except NftablesUnavailable:
            return False
        return True

    # -- process invocation ----------------------------------------------

    def _run(self, argv: list[str], *, stdin: str | None = None) -> str:
        """One nft invocation. Fixed argv, no shell, bounded, with a timeout."""
        try:
            completed = subprocess.run(          # noqa: S603 - fixed argv, no shell
                [self._binary, *argv], input=stdin, capture_output=True,
                text=True, timeout=self._timeout, check=False, shell=False,
                env={"PATH": "/usr/sbin:/sbin:/usr/bin:/bin", "LC_ALL": "C"})
        except subprocess.TimeoutExpired as exc:
            raise EnforcementError(f"nft timed out after {self._timeout}s") from exc
        except OSError as exc:
            raise NftablesUnavailable(f"cannot execute nft: {exc}") from exc
        if len(completed.stdout) > _MAX_OUTPUT_BYTES:
            raise EnforcementError("nft produced an implausibly large output")
        if completed.returncode != 0:
            raise EnforcementError(
                f"nft failed ({completed.returncode}): "
                f"{completed.stderr.strip()[:200]}")
        return completed.stdout

    def _apply_json(self, commands: list[dict]) -> None:
        self._run(["-j", "-f", "-"], stdin=json.dumps({"nftables": commands}))

    def _list_table(self) -> list[dict]:
        """Current contents of Annulon's table, as JSON. Never text."""
        try:
            raw = self._run(["-j", "list", "table", TABLE_FAMILY, TABLE_NAME])
        except EnforcementError as exc:
            if "No such file or directory" in str(exc) or "does not exist" in str(exc):
                return []                       # table not created yet
            raise
        try:
            return json.loads(raw).get("nftables", [])
        except (json.JSONDecodeError, AttributeError) as exc:
            raise EnforcementError(f"unreadable nft JSON: {exc}") from exc

    # -- structure --------------------------------------------------------

    def ensure_structure(self) -> None:
        """Create Annulon's own table and chain. Idempotent.

        The chain has ``policy accept``: it exists to hold specific drop
        rules, not to become a default-deny firewall. A chain that defaulted
        to drop would black-hole the host the moment it was created.
        """
        self._apply_json([
            {"add": {"table": {"family": TABLE_FAMILY, "name": TABLE_NAME}}},
            {"add": {"chain": {"family": TABLE_FAMILY, "table": TABLE_NAME,
                               "name": CHAIN_NAME, "type": "filter",
                               "hook": "output", "prio": 0, "policy": "accept"}}},
        ])

    # -- the Enforcer interface -------------------------------------------

    def supports(self, action_type: ActionType) -> bool:
        return action_type in (ActionType.TEMPORARY_EGRESS_RESTRICTION,
                               ActionType.RELEASE_RESTRICTION)

    def apply(self, request: ActionRequest, *,
              expires_at: datetime) -> EnforcementResult:
        uid = request.target.uid
        if uid is None:
            raise EnforcementError("this backend scopes by uid; the target "
                                   "does not carry one")
        comment = _build_comment(request.request_id, uid, expires_at)
        # The kernel is given the deadline, as a lifetime (ADR-066). Until
        # this, the deadline was a number in a comment that only this
        # process ever read, so a broker that stayed down kept the
        # restriction up (KF-136). Rounded up: a restriction may outlive
        # its deadline by under a second, never end before it.
        lifetime = math.ceil((expires_at - self._clock()).total_seconds())
        if lifetime < 1:
            raise EnforcementError(
                "the restriction's deadline has already passed; nothing "
                "was applied")
        if lifetime > MAX_KERNEL_TIMEOUT_SECONDS:
            raise EnforcementError(
                f"a lifetime of {lifetime}s exceeds the "
                f"{MAX_KERNEL_TIMEOUT_SECONDS}s this backend will hand the "
                f"kernel")
        self.ensure_structure()

        coverage = coverage_for(request.destination_cidr)
        existing = self.find(request.request_id)
        if existing is not None:
            # Idempotent: a retry after an uncertain outcome must converge,
            # not stack a second identical rule.
            return EnforcementResult(
                existing.resource, EnforcementOutcome.APPLIED,
                f"rule already present; coverage={coverage.value}", _now())

        # The rule matches the uid through a set holding exactly that uid,
        # and the element carries the lifetime. When the kernel drops the
        # element the rule matches nothing: the restriction has ended, and
        # no process had to be alive for that to happen. The rule and the
        # empty set that remain are inert, and are tidied by release.
        deadline_set = _set_name(request.request_id)
        expressions: list[dict] = [
            {"match": {"op": "==", "left": {"meta": {"key": "skuid"}},
                       "right": "@" + deadline_set}}]
        if request.destination_cidr:
            expressions.append(_destination_match(request.destination_cidr))
        if request.destination_port is not None:
            # Narrows the rule to one service on that host, so a workload's
            # other, legitimate traffic to the same address keeps working.
            expressions.append(_port_match(request.destination_port))
        expressions.append({"drop": None})

        try:
            # One transaction: the set, its element and the rule appear
            # together or not at all. A rule without its element would
            # restrict nothing; an element without its rule would be
            # residue nobody owns.
            self._apply_json([
                {"add": {"set": {
                    "family": TABLE_FAMILY, "table": TABLE_NAME,
                    "name": deadline_set, "type": "uid",
                    "flags": ["timeout"]}}},
                {"add": {"element": {
                    "family": TABLE_FAMILY, "table": TABLE_NAME,
                    "name": deadline_set,
                    "elem": [{"elem": {"val": uid, "timeout": lifetime}}]}}},
                {"add": {"rule": {
                    "family": TABLE_FAMILY, "table": TABLE_NAME,
                    "chain": CHAIN_NAME,
                    "comment": comment, "expr": expressions}}}])
        except EnforcementError:
            # The add may have partially landed. Ask the kernel rather than
            # assuming; an unverified failure that actually created a rule is
            # how state gets orphaned.
            if self.find(request.request_id) is not None:
                return EnforcementResult(
                    OwnedResource(self.backend_id, _identifier(request.request_id)),
                    EnforcementOutcome.UNCERTAIN,
                    "nft reported failure but a matching rule exists", _now())
            raise

        record = self.find(request.request_id)
        if record is None:
            return EnforcementResult(
                OwnedResource(self.backend_id, _identifier(request.request_id)),
                EnforcementOutcome.UNCERTAIN,
                "nft reported success but no rule is visible", _now())
        if not record.restricting:
            # The rule is there and its element is not. Either the kernel
            # refused the element or it has already expired; either way
            # nothing is being restricted and "applied" would be false.
            return EnforcementResult(
                record.resource, EnforcementOutcome.UNCERTAIN,
                "the rule is present but the kernel holds no element for "
                "it, so nothing is restricted", _now())
        return EnforcementResult(
            record.resource, EnforcementOutcome.APPLIED,
            f"handle {record.handle}; coverage={coverage.value}; "
            f"kernel-held deadline in {record.kernel_remaining}s", _now())

    def release(self, resource: OwnedResource) -> EnforcementResult:
        """Remove exactly one rule, identified by its own ownership comment.

        Never by position, never by handle carried from an earlier boot, and
        never when ownership does not parse.
        """
        action_id = _action_id_of(resource.identifier)
        record = self.find(action_id)
        if record is None:
            # Before concluding the rule is gone, check whether something
            # bearing this action id is present that we cannot prove we own
            # -- a comment from a future format version, or one another tool
            # wrote to look like ours. "Absent" would be the wrong answer:
            # the caller would mark the action released while OS state
            # remains, and reconciliation would never look again.
            impostor = self._unprovable_bearing(action_id)
            if impostor is not None:
                raise EnforcementError(
                    f"a rule at handle {impostor.handle} carries this action "
                    f"id but its ownership is {impostor.ownership.value}; "
                    "refusing to delete it")
            return EnforcementResult(resource, EnforcementOutcome.ALREADY_ABSENT,
                                     "no matching owned rule", _now())
        if record.ownership is not Ownership.OWNED:
            raise EnforcementError(
                f"refusing to delete a rule whose ownership is "
                f"{record.ownership.value}")
        commands: list[dict] = [{"delete": {"rule": {
            "family": TABLE_FAMILY, "table": TABLE_NAME, "chain": CHAIN_NAME,
            "handle": record.handle}}}]
        deadline_set = _set_name(action_id)
        if record.kernel_deadline and deadline_set in self._sets():
            # After the rule, in the same transaction: a set cannot be
            # removed while a rule refers to it. Only the set whose name
            # is derived from this action, and only because the rule we
            # proved we own referred to it.
            commands.append({"delete": {"set": {
                "family": TABLE_FAMILY, "table": TABLE_NAME,
                "name": deadline_set}}})
        self._apply_json(commands)
        if self.find(action_id) is not None:
            raise EnforcementError("the rule is still present after deletion")
        if record.kernel_deadline and deadline_set in self._sets():
            raise EnforcementError(
                "the rule was removed but its deadline set is still present")
        return EnforcementResult(resource, EnforcementOutcome.RELEASED,
                                 f"handle {record.handle} removed", _now())

    def reconcile(self) -> tuple[OwnedResource, ...]:
        """Only rules whose ownership is provable. Unknown ones are reported
        through :meth:`inspect_state`, not silently swept up."""
        return tuple(r.resource for r in self.rules()
                     if r.ownership is Ownership.OWNED)

    # -- inspection --------------------------------------------------------

    def _sets(self, listing: list[dict] | None = None) -> dict[str, dict]:
        """Sets in Annulon's table, by name, as the kernel reports them."""
        found: dict[str, dict] = {}
        for item in (self._list_table() if listing is None else listing):
            entry = item.get("set") if isinstance(item, dict) else None
            if isinstance(entry, dict) and isinstance(entry.get("name"), str):
                found[entry["name"]] = entry
        return found

    @staticmethod
    def _remaining(entry: dict, uid: int | None) -> int | None:
        """Seconds the kernel reports for ``uid`` in a deadline set, or
        ``None`` when there is no such element. Trusts nothing about the
        listing's shape."""
        elements = entry.get("elem")
        if not isinstance(elements, list):
            return None
        for element in elements:
            inner = element.get("elem") if isinstance(element, dict) else None
            if not isinstance(inner, dict) or inner.get("val") != uid \
                    or isinstance(uid, bool) or uid is None:
                continue
            expires = inner.get("expires", inner.get("timeout"))
            if isinstance(expires, int) and not isinstance(expires, bool) \
                    and expires > 0:
                return expires
            return 0            # present; lifetime zero or unreadable
        return None

    @staticmethod
    def _references(rule: dict, set_name: str) -> bool:
        """Does this rule match the socket uid through exactly this set?"""
        expressions = rule.get("expr")
        if not isinstance(expressions, list):
            return False
        for expression in expressions:
            match = expression.get("match") if isinstance(expression, dict) \
                else None
            if not isinstance(match, dict):
                continue
            left = match.get("left")
            if isinstance(left, dict) and left.get("meta") == {"key": "skuid"} \
                    and match.get("right") == "@" + set_name:
                return True
        return False

    def rules(self) -> tuple[RuleRecord, ...]:
        records: list[RuleRecord] = []
        listing = self._list_table()
        sets = self._sets(listing)
        for item in listing:
            rule = item.get("rule") if isinstance(item, dict) else None
            if not isinstance(rule, dict) or rule.get("chain") != CHAIN_NAME:
                continue
            handle = rule.get("handle")
            if not isinstance(handle, int):
                continue
            comment = rule.get("comment", "")
            action_id, uid, expires = _parse_comment(comment)
            ownership = Ownership.OWNED if action_id else Ownership.UNKNOWN
            kernel_deadline, remaining = False, None
            if action_id:
                name = _set_name(action_id)
                kernel_deadline = self._references(rule, name)
                if kernel_deadline and name in sets:
                    remaining = self._remaining(sets[name], uid)
            records.append(RuleRecord(
                handle, ownership, action_id, uid, expires,
                comment if isinstance(comment, str) else "",
                kernel_deadline, remaining))
        return tuple(records)

    def find(self, action_id: str) -> RuleRecord | None:
        for record in self.rules():
            if record.ownership is Ownership.OWNED and record.action_id == action_id:
                return record
        return None

    def _unprovable_bearing(self, action_id: str) -> RuleRecord | None:
        """A rule mentioning this action id that we cannot prove we own.

        Matched on the raw comment text, because by definition its structure
        did not parse. Reported, never deleted.
        """
        for record in self.rules():
            if record.ownership is not Ownership.OWNED and action_id in record.comment:
                return record
        return None

    def inspect_state(self) -> dict:
        """A description of host state an operator can act on.

        ``unknown`` being non-empty is a signal, not a cleanup task: something
        is in Annulon's table that Annulon cannot prove it created.
        """
        records = self.rules()
        return {
            "backend": self.backend_id,
            "table": f"{TABLE_FAMILY} {TABLE_NAME}",
            "owned": [r.action_id for r in records if r.ownership is Ownership.OWNED],
            "unknown": [r.handle for r in records if r.ownership is Ownership.UNKNOWN],
            # Owned rules whose element the kernel has already dropped:
            # the restriction is over and only the inert rule remains.
            "ended_in_kernel": [r.action_id for r in records
                                if r.ownership is Ownership.OWNED
                                and not r.restricting],
            # Rules from before ADR-066, whose deadline only this process
            # enforces.
            "broker_held_deadline": [r.action_id for r in records
                                     if r.ownership is Ownership.OWNED
                                     and not r.kernel_deadline],
            "expiry": "held by the kernel: each restriction's uid is an "
                      "element with a lifetime, and the kernel removes it "
                      "when the time passes whether or not the broker is "
                      "running (ADR-066)",
            "scoping": "meta skuid -- the uid owning the sending socket. "
                       "Precise for a dedicated service account; meaningless "
                       "for a uid shared by several workloads. Measured: an "
                       "unrelated process under the same uid is also "
                       "contained.",
            "measured_semantics": {
                "new_connections": "blocked",
                "established_connections": "blocked (measured: a connection "
                                           "opened by the target uid before "
                                           "the rule stopped working)",
                "forked_children": "blocked",
                "execed_binaries": "blocked",
                "uid_escape": "not possible without privilege (PermissionError)",
                "ipv6_under_an_ipv4_scoped_rule": "NOT restricted -- see KF-38",
            },
        }

    def foreign_tables(self) -> tuple[str, ...]:
        """Every table on the host that is not ours.

        Used by experiments to assert that containment changed nothing else.
        """
        raw = self._run(["-j", "list", "tables"])
        tables = []
        for item in json.loads(raw).get("nftables", []):
            table = item.get("table") if isinstance(item, dict) else None
            if not isinstance(table, dict):
                continue
            name = f"{table.get('family')} {table.get('name')}"
            if name != f"{TABLE_FAMILY} {TABLE_NAME}":
                tables.append(name)
        return tuple(sorted(tables))

    def remove_own_table(self) -> None:
        """Remove Annulon's table -- and only if nothing unknown is in it.

        For lab teardown. It refuses when an unprovable rule is present,
        because removing the table would take that rule with it.
        """
        unknown = [r for r in self.rules() if r.ownership is not Ownership.OWNED]
        if unknown:
            raise EnforcementError(
                f"refusing to remove the table: {len(unknown)} rule(s) of "
                "unproven ownership would go with it")
        self._apply_json([{"delete": {"table": {"family": TABLE_FAMILY,
                                                "name": TABLE_NAME}}}])


def _destination_match(cidr: str) -> dict:
    """A destination match built from a validated CIDR.

    ``ActionRequest`` has already parsed this with ``ipaddress``; it is
    re-parsed here so the backend does not depend on a caller's promise.
    """
    import ipaddress
    network = ipaddress.ip_network(cidr, strict=False)
    protocol = "ip" if network.version == 4 else "ip6"
    right: object
    if network.prefixlen == network.max_prefixlen:
        right = str(network.network_address)
    else:
        right = {"prefix": {"addr": str(network.network_address),
                            "len": network.prefixlen}}
    return {"match": {"op": "==",
                      "left": {"payload": {"protocol": protocol, "field": "daddr"}},
                      "right": right}}


def _port_match(port: int) -> dict:
    """A destination-port match, built from an already-validated integer."""
    return {"match": {"op": "==",
                      "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                      "right": int(port)}}


def _now() -> datetime:
    return datetime.now(timezone.utc)
