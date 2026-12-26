"""The packet-filter backend, attacked rather than demonstrated.

Most of this file is about the backend being *wrong* or *lied to*: nft
reporting success without installing anything, a rule vanishing underneath
us, a foreign rule that resembles ours, handles that move, malformed JSON
coming back. The question throughout is whether Annulon can be made to claim
containment that does not exist, or to delete something it does not own.

Tests needing a real kernel are marked and skip elsewhere; the physical
evidence lives in `docs/evidence/`. Nothing here claims containment — that
claim requires real packets, and these are unit tests.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone

import pytest

from annulon.response.contract import (
    ActionRequest, ActionType, Target, TargetKind,
)
from annulon.response.enforcement import EnforcementError, EnforcementOutcome
from annulon.response.journal import OwnedResource
from annulon.response.nftables import (
    CHAIN_NAME, COMMENT_PREFIX, Coverage, MAX_COMMENT_BYTES, NftablesEnforcer,
    Ownership, TABLE_NAME, _build_comment, _parse_comment, coverage_for,
)

NOW = datetime(2026, 9, 21, 12, tzinfo=timezone.utc)
LATER = NOW + timedelta(minutes=5)


def _request(request_id="req-abcdef012345", uid=1500, destination=None):
    return ActionRequest(
        request_id=request_id,
        action_type=ActionType.TEMPORARY_EGRESS_RESTRICTION,
        target=Target(TargetKind.SERVICE_UID, "h", "b", str(uid), "worker"),
        duration=timedelta(minutes=5), reason="test", finding_id="finding-00000001",
        requested_at=NOW, requesting_component="annulon-core",
        destination_cidr=destination)


class ScriptedNft(NftablesEnforcer):
    """A backend whose nft invocations are scripted.

    Not a mock of the backend: the real parsing, ownership and verification
    logic all run. Only the kernel is replaced, so these tests exercise
    exactly the code that decides whether to trust nft.
    """

    def __init__(self, table_state=None, *, fail_on=(), bad_json=False,
                 state_after_failure=None):
        self.calls: list[list[str]] = []
        self.stdin: list[str] = []
        self._state = table_state if table_state is not None else []
        self._fail_on = fail_on
        self._bad_json = bad_json
        #: What the kernel holds *after* a failed command. Models the case
        #: that matters: nft reports an error having already installed the
        #: rule. Without this the idempotency pre-check short-circuits and
        #: the failure path is never reached.
        self._state_after_failure = state_after_failure
        super().__init__(binary="/nonexistent/nft", clock=lambda: NOW)

    @staticmethod
    def _locate() -> str:
        return "/nonexistent/nft"

    def _run(self, argv, *, stdin=None):
        self.calls.append(argv)
        if stdin is not None:
            self.stdin.append(stdin)
        for marker in self._fail_on:
            if marker in (stdin or "") or marker in " ".join(argv):
                if self._state_after_failure is not None:
                    self._state = self._state_after_failure
                raise EnforcementError(f"scripted failure on {marker}")
        if "list" in argv:
            if self._bad_json:
                return "{not json"
            return json.dumps({"nftables": self._state})
        return ""


def _rule(handle, comment, chain=CHAIN_NAME):
    return {"rule": {"family": "inet", "table": TABLE_NAME, "chain": chain,
                     "handle": handle, "comment": comment}}


# --- ownership --------------------------------------------------------------

def test_a_rule_we_cannot_prove_we_created_is_never_deleted():
    """The single most important behaviour in this module.

    A security tool that deletes firewall rules it does not understand is
    worse than one that does nothing.
    """
    backend = ScriptedNft([_rule(7, "some operator's own rule")])
    records = backend.rules()
    assert [r.ownership for r in records] == [Ownership.UNKNOWN]
    assert backend.reconcile() == ()
    # Releasing an unrelated action reports absence and, crucially, issues no
    # delete at all.
    result = backend.release(
        OwnedResource("nftables", "inet/annulon/egress/req-whatever"))
    assert result.outcome is EnforcementOutcome.ALREADY_ABSENT
    assert not any("delete" in sent for sent in backend.stdin)


def test_a_rule_bearing_our_action_id_that_we_cannot_prove_is_refused():
    """A comment from a future version, or one written to imitate ours.

    Answering "already absent" here would be the dangerous outcome: the
    caller marks the action released while OS state remains, and nothing
    ever looks again.
    """
    backend = ScriptedNft([_rule(9, "annulon;v=99;a=req-abcdef012345;u=1500")])
    with pytest.raises(EnforcementError, match="ownership is unknown"):
        backend.release(
            OwnedResource("nftables", "inet/annulon/egress/req-abcdef012345"))
    assert not any("delete" in sent for sent in backend.stdin)


def test_a_forged_comment_that_imitates_ours_is_not_accepted():
    """A rule someone else wrote that looks Annulon-shaped."""
    for forged in ["annulon", "annulon;v=9;a=req-x", "annulon;a=req-x",
                   "annulon;v=1;a=", "ANNULON;v=1;a=req-x", " annulon;v=1;a=req-x"]:
        backend = ScriptedNft([_rule(1, forged)])
        assert backend.rules()[0].ownership is Ownership.UNKNOWN, forged


def test_removing_our_table_is_refused_when_it_holds_anything_unproven():
    """Removing the table would take the unknown rule with it."""
    backend = ScriptedNft([_rule(1, "not ours")])
    with pytest.raises(EnforcementError, match="unproven ownership"):
        backend.remove_own_table()


def test_a_rule_in_another_chain_is_not_ours():
    backend = ScriptedNft([_rule(1, _build_comment("req-abcdef012345", 1500, LATER),
                                 chain="someone-elses-chain")])
    assert backend.rules() == ()


def test_ownership_round_trips():
    comment = _build_comment("req-abcdef012345", 1500, LATER)
    action_id, uid, expires = _parse_comment(comment)
    assert (action_id, uid) == ("req-abcdef012345", 1500)
    assert expires == LATER.replace(microsecond=0)


def test_the_ownership_comment_stays_inside_the_kernel_limit():
    """Exceeding it fails the whole apply, which would be a containment
    outage caused by a long identifier."""
    longest = "r" + "a" * 62 + "z"
    comment = _build_comment(longest, 65535, LATER)
    assert len(comment.encode()) <= MAX_COMMENT_BYTES


def test_an_identifier_is_not_a_handle():
    """Handles are reassigned across a ruleset reload, so a journal entry
    naming one could later point at somebody else's rule."""
    backend = ScriptedNft([_rule(11, _build_comment("req-abcdef012345", 1500, LATER))])
    resource = backend.find("req-abcdef012345").resource
    assert "11" not in resource.identifier
    assert resource.identifier.endswith("req-abcdef012345")


# --- the backend being lied to ---------------------------------------------

def test_nft_reporting_success_without_installing_a_rule_is_not_success():
    """A backend that trusts a return code can report containment that does
    not exist. The kernel is asked afterwards, every time."""
    backend = ScriptedNft([])                    # add "succeeds", table stays empty
    result = backend.apply(_request(), expires_at=LATER)
    assert result.outcome is EnforcementOutcome.UNCERTAIN
    assert "no rule is visible" in result.detail
    assert result.may_hold_os_state, "uncertain state must still be reconciled"


def test_nft_reporting_failure_after_installing_a_rule_is_uncertain_not_failed():
    """The opposite lie. Rounding this to FAILED would orphan the rule."""
    comment = _build_comment("req-abcdef012345", 1500, LATER)
    backend = ScriptedNft([], fail_on=("comment",),
                          state_after_failure=[_rule(3, comment)])
    result = backend.apply(_request(), expires_at=LATER)
    assert result.outcome is EnforcementOutcome.UNCERTAIN
    assert result.may_hold_os_state


def test_a_rule_that_survives_deletion_is_an_error_not_a_success():
    comment = _build_comment("req-abcdef012345", 1500, LATER)
    backend = ScriptedNft([_rule(3, comment)])   # list always returns it
    with pytest.raises(EnforcementError, match="still present"):
        backend.release(OwnedResource("nftables", "inet/annulon/egress/req-abcdef012345"))


def test_releasing_something_already_gone_is_not_an_error():
    backend = ScriptedNft([])
    result = backend.release(OwnedResource("nftables", "inet/annulon/egress/req-gone0001"))
    assert result.outcome is EnforcementOutcome.ALREADY_ABSENT


def test_applying_twice_converges_instead_of_stacking_rules():
    """A retry after an uncertain outcome must not leave two rules behind."""
    comment = _build_comment("req-abcdef012345", 1500, LATER)
    backend = ScriptedNft([_rule(3, comment)])
    result = backend.apply(_request(), expires_at=LATER)
    assert result.outcome is EnforcementOutcome.APPLIED
    # ensure_structure legitimately sends table/chain adds; what must not
    # appear is a second *rule*, which is the only payload carrying a comment.
    assert not any("comment" in s for s in backend.stdin), "a duplicate rule was added"


def test_malformed_json_from_nft_is_an_error_not_an_empty_ruleset():
    """Reading a parse failure as "no rules" would make every foreign rule
    invisible and every owned rule look already-released."""
    backend = ScriptedNft([], bad_json=True)
    with pytest.raises(EnforcementError, match="unreadable"):
        backend.rules()


def test_an_nft_timeout_is_surfaced():
    backend = ScriptedNft([], fail_on=("list",))
    with pytest.raises(EnforcementError):
        backend.rules()


# --- command construction ---------------------------------------------------

def test_commands_are_json_and_never_assembled_as_text():
    """The injection property: nft's own parser never sees our data."""
    backend = ScriptedNft([])
    backend.apply(_request(destination="10.1.2.3/32"), expires_at=LATER)
    assert backend.stdin, "nothing was sent to nft"
    for payload in backend.stdin:
        parsed = json.loads(payload)             # must be valid JSON, always
        assert "nftables" in parsed
    assert all("-j" in call for call in backend.calls if call and call[0] == "-j")


@pytest.mark.parametrize("hostile", [
    "; rm -rf /", "`id`", "$(id)", "10.0.0.1 drop; accept", "\n", "‮",
    "' OR 1=1 --", "10.0.0.1/32\nadd rule inet annulon egress accept",
])
def test_a_hostile_destination_never_reaches_nft(hostile):
    """It is refused by the contract before the backend is involved, and the
    backend re-parses independently rather than trusting that."""
    from annulon.response.contract import ContractError
    with pytest.raises(ContractError):
        _request(destination=hostile)


def test_a_hostile_identifier_cannot_reach_the_ownership_comment():
    from annulon.response.contract import ContractError
    for hostile in ["1500; drop", "1500\n", "../1500", "1500 accept"]:
        with pytest.raises(ContractError):
            Target(TargetKind.SERVICE_UID, "h", "b", hostile, "w")


def test_the_comment_writer_refuses_unexpected_characters():
    """Defence in depth: if a future field skips validation, this still holds."""
    with pytest.raises(EnforcementError, match="unexpected characters"):
        _build_comment("req abcdef", 1500, LATER)


# --- coverage (KF-38) -------------------------------------------------------

def test_an_ipv4_scoped_rule_does_not_claim_to_restrict_ipv6():
    """Measured in the lab: a v6 connection from the contained uid stayed
    OPEN under a v4-scoped rule. The capability is named accordingly."""
    assert coverage_for("10.0.0.1/32") is Coverage.IPV4_ONLY
    assert not coverage_for("10.0.0.1/32").is_complete_egress
    assert coverage_for("2001:db8::1/128") is Coverage.IPV6_ONLY
    assert coverage_for(None) is Coverage.ALL_FAMILIES
    assert coverage_for(None).is_complete_egress


def test_coverage_is_reported_on_the_result():
    """So nothing downstream can describe a partial restriction as egress
    containment without contradicting the record."""
    comment = _build_comment("req-abcdef012345", 1500, LATER)
    backend = ScriptedNft([_rule(3, comment)])
    result = backend.apply(_request(destination="10.1.2.3/32"), expires_at=LATER)
    assert "coverage=ipv4_only" in result.detail


def test_inspect_state_publishes_the_measured_limitations():
    backend = ScriptedNft([])
    state = backend.inspect_state()
    assert "shared" in state["scoping"] or "uid" in state["scoping"]
    semantics = state["measured_semantics"]
    assert semantics["established_connections"].startswith("blocked")
    assert "NOT restricted" in semantics["ipv6_under_an_ipv4_scoped_rule"]


def test_the_backend_refuses_to_pretend_when_nft_is_absent():
    from annulon.response.nftables import NftablesUnavailable
    import annulon.response.nftables as module
    original = module._NFT_CANDIDATES
    module._NFT_CANDIDATES = ("/definitely/not/here",)
    try:
        import shutil
        real_which, shutil.which = shutil.which, lambda _: None
        try:
            assert NftablesEnforcer.available() is False
            with pytest.raises(NftablesUnavailable):
                NftablesEnforcer()
        finally:
            shutil.which = real_which
    finally:
        module._NFT_CANDIDATES = original


# --- ADR-066: the kernel holds the deadline ---------------------------------
#
# The scripted kernel below returns what a real one returned in REF-VM
# (kernel 6.8, nft 1.0.9) for a set with a timed element -- the shapes were
# copied from that listing, not invented. What it cannot do is expire
# anything: that the kernel really drops the element with no process
# alive is the lab run's claim (infra/lab/refvm_expiry_outage_verify.py),
# not this file's.

from annulon.response.nftables import (  # noqa: E402
    MAX_KERNEL_TIMEOUT_SECONDS, _set_name,
)

ACTION = "req-abcdef012345"


def _kernel_rule(handle, action_id=ACTION, uid=1500, set_name=None):
    return {"rule": {
        "family": "inet", "table": TABLE_NAME, "chain": CHAIN_NAME,
        "handle": handle, "comment": _build_comment(action_id, uid, LATER),
        "expr": [{"match": {"op": "==", "left": {"meta": {"key": "skuid"}},
                            "right": "@" + (set_name or _set_name(action_id))}},
                 {"drop": None}]}}


def _kernel_set(action_id=ACTION, uid=1500, expires=250, name=None, elem=True):
    entry = {"family": "inet", "name": name or _set_name(action_id),
             "table": TABLE_NAME, "type": "uid", "handle": 4,
             "flags": ["timeout"]}
    if elem:
        entry["elem"] = [{"elem": {"val": uid, "timeout": 300,
                                   "expires": expires}}]
    return {"set": entry}


def _sent(backend):
    return [command for text in backend.stdin
            for command in json.loads(text)["nftables"]]


class TestTheKernelIsGivenTheDeadline:
    def apply(self, expires_at=LATER, **request):
        backend = ScriptedNft([])
        try:
            backend.apply(_request(**request), expires_at=expires_at)
        except EnforcementError:
            pass
        return backend

    def test_the_set_its_element_and_the_rule_go_in_one_transaction(self):
        backend = self.apply()
        transactions = [json.loads(t)["nftables"] for t in backend.stdin]
        (transaction,) = [t for t in transactions
                          if any("rule" in c.get("add", {}) for c in t)]
        kinds = [next(iter(c["add"])) for c in transaction]
        assert kinds == ["set", "element", "rule"]

    def test_the_element_carries_the_remaining_lifetime_in_seconds(self):
        backend = self.apply()
        (element,) = [c["add"]["element"] for c in _sent(backend)
                      if "element" in c.get("add", {})]
        assert element["elem"] == [{"elem": {"val": 1500, "timeout": 300}}]
        assert element["name"] == _set_name(ACTION)

    @pytest.mark.parametrize("seconds, expected", [
        (1, 1), (0.001, 1), (0.999, 1), (1.001, 2), (59.5, 60), (300, 300)])
    def test_the_lifetime_is_rounded_up_never_down(self, seconds, expected):
        """A restriction may outlive its deadline by under a second. It
        must never be handed to the kernel shorter than it was granted."""
        backend = self.apply(expires_at=NOW + timedelta(seconds=seconds))
        (element,) = [c["add"]["element"] for c in _sent(backend)
                      if "element" in c.get("add", {})]
        assert element["elem"][0]["elem"]["timeout"] == expected

    @pytest.mark.parametrize("seconds", [0, -0.001, -1, -3600])
    def test_a_deadline_that_has_passed_applies_nothing(self, seconds):
        backend = ScriptedNft([])
        with pytest.raises(EnforcementError, match="already passed"):
            backend.apply(_request(),
                          expires_at=NOW + timedelta(seconds=seconds))
        assert backend.stdin == [], "something was sent to the kernel"

    def test_an_absurd_lifetime_is_refused_at_the_limit(self):
        backend = ScriptedNft([])
        backend.apply(_request(), expires_at=NOW + timedelta(
            seconds=MAX_KERNEL_TIMEOUT_SECONDS))
        refused = ScriptedNft([])
        with pytest.raises(EnforcementError, match="exceeds"):
            refused.apply(_request(), expires_at=NOW + timedelta(
                seconds=MAX_KERNEL_TIMEOUT_SECONDS + 1))
        assert refused.stdin == []

    def test_the_rule_matches_through_the_set_and_never_a_literal_uid(self):
        """A literal uid in the rule would restrict for as long as the
        rule exists -- the design this replaces."""
        backend = self.apply(destination="10.1.2.3/32")
        (rule,) = [c["add"]["rule"] for c in _sent(backend)
                   if "rule" in c.get("add", {})]
        uid_matches = [e["match"] for e in rule["expr"] if "match" in e
                       and e["match"]["left"] == {"meta": {"key": "skuid"}}]
        assert uid_matches == [{"op": "==",
                                "left": {"meta": {"key": "skuid"}},
                                "right": "@" + _set_name(ACTION)}]
        assert 1500 not in [e.get("match", {}).get("right")
                            for e in rule["expr"]]

    def test_each_action_has_its_own_set(self):
        """Two restrictions on one uid with different deadlines must not
        share an element: the later would extend, or the earlier cut
        short, the other."""
        names = {_set_name(f"req-{n:012x}") for n in range(2000)}
        assert len(names) == 2000
        assert all(name[0] == "x" and name[1:].isalnum() and len(name) == 25
                   for name in names)


class TestWhatTheBackendConcludesFromTheKernel:
    def test_applied_requires_the_element_not_just_the_rule(self):
        """nft said yes and the rule is there, but nothing holds the
        deadline -- so nothing is restricted. Not 'applied'."""
        backend = ScriptedNft([])
        backend._state_after_apply = None
        original = backend._run

        def run(argv, *, stdin=None):
            if stdin and '"rule"' in stdin and '"add"' in stdin:
                backend._state = [_kernel_rule(3), _kernel_set(elem=False)]
            return original(argv, stdin=stdin)

        backend._run = run
        result = backend.apply(_request(), expires_at=LATER)
        assert result.outcome is EnforcementOutcome.UNCERTAIN
        assert "nothing is restricted" in result.detail

    def test_applied_reports_the_kernels_own_remaining_time(self):
        backend = ScriptedNft([])
        original = backend._run

        def run(argv, *, stdin=None):
            if stdin and '"rule"' in stdin and '"add"' in stdin:
                backend._state = [_kernel_rule(3), _kernel_set(expires=299)]
            return original(argv, stdin=stdin)

        backend._run = run
        result = backend.apply(_request(), expires_at=LATER)
        assert result.outcome is EnforcementOutcome.APPLIED
        assert "kernel-held deadline in 299s" in result.detail

    def test_a_rule_whose_element_has_gone_is_no_longer_restricting(self):
        backend = ScriptedNft([_kernel_rule(3), _kernel_set(elem=False)])
        (record,) = backend.rules()
        assert record.kernel_deadline and record.kernel_remaining is None
        assert record.restricting is False
        assert backend.inspect_state()["ended_in_kernel"] == [ACTION]

    def test_a_rule_whose_element_remains_is_restricting(self):
        backend = ScriptedNft([_kernel_rule(3), _kernel_set(expires=12)])
        (record,) = backend.rules()
        assert record.restricting and record.kernel_remaining == 12
        assert backend.inspect_state()["ended_in_kernel"] == []

    def test_an_element_for_another_uid_does_not_count(self):
        backend = ScriptedNft([_kernel_rule(3), _kernel_set(uid=1501)])
        (record,) = backend.rules()
        assert record.restricting is False

    def test_a_rule_pointing_at_some_other_set_is_not_kernel_deadlined(self):
        """Only the set whose name is derived from this action counts. A
        rule that references a set of someone else's choosing is treated
        as the old kind, restricting until removed -- the cautious
        reading -- and no set is deleted on its account."""
        backend = ScriptedNft([_kernel_rule(3, set_name="operators_set"),
                               _kernel_set(name="operators_set")])
        (record,) = backend.rules()
        assert record.kernel_deadline is False and record.restricting
        backend._state_after = None
        original = backend._run

        def run(argv, *, stdin=None):
            out = original(argv, stdin=stdin)
            if stdin and '"delete"' in stdin:
                backend._state = [_kernel_set(name="operators_set")]
            return out

        backend._run = run
        backend.release(OwnedResource("nftables",
                                      f"inet/annulon/egress/{ACTION}"))
        deletes = [c["delete"] for c in _sent(backend) if "delete" in c]
        assert [next(iter(d)) for d in deletes] == ["rule"]

    def test_a_rule_from_before_this_change_is_still_understood(self):
        legacy = _rule(3, _build_comment(ACTION, 1500, LATER))
        backend = ScriptedNft([legacy])
        (record,) = backend.rules()
        assert record.kernel_deadline is False and record.restricting
        assert backend.inspect_state()["broker_held_deadline"] == [ACTION]

    @pytest.mark.parametrize("elem", [
        None, "x", [], [None], ["x"], [{"elem": None}], [{"elem": {}}],
        [{"elem": {"val": "1500", "expires": 5}}],
        [{"elem": {"val": True, "expires": 5}}],
        [{"notelem": {"val": 1500}}],
    ])
    def test_a_listing_that_does_not_show_our_element_is_read_as_absent(self, elem):
        entry = _kernel_set(elem=False)
        if elem is not None:
            entry["set"]["elem"] = elem
        backend = ScriptedNft([_kernel_rule(3), entry])
        (record,) = backend.rules()
        assert record.restricting is False

    @pytest.mark.parametrize("expires", ["5", None, -1, True, 2.5])
    def test_an_element_with_an_unreadable_lifetime_is_still_present(self, expires):
        """Present is the cautious reading: it keeps the action open for
        the broker to release rather than declaring it over."""
        entry = _kernel_set()
        entry["set"]["elem"][0]["elem"] = {"val": 1500, "expires": expires}
        backend = ScriptedNft([_kernel_rule(3), entry])
        (record,) = backend.rules()
        assert record.restricting and record.kernel_remaining == 0


class TestReleaseTidiesWhatTheKernelLeft:
    def released(self, state, after):
        backend = ScriptedNft(state)
        original = backend._run

        def run(argv, *, stdin=None):
            out = original(argv, stdin=stdin)
            if stdin and '"delete"' in stdin:
                backend._state = after
            return out

        backend._run = run
        return backend

    def test_the_rule_then_its_set_in_one_transaction(self):
        backend = self.released([_kernel_rule(3), _kernel_set()], [])
        result = backend.release(OwnedResource(
            "nftables", f"inet/annulon/egress/{ACTION}"))
        assert result.outcome is EnforcementOutcome.RELEASED
        (transaction,) = [json.loads(t)["nftables"] for t in backend.stdin
                          if '"delete"' in t]
        assert [next(iter(c["delete"])) for c in transaction] == ["rule", "set"]
        assert transaction[1]["delete"]["set"]["name"] == _set_name(ACTION)

    def test_an_ended_restriction_is_tidied_the_same_way(self):
        backend = self.released([_kernel_rule(3), _kernel_set(elem=False)], [])
        result = backend.release(OwnedResource(
            "nftables", f"inet/annulon/egress/{ACTION}"))
        assert result.outcome is EnforcementOutcome.RELEASED

    def test_a_set_left_behind_is_an_error_not_a_success(self):
        backend = self.released([_kernel_rule(3), _kernel_set()],
                                [_kernel_set()])
        with pytest.raises(EnforcementError, match="deadline set is still"):
            backend.release(OwnedResource(
                "nftables", f"inet/annulon/egress/{ACTION}"))

    def test_another_actions_set_is_never_deleted(self):
        other = _kernel_set(action_id="req-000000000099", uid=1600)
        backend = self.released([_kernel_rule(3), _kernel_set(), other],
                                [other])
        backend.release(OwnedResource(
            "nftables", f"inet/annulon/egress/{ACTION}"))
        deleted = [c["delete"]["set"]["name"] for c in _sent(backend)
                   if "set" in c.get("delete", {})]
        assert deleted == [_set_name(ACTION)]

    def test_a_legacy_rule_is_released_without_touching_any_set(self):
        legacy = _rule(3, _build_comment(ACTION, 1500, LATER))
        stray = _kernel_set()        # same derived name, but not referenced
        backend = self.released([legacy, stray], [stray])
        backend.release(OwnedResource(
            "nftables", f"inet/annulon/egress/{ACTION}"))
        assert not [c for c in _sent(backend) if "set" in c.get("delete", {})]

    def test_reconcile_still_reports_an_ended_restriction_as_ours(self):
        """So the broker's sweep finds it and tidies it. Hiding it would
        leave the inert rule in the table for ever."""
        backend = ScriptedNft([_kernel_rule(3), _kernel_set(elem=False)])
        assert [r.identifier for r in backend.reconcile()] == [
            f"inet/annulon/egress/{ACTION}"]


# --- found by mutating this backend (2026-12-26) ----------------------------
#
# Thirty mutants survived the suite above. Several were in checks that
# decide how *wide* a restriction is, or which rule gets deleted.

def _added_rule(backend):
    (rule,) = [c["add"]["rule"] for c in _sent(backend)
               if "rule" in c.get("add", {})]
    return rule


def _matches(rule):
    return [e["match"] for e in rule["expr"] if "match" in e]


def _apply(**fields):
    backend = ScriptedNft([])
    request = _request(destination=fields.pop("destination", None))
    if fields:
        import dataclasses
        request = dataclasses.replace(request, **fields)
    backend.apply(request, expires_at=LATER)
    return backend


class TestTheRestrictionIsNoWiderThanAuthorized:
    """A rule missing its destination or port match restricts everything
    the uid sends. That is a broader action than policy authorized, and
    the suite did not notice either match being dropped."""

    def test_an_ipv4_destination_is_in_the_rule(self):
        rule = _added_rule(_apply(destination="10.1.2.3/32"))
        assert {"op": "==", "left": {"payload": {"protocol": "ip",
                "field": "daddr"}}, "right": "10.1.2.3"} in _matches(rule)

    def test_an_ipv6_destination_uses_the_ipv6_header(self):
        rule = _added_rule(_apply(destination="2001:db8::5/128"))
        assert {"op": "==", "left": {"payload": {"protocol": "ip6",
                "field": "daddr"}}, "right": "2001:db8::5"} in _matches(rule)

    @pytest.mark.parametrize("cidr, protocol, addr, length", [
        ("10.1.2.0/24", "ip", "10.1.2.0", 24),
        ("10.1.2.3/31", "ip", "10.1.2.2", 31),
        ("2001:db8::/64", "ip6", "2001:db8::", 64),
        ("2001:db8::4/127", "ip6", "2001:db8::4", 127),
    ])
    def test_a_network_is_matched_as_a_prefix_not_a_single_host(
            self, cidr, protocol, addr, length):
        rule = _added_rule(_apply(destination=cidr))
        assert {"op": "==", "left": {"payload": {"protocol": protocol,
                "field": "daddr"}},
                "right": {"prefix": {"addr": addr, "len": length}}} \
            in _matches(rule)

    def test_a_port_is_in_the_rule(self):
        rule = _added_rule(_apply(destination="10.1.2.3/32",
                                  destination_port=8443))
        assert {"op": "==", "left": {"payload": {"protocol": "tcp",
                "field": "dport"}}, "right": 8443} in _matches(rule)

    def test_no_destination_means_no_address_match_at_all(self):
        rule = _added_rule(_apply())
        assert len(_matches(rule)) == 1, "only the uid match is expected"

    def test_the_rule_always_ends_in_a_drop(self):
        for backend in (_apply(), _apply(destination="10.1.2.3/32",
                                         destination_port=443)):
            assert _added_rule(backend)["expr"][-1] == {"drop": None}

    def test_a_target_without_a_uid_is_refused_before_anything_is_sent(self):
        """A stand-in target whose ``uid`` is ``None``. The contract may
        or may not be able to build one today; the backend's refusal must
        not depend on that."""
        import dataclasses

        class NoUid:
            uid = None

        request = _request()
        object.__setattr__(request, "target", NoUid())
        backend = ScriptedNft([])
        with pytest.raises(EnforcementError, match="scopes by uid"):
            backend.apply(request, expires_at=LATER)
        assert backend.stdin == []

    def test_only_the_two_action_types_are_supported(self):
        backend = ScriptedNft([])
        for action in ActionType:
            expected = action in (ActionType.TEMPORARY_EGRESS_RESTRICTION,
                                  ActionType.RELEASE_RESTRICTION)
            assert backend.supports(action) is expected


class TestWhichRuleIsFound:
    def test_among_several_owned_rules_only_the_named_one(self):
        """Deleting by 'any rule we own' instead of 'the rule for this
        action' would release someone else's containment."""
        first = _rule(3, _build_comment("req-00000000000a", 1500, LATER))
        second = _rule(4, _build_comment("req-00000000000b", 1600, LATER))
        backend = ScriptedNft([first, second])
        assert backend.find("req-00000000000b").handle == 4
        assert backend.find("req-00000000000a").handle == 3
        assert backend.find("req-00000000000c") is None

    def test_an_unprovable_rule_is_never_found_even_by_its_own_text(self):
        backend = ScriptedNft([_rule(9, "annulon;v=99;a=req-00000000000a")])
        assert backend.find("req-00000000000a") is None
        assert backend.find("") is None

    def test_a_rule_without_an_integer_handle_is_not_a_rule_we_can_act_on(self):
        comment = _build_comment(ACTION, 1500, LATER)
        for handle in (None, "3", 3.0, [3]):
            backend = ScriptedNft([_rule(handle, comment)])
            assert backend.rules() == ()

    def test_a_stray_set_does_not_make_a_legacy_rule_look_timed(self):
        legacy = _rule(3, _build_comment(ACTION, 1500, LATER))
        backend = ScriptedNft([legacy, _kernel_set(expires=40)])
        (record,) = backend.rules()
        assert record.kernel_deadline is False
        assert record.kernel_remaining is None

    def test_the_state_report_sorts_rules_into_the_right_lists(self):
        backend = ScriptedNft([
            _kernel_rule(3), _kernel_set(expires=9),
            _rule(4, _build_comment("req-00000000000b", 1600, LATER)),
            _rule(5, "an operator's rule")])
        state = backend.inspect_state()
        assert state["owned"] == [ACTION, "req-00000000000b"]
        assert state["unknown"] == [5]
        assert state["ended_in_kernel"] == []
        assert state["broker_held_deadline"] == ["req-00000000000b"]


class TestTheCommentLimit:
    def test_exactly_at_the_kernel_limit_and_one_over(self):
        base = len(_build_comment("", 1500, LATER))
        fits = "r" * (MAX_COMMENT_BYTES - base)
        assert len(_build_comment(fits, 1500, LATER).encode()) == \
            MAX_COMMENT_BYTES
        with pytest.raises(EnforcementError, match="over the"):
            _build_comment(fits + "r", 1500, LATER)


class TestRunningTheTool:
    """The real ``_run``, against ordinary binaries standing in for the
    tool. What is under test is how an exit status and an output are
    read, which needs a real process and no packet filter."""

    def backend(self, binary):
        backend = NftablesEnforcer.__new__(NftablesEnforcer)
        backend._binary = binary
        backend._timeout = 5.0
        backend._clock = lambda: NOW
        return backend

    def test_a_non_zero_exit_is_an_error(self):
        with pytest.raises(EnforcementError, match=r"nft failed \(1\)"):
            self.backend("/usr/bin/false")._run(["anything"])

    def test_a_zero_exit_returns_the_output(self):
        assert self.backend("/bin/echo")._run(["hello"]) == "hello\n"

    def test_an_implausibly_large_output_is_refused_at_the_limit(self, monkeypatch):
        import annulon.response.nftables as module
        monkeypatch.setattr(module, "_MAX_OUTPUT_BYTES", 6)
        assert self.backend("/bin/echo")._run(["hello"]) == "hello\n"
        with pytest.raises(EnforcementError, match="implausibly large"):
            self.backend("/bin/echo")._run(["hello!"])

    def test_a_missing_binary_is_unavailable_not_a_silent_success(self):
        from annulon.response.nftables import NftablesUnavailable
        with pytest.raises(NftablesUnavailable):
            self.backend("/definitely/not/here")._run(["x"])

    def test_a_tool_that_does_not_finish_is_an_error(self):
        backend = self.backend("/bin/sleep")
        backend._timeout = 0.2
        with pytest.raises(EnforcementError, match="timed out"):
            backend._run(["5"])


class TestATableThatDoesNotExistYet:
    class Missing(ScriptedNft):
        def __init__(self, message):
            super().__init__([])
            self._message = message

        def _run(self, argv, *, stdin=None):
            if "list" in argv:
                raise EnforcementError(self._message)
            return super()._run(argv, stdin=stdin)

    @pytest.mark.parametrize("message", [
        "nft failed (1): Error: No such file or directory",
        "nft failed (1): Error: table annulon does not exist"])
    def test_is_an_empty_table(self, message):
        assert self.Missing(message).rules() == ()

    def test_any_other_failure_to_list_is_not_read_as_empty(self):
        with pytest.raises(EnforcementError, match="permission"):
            self.Missing("nft failed (1): Operation not permitted "
                         "(permission)").rules()


class TestLocatingTheTool:
    def test_a_fixed_candidate_must_be_a_file_and_executable(self, tmp_path, monkeypatch):
        import annulon.response.nftables as module
        from annulon.response.nftables import NftablesUnavailable
        directory = tmp_path / "nft"
        directory.mkdir()                       # executable bit, not a file
        plain = tmp_path / "plain"
        plain.write_text("#!/bin/sh\n")         # a file, not executable
        good = tmp_path / "good"
        good.write_text("#!/bin/sh\n")
        good.chmod(0o755)
        monkeypatch.setattr(module.shutil, "which", lambda name: None)
        monkeypatch.setattr(module, "_NFT_CANDIDATES",
                            (str(directory), str(plain)))
        with pytest.raises(NftablesUnavailable):
            NftablesEnforcer._locate()
        monkeypatch.setattr(module, "_NFT_CANDIDATES",
                            (str(directory), str(plain), str(good)))
        assert NftablesEnforcer._locate() == str(good)

    def test_the_search_path_is_used_only_when_no_candidate_exists(self, tmp_path, monkeypatch):
        import annulon.response.nftables as module
        found = tmp_path / "nft"
        found.write_text("#!/bin/sh\n")
        found.chmod(0o755)
        monkeypatch.setattr(module, "_NFT_CANDIDATES", ("/definitely/not/here",))
        monkeypatch.setattr(module.shutil, "which", lambda name: str(found))
        assert NftablesEnforcer._locate() == os.path.realpath(found)


class TestForeignTables:
    def test_every_table_but_ours_and_nothing_that_is_not_a_table(self):
        backend = ScriptedNft([
            {"metainfo": {"version": "1"}}, "noise", {"table": "noise"},
            {"table": {"family": "inet", "name": TABLE_NAME}},
            {"table": {"family": "ip", "name": "filter"}},
            {"table": {"family": "inet", "name": "operators"}}])
        assert backend.foreign_tables() == ("inet operators", "ip filter")
