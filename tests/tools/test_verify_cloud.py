"""Adversarial tests for the AWS state checks.

These exist because `check_cloud` had no tests at all, and three defects
lived in fourteen lines (KF-66, KF-67, KF-68). Every test below tries to
make the check report OK about a question it has not asked -- which is the
exact shape all three defects had.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from tools.verify_all import FAIL, OK, WARN, NOT_APPLICABLE, check_cloud

REGIONS = ["ap-south-1", "eu-west-1", "us-east-1"]


def _status(checks, name):
    matching = [c for c in checks if c.name == name]
    assert matching, f"no check named {name!r} in {[c.name for c in checks]}"
    return matching[0]


def fake_aws(*, instances=None, volumes=None, regions=REGIONS,
             regions_code=0, identity=None, default_identity=None,
             fail_regions=(), silent=False):
    """A test double for the aws CLI.

    Its real counterpart is the aws CLI itself, exercised by
    `tools/verify_all.py --cloud` against the live account; this double
    exists only to reach the failure states that a healthy account cannot
    be made to show on demand.
    """
    instances = instances or {}
    volumes = volumes or {}
    calls: list[list[str]] = []

    def run(args, root, timeout=900, env=None):
        calls.append(list(args))
        region = args[args.index("--region") + 1] if "--region" in args else ""
        named_profile = "--profile" in args
        if "describe-regions" in args:
            if regions_code:
                return regions_code, "" if silent else "An error occurred"
            return 0, " ".join(regions)
        if region in fail_regions:
            return 255, "" if silent else "An error occurred (RequestExpired)"
        if "describe-instances" in args:
            return 0, str(instances.get(region, 0))
        if "describe-volumes" in args:
            return 0, str(volumes.get(region, 0))
        if "get-caller-identity" in args:
            # The profile-less call must not inherit AWS_PROFILE.
            if not named_profile:
                assert env is not None and env.get("AWS_PROFILE", "x") is None, (
                    "the default-chain query must unset AWS_PROFILE, or it "
                    "answers a different question than the one asked")
                if default_identity is None:
                    return 255, "Unable to locate credentials"
                return 0, default_identity
            if identity is None:
                return 255, "Unable to locate credentials"
            return 0, identity
        raise AssertionError(f"double saw an unhandled command: {args}")

    run.calls = calls
    return run


ROLE = "arn:aws:iam::123456789012:assumed-role/sdnguard/session"
ROOT = "arn:aws:iam::123456789012:root"
USER = "arn:aws:iam::123456789012:user/someone"


# --- KF-66: the region scope ------------------------------------------------

def test_an_instance_outside_the_home_region_is_seen():
    """The defect: only ap-south-1 was queried, so instances in any of the
    other ~16 regions were reported as "0 instance(s) not terminated"."""
    run = fake_aws(instances={"us-east-1": 3}, identity=ROLE,
                   default_identity=ROLE)
    check = _status(check_cloud(Path("."), runner=run), "aws_instances")
    assert check.status == WARN
    assert "us-east-1=3" in check.detail


def test_a_volume_outside_the_home_region_is_seen():
    run = fake_aws(volumes={"eu-west-1": 4}, identity=ROLE,
                   default_identity=ROLE)
    check = _status(check_cloud(Path("."), runner=run), "aws_volumes")
    assert check.status == WARN
    assert "eu-west-1=4" in check.detail


def test_every_region_is_actually_queried():
    run = fake_aws(identity=ROLE, default_identity=ROLE)
    check_cloud(Path("."), runner=run)
    queried = {args[args.index("--region") + 1] for args in run.calls
               if "describe-instances" in args}
    assert queried == set(REGIONS), (
        "a region that is never queried cannot be reported on")


def test_a_genuinely_empty_account_still_passes():
    """Negative control. Without this, the tests above would also pass for a
    check that simply always warns."""
    run = fake_aws(identity=ROLE, default_identity=ROLE)
    checks = check_cloud(Path("."), runner=run)
    assert _status(checks, "aws_instances").status == OK
    assert _status(checks, "aws_volumes").status == OK


# --- KF-67: a failed query is not a count of zero ---------------------------

@pytest.mark.parametrize("silent", [True, False],
                         ids=["no output", "error text"])
def test_an_unqueryable_region_is_not_counted_as_empty(silent):
    """The defect: the exit code was discarded, and a failing call whose
    output was empty produced the detail "? instance(s)" with status OK."""
    run = fake_aws(fail_regions=("us-east-1",), silent=silent,
                   identity=ROLE, default_identity=ROLE)
    check = _status(check_cloud(Path("."), runner=run), "aws_instances")
    assert check.status == FAIL
    assert "us-east-1" in check.detail
    assert "count is attestable" in check.detail


def test_a_non_numeric_count_is_not_counted_as_empty():
    """Exit 0 carrying something that is not a number means the query
    changed shape. That is not an answer either."""
    def run(args, root, timeout=900, env=None):
        if "describe-regions" in args:
            return 0, " ".join(REGIONS)
        if "get-caller-identity" in args:
            return 0, ROLE if "--profile" in args else ROLE
        return 0, "None"
    check = _status(check_cloud(Path("."), runner=run), "aws_instances")
    assert check.status == FAIL


def test_losing_the_region_list_is_not_a_pass():
    run = fake_aws(regions_code=255, identity=ROLE, default_identity=ROLE)
    checks = check_cloud(Path("."), runner=run)
    assert _status(checks, "aws_regions").status == FAIL
    # And the resource checks must not claim anything at all.
    assert _status(checks, "aws_instances").status == NOT_APPLICABLE
    assert _status(checks, "aws_volumes").status == NOT_APPLICABLE


def test_an_empty_region_list_is_not_a_pass():
    """Zero regions would make every per-region loop vacuously succeed."""
    run = fake_aws(regions=[], identity=ROLE, default_identity=ROLE)
    checks = check_cloud(Path("."), runner=run)
    assert _status(checks, "aws_regions").status == FAIL


def test_an_unreachable_profile_identity_is_not_a_pass():
    run = fake_aws(identity=None, default_identity=ROLE)
    check = _status(check_cloud(Path("."), runner=run), "aws_credential_type")
    assert check.status == FAIL


# --- KF-68: the default credential chain ------------------------------------

def test_root_keys_in_the_default_chain_are_a_failure():
    """The defect: only `--profile sdnguard` was inspected. It is correctly
    an assumed role, so the check passed while the machine's default
    credentials were account root long-lived keys (KF-19)."""
    run = fake_aws(identity=ROLE, default_identity=ROOT)
    checks = check_cloud(Path("."), runner=run)
    assert _status(checks, "aws_credential_type").status == OK, (
        "the project profile is healthy; that must not be what is reported")
    default = _status(checks, "aws_default_credentials")
    assert default.status == FAIL
    assert "ROOT" in default.detail and "KF-19" in default.detail


def test_long_lived_non_root_keys_in_the_default_chain_warn():
    run = fake_aws(identity=ROLE, default_identity=USER)
    assert _status(check_cloud(Path("."), runner=run),
                   "aws_default_credentials").status == WARN


def test_no_default_credentials_at_all_is_the_desired_state():
    run = fake_aws(identity=ROLE, default_identity=None)
    assert _status(check_cloud(Path("."), runner=run),
                   "aws_default_credentials").status == OK


def test_a_temporary_default_session_passes():
    """Negative control for the two above."""
    run = fake_aws(identity=ROLE, default_identity=ROLE)
    assert _status(check_cloud(Path("."), runner=run),
                   "aws_default_credentials").status == OK


def test_the_two_identity_checks_are_distinct_questions():
    """Root in the default chain and a healthy project profile must produce
    different statuses on different checks, not one averaged verdict."""
    run = fake_aws(identity=ROLE, default_identity=ROOT)
    checks = check_cloud(Path("."), runner=run)
    assert (_status(checks, "aws_credential_type").status,
            _status(checks, "aws_default_credentials").status) == (OK, FAIL)


def test_a_region_that_times_out_does_not_abort_the_whole_verifier():
    """Found by running this against the live account: an unhandled
    TimeoutExpired propagated out of check_cloud and aborted every
    remaining check, so one slow region meant no verification at all."""
    import subprocess

    def run(args, root, timeout=900, env=None):
        region = args[args.index("--region") + 1] if "--region" in args else ""
        if "describe-regions" in args:
            return 0, " ".join(REGIONS)
        if "get-caller-identity" in args:
            return 0, ROLE
        if region == "us-east-1":
            raise subprocess.TimeoutExpired(cmd=args, timeout=timeout)
        return 0, "0"

    checks = check_cloud(Path("."), runner=run)
    instances = _status(checks, "aws_instances")
    assert instances.status == FAIL
    assert "timed out" in instances.detail
    # The later checks still ran.
    assert _status(checks, "aws_credential_type").status == OK


def test_the_region_query_does_not_ask_for_regions_the_account_lacks():
    """--all-regions lists opt-in regions the account never enabled. They
    cannot hold a resource, and querying one blocks until the timeout."""
    run = fake_aws(identity=ROLE, default_identity=ROLE)
    check_cloud(Path("."), runner=run)
    region_calls = [a for a in run.calls if "describe-regions" in a]
    assert region_calls, "the region list must be asked for, not hardcoded"
    assert all("--all-regions" not in a for a in region_calls)


def test_an_authorization_gap_is_reported_as_an_owner_action():
    """Found against the live account: the sdnguard role is permitted to
    describe instances only in ap-south-1, so the verifier structurally
    cannot audit the rest of the account. That is an IAM change, not a
    retry, and the message has to say so."""
    def run(args, root, timeout=900, env=None):
        region = args[args.index("--region") + 1] if "--region" in args else ""
        if "describe-regions" in args:
            return 0, " ".join(REGIONS)
        if "get-caller-identity" in args:
            return 0, ROLE
        if region != "ap-south-1":
            return 254, ("An error occurred (UnauthorizedOperation) when "
                         "calling the DescribeInstances operation")
        return 0, "0"

    check = _status(check_cloud(Path("."), runner=run), "aws_instances")
    assert check.status == FAIL
    assert "EXTERNAL_ACTION_REQUIRED" in check.detail
    assert "not authorized" in check.detail
    # It must name what it *can* still see, so the gap is bounded.
    assert "ap-south-1" in check.detail


def test_denial_and_unreachability_are_not_the_same_report():
    """Negative control for the test above: a transport failure must not
    be dressed up as an owner action, or every flake becomes a blocker
    nobody can clear."""
    run = fake_aws(fail_regions=("us-east-1",), identity=ROLE,
                   default_identity=ROLE)
    check = _status(check_cloud(Path("."), runner=run), "aws_instances")
    assert check.status == FAIL
    assert "EXTERNAL_ACTION_REQUIRED" not in check.detail
