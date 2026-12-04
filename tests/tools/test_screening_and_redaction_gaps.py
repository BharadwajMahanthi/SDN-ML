"""Defects found triaging the audit backlog: KF-69 through KF-73.

Four of them share a shape with the KF-56 family -- a check or rule that
could not reach one of its outcomes -- and two of them were each other's
cause: the `assigned_secret` rule over-fired on prose, so the
committed-secrets check responded by discarding every finding the rule
produced, which made it blind to the commonest committed-credential shape.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from tools.context_policy import PolicyViolation, default_policy
from tools.redact import redact
from tools.verify_all import FAIL, OK, check_secrets


# --- KF-69: case-insensitive path screening ---------------------------------

#: Each is a real blocked pattern spelled in a case the policy did not
#: match. On macOS's default case-insensitive APFS every one of these opens
#: exactly the file the policy exists to refuse.
CASE_VARIANTS = [
    "SECRETS/ca.key", "Secrets/Ca.Key", "PATENT/draft.md",
    "lab.PEM", "lab.Pem", "ID_RSA", ".SSH/id_ed25519",
    "datasets/PRIVATE/hosts.json", "CAPTURES/x.PCAP",
    "Credentials/aws.json", "MEMORY/RUNTIME/journal.jsonl",
]


@pytest.mark.parametrize("path", CASE_VARIANTS)
def test_a_case_variant_of_a_blocked_path_is_refused(path):
    policy = default_policy()
    with pytest.raises(PolicyViolation):
        policy.check_readable(path)


@pytest.mark.parametrize("path", CASE_VARIANTS)
def test_a_case_variant_is_refused_for_listing_too(path):
    policy = default_policy()
    with pytest.raises(PolicyViolation):
        policy.check_listable(path)


@pytest.mark.parametrize("path", [
    "development/src/annulon/response/broker.py",
    "docs/DECISIONS.md",
    "tools/verify_all.py",
    "README.md",
])
def test_ordinary_paths_are_still_readable(path):
    """Negative control. Folding case must not turn the denylist into a
    refusal of everything."""
    assert default_policy().check_readable(path)


# --- KF-70: a dotted literal is not a reference -----------------------------

@pytest.mark.parametrize("line", [
    "AWS_SECRET = wJalr.UtnFEMI.K7MDENG.bPxRfiCYEXAMPLEKEY",
    "password = Correct.Horse.Battery.Staple.99",
    "api_token=abc.def.ghi0123456789abcdef",
    'secret = "self.config.value"',
])
def test_a_literal_secret_containing_a_dot_is_redacted(line):
    """The reference test accepted "an identifier, a dot, then anything",
    so the canonical AWS example with dots instead of slashes was declared
    a code reference and passed through entirely unredacted."""
    result = redact(line)
    assert result.text != line, f"unredacted: {line}"
    assert any(f.kind == "assigned_secret" for f in result.findings)


@pytest.mark.parametrize("line", [
    "secret = self.config.value",
    "token = os.environ.get",
    'password = os.environ["PW"]',
    "self.auth_token = get_token()",
    "api_key = settings.API_KEY",
    "credential = cfg.get('x')",
])
def test_a_real_code_reference_is_still_exempt(line):
    """Negative control: the fix must not mask every attribute chain, or
    the redactor destroys ordinary source output."""
    assert redact(line).text == line


# --- KF-71: prose using a colon ---------------------------------------------

@pytest.mark.parametrize("prose", [
    "The auth: boundary is the load-bearing property of this system.",
    "The private_key: discussion is recorded in ADR-042 above.",
    "secret: nothing in this sentence is a credential at all",
    "credential: peer authentication is done by the kernel here",
])
def test_ordinary_prose_with_a_colon_is_not_a_finding(prose):
    """KF-34 exempted prose only after whitespace, so a sentence using a
    colon after one of these words was a HIGH finding and the memory store
    refused the whole record -- the same defect in the one separator KF-34
    did not cover."""
    result = redact(prose)
    assert result.text == prose
    assert not result.findings


@pytest.mark.parametrize("line", [
    "password: hunter2",
    "password: swordfish",
    "api_key: AKIAIOSFODNN7EXAMPLE",
    "secret: wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY",
    'token: "abcdefghijklmnop"',
    "auth: Bearer",
    "credential: hunter2  # a trailing comment",
])
def test_a_real_colon_assignment_is_still_masked(line):
    """Negative control, and the one that matters: a colon is a real
    assignment in YAML. The exemption must not reach a config line."""
    assert redact(line).text != line


def test_the_colon_exemption_needs_the_sentence_to_continue():
    """A config line ends at its value; a sentence does not."""
    assert redact("password: swordfish").text != "password: swordfish"
    cont = "The password: swordfish example appears in every tutorial."
    assert redact(cont).text == cont


# --- KF-72: a keyword at end of line is not an assignment -------------------

def test_a_bare_pass_statement_is_not_an_assignment():
    """`\\s+` as a separator crossed newlines, so Python's `pass` consumed
    the first token of the next line as its value."""
    source = "def f():\n    pass\n\n\nSOMETHING = 1\n"
    assert redact(source).text == source


@pytest.mark.parametrize("line", [
    'PASS = "PASS"',
    "pass=$((pass+1))",
    'raise Incomplete(f"negative control did not pass: {negative}")',
])
def test_pass_as_a_status_word_is_not_a_credential(line):
    assert redact(line).text == line


@pytest.mark.parametrize("line", [
    "password=hunter2longvalue",
    'pass="hunter2longvalue"',
    "--pass hunter2longvalue",
    "passphrase correcthorsebatterystaple",
    # Compound names end in `pass` and do assign secrets. Narrowing without
    # this distinction left the first of these unredacted, which the
    # safe_exec output test caught.
    "SUDO_PASS=hunter2trustno1",
    "DB_PASS=hunter2trustno1",
    "admin-pass=hunter2trustno1",
])
def test_a_real_pass_assignment_is_still_masked(line):
    """Negative control for the `pass` narrowing above."""
    assert redact(line).text != line


# --- KF-73: the committed-secrets check discarded its only rule -------------

def _repo(tmp_path: Path, **files: str) -> Path:
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    for name, body in files.items():
        (tmp_path / name).write_text(body)
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    return tmp_path


def test_a_committed_credential_fails_the_check(tmp_path):
    """check_secrets filtered out every `assigned_secret` finding, which is
    the only rule that detects a credential assigned to a secret-named
    variable. The commonest committed-credential shape could not fail it."""
    root = _repo(tmp_path,
                 **{"app.py": 'API_SECRET = "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY"\n'})
    check = check_secrets(root)
    assert check.status == FAIL
    assert "app.py" in check.detail


def test_a_clean_tree_still_passes(tmp_path):
    """Negative control. Without it, a check that always failed would also
    satisfy the test above."""
    root = _repo(tmp_path, **{"app.py": "API_SECRET = os.environ['API_SECRET']\n"})
    assert check_secrets(root).status == OK


def test_the_real_repository_has_no_unexpected_committed_secret():
    """The live counterpart of the two fixtures above: the rule is now
    admitted against this repository's own tracked files, so a regression
    in either direction shows up here."""
    assert check_secrets(Path(__file__).resolve().parents[2]).status == OK
