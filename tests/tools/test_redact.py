from __future__ import annotations

import pytest

from tests.tools.fixtures import FAKE_API_KEY, FAKE_AWS_KEY, FAKE_PASSWORD, FAKE_PRIVATE_KEY
from tools.redact import redact, summarize


def _assert_suppressed(text: str, *, secret: str, kind: str | None = None):
    result = redact(text)
    assert secret not in result.text, "secret survived redaction"
    assert result.findings, "redaction produced no finding"
    if kind:
        assert any(f.kind == kind for f in result.findings)
    return result


def test_fake_private_key_block():
    _assert_suppressed(FAKE_PRIVATE_KEY, secret="MIIEow", kind="private_key_block")


def test_fake_aws_access_key():
    _assert_suppressed(f"key = {FAKE_AWS_KEY}", secret=FAKE_AWS_KEY, kind="aws_access_key_id")


def test_fake_api_key():
    _assert_suppressed(f'api_key: "{FAKE_API_KEY}"', secret=FAKE_API_KEY)


def test_underscore_separated_password_name():
    """Regression: \\b fails after '_', which would have exposed SUDO_PASS."""
    _assert_suppressed(f'SUDO_PASS="{FAKE_PASSWORD}"', secret=FAKE_PASSWORD, kind="assigned_secret")


@pytest.mark.parametrize(
    "line",
    [
        'DB_PASSWORD=letmein99',
        'export API_KEY=abc123def456ghi789',
        'auth-token: "zzzz1111yyyy2222"',
    ],
)
def test_assigned_secret_variants(line):
    result = redact(line)
    assert result.findings, line


def test_connection_string_credentials():
    result = redact('url = "postgres://admin:s3cr3tpw@db.internal:5432/app"')
    assert "s3cr3tpw" not in result.text
    assert any(f.kind == "connection_string_credentials" for f in result.findings)


def test_jwt_and_bearer():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1rXw"
    result = redact(f"Authorization: Bearer {jwt}")
    assert jwt not in result.text


@pytest.mark.parametrize(
    "line",
    [
        "password = None",
        'password = os.environ["PW"]',
        "self.auth_token = get_token()",
        "timeout = 30",
        "floodlight_with_topoguard/src/main/java/Checker.java",
        "commit fbd80e0060d2d77cf69eed5935d493d3cf958ded",
        "def preprocess_sdn_data(df, feature_set=None):",
    ],
)
def test_non_secrets_are_preserved(line):
    """Over-redaction is the safe direction, but it must not destroy source."""
    result = redact(line)
    assert result.text == line, f"false positive on: {line}"
    assert result.clean


def test_findings_never_carry_the_value():
    result = redact(f'SUDO_PASS="{FAKE_PASSWORD}"')
    for finding in result.findings:
        rendered = finding.render()
        assert FAKE_PASSWORD not in rendered
        assert "REDACTED" in rendered
    assert FAKE_PASSWORD not in summarize(result.findings)


def test_multiple_secrets_on_separate_lines_all_reported():
    text = f'a = "{FAKE_AWS_KEY}"\nb = 1\nPASSWORD="{FAKE_PASSWORD}"\n'
    result = redact(text)
    assert FAKE_AWS_KEY not in result.text
    assert FAKE_PASSWORD not in result.text
    assert len({f.line for f in result.findings}) >= 2


def test_idempotent():
    once = redact(f'SUDO_PASS="{FAKE_PASSWORD}"').text
    assert redact(once).text == once


@pytest.mark.parametrize(
    "slug",
    [
        "feat/v2-architecture-01-cloud-agent-contract",
        "test/v2-response-02-containment-recovery",
        "spike/v2-platform-01-additional-profiles",
        "MAX_OUTSTANDING_PROBE_COUNT",
        "preprocess_sdn_data_and_split",
    ],
)
def test_single_case_slugs_are_not_mistaken_for_secrets(slug):
    """KF-24: long hyphenated branch names are high-entropy and mixed-class,
    so without an explicit slug rule the gateway masked them and made the
    architecture document unreadable."""
    assert redact(slug).clean, f"false positive on {slug}"


@pytest.mark.parametrize(
    "secret",
    [
        "wJalrXUtnFEMI_K7MDENG_bPxRfiCYEXAMPLEKEY",   # canonical AWS secret shape
        "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789AbCd",
    ],
)
def test_mixed_case_high_entropy_tokens_are_still_redacted(secret):
    """The companion half of KF-24. Widening the slug rule to accept mixed
    case let the canonical AWS secret through -- fixing over-redaction must
    not create under-redaction."""
    assert not redact(secret).clean, f"secret survived: {secret[:6]}..."


@pytest.mark.parametrize(
    "code",
    [
        "default_factory=CollectionQuality",
        "default_factory=MovementStateMachine",
        "Server_Side_Request_Forgery_Prevention_Cheat_Sheet",
        "max_outstanding=DEFAULT_MAX_OUTSTANDING",
    ],
)
def test_keyword_arguments_are_not_high_entropy_secrets(code):
    """KF-32: '=' is only ever trailing base64 padding. Allowing it mid-token
    made ordinary keyword arguments read as one high-entropy blob."""
    assert redact(code).clean, f"false positive on {code}"


@pytest.mark.parametrize(
    "secret",
    [
        "dGhpcyBpcyBhIHRlc3Qgc2VjcmV0IHZhbHVlIGhlcmU=",
        "YWFhYWJiYmJjY2NjZGRkZGVlZWVmZmZmZ2dnZ2hoaGg==",
    ],
)
def test_base64_with_trailing_padding_is_still_caught(secret):
    assert not redact(secret).clean, "trailing '=' padding must still match"


# --- KF-34: prose must not be mistaken for a secret assignment -------------

PROSE_THAT_IS_NOT_A_SECRET = [
    "peer-credential auth via LOCAL_PEERCRED",
    "the token for this session",
    "a private key to the host",
    "credential store",
    "auth via peer credentials",
    "token bucket rate limiting",
    "secret of success",
    "password policy applies",
    "access-key rotation guidance",
    "the api-key header name",
]

ASSIGNMENTS_THAT_ARE_SECRETS = [
    "password=hunter2",
    "API_KEY: AKIAIOSFODNN7EXAMPLE",
    "--password hunter2",
    'SUDO_PASS="s3cr3t!"',
    "token abc123XYZ789",
    "passphrase correcthorsebatterystaple",
    "private_key: /tmp/x.pem",
    "secret 'aVeryLongOpaqueValue12345'",
    "credential=swordfish",
    "run --token ghp_ABCdef123456",
]


@pytest.mark.parametrize("text", PROSE_THAT_IS_NOT_A_SECRET)
def test_prose_is_not_redacted(text):
    """Whitespace is a weak assignment signal; English is not a secret.

    The redactor blocking legitimate records is not a harmless failure: a
    guard that fires on ordinary sentences is one that gets disabled.
    """
    result = redact(text)
    assert not result.findings, f"{text!r} -> {[f.kind for f in result.findings]}"
    assert result.text == text


@pytest.mark.parametrize("text", ASSIGNMENTS_THAT_ARE_SECRETS)
def test_real_assignments_are_still_redacted(text):
    """The fix for KF-34 must not open the hole it was narrowing."""
    result = redact(text)
    assert result.findings, f"{text!r} was not redacted"


def test_hyphen_inside_a_word_is_not_a_command_line_flag():
    """The second defect found while fixing KF-34."""
    assert not redact("peer-credential auth").findings
    assert redact("--credential swordfish1").findings


def test_a_long_all_alphabetic_value_stays_suspicious():
    """A real passphrase can be all letters, so length still matters."""
    assert redact("passphrase correcthorsebatterystaple").findings
    assert not redact("passphrase policy").findings


def _fired(text: str) -> bool:
    """Whether `redact` reports an `assigned_secret` for ``text``."""
    return any(f.kind == "assigned_secret" for f in redact(text).findings)

class TestACallExpressionIsNeverACredential:
    """KF-111. The `assigned_secret` rule reported `token = reader.u8()`.

    `_is_reference_chain` exists to exempt code that *refers* to a secret
    from being treated as the secret, and it required every dotted segment
    to pass `_IDENTIFIERISH`. That test accepts letters-only names and
    separator-bearing slugs, so an ordinary method whose name carries a
    digit without a separator -- `u8`, `u16`, `sha256`, `utf8`, `md5` --
    failed it. `reader.read()` was exempt and `reader.u8()` was not.

    The fix is confined to the case where a call or subscript suffix is
    present, because that is what makes the value provably code: a literal
    credential cannot contain a parenthesis or a bracket. Both directions
    are asserted here -- the exemption, and every secret shape that must
    still be caught -- because a secrets rule has two failure modes and
    only one of them is loud.
    """

    @pytest.mark.parametrize("text", [
        "token = reader.u8()",
        "token = reader.u16()",
        "token = reader.u32()",
        "secret = digest.sha256()",
        "api_key = codec.utf8(value)",
        "credential = store.md5()",
        "token = reader.read()",
        "password = os.environ['PW']",
        "secret_key = cfg.utf8_value",
        "auth = self.config.value",
    ])
    def test_code_referring_to_a_value_is_not_the_value(self, text):
        assert not _fired(text), (
            f"{text!r} is code, not a credential")

    @pytest.mark.parametrize("text", [
        'api_key = "wJalrUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY"',
        "api_key = wJalr.UtnFEMI.K7MDENG.bPxRfiCYEXAMPLEKEY",
        "token = AKIAIOSFODNN7EXAMPLE",
        "password = hunter2longvalue",
        "password = hunter2.longvalue.trustno1",
        "SUDO_PASS=hunter2trustno1",
        'secret = "correcthorsebatterystaple"',
    ])
    def test_real_credential_shapes_are_still_caught(self, text):
        assert _fired(text), (
            f"{text!r} was not flagged; the narrowing went too far")

    def test_the_kf_70_dotted_secret_is_still_caught(self):
        """The canonical AWS example with dots instead of slashes. It was
        once exempted as a reference chain, which is the regression this
        whole mechanism guards."""
        assert _fired(
            "api_key = wJalr.UtnFEMI.K7MDENG.bPxRfiCYEXAMPLEKEY")

    def test_a_dotted_lowercase_literal_without_a_call_is_still_caught(self):
        """The reason the relaxation is restricted to the call case. With
        no parenthesis there is nothing proving the value is code, so the
        strict segment test still applies."""
        assert _fired("password = hunter2.longvalue.trustno1")
        assert not _fired("password = hunter2.longvalue.trustno1()")

    def test_a_wire_format_vocabulary_does_not_trip_the_gate(self):
        """The shape that found this: a parser in which every structural
        element of the format is called a token."""
        source = (
            "def parse(reader):\n"
            "    token = reader.u8()\n"
            "    while token != TRAILER:\n"
            "        token = reader.u8()\n"
            "    return token\n"
        )
        assert not _fired(source)
