"""Second-layer content redaction for anything leaving the local machine.

Path policy (``tools.context_policy``) stops whole files. This module stops
secrets that appear inside files that are otherwise legitimate to read --
a password pasted into a shell script, a key echoed by a command.

Honest limitation: this is pattern- and entropy-based. It will miss novel
secret formats and will sometimes over-redact. Over-redaction is the
intended failure direction. Do not describe it as complete DLP.

Known, deliberate limitations:

* Bare hex strings (>=32 chars) are NOT redacted by the entropy rule. Git
  object IDs are 40 hex characters and appear constantly in this project's
  tooling; redacting them would make git output unusable. A hex secret IS
  still caught when assigned to a secret-named variable.
* Values that are identifiers, attribute chains or calls are treated as
  references, not literals, so ``password = get_pw()`` is preserved.
* Novel secret formats with low entropy and no recognisable name will pass.

Findings never carry the matched value -- only kind, line number, severity.
Line numbers are exact for the first matching rule and approximate for later
rules when an earlier rule collapsed a multi-line block (e.g. a PEM key).
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

HIGH = "HIGH"
MEDIUM = "MEDIUM"


@dataclass(frozen=True)
class Finding:
    kind: str
    line: int
    severity: str

    def render(self) -> str:
        return f"line {self.line}: {self.kind} [{self.severity}] value: REDACTED"


@dataclass(frozen=True)
class Result:
    text: str
    findings: tuple[Finding, ...]

    @property
    def clean(self) -> bool:
        return not self.findings


def _mask(kind: str) -> str:
    return f"<<REDACTED:{kind}>>"


# Ordered most-specific first; earlier rules win because replacement removes
# the text before later rules see it.
_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "private_key_block",
        re.compile(
            r"-----BEGIN[ A-Z]*PRIVATE KEY-----.*?-----END[ A-Z]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        HIGH,
    ),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA)[0-9A-Z]{16}\b"), HIGH),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), HIGH),
    (
        "prefixed_api_key",
        re.compile(r"\b(?:sk|pk|rk)[-_](?:live|test|prod|proj)?[-_]?[A-Za-z0-9]{16,}\b"),
        HIGH,
    ),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), HIGH),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), HIGH),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}"), HIGH),
    (
        "connection_string_credentials",
        re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s:/@]+:[^\s/@]{1,200}@"),
        HIGH,
    ),
)

# NOTE: the boundaries are (?<![A-Za-z0-9]) / (?![A-Za-z0-9]) rather than \b so
# that underscore-separated names match. \b fails on SUDO_PASS because '_' is a
# word character -- that miss would have exposed a real credential in this repo.
_SECRET_NAME = re.compile(
    r"(?i)(?P<flag>(?<![A-Za-z0-9])-{1,2}|(?<![A-Za-z0-9])/)?"
    r"(?<![A-Za-z0-9])(pass(?:word|wd|phrase)?|pwd|secret(?:[_-]?key)?|token|"
    r"api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential|auth)"
    r"(?![A-Za-z0-9])"
    # `[ \t]+`, not `\s+`: crossing a newline made a keyword at end of line
    # consume the first token of the NEXT line as its value, so Python's
    # bare `pass` statement was an assignment whose value was whatever
    # followed it (KF-72). No syntax assigns across a line break without a
    # separator. The `[:=]` branch still may, because `password:\n  value`
    # is real YAML.
    r"(?P<sep>\s*[:=]\s*|[ \t]+)"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s#;,)\]}]+)"
)

# Bare values that are references or placeholders, not literals.
# \A/\Z, not ^/$. Matching this pattern means "not a literal", so a value is
# left UNREDACTED -- the dangerous direction. With `$`, a trailing newline
# would let `hunter2\n` masquerade as a placeholder (KF-43).
_NOT_A_LITERAL = re.compile(
    r"\A(None|True|False|null|nil|undefined|\"\"|''|"
    r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?)\Z"
)

# An attribute chain or call: `self.config.value`, `os.environ.get`,
# `settings.DEBUG`, `cfg.get("x")`. Matching means the value is a reference
# to a secret rather than the secret, so it is left UNREDACTED -- the
# dangerous direction, which is why the shape is checked per segment below
# rather than with one permissive character class.
# `_SECRET_NAME`'s value group stops at `)` and `]`, so a call or subscript
# arrives truncated (`os.environ["PW`). The suffix is therefore matched
# loosely; what is checked strictly is the identifier chain before it.
_REFERENCE_CHAIN = re.compile(
    r"\A(?P<chain>[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)"
    r"(?P<call>\s*[(\[].*)?\Z",
    re.DOTALL,
)

# '/' and '.' are deliberately excluded: including them made this rule match
# long file paths, which destroyed legitimate output. Entropy alone is not a
# sufficient signal -- a token must also look unlike an identifier or path.
# '=' appears only as TRAILING base64 padding. Allowing it mid-token made
# `default_factory=CollectionQuality` read as one high-entropy blob, so
# ordinary code was flagged as a possible secret (KF-32).
_ENTROPY_CANDIDATE = re.compile(r"[A-Za-z0-9+_-]{32,}={0,2}")
# Slugs: snake_case, kebab-case and mixed. Branch names like
# "v2-architecture-01-scope-threat-contracts" are long, mixed-class and
# high-entropy, so without this they are masked as secrets (KF-24).
# A slug is SINGLE-CASE with separators: "v2-architecture-01-contract",
# "MAX_RETRY_COUNT". A secret is typically mixed-case and high-entropy:
# "wJalrXUtnFEMI_K7MDENG_bPxRfiCYEXAMPLEKEY" is the canonical AWS example and
# must NOT be treated as an identifier. Widening this rule to accept mixed
# case once let that exact string through (KF-24).
# A plain Python identifier. Used only where a call or subscript suffix has
# already proved the value is code -- see `_is_reference_chain`.
_PY_IDENTIFIER = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")

_IDENTIFIERISH = re.compile(
    # \A/\Z rather than ^/$: a trailing newline would make a secret look
    # identifier-ish and leave it UNREDACTED, which is the dangerous
    # direction of this rule (KF-43).
    r"\A[a-z0-9]+(?:[_-][a-z0-9]+)+\Z"     # lower kebab/snake slug
    r"|\A[A-Z0-9]+(?:[_-][A-Z0-9]+)+\Z"    # UPPER_SNAKE constant
    r"|\A[A-Z][a-z]+(?:_[A-Z][a-z]+)+\Z"   # Title_Snake_Case, e.g. a doc anchor
    r"|\A[A-Za-z]+\Z"                      # a plain word
)

# The discriminator against a mixed-case secret is that each Title_Snake
# segment is capital-then-lowercase. "wJalrXUtnFEMI_K7MDENG" has capitals
# *inside* a segment and so is not matched here.


def _is_quoted(value: str) -> bool:
    """Whether the value is a quoted literal, as opposed to bare code."""
    return (len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0])


def _is_reference_chain(value: str) -> bool:
    """Whether a dotted value is code referring to a secret, not the secret.

    The previous test was "an identifier followed by a dot, then any run of
    word characters, dots and parens". That accepted
    ``wJalr.UtnFEMI.K7MDENG.bPxRfiCYEXAMPLEKEY`` -- the canonical AWS
    example with dots instead of slashes -- so a real credential containing
    a dot was declared a reference and passed through completely
    unredacted, while the same value without dots was masked (KF-70).

    Every segment must now look like a real identifier by the same
    ``_IDENTIFIERISH`` test that already discriminates a slug from a
    mixed-case secret, and the de-dotted value must not itself look
    high-entropy. ``K7MDENG`` fails the first (capitals and a digit with no
    separator); ``self.config.value`` passes both.
    """
    m = _REFERENCE_CHAIN.match(value.strip())
    if not m:
        return False
    # A bare identifier with neither a dot nor a call is not a reference --
    # it is an unquoted literal. Accepting one would leave
    # `password = hunter2longvalue` unredacted, which is the whole point of
    # the rule.
    if "." not in m.group("chain") and m.group("call") is None:
        return False
    segments = m.group("chain").split(".")
    # A *call or subscript* suffix is decisive on its own: `foo.u8(` is
    # syntactically a call, and a literal credential cannot contain a
    # parenthesis or a bracket. So where one is present, each segment need
    # only be a Python identifier, rather than passing the stricter
    # `_IDENTIFIERISH` slug test.
    #
    # That strictness was right for a *bare* dotted reference and wrong
    # here. `_IDENTIFIERISH` accepts letters-only names and
    # separator-bearing slugs, so an ordinary method whose name carries a
    # digit without a separator -- `u8`, `u16`, `sha256`, `utf8`, `md5` --
    # failed it, and `token = reader.u8()` was reported as an assigned
    # secret while `token = reader.read()` was not. Found when a BSM
    # wire-format parser, in which every structural element is called a
    # token, tripped the committed-secrets gate on its own vocabulary.
    #
    # The relaxation is confined to the call case deliberately. Widening
    # `_IDENTIFIERISH` itself would also loosen the entropy rule, and
    # relaxing the bare dotted case would exempt
    # `password = hunter2.longvalue.trustno1`, which has no parenthesis to
    # prove it is code.
    if m.group("call") is not None:
        if not all(_PY_IDENTIFIER.match(seg) for seg in segments):
            return False
    elif not all(_IDENTIFIERISH.match(seg) for seg in segments):
        return False
    # Backstop: a chain of individually-plausible segments can still be a
    # secret cut up by dots. Judge the joined value the way a bare token
    # would be judged.
    joined = "".join(segments)
    if (_ENTROPY_CANDIDATE.fullmatch(joined)
            and _charclass_variety(joined) >= 3
            and _shannon(joined) >= 3.0):
        return False
    return True


def _charclass_variety(token: str) -> int:
    return sum(
        bool(re.search(pattern, token))
        for pattern in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[+=_-]")
    )


def _shannon(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


# A plain, short, alphabetic word. `credential auth`, `token for`, `secret of`
# -- prose, not assignments. Long alphabetic strings stay suspicious, because a
# real passphrase can be all letters.
_PROSE_WORD = re.compile(r"\A[A-Za-z]{1,15}\Z")


#: Punctuation that surrounds a word in prose, markdown or a code comment
#: without being part of it: quotes, sentence punctuation, backticks,
#: emphasis asterisks and brackets. Stripped before asking whether a value
#: is a word, because `` `login` `` and ``*header*`` are words.
_WORD_PUNCTUATION = "\"'`*_~()[]{}<>.,;:!?-"


def _bare_word(value: str) -> str:
    """The word inside a value's surrounding punctuation.

    Narrow by construction: this only ever *adds* to the set of values
    eligible for the prose exemptions below, and those exemptions already
    require a short, digit-free, alphabetic word. A credential wrapped in
    backticks after `password ` -- `` password `swordfish` `` -- is
    exempted by this, which is the same residual risk the 15-character
    prose-word cap already accepts for whitespace separators, not a new
    one.
    """
    return value.strip(_WORD_PUNCTUATION)


def _is_prose_after_whitespace(value: str) -> bool:
    """Whether a whitespace-separated value is a following word, not a secret.

    Whitespace is a far weaker assignment signal than ``=`` or ``:``. Treating
    it as equivalent made every sentence containing "credential", "token" or
    "key" a HIGH finding, which fails closed but blocks legitimate records --
    KF-34, found when a decision record about peer-credential authentication
    was refused by the memory store.

    A flag marker (``--password hunter2``) is still an assignment, and is
    handled by the caller, which is why this only sees the bare-prose case.
    """
    bare = _bare_word(value)
    if _PROSE_WORD.match(bare):
        return True
    # A snake/kebab identifier is a word in prose too: "Pass first_install
    # to ..." is a sentence, not an assignment. Restricted to values that
    # actually carry a separator, and length-capped: accepting any
    # `_IDENTIFIERISH` value exempted `passphrase correcthorsebatterystaple`,
    # because a bare run of letters of any length matches that pattern and a
    # real passphrase is exactly that shape. `_PROSE_WORD`'s 15-character cap
    # is the existing guard against it and must not be routed around.
    if len(bare) > 20 or not any(c in bare for c in "_-"):
        return False
    return bool(_IDENTIFIERISH.match(bare)) and not any(c.isdigit()
                                                        for c in bare)


#: A sentence continues after the value: at least two more words on the
#: same line. `password: hunter2` has none; "The auth: boundary is the
#: load-bearing property" has four.
_CONTINUES_AS_PROSE = re.compile(r"\A[ \t]+[A-Za-z][A-Za-z'’,-]*"
                                 r"(?:[ \t]+[A-Za-z0-9][^\s]*)+")


def _is_prose_after_colon(value: str, haystack: str, end: int) -> bool:
    """Whether a colon-separated value is prose rather than an assignment.

    KF-34 exempted prose only when the separator was whitespace, so an
    ordinary sentence using a colon after "auth", "token", "secret",
    "credential" or "private_key" stayed a HIGH finding and the memory
    store refused the whole record -- the same defect KF-34 fixed, in the
    one separator it did not cover (KF-71).

    A colon is a real assignment in YAML, so the exemption is deliberately
    narrower than the whitespace one: the value must be a single short
    alphabetic word *and* the sentence must continue after it. A config
    line ends at its value, so `password: hunter2` and `password: swordfish`
    are both still masked.

    Residual risk, stated rather than hidden: a YAML value that is a short
    alphabetic word followed by two or more further words on the same line
    -- `password: correct horse battery` -- is exempted and would pass
    through unredacted. That shape is a passphrase in an unquoted YAML
    scalar; it is not covered, and the entropy rule does not reach it
    either.
    """
    if not _PROSE_WORD.match(_bare_word(value)):
        return False
    line_end = haystack.find("\n", end)
    rest = haystack[end:] if line_end == -1 else haystack[end:line_end]
    return bool(_CONTINUES_AS_PROSE.match(rest))


def _looks_like_secret_value(value: str) -> bool:
    stripped = value.strip("\"'")
    if len(stripped) < 4:
        return False
    if _NOT_A_LITERAL.match(value.strip()):
        return False
    # Only an *unquoted* value can be a code reference. A quoted one is a
    # literal by construction, however much it looks like an attribute
    # chain, and treating `"a.b.c"` as a reference would reopen KF-70.
    #
    # `stripped` cannot decide this: it removes quote characters from both
    # ends, so `os.environ["PW` -- a truncated subscript, not a quoted
    # value -- compares unequal and would be refused the exemption.
    if not _is_quoted(value.strip()) and _is_reference_chain(value.strip()):
        return False
    return True


def redact(text: str) -> Result:
    """Redact probable secrets. Returns the safe text plus valueless findings."""
    findings: list[Finding] = []

    def line_of(index: int, haystack: str) -> int:
        return haystack.count("\n", 0, index) + 1

    out = text
    for kind, pattern, severity in _RULES:
        def _sub(m: re.Match[str], _k: str = kind, _s: str = severity) -> str:
            findings.append(Finding(_k, line_of(m.start(), out), _s))
            return _mask(_k)

        out = pattern.sub(_sub, out)

    def _sub_named(m: re.Match[str]) -> str:
        value = m.group("value")
        if not _looks_like_secret_value(value):
            return m.group(0)
        # `PASS = "PASS"` is a status constant naming itself. A credential
        # is not equal to the name it is stored under.
        if value.strip("\"'").casefold() == m.group(2).casefold():
            return m.group(0)
        # Bare `pass` is the Python statement and a shell counter far more
        # often than a credential name: `pass=$((pass+1))`, `raise X("did
        # not pass: ...")`, and a bare `pass` on its own line. The real
        # credential spellings -- password, passwd, passphrase -- are
        # unaffected. A bare `pass` still counts when it carries a flag
        # (`--pass hunter2`) or a quoted value (`pass="hunter2"`), which
        # are the shapes that actually assign a secret.
        # ... but `pass` preceded by `_` or `-` is the tail of a compound
        # credential name -- SUDO_PASS, DB_PASS, admin-pass -- and those
        # assign secrets. Narrowing without this check left
        # `SUDO_PASS=hunter2trustno1` unredacted, caught by the safe_exec
        # output test.
        name_start = m.start(2)
        glued = name_start > 0 and out[name_start - 1] in "_-"
        if m.group(2).casefold() == "pass" and not glued \
                and not m.group("flag") and not _is_quoted(value.strip()):
            return m.group(0)
        separator_is_whitespace = not any(c in m.group("sep") for c in ":=")
        if separator_is_whitespace and not m.group("flag") and \
                _is_prose_after_whitespace(value):
            return m.group(0)
        if ":" in m.group("sep") and "=" not in m.group("sep") \
                and not m.group("flag") \
                and _is_prose_after_colon(value, out, m.end()):
            return m.group(0)
        findings.append(Finding("assigned_secret", line_of(m.start(), out), HIGH))
        prefix = m.group(0)[: m.start("value") - m.start(0)]
        return prefix + _mask("assigned_secret")

    out = _SECRET_NAME.sub(_sub_named, out)

    def _sub_entropy(m: re.Match[str]) -> str:
        token = m.group(0)
        if token.startswith("<<REDACTED:"):
            return token
        if _IDENTIFIERISH.match(token):
            return token          # snake_case / CamelCase name, not a secret
        if _charclass_variety(token) < 3:
            return token          # single-alphabet blob: too weak a signal
        if _shannon(token) < 3.8:
            return token
        findings.append(Finding("high_entropy_token", line_of(m.start(), out), MEDIUM))
        return _mask("high_entropy_token")

    out = _ENTROPY_CANDIDATE.sub(_sub_entropy, out)

    findings.sort(key=lambda f: (f.line, f.kind))
    return Result(out, tuple(findings))


def redact_lines(lines: list[str]) -> tuple[list[str], tuple[Finding, ...]]:
    result = redact("\n".join(lines))
    return result.text.split("\n"), result.findings


def summarize(findings: tuple[Finding, ...]) -> str:
    if not findings:
        return "redaction: none"
    kinds = Counter(f.kind for f in findings)
    detail = ", ".join(f"{k}x{v}" for k, v in sorted(kinds.items()))
    return f"redaction: {len(findings)} finding(s) [{detail}] -- values withheld"
