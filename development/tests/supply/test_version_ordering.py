"""Version ordering decides whether a signed release is a downgrade.

KF-85. `_compare` tagged a numeric segment `(0, int)` and a non-numeric one
`(1, text)`, and tuples compare on the tag first, so *every* non-numeric
segment sorted above *every* number at the same position. `1.0.0-rc1` then
ranked above `1.0.0`, which inverts the downgrade predicate in both
directions: serving a signed prerelease over its own final release was not
seen as a downgrade at all, and the real release could not be installed over
the prerelease without `--allow-rollback`.

The version grammar accepts letters, `+` and `-`, so this is reachable from
any signed manifest -- no forgery required, only an older artifact.

These tests fix the *ordering*, and separately that an ordering which cannot
be established is refused rather than guessed.
"""

from __future__ import annotations

import pytest

from annulon.supply.manifest import _compare, is_valid_version


def _ordered(left: str, right: str) -> None:
    """`left` is strictly older than `right`, and the order is antisymmetric."""
    assert _compare(left, right) == -1, f"{left} should be older than {right}"
    assert _compare(right, left) == +1, f"{right} should be newer than {left}"


class TestTheGrammarReachesThisCode:
    @pytest.mark.parametrize("version", [
        "1.0.0-rc1", "1.0.0a", "2.0.0+build7", "1.0.0-beta.2", "1.0",
    ])
    def test_a_non_numeric_version_is_accepted_by_the_validator(self, version):
        # If these were rejected earlier the defect would be unreachable.
        # They are not, so it is.
        assert is_valid_version(version)


class TestNumericOrdering:
    @pytest.mark.parametrize("older,newer", [
        ("1.0.0", "1.0.1"),
        ("1.0.0", "1.1.0"),
        ("1.0.0", "2.0.0"),
        ("2.0.0", "10.0.0"),      # not a string comparison
        ("1.9.0", "1.10.0"),
        ("0.0.1", "0.1.0"),
        ("1.0.0", "1.0.0.1"),
        # A longer release with the same prefix is the later one. Treating
        # `1.0` and `1.0.0` as equal would let `1.0` be served over an
        # installed `1.0.0` without the downgrade refusal firing.
        ("1.0", "1.0.0"),
        ("1", "1.0.0.0"),
    ])
    def test_numbers_compare_as_numbers(self, older, newer):
        _ordered(older, newer)

    @pytest.mark.parametrize("version", ["1.0.0", "1.0", "1", "0.0.0"])
    def test_a_version_equals_itself(self, version):
        assert _compare(version, version) == 0


class TestPrereleaseOrdering:
    """A prerelease precedes the release it leads to. This is the inversion."""

    @pytest.mark.parametrize("older,newer", [
        ("1.0.0-rc1", "1.0.0"),
        ("1.0.0-rc.1", "1.0.0"),
        ("1.0.0-beta", "1.0.0"),
        ("2.3.4-alpha1", "2.3.4"),
    ])
    def test_a_prerelease_is_older_than_its_release(self, older, newer):
        _ordered(older, newer)

    @pytest.mark.parametrize("older,newer", [
        ("1.0.0-rc1", "1.0.1"),
        ("1.0.0", "1.0.1-rc1"),
        ("1.0.0-rc1", "2.0.0-rc1"),
    ])
    def test_the_numeric_prefix_still_decides_first(self, older, newer):
        _ordered(older, newer)

    @pytest.mark.parametrize("left,right", [
        ("1.0.0+build1", "1.0.0+build2"),
        ("1.0.0+build1", "1.0.0"),
    ])
    def test_build_metadata_does_not_change_precedence(self, left, right):
        assert _compare(left, right) == 0
        assert _compare(right, left) == 0


class TestOrderingsWeDoNotDefine:
    """Where no ordering has been specified, none is invented.

    `rc1` against `beta2` has no defined order here, and `_compare` returning
    a guess would be a security decision made by `str.__lt__`. It returns
    `None`, and the caller refuses.
    """

    @pytest.mark.parametrize("left,right", [
        ("1.0.0-rc1", "1.0.0-beta2"),
        ("1.0.0-beta2", "1.0.0-rc1"),
        ("1.0.0a", "1.0.0b"),
        ("1.0.0-rc1", "1.0.0-rc2"),
    ])
    def test_two_different_prereleases_are_not_ordered(self, left, right):
        assert _compare(left, right) is None

    @pytest.mark.parametrize("value", [
        ("1.0.0-rc1", "1.0.0-rc1"),
        ("1.0.0a", "1.0.0a"),
    ])
    def test_an_identical_prerelease_is_still_equal(self, value):
        assert _compare(*value) == 0


class TestTheRelationIsWellFormed:
    VERSIONS = ["1.0.0-rc1", "1.0.0", "1.0.1", "1.1.0", "2.0.0",
                "10.0.0", "1.0", "2.0.0+build7"]

    def test_no_version_is_newer_than_itself(self):
        for version in self.VERSIONS:
            assert _compare(version, version) == 0

    def test_the_relation_is_antisymmetric(self):
        for left in self.VERSIONS:
            for right in self.VERSIONS:
                forward, back = _compare(left, right), _compare(right, left)
                if forward is None or back is None:
                    assert forward is None and back is None, (left, right)
                    continue
                assert forward == -back, (left, right, forward, back)

    def test_the_relation_is_transitive_where_it_is_defined(self):
        for a in self.VERSIONS:
            for b in self.VERSIONS:
                for c in self.VERSIONS:
                    first, second, whole = (_compare(a, b), _compare(b, c),
                                            _compare(a, c))
                    if None in (first, second, whole):
                        continue
                    if first < 0 and second < 0:
                        assert whole < 0, (a, b, c)


# --- the attack the inversion enabled, through the real verifier -----------

class TestTheDowngradeRefusalUnderAttack:
    """A validly signed *older* release served to an up-to-date host.

    This needs no forgery: the attacker replays an artifact the project
    itself signed. The inversion meant a prerelease replayed over its own
    final release was not recognised as older, so the refusal never fired.
    """

    @staticmethod
    def _release(tmp_path, version, rollback_to=None):
        from annulon.supply.manifest import (
            ReleaseManifest, hash_file, sign_manifest)
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
        key = ed25519.Ed25519PrivateKey.generate()
        private = key.private_bytes(serialization.Encoding.Raw,
                                    serialization.PrivateFormat.Raw,
                                    serialization.NoEncryption())
        public = key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        artifact = tmp_path / f"annulon-{version}-py3-none-any.whl"
        artifact.write_bytes(b"wheel bytes" * 500)
        import json
        from datetime import datetime, timezone
        signed = sign_manifest(ReleaseManifest(
            package="annulon", version=version, artifact_name=artifact.name,
            artifact_sha256=hash_file(artifact),
            artifact_bytes=artifact.stat().st_size,
            created_at=datetime.now(timezone.utc).isoformat(),
            rollback_to=rollback_to), private, "release-2026")
        path = tmp_path / "manifest.json"
        path.write_text(json.dumps(signed.to_dict()))
        return path, artifact, {"release-2026": public}

    @pytest.mark.parametrize("served,installed", [
        ("1.0.0-rc1", "1.0.0"),
        ("1.0.0-rc1", "1.0.1"),
        ("0.4.0", "0.5.0"),
    ])
    def test_a_signed_older_release_is_refused(self, tmp_path, served,
                                               installed):
        from annulon.supply.manifest import signing_available, verify_manifest
        if not signing_available():
            pytest.skip("no signature backend")
        path, artifact, trusted = self._release(tmp_path, served)
        result = verify_manifest(path, artifact, trusted,
                                 installed_version=installed)
        assert not result.ok
        assert "downgrade" in result.reason

    def test_an_unorderable_version_is_refused_rather_than_guessed(
            self, tmp_path):
        from annulon.supply.manifest import signing_available, verify_manifest
        if not signing_available():
            pytest.skip("no signature backend")
        path, artifact, trusted = self._release(tmp_path, "1.0.0-beta2")
        result = verify_manifest(path, artifact, trusted,
                                 installed_version="1.0.0-rc1")
        assert not result.ok
        assert "no ordering is defined" in result.reason

    def test_a_genuine_upgrade_still_verifies(self, tmp_path):
        # The negative control. A refusal for every input is not a fix.
        from annulon.supply.manifest import signing_available, verify_manifest
        if not signing_available():
            pytest.skip("no signature backend")
        path, artifact, trusted = self._release(tmp_path, "1.0.0")
        result = verify_manifest(path, artifact, trusted,
                                 installed_version="1.0.0-rc1")
        assert result.ok, result.reason

    def test_reinstalling_the_same_version_still_verifies(self, tmp_path):
        from annulon.supply.manifest import signing_available, verify_manifest
        if not signing_available():
            pytest.skip("no signature backend")
        path, artifact, trusted = self._release(tmp_path, "1.0.0")
        result = verify_manifest(path, artifact, trusted,
                                 installed_version="1.0.0")
        assert result.ok, result.reason


# --- mutation survivors in the same module ---------------------------------

class TestManifestParsingGuardsAreTested:
    """Guards that `tools/mutate.py` could delete without any test failing.

    Found while mutation-testing the version comparison this file fixes:
    `python tools/mutate.py --module development/src/annulon/supply/manifest.py
    --tests development/tests/supply` reported 12 survivors, 11 of them in
    code this batch did not touch. A guard no test exercises is a guard that
    can be removed by a future edit without anything noticing, and these sit
    on the path that decides what gets installed.

    Recorded as KF-89. Each test below names the mutation it kills.
    """

    BASE = {
        "schema_version": 1, "package": "annulon", "version": "1.0.0",
        "artifact_name": "annulon-1.0.0-py3-none-any.whl",
        "artifact_sha256": "a" * 64, "artifact_bytes": 100,
        "created_at": "2026-12-05T00:00:00+00:00",
    }

    def _parse(self, **overrides):
        from annulon.supply.manifest import ReleaseManifest
        raw = dict(self.BASE)
        raw.update(overrides)
        return ReleaseManifest.from_dict(raw)

    def test_a_valid_manifest_parses(self):
        # The negative control for this class.
        assert self._parse().version == "1.0.0"

    # L148: `schema_version != MANIFEST_VERSION` guard
    @pytest.mark.parametrize("schema", [0, 2, None, "1", 1.0, True, [], {}])
    def test_a_foreign_schema_version_is_refused(self, schema):
        from annulon.supply.manifest import ManifestError
        with pytest.raises(ManifestError, match="schema"):
            self._parse(schema_version=schema)

    # L161: the required-string guard, both halves of its `or`
    @pytest.mark.parametrize("field", [
        "package", "version", "artifact_name", "artifact_sha256", "created_at",
    ])
    @pytest.mark.parametrize("value", [None, 1, True, [], {}, b"x"])
    def test_a_required_field_of_the_wrong_type_is_refused(self, field, value):
        from annulon.supply.manifest import ManifestError
        with pytest.raises(ManifestError):
            self._parse(**{field: value})

    @pytest.mark.parametrize("field", [
        "package", "version", "artifact_name", "artifact_sha256", "created_at",
    ])
    def test_a_required_field_that_is_empty_is_refused(self, field):
        from annulon.supply.manifest import ManifestError
        with pytest.raises(ManifestError):
            self._parse(**{field: ""})

    # L164: `artifact_bytes` guard, all three clauses of it
    @pytest.mark.parametrize("size", [
        0,          # `size <= 0`, which `size < 0` would let through
        -1,
        True,       # a bool is an int; `isinstance(size, bool)` catches it
        False,
        None, "100", 100.0, [], {},
    ])
    def test_a_bad_artifact_size_is_refused(self, size):
        from annulon.supply.manifest import ManifestError
        with pytest.raises(ManifestError, match="artifact_bytes"):
            self._parse(artifact_bytes=size)

    # L167: the digest guard, both halves of its `or`
    @pytest.mark.parametrize("digest", [
        "a" * 63,                    # wrong length only
        "a" * 65,
        "A" * 64,                    # right length, uppercase only
        "g" * 64,                    # right length, not hex
        "a" * 63 + "-",
        "a" * 63 + "A",
    ])
    def test_a_bad_artifact_digest_is_refused(self, digest):
        from annulon.supply.manifest import ManifestError
        with pytest.raises(ManifestError, match="sha-256"):
            self._parse(artifact_sha256=digest)

    # L174: `rollback_to must be a string or null`
    @pytest.mark.parametrize("rollback", [1, True, 1.0, [], {}, b"1.0.0"])
    def test_a_non_string_rollback_target_is_refused(self, rollback):
        from annulon.supply.manifest import ManifestError
        with pytest.raises(ManifestError, match="rollback_to"):
            self._parse(rollback_to=rollback)

    def test_a_null_rollback_target_is_accepted(self):
        assert self._parse(rollback_to=None).rollback_to is None

    # L326: `is_valid_version` must answer, not raise, for a non-string
    @pytest.mark.parametrize("value", [None, 1, 1.0, True, [], {}, b"1.0.0"])
    def test_is_valid_version_refuses_a_non_string_without_raising(self, value):
        assert is_valid_version(value) is False

    @pytest.mark.parametrize("value", ["1.0.0", "1.0.0-rc1", "2"])
    def test_is_valid_version_accepts_a_version_string(self, value):
        assert is_valid_version(value) is True

    @pytest.mark.parametrize("value", ["", ".1.0", "-1.0", "1.0 0", "1.0;rm"])
    def test_is_valid_version_refuses_a_malformed_string(self, value):
        assert is_valid_version(value) is False


class TestRollbackUnderAllowRollback:
    """L281: `comparison < 0 and allow_rollback`.

    `Lt -> LtE` and `And -> Or` both survived, so neither "a same-version
    reinstall under --allow-rollback" nor "an upgrade under --allow-rollback"
    was covered. Both are states a real installer reaches, and in both the
    mutated code refuses a legitimate install -- a self-inflicted denial of
    the update path, which is how a host stays unpatched.
    """

    @staticmethod
    def _release(tmp_path, version):
        return TestTheDowngradeRefusalUnderAttack._release(tmp_path, version)

    def test_a_same_version_reinstall_is_allowed_with_allow_rollback(
            self, tmp_path):
        from annulon.supply.manifest import signing_available, verify_manifest
        if not signing_available():
            pytest.skip("no signature backend")
        path, artifact, trusted = self._release(tmp_path, "1.0.0")
        result = verify_manifest(path, artifact, trusted,
                                 installed_version="1.0.0",
                                 allow_rollback=True)
        assert result.ok, result.reason

    def test_an_upgrade_is_allowed_with_allow_rollback(self, tmp_path):
        from annulon.supply.manifest import signing_available, verify_manifest
        if not signing_available():
            pytest.skip("no signature backend")
        path, artifact, trusted = self._release(tmp_path, "1.1.0")
        result = verify_manifest(path, artifact, trusted,
                                 installed_version="1.0.0",
                                 allow_rollback=True)
        assert result.ok, result.reason
