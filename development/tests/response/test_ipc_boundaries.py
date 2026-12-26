"""Both sides of every limit in the broker's message reader.

Written 2026-12-26 after mutating ``ipc.py`` against the whole response
suite left twelve survivors in code that predates the descriptor work:
the depth limit could move by one, brackets inside strings could be
counted as structure, closing brackets could stop counting, and the
second depth check could be deleted. The reader is the first code in the
privileged process to touch bytes from the core.
"""

from __future__ import annotations

import json
import socket
import struct
import threading

import pytest

from annulon.response import ipc

DEPTH = ipc.MAX_JSON_DEPTH


def read(raw: bytes) -> dict:
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    left.settimeout(5)
    right.settimeout(5)
    sender = threading.Thread(
        target=lambda: left.sendall(struct.pack("!I", len(raw)) + raw))
    sender.start()
    try:
        return ipc.read_message(right)
    finally:
        sender.join(timeout=5)
        left.close()
        right.close()


def nested(levels: int, opener: str = "{") -> bytes:
    """A document nested exactly ``levels`` deep."""
    if opener == "{":
        return (b'{"a":' * (levels - 1) + b"{}" + b"}" * (levels - 1))
    return b'{"a":' + b"[" * (levels - 1) + b"]" * (levels - 1) + b"}"


class TestTheDepthLimit:
    @pytest.mark.parametrize("opener", ["{", "["])
    def test_exactly_the_limit_is_accepted(self, opener):
        assert isinstance(read(nested(DEPTH, opener)), dict)

    @pytest.mark.parametrize("opener", ["{", "["])
    def test_one_past_the_limit_is_refused(self, opener):
        with pytest.raises(ipc.IpcError, match="nested deeper"):
            read(nested(DEPTH + 1, opener))

    def test_many_siblings_are_not_depth(self):
        """Closing brackets must count. A reader that only counted
        openers would refuse any message with more than eight containers
        in it, however flat."""
        body = json.dumps({"items": [{"n": i} for i in range(50)],
                           "more": [[1], [2], [3], [4], [5], [6], [7]]})
        assert len(read(body.encode())["items"]) == 50

    def test_brackets_inside_a_string_are_not_structure(self):
        body = json.dumps({"note": "[" * 40 + "{" * 40})
        assert read(body.encode())["note"].startswith("[[[[")

    def test_an_escaped_quote_does_not_end_the_string(self):
        """After ``\\"`` the scanner is still inside the string, so the
        brackets that follow are text."""
        body = json.dumps({"note": 'he said "' + "[" * 40 + '" and left'})
        assert b'\\"' in body.encode()
        assert "[[[[" in read(body.encode())["note"]

    def test_an_escaped_backslash_then_a_quote_does_end_it(self):
        """``\\\\"`` is a backslash and then the end of the string. What
        follows is structure again and must be counted."""
        deep = b'{"a":"x\\\\",' + b'"b":' + b"[" * (DEPTH + 1) \
            + b"]" * (DEPTH + 1) + b"}"
        with pytest.raises(ipc.IpcError, match="nested deeper"):
            read(deep)

    def test_structure_after_a_string_is_counted(self):
        deep = b'{"s":"]]]]]]]]]]","b":' + b"[" * (DEPTH + 1) \
            + b"]" * (DEPTH + 1) + b"}"
        with pytest.raises(ipc.IpcError, match="nested deeper"):
            read(deep)


class TestTheScannerOnItsOwn:
    """The scan runs first and the object check runs behind it, raising
    the same message. Through the reader, a scan that had stopped
    counting was therefore invisible: the second check caught the depth
    and the test saw the refusal it expected. These call the scan
    directly, so each of its rules has to hold by itself."""

    DEEP = "[" * (DEPTH + 1)

    def test_control_plain_depth(self):
        ipc._reject_deep_text("[" * DEPTH)
        with pytest.raises(ipc.IpcError):
            ipc._reject_deep_text(self.DEEP)

    @pytest.mark.parametrize("string", ['"ab"', '"abc"', '""', '"a b c d"'])
    def test_structure_after_a_string_is_counted(self, string):
        """Strings of even and odd length: a scan that mistook ordinary
        characters for escapes would miss the closing quote for some."""
        with pytest.raises(ipc.IpcError):
            ipc._reject_deep_text(string + self.DEEP)

    def test_an_escaped_quote_keeps_the_scan_inside_the_string(self):
        ipc._reject_deep_text('"a\\"' + self.DEEP + '"')

    def test_an_escaped_backslash_does_not_escape_the_quote_after_it(self):
        with pytest.raises(ipc.IpcError):
            ipc._reject_deep_text('"a\\\\"' + self.DEEP)

    def test_closing_brackets_reduce_the_depth(self):
        ipc._reject_deep_text("[]" * 50)
        ipc._reject_deep_text("{}" * 50)
        ipc._reject_deep_text("[[]]" * 50)

    def test_only_closing_brackets_reduce_it(self):
        """Other characters between openers must not lower the count."""
        with pytest.raises(ipc.IpcError):
            ipc._reject_deep_text("[1,2,3," * (DEPTH + 1))
        with pytest.raises(ipc.IpcError):
            ipc._reject_deep_text('{"key":' * (DEPTH + 1))


class TestTheSecondDepthCheck:
    """``_check_depth`` runs on the parsed object, behind the scan. It is
    reached only if the scan is wrong, so it is tested on its own: a
    second line of defence nobody has seen work is not one.

    The two checks do not count the same thing, and this was not written
    down anywhere before these tests. The scan counts *containers*; this
    check counts *values*, so a scalar at the bottom is one level more.
    Eight containers are accepted only if the innermost is empty; with
    anything in it, seven is the most. The stricter rule wins, which is
    the safe direction, and it is recorded here rather than loosened.
    """

    def build(self, containers: int, kind=dict):
        value: object = 1
        for _ in range(containers):
            value = {"a": value} if kind is dict else [value]
        return value

    @pytest.mark.parametrize("kind", [dict, list])
    def test_a_leaf_at_the_limit(self, kind):
        ipc._check_depth(self.build(DEPTH - 1, kind))

    @pytest.mark.parametrize("kind", [dict, list])
    def test_a_leaf_one_past_the_limit(self, kind):
        with pytest.raises(ipc.IpcError):
            ipc._check_depth(self.build(DEPTH, kind))

    def test_depth_hidden_in_a_list_inside_a_dict(self):
        value = {"a": [[[[[[["deep"]]]]]]]}
        assert str(value).count("[") == DEPTH - 1
        with pytest.raises(ipc.IpcError):
            ipc._check_depth(value)
        ipc._check_depth({"a": [[[[[["fine"]]]]]]})

    def test_through_the_reader_the_stricter_rule_is_the_one_in_force(self):
        seven = b'{"a":' * 6 + b'{"a":1}' + b"}" * 6
        eight = b'{"a":' * 7 + b'{"a":1}' + b"}" * 7
        assert isinstance(read(seven), dict)
        with pytest.raises(ipc.IpcError, match="nested deeper"):
            read(eight)


class TestLengths:
    def test_a_zero_length_message_is_refused_as_empty(self):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        right.settimeout(2)
        try:
            left.sendall(struct.pack("!I", 0))
            with pytest.raises(ipc.IpcError, match="^empty message$"):
                ipc.read_message(right)
        finally:
            left.close()
            right.close()

    def test_the_writer_sends_exactly_the_cap_and_refuses_one_more(self):
        base = len(json.dumps({"p": ""}, separators=(",", ":")))
        exact = {"p": "w" * (ipc.MAX_MESSAGE_BYTES - base)}
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        left.settimeout(5)
        right.settimeout(5)
        received: dict = {}
        reader = threading.Thread(
            target=lambda: received.update(ipc.read_message(right)))
        reader.start()
        try:
            ipc.write_message(left, exact)
            reader.join(timeout=5)
            assert received == exact
            with pytest.raises(ipc.MessageTooLarge):
                ipc.write_message(left, {"p": exact["p"] + "w"})
        finally:
            left.close()
            right.close()
