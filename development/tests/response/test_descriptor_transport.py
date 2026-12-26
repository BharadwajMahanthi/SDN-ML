"""Passing one descriptor across the broker socket, and nothing else.

Real sockets and real descriptors throughout: ``SCM_RIGHTS`` is a kernel
mechanism and the properties here -- who ends up holding what, and
whether anything is left open -- are only true or false in a kernel.

The receiving side is the unprivileged core, and the sender it must not
trust blindly is anything that reached the socket path. The broker side
must not take descriptors in at all.
"""

from __future__ import annotations

import json
import os
import socket
import struct
import sys

import pytest

from annulon.response import ipc


def open_descriptors() -> set[int]:
    """Descriptors open in this process, by asking the kernel about each."""
    found = set()
    for fd in range(0, 512):
        try:
            os.fstat(fd)
        except OSError:
            continue
        found.add(fd)
    return found


@pytest.fixture
def pair():
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    left.settimeout(2)
    right.settimeout(2)
    yield left, right
    left.close()
    right.close()


@pytest.fixture
def readable():
    read_end, write_end = os.pipe()
    yield read_end, write_end
    for fd in (read_end, write_end):
        try:
            os.close(fd)
        except OSError:
            pass


def frame(payload: dict) -> bytes:
    body = json.dumps(payload).encode()
    return struct.pack("!I", len(body)) + body


class TestOneDescriptorArrives:
    def test_and_it_is_the_same_open_file(self, pair, readable):
        left, right = pair
        read_end, write_end = readable
        ipc.write_message_with_descriptor(left, {"granted": True}, read_end)
        body, (received,) = ipc.read_message_with_descriptors(right)
        try:
            assert body == {"granted": True}
            assert received != read_end
            os.write(write_end, b"through the kernel")
            assert os.read(received, 64) == b"through the kernel"
        finally:
            os.close(received)

    def test_the_sender_keeps_its_own_copy(self, pair, readable):
        left, right = pair
        read_end, _ = readable
        ipc.write_message_with_descriptor(left, {"a": 1}, read_end)
        os.fstat(read_end)                       # still open
        _, (received,) = ipc.read_message_with_descriptors(right)
        os.close(received)
        os.fstat(read_end)                       # and closing theirs left ours

    def test_it_is_not_inherited_by_programs_the_receiver_starts(self, pair, readable):
        left, right = pair
        ipc.write_message_with_descriptor(left, {"a": 1}, readable[0])
        _, (received,) = ipc.read_message_with_descriptors(right)
        try:
            assert os.get_inheritable(received) is False
        finally:
            os.close(received)

    def test_a_message_delivered_one_byte_at_a_time(self, pair, readable):
        left, right = pair
        data = frame({"granted": True, "pad": "x" * 300})
        socket.send_fds(left, [data[:1]], [readable[0]])
        import threading

        def dribble():
            for index in range(1, len(data)):
                left.sendall(data[index:index + 1])

        thread = threading.Thread(target=dribble)
        thread.start()
        body, (received,) = ipc.read_message_with_descriptors(right)
        thread.join()
        os.close(received)
        assert body["granted"] is True and len(body["pad"]) == 300

    def test_a_message_without_one(self, pair):
        left, right = pair
        ipc.write_message(left, {"granted": False})
        body, descriptors = ipc.read_message_with_descriptors(right)
        assert body == {"granted": False} and descriptors == ()


class TestTheReceiverIsNotLeftHoldingAnything:
    """Every refusal must close what arrived. A receiver that can be
    made to accumulate descriptors can be made to run out of them."""

    def test_more_descriptors_than_expected_is_refused_and_closed(self, pair, readable):
        left, right = pair
        before = open_descriptors()
        socket.send_fds(left, [frame({"granted": True})],
                        [readable[0], readable[1]])
        with pytest.raises(ipc.DescriptorError):
            ipc.read_message_with_descriptors(right)
        assert open_descriptors() == before

    def test_a_flood_of_descriptors_is_refused_and_closed(self, pair, readable):
        left, right = pair
        before = open_descriptors()
        socket.send_fds(left, [frame({"granted": True})], [readable[0]] * 40)
        with pytest.raises(ipc.IpcError):
            ipc.read_message_with_descriptors(right)
        assert open_descriptors() == before

    def test_a_second_descriptor_hidden_later_in_the_message(self, pair, readable):
        left, right = pair
        before = open_descriptors()
        data = frame({"granted": True, "pad": "y" * 64})
        socket.send_fds(left, [data[:10]], [readable[0]])
        socket.send_fds(left, [data[10:]], [readable[1]])
        with pytest.raises(ipc.DescriptorError):
            ipc.read_message_with_descriptors(right)
        assert open_descriptors() == before

    @pytest.mark.parametrize("body", [
        b"not json", b"[1,2]", b'{"a": NaN}', b"[" * 5000, b"\xff\xfe\xfd",
    ])
    def test_an_undecodable_message_carrying_a_descriptor(self, pair, readable, body):
        left, right = pair
        before = open_descriptors()
        socket.send_fds(left, [struct.pack("!I", len(body)) + body],
                        [readable[0]])
        with pytest.raises(ipc.IpcError):
            ipc.read_message_with_descriptors(right)
        assert open_descriptors() == before

    def test_an_oversized_declaration_carrying_a_descriptor(self, pair, readable):
        left, right = pair
        before = open_descriptors()
        socket.send_fds(left, [struct.pack("!I", ipc.MAX_MESSAGE_BYTES + 1)],
                        [readable[0]])
        with pytest.raises(ipc.MessageTooLarge):
            ipc.read_message_with_descriptors(right)
        assert open_descriptors() == before

    def test_a_sender_that_hangs_up_after_the_descriptor(self, pair, readable):
        """Read on a thread with a deadline: a reader that mistook
        end-of-stream for 'no data yet' would spin here for ever, and a
        test that hangs reports nothing."""
        import threading
        left, right = pair
        before = open_descriptors() - {left.fileno()}
        socket.send_fds(left, [struct.pack("!I", 50) + b"{"], [readable[0]])
        left.close()
        outcome: list = []

        def read():
            try:
                ipc.read_message_with_descriptors(right)
                outcome.append("returned")
            except ipc.IpcError as exc:
                outcome.append(str(exc))

        thread = threading.Thread(target=read, daemon=True)
        thread.start()
        thread.join(timeout=5)
        assert not thread.is_alive(), "the reader did not stop at end-of-stream"
        assert outcome == ["connection closed mid-message"]
        assert open_descriptors() == before

    def test_expecting_none_refuses_one(self, pair, readable):
        left, right = pair
        before = open_descriptors()
        ipc.write_message_with_descriptor(left, {"a": 1}, readable[0])
        with pytest.raises(ipc.DescriptorError):
            ipc.read_message_with_descriptors(right, expected=0)
        assert open_descriptors() == before

    @pytest.mark.parametrize("expected", [-1, 2, 100, True, 1.0, None])
    def test_the_caller_cannot_ask_for_more_than_one(self, pair, expected):
        with pytest.raises(ValueError):
            ipc.read_message_with_descriptors(pair[1], expected=expected)

    def test_a_thousand_refusals_leave_the_table_as_it_was(self, readable):
        before = open_descriptors()
        for _ in range(1000):
            left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            right.settimeout(2)
            try:
                socket.send_fds(left, [frame({"x": 1})],
                                [readable[0], readable[0]])
                with pytest.raises(ipc.DescriptorError):
                    ipc.read_message_with_descriptors(right)
            finally:
                left.close()
                right.close()
        assert open_descriptors() == before


class TestTheBrokerTakesNoDescriptors:
    """The broker's reader is ``read_message``. Rights attached to a
    request must never stay open in the privileged process.

    On Darwin they cannot simply be ignored. A plain ``recv`` leaves
    every attached descriptor open in the receiver with no number to
    close it by (KF-127); the first test below is the control that
    shows the kernel doing exactly that, so the tests after it are
    known to be testing something.
    """

    @pytest.mark.skipif(sys.platform != "darwin",
                        reason="the measured behaviour is Darwin's")
    def test_control_a_plain_recv_does_leak_on_this_kernel(self, pair, readable):
        left, right = pair
        before = open_descriptors()
        socket.send_fds(left, [b"x"], [readable[0]] * 8)
        right.recv(1)
        leaked = open_descriptors() - before
        for fd in leaked:
            os.close(fd)
        assert len(leaked) == 8

    def test_a_request_carrying_rights_is_refused_and_they_are_closed(self, pair, readable):
        left, right = pair
        before = open_descriptors()
        socket.send_fds(left, [frame({"type": "status_request"})],
                        [readable[0]] * 8)
        with pytest.raises(ipc.DescriptorError):
            ipc.read_message(right)
        assert open_descriptors() == before

    def test_the_most_one_message_can_carry(self, pair, readable):
        """Whatever this kernel's limit is, found by asking it."""
        left, right = pair
        most = 0
        for count in (253, 254, 255, 300, 512, 1024):
            a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                socket.send_fds(a, [b"x"], [readable[0]] * count)
                most = count
            except OSError:
                pass
            finally:
                a.close()
                b.close()
        assert 0 < most < ipc.RIGHTS_ROOM, (
            "the room offered no longer exceeds what one message can carry")
        before = open_descriptors()
        socket.send_fds(left, [frame({"n": 1})], [readable[0]] * most)
        with pytest.raises(ipc.DescriptorError):
            ipc.read_message(right)
        assert open_descriptors() == before

    def test_rights_attached_to_the_body_rather_than_the_header(self, pair, readable):
        left, right = pair
        before = open_descriptors()
        data = frame({"type": "status_request", "pad": "p" * 40})
        left.sendall(data[:4])
        socket.send_fds(left, [data[4:]], [readable[0]] * 5)
        with pytest.raises(ipc.DescriptorError):
            ipc.read_message(right)
        assert open_descriptors() == before

    def test_rights_on_several_sends_queued_before_the_read(self, pair, readable):
        left, right = pair
        before = open_descriptors()
        data = frame({"pad": "q" * 30})
        for start in range(0, len(data), 8):
            socket.send_fds(left, [data[start:start + 8]], [readable[0]] * 20)
        with pytest.raises(ipc.DescriptorError):
            ipc.read_message(right)
        # The refusal came at the first excess; the rest are still queued
        # unread. Closing the connection must dispose of those too.
        sockets = {left.fileno(), right.fileno()}
        right.close()
        left.close()
        assert open_descriptors() == before - sockets

    def test_not_even_under_repetition(self, readable):
        before = open_descriptors()
        for _ in range(500):
            left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            right.settimeout(2)
            try:
                socket.send_fds(left, [frame({"n": 1})], [readable[0]] * 4)
                with pytest.raises(ipc.DescriptorError):
                    ipc.read_message(right)
            finally:
                left.close()
                right.close()
        assert open_descriptors() == before

    def test_an_ordinary_request_still_reads(self, pair):
        left, right = pair
        ipc.write_message(left, {"type": "status_request"})
        assert ipc.read_message(right) == {"type": "status_request"}


class TestRoomForRights:
    def test_truncated_control_data_is_a_refusal(self, pair, readable, monkeypatch):
        """Cannot happen with the room actually offered, which exceeds
        what one message can carry. Forced here by shrinking the room,
        because the day that margin is lost this is the only signal."""
        left, right = pair
        monkeypatch.setattr(ipc, "RIGHTS_ROOM", 1)
        before = open_descriptors()
        socket.send_fds(left, [frame({"granted": True})], [readable[0]] * 8)
        try:
            with pytest.raises(ipc.DescriptorError, match="truncated"):
                ipc.read_message_with_descriptors(right)
        finally:
            # What did not fit is open here with no number to close it by
            # -- the measured behaviour the refusal exists to flag.
            for fd in open_descriptors() - before:
                os.close(fd)


class TestSending:
    def test_a_message_the_socket_takes_only_part_of(self, readable):
        """A small send buffer makes the kernel accept the first part
        only. The descriptor went with that part; the rest must follow."""
        import threading
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        left.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2048)
        right.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
        left.settimeout(5)
        right.settimeout(5)
        payload = {"pad": "k" * 60000}
        outcome: dict = {}

        def receive():
            try:
                outcome["body"], outcome["fds"] = \
                    ipc.read_message_with_descriptors(right)
            except Exception as exc:            # noqa: BLE001
                outcome["error"] = exc

        thread = threading.Thread(target=receive)
        thread.start()
        try:
            ipc.write_message_with_descriptor(left, payload, readable[0])
            thread.join(timeout=10)
            assert "error" not in outcome, outcome.get("error")
            assert outcome["body"] == payload
            (received,) = outcome["fds"]
            os.close(received)
        finally:
            left.close()
            right.close()

    def test_the_largest_payload_that_may_be_sent(self, pair, readable):
        import threading
        left, right = pair
        base = len(json.dumps({"pad": ""}, separators=(",", ":")))
        exact = {"pad": "m" * (ipc.MAX_MESSAGE_BYTES - base)}
        outcome: dict = {}

        def receive():
            outcome["result"] = ipc.read_message_with_descriptors(right)

        thread = threading.Thread(target=receive)
        thread.start()
        ipc.write_message_with_descriptor(left, exact, readable[0])
        thread.join(timeout=10)
        body, (received,) = outcome["result"]
        os.close(received)
        assert len(body["pad"]) == ipc.MAX_MESSAGE_BYTES - base
        with pytest.raises(ipc.MessageTooLarge):
            ipc.write_message_with_descriptor(
                left, {"pad": exact["pad"] + "m"}, readable[0])

    def test_an_oversized_payload_is_refused_before_anything_is_sent(self, pair, readable):
        left, right = pair
        with pytest.raises(ipc.MessageTooLarge):
            ipc.write_message_with_descriptor(
                left, {"pad": "z" * (ipc.MAX_MESSAGE_BYTES + 1)}, readable[0])
        right.settimeout(0.1)
        with pytest.raises((TimeoutError, socket.timeout)):
            right.recv(1)

    def test_a_closed_descriptor_cannot_be_sent(self, pair):
        read_end, write_end = os.pipe()
        os.close(read_end)
        os.close(write_end)
        with pytest.raises(OSError):
            ipc.write_message_with_descriptor(pair[0], {"a": 1}, read_end)
