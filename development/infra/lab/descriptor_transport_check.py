#!/usr/bin/env python3
"""Real-kernel check of the broker socket's handling of attached descriptors.

    python3 development/infra/lab/descriptor_transport_check.py [evidence.json]

Unprivileged. Runs on Linux and on Darwin and records which it ran on;
nothing measured on one is a claim about the other (KF-127).

It uses the product's own ``annulon.response.ipc`` and asks, on the
kernel it is running on:

  control   does a plain ``recv`` leave attached descriptors open in the
            receiver? (The defect, where it exists. Recorded, not judged:
            the answer differs by kernel.)
  1         does the broker's reader refuse a request that carries
            descriptors, and end with the table it started with?
  2         does that hold with the receiver limited to few descriptors,
            as a service unit limits the broker, for many requests?
  3         does the core's reader accept exactly one descriptor, refuse
            two, refuse the most a message can carry, and leak none?
"""

from __future__ import annotations

import json
import os
import platform
import resource
import socket
import struct
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "development" / "src"))

from annulon.response import ipc  # noqa: E402

#: The broker unit's ``LimitNOFILE``.
UNIT_LIMIT = 256


def open_descriptors() -> set[int]:
    found = set()
    soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    for fd in range(0, min(soft, 4096)):
        try:
            os.fstat(fd)
        except OSError:
            continue
        found.add(fd)
    return found


def frame(payload: dict) -> bytes:
    body = json.dumps(payload).encode()
    return struct.pack("!I", len(body)) + body


def most_per_message(descriptor: int) -> int:
    most = 0
    for count in range(240, 300):
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            socket.send_fds(a, [b"x"], [descriptor] * count)
            most = count
        except OSError:
            break
        finally:
            a.close()
            b.close()
    return most


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    read_end, write_end = os.pipe()
    report: dict = {
        "experiment": "descriptor_transport_check",
        "platform": sys.platform, "kernel": platform.release(),
        "machine": platform.machine(), "python": platform.python_version(),
        "uid": os.getuid(),
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "answers": {}, "measurements": {},
    }
    answers, measured = report["answers"], report["measurements"]
    most = most_per_message(read_end)
    measured["most_descriptors_in_one_message"] = most
    measured["control_buffer_offered_expecting_0"] = ipc._rights_room(0)
    measured["control_buffer_offered_expecting_1"] = ipc._rights_room(1)

    # control -- the kernel's own behaviour with a plain recv.
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    before = open_descriptors()
    socket.send_fds(a, [b"x"], [read_end] * 8)
    b.recv(1)
    leaked = open_descriptors() - before
    measured["plain_recv_left_open_of_8"] = len(leaked)
    for fd in leaked:
        os.close(fd)
    a.close()
    b.close()

    # 1 -- the broker's reader.
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    b.settimeout(5)
    before = open_descriptors()
    socket.send_fds(a, [frame({"type": "status_request"})], [read_end] * most)
    try:
        ipc.read_message(b)
        refused = False
    except ipc.DescriptorError:
        refused = True
    answers["broker_reader_refuses_a_request_carrying_descriptors"] = refused
    answers["broker_reader_keeps_none_of_them"] = open_descriptors() == before
    a.close()
    b.close()

    # 2 -- the same, with the receiver limited as the unit limits it.
    # The sender needs room for its own descriptors, so it is a child
    # that keeps the original limit; this process lowers its own.
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    rounds, failures, errors, refusals = 200, 0, {}, {}
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    pid = os.fork()
    if pid == 0:
        parent.close()
        try:
            for _ in range(rounds):
                child.recv(1)                       # wait to be asked
                x, y = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                socket.send_fds(x, [frame({"n": 1})], [read_end] * most)
                socket.send_fds(child, [b"g"], [y.fileno()])
                child.recv(1)                       # receiver is done
                x.close()
                y.close()
        finally:
            os._exit(0)
    child.close()
    resource.setrlimit(resource.RLIMIT_NOFILE, (UNIT_LIMIT, hard))
    baseline = open_descriptors()
    worst_after = 0
    for _ in range(rounds):
        parent.sendall(b"a")
        _, fds, _, _ = socket.recv_fds(parent, 1, 1)
        receiver = socket.socket(fileno=fds[0])
        receiver.settimeout(5)
        try:
            ipc.read_message(receiver)
            failures += 1                           # accepted: wrong
        except ipc.IpcError as exc:
            # Refused. How it was refused is recorded, because it differs
            # by kernel: where the table has no room for what is
            # attached, the kernel may fail the read itself.
            kind = type(exc).__name__ + ": " + str(exc)[:70]
            refusals[kind] = refusals.get(kind, 0) + 1
        except Exception as exc:                    # noqa: BLE001
            failures += 1
            errors[type(exc).__name__] = errors.get(type(exc).__name__, 0) + 1
        receiver.close()
        worst_after = max(worst_after, len(open_descriptors() - baseline))
        # The thing a full table would break: opening something new.
        try:
            r, w = os.pipe()
            os.close(r)
            os.close(w)
        except OSError as exc:
            errors[f"pipe:{exc.errno}"] = errors.get(f"pipe:{exc.errno}", 0) + 1
        parent.sendall(b"d")
    os.waitpid(pid, 0)
    resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
    parent.close()
    measured["limited_receiver"] = {
        "descriptor_limit": UNIT_LIMIT, "requests": rounds,
        "descriptors_attached_per_request": most,
        "not_refused": failures, "errors": errors, "refused_as": refusals,
        "most_left_open_after_any_request": worst_after}
    answers["a_limited_receiver_survives_repeated_descriptor_floods"] = (
        failures == 0 and not errors and worst_after == 0)

    # 3 -- the core's reader.
    def core_attempt(count: int):
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        b.settimeout(5)
        before = open_descriptors()
        socket.send_fds(a, [frame({"granted": True})], [read_end] * count)
        try:
            _, fds = ipc.read_message_with_descriptors(b)
            for fd in fds:
                os.close(fd)
            result = len(fds)
        except ipc.DescriptorError:
            result = "refused"
        clean = open_descriptors() == before
        a.close()
        b.close()
        return result, clean

    one, two, many = core_attempt(1), core_attempt(2), core_attempt(most)
    measured["core_reader"] = {"1": one, "2": two, str(most): many}
    answers["core_reader_accepts_exactly_one"] = one == (1, True)
    answers["core_reader_refuses_two_and_keeps_none"] = two == ("refused", True)
    answers["core_reader_refuses_a_flood_and_keeps_none"] = \
        many == ("refused", True)

    report["verdict"] = "VERIFIED" if all(answers.values()) else "REFUTED"
    text = json.dumps(report, indent=2, sort_keys=True)
    print(text)
    if out is not None:
        out.write_text(text + "\n")
    os.close(read_end)
    os.close(write_end)
    return 0 if report["verdict"] == "VERIFIED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
