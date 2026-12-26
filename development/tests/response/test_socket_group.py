"""The group allowed to reach the broker's socket (KF-139).

The shipped units could not talk to each other: the broker's socket
directory was ``root:root 0750`` and the core runs as its own user.
``socket_group`` gives one group the right to *reach* the socket. These
tests check it gives nothing more: the modes do not widen, a directory
that is not the broker's is not handed over, and a symlink is not
followed.

Unprivileged, so the group used is one this user already belongs to --
the only kind an unprivileged process may chown to. The root case is
the lab run's.
"""

from __future__ import annotations

import os
import shutil
import stat
import tempfile
from pathlib import Path

import pytest

from annulon.response import ipc


@pytest.fixture
def base():
    directory = Path(tempfile.mkdtemp(prefix="ag"))
    yield directory
    shutil.rmtree(directory, ignore_errors=True)


def _other_group() -> int:
    """A group of this user's that is not the one new files get."""
    probe = Path(tempfile.mkdtemp(prefix="ag"))
    try:
        default = os.lstat(probe).st_gid
    finally:
        probe.rmdir()
    for gid in os.getgroups():
        if gid != default:
            return gid
    pytest.skip("NOT_RUN: this user has one group, so a change of group "
                "cannot be observed")


def _facts(path: Path) -> tuple[int, int]:
    found = os.lstat(path)
    return stat.S_IMODE(found.st_mode), found.st_gid


def test_the_group_is_applied_and_the_modes_do_not_widen(base):
    group = _other_group()
    path = base / "run" / "b.sock"
    listener = ipc.bind_listener(str(path), group=group)
    try:
        assert _facts(path.parent) == (0o750, group)
        assert _facts(path) == (0o660, group)
    finally:
        listener.close()


def test_without_a_group_nothing_changes_hands(base):
    path = base / "run" / "b.sock"
    listener = ipc.bind_listener(str(path))
    try:
        default = os.lstat(base).st_gid
        assert _facts(path.parent)[1] == default
        assert _facts(path) == (0o660, default)
    finally:
        listener.close()


def test_an_existing_directory_is_narrowed_to_the_stated_mode(base):
    group = _other_group()
    (base / "run").mkdir(mode=0o755)
    os.chmod(base / "run", 0o755)
    listener = ipc.bind_listener(str(base / "run" / "b.sock"), group=group)
    try:
        assert _facts(base / "run") == (0o750, group)
    finally:
        listener.close()


@pytest.mark.parametrize("group", [True, False, -1, "staff", 20.0, [20]])
def test_a_group_that_is_not_a_gid_is_refused_before_anything_is_made(
        base, group):
    with pytest.raises(ipc.IpcError):
        ipc.bind_listener(str(base / "run" / "b.sock"), group=group)
    assert not (base / "run").exists()


def test_gid_zero_is_a_gid(base, monkeypatch):
    """0 is falsy and is also root's group; it must reach chown, not be
    read as 'no group'."""
    calls = []
    monkeypatch.setattr(ipc.os, "chown",
                        lambda path, uid, gid, **kw: calls.append((uid, gid, kw)))
    listener = ipc.bind_listener(str(base / "run" / "b.sock"), group=0)
    listener.close()
    assert calls == [(-1, 0, {"follow_symlinks": False})] * 2


def test_a_symlinked_directory_is_not_handed_to_the_group(base):
    group = _other_group()
    real = base / "real"
    real.mkdir(mode=0o700)
    before = _facts(real)
    (base / "run").symlink_to(real)
    with pytest.raises(ipc.IpcError) as caught:
        ipc.bind_listener(str(base / "run" / "b.sock"), group=group)
    assert "not a directory" in str(caught.value)
    assert _facts(real) == before
    assert not (real / "b.sock").exists()


def test_a_directory_owned_by_someone_else_is_not_handed_over(
        base, monkeypatch):
    group = _other_group()
    (base / "run").mkdir(mode=0o750)
    before = _facts(base / "run")
    monkeypatch.setattr(ipc.os, "geteuid", lambda: os.getuid() + 1)
    with pytest.raises(ipc.IpcError) as caught:
        ipc.bind_listener(str(base / "run" / "b.sock"), group=group)
    assert "owned by uid" in str(caught.value)
    assert _facts(base / "run") == before
    assert not (base / "run" / "b.sock").exists()


def test_a_world_writable_directory_is_refused(base):
    group = _other_group()
    (base / "run").mkdir()
    os.chmod(base / "run", 0o777)
    with pytest.raises(ipc.IpcError) as caught:
        ipc.bind_listener(str(base / "run" / "b.sock"), group=group)
    assert "world-writable" in str(caught.value)
    assert _facts(base / "run")[0] == 0o777      # left as found, not fixed up
    assert not (base / "run" / "b.sock").exists()


def test_the_broker_server_passes_its_configured_group(base, monkeypatch):
    from annulon.response.broker import Broker, BrokerConfig, BrokerServer
    from annulon.response.policy import BrokerPolicy
    seen = {}
    real = ipc.bind_listener

    def spy(path, **kwargs):
        seen.update(kwargs)
        return real(path, **{k: v for k, v in kwargs.items() if k != "group"})

    monkeypatch.setattr(ipc, "bind_listener", spy)
    config = BrokerConfig(host_id="h", boot_id="b",
                          socket_path=str(base / "r" / "b.sock"),
                          journal_path=base / "j" / "a.jsonl",
                          socket_group=4242)
    server = BrokerServer(Broker(config, BrokerPolicy()), config,
                          sweep_interval=60)
    server.start()
    server.stop()
    assert seen["group"] == 4242
    assert BrokerConfig(host_id="h", boot_id="b", socket_path="x",
                        journal_path=base / "k").socket_group is None
