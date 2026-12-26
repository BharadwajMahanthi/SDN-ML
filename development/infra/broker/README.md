# Deploying the broker and the core on Linux

Two units, two users, one socket.

| File | Installed as | Runs as |
|---|---|---|
| `annulon-broker.service` | `/etc/systemd/system/` | root |
| `annulon-core.service` | `/etc/systemd/system/` | `annulon-core`, no capability |
| `broker.json.example` | `/etc/annulon/broker.json` | read by the broker |
| `core.json.example` | `/etc/annulon/core.json` | read by the core |

What has to be true for the pair to work, and why:

1. **A user and group `annulon-core` exist.** The core runs as it.
2. **`caller_uids` in `broker.json` names that user's uid.** The broker
   authorizes on the uid the kernel reports for the peer, not on
   anything the peer says. Replace the placeholder key in the example;
   the broker refuses to start on a key that is not a uid.
3. **`socket_group` is `annulon-core`.** The socket directory is `0750`
   and the socket `0660`; without this both are `root:root` and the
   core cannot connect (KF-139). The group grants reach, not authority:
   a member of the group that is not in `caller_uids` is refused.
4. **`telemetry` names the stream and who may have it.** On Linux the
   stream is `tracefs_network`: the broker provisions a private trace
   instance and hands the core one read-only descriptor (ADR-067).
5. **`telemetry_from_broker` is `true` in `core.json`.** Without it the
   core tries to provision tracefs itself, cannot, and exits naming
   this setting.

`propose_containment` is `false` in the example. Turning it on lets
the core ask the broker to restrict a workload; the broker's policy
file still decides.

Status: the chain these files describe was run on a real kernel with
the agent under an unprivileged uid
(`docs/evidence/kf-132-refvm-separated-chain.json`), started by a lab
script. The units themselves have not been started under systemd:
`NOT_RUN`.
