# Annulon operator console

Start in the project root with Python 3.11 or newer on macOS, Windows or Linux.
The console needs only the standard library. Use a regular, non-admin account.

```sh
python3 development/infra/local/console serve
```

Open the printed loopback URL. On Windows use `py -3` instead of `python3`.
Stop with Ctrl+C. Use `--port` to choose a fixed local port. The GUI separates
recorded verifier evidence, the capability registry, optional agent reports
and interactive Netlab experiments. It cannot administer the broker or
modify a firewall, and never starts the privileged device verifiers.

## Command line

```sh
python3 development/infra/local/console status
python3 development/infra/local/console capabilities
python3 development/infra/local/console show kf-132-refvm-separated-chain
python3 development/infra/local/console --json show v2-tel-01-refmac-broker-verify
python3 development/infra/local/console agent agent.jsonl
python3 development/infra/local/console serve --report agent.jsonl
```

The CLI and website use the same projections. `status` exits nonzero when
an expected recording is unavailable or rejected. A valid negative control
still appears as refuted or inconclusive. The exit status reports whether
the evidence could be read. Always inspect the individual verdicts.
The JSON export contains selected fields, the source filename and SHA-256.
The digest identifies the bytes read. It cannot authenticate their author.

The optional report must be an existing, regular file of newline-terminated
`annulon-agent` stdout records. Keep stderr separate. Agent reports refresh
every five seconds while visible. The tail is limited to the latest 60
complete turns in 256 KiB. A partially written line is deferred. A malformed
complete turn makes that window unavailable. Dropped normalization counts are
cumulative. Degraded liveness can include unknown loss. No freshness or
running-process claim is inferred from a saved file.

## Netlab

Build [Netlab](../netlab/README.md) from a trusted checkout first.

```sh
cargo build --release --locked --manifest-path development/infra/local/netlab/Cargo.toml
python3 development/infra/local/console lab --topology tree,2,2
python3 development/infra/local/console serve --enable-lab
```

The opt-in button starts the local release executable with a bounded preset
and a ten-second wall timeout. Three four-host layouts are available.
Demo output describes a userspace stack. It does not measure a physical
switch, device driver, host compromise or enforcement on a real host.

## Boundaries and evidence

Use this on a trusted single-user workstation. The server binds only to
127.0.0.1 and enforces the requested host, same-origin browser access and an
explicit API header. Other local processes can still reach it. Do not proxy
or expose this service. The browser cannot choose file paths or arbitrary
commands. No raw log, PCAP, PID or finding identifier is sent to the UI.

The recording list in `evidence.py` and the check names in `questions.json`
describe the reviewed verifier formats. A new question set requires review.
The Mac run 1 correction in KF-138 is applied explicitly. The reader checks
record shape, selected measurements and agreement with the declared profile.
It does not re-execute all kernel checks. No profile is invented for a file
that omits one. Raw artifact verdicts remain separate from product claims.

## Regression record · 2026-12-27

```sh
python3 -B -m unittest discover -s development/infra/local/console -v
```

**VERIFIED on macOS arm64 in a separate copy.** An incomplete copy of the Mac
report and another with the wrong profile both retained a positive result
before validation was added. A second set of negative checks found four more
accepted inconsistencies in copied evidence. These covered a missed process,
a blocked bystander, failure to recover and absent privilege separation.
All six now fail closed. The original files were left unchanged. HTTP checks
use a real loopback server and include denied cross-origin and unknown-preset
requests. The ten local tests passed after the fixes. The tree demo recorded
63 host frames and one drop on h4, with a successful ping after reconnection.

**NOT_RUN** on native Windows and Linux. The JSONL parser tests use test
fixtures. A live agent feed and systemd operation require separate evidence.
