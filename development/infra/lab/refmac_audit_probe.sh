#!/bin/bash
# REF-MAC live probe: does the macOS in-kernel flow tier actually work?
#
# This is the experiment that moves NETWORK_TELEMETRY_INKERNEL off
# NOT_RUN for darwin, or shows that it cannot be moved. Everything it
# measures is something the offline suite cannot:
#
#   1. do AUE_CONNECT records arrive on /dev/auditpipe at all?
#   2. are the reconstructed auditpipe ioctl request numbers right? The
#      _IOC *encoding* is verified against four real Darwin constants from
#      the standard library, but bsm/audit_ioctl.h is absent from the
#      public SDK, so the audit-specific numbers are a hypothesis.
#   3. is the kernel's drop counter readable? That single answer decides
#      whether this tier can ever attest completeness, or whether absence
#      from it proves nothing for good.
#   4. KF-107: what byte order does the *kernel* use for an IPv6 port?
#   5. the actual point of the tier -- is a process that connects and
#      exits within microseconds still attributed? On the Linux tracefs
#      tier, V2-REL-01 measured 37 of 54 process starts unenrichable
#      because the process was gone before /proc could be read.
#
# WHAT THIS CHANGES ON YOUR MACHINE, and how it is put back.
#
#   /etc/security/audit_control   created (absent by default; only a
#                                 .example ships). Backed up if present,
#                                 removed or restored on exit.
#   auditd                        started. Stopped on exit. There is no
#                                 com.apple.auditd launchd job on Darwin
#                                 27, so this is a direct invocation and
#                                 nothing is installed or enabled
#                                 persistently.
#   kernel auditing               enabled, then terminated with `audit -t`.
#   audit trail files             written to a directory this script
#                                 creates under /var/audit/annulon-probe
#                                 and deletes on exit -- NOT to the system
#                                 default location.
#
# The cleanup runs from a trap, so it also runs if the probe fails or is
# interrupted. Nothing persists across a reboot even if cleanup is
# skipped entirely, because no launchd job is installed.
#
# Usage:
#   sudo bash development/infra/lab/refmac_audit_probe.sh [evidence.json]
#
# It refuses to run as anything but root, and refuses on non-Darwin.

set -u -o pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SRC="${REPO}/development/src"
# Resolved against the repository, not the caller's working directory.
# `sudo bash development/infra/lab/...` only works from the repo root, so
# the first thing anyone does is run it by absolute path from somewhere
# else -- and a CWD-relative default would then write the evidence
# artifact into a `docs/evidence/` tree under their home directory, where
# `verify_all`'s assurance-case check would never find it.
EVIDENCE="${1:-${REPO}/docs/evidence/v2-tel-01-refmac-audit-probe.json}"
TRAIL_DIR="/var/audit/annulon-probe"
CONTROL="/etc/security/audit_control"
BACKUP="/etc/security/audit_control.annulon-probe-backup"
AUDITD_STARTED=0
CONTROL_WRITTEN=0
PROBE_PORT=0

log() { printf '[refmac-probe] %s\n' "$*" >&2; }

if [ "$(uname -s)" != "Darwin" ]; then
  log "REFUSED: this probe is Darwin-only; uname says $(uname -s)"
  exit 2
fi
if [ "$(id -u)" != "0" ]; then
  log "REFUSED: /dev/auditpipe is crw------- root:wheel, so this needs root."
  # The absolute path, because a relative one is only valid from the
  # repository root and this message is read precisely when the command
  # has just failed somewhere else.
  log "Run: sudo bash ${BASH_SOURCE[0]}"
  exit 2
fi

cleanup() {
  local status=$?
  log "--- cleanup ---"
  audit -t 2>/dev/null && log "kernel auditing terminated" \
    || log "audit -t reported nothing to terminate"
  if [ "${AUDITD_STARTED}" = "1" ]; then
    pkill -x auditd 2>/dev/null && log "auditd stopped" || true
  fi
  if [ -f "${BACKUP}" ]; then
    mv -f "${BACKUP}" "${CONTROL}" && log "restored the previous ${CONTROL}"
  elif [ "${CONTROL_WRITTEN}" = "1" ]; then
    rm -f "${CONTROL}" && log "removed the ${CONTROL} this probe created"
  fi
  if [ -d "${TRAIL_DIR}" ]; then
    rm -rf "${TRAIL_DIR}" && log "removed ${TRAIL_DIR} and its trails"
  fi
  log "cleanup done (exit ${status})"
}
trap cleanup EXIT INT TERM

log "=== REF-MAC in-kernel flow tier probe ==="
log "kernel: $(uname -r)  machine: $(uname -m)"

# ---- 1. enable auditing, with trails in our own directory -----------
mkdir -p "${TRAIL_DIR}" || { log "cannot create ${TRAIL_DIR}"; exit 1; }
chmod 700 "${TRAIL_DIR}"

if [ -f "${CONTROL}" ]; then
  cp -p "${CONTROL}" "${BACKUP}"
  log "backed up the existing ${CONTROL}"
fi

# flags:pc,nt -- process class and network class. Both, because the whole
# argument for this mechanism is that one stream carries process
# lifecycle and connections in kernel order (ADR-062).
cat > "${CONTROL}" <<'CONF'
#
# Written by development/infra/lab/refmac_audit_probe.sh. Removed on exit.
# Trails go to a probe-specific directory, not the system default.
#
dir:/var/audit/annulon-probe
flags:pc,nt
minfree:5
naflags:pc,nt
policy:cnt,argv
filesz:2M
expire-after:1M
CONF
CONTROL_WRITTEN=1
log "wrote ${CONTROL} with flags:pc,nt"

if pgrep -x auditd >/dev/null 2>&1; then
  log "auditd already running; leaving it alone and re-reading config"
  audit -s || log "audit -s failed"
else
  /usr/sbin/auditd || { log "auditd would not start"; exit 1; }
  AUDITD_STARTED=1
  sleep 1
  log "auditd started"
fi

audit -s 2>/dev/null || true
sleep 1
log "audit condition: $(audit -g 2>&1 | tr '\n' ' ')"

# ---- 2. a destination that is genuinely reachable -------------------
# A connect to an unroutable address proves nothing: the experiment must
# be able to fail. V2-REL-01 made exactly this mistake with TEST-NET-3.
PROBE_PORT=$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
s.listen(16)
print(s.getsockname()[1])
import os, sys
# Hand the listener to a background process so it outlives this snippet.
pid = os.fork()
if pid == 0:
    os.setsid()
    import time
    end = time.time() + 60
    while time.time() < end:
        try:
            s.settimeout(1.0)
            conn, _ = s.accept()
            conn.close()
        except Exception:
            pass
    os._exit(0)
PY
)
log "listener on 127.0.0.1:${PROBE_PORT} (reachable: the positive control)"

# ---- 3. read the real device with the real sensor -------------------
PYTHONPATH="${SRC}" EVIDENCE_PATH="${EVIDENCE}" PROBE_PORT="${PROBE_PORT}" \
python3 - <<'PY'
import json, os, socket, subprocess, sys, time
from pathlib import Path

from annulon.collectors.bsm.auditpipe import AuditPipe
from annulon.collectors.bsm.sensor import BsmAuditSensor

port = int(os.environ["PROBE_PORT"])
out = Path(os.environ["EVIDENCE_PATH"])

report = {
    "task": "V2-TEL-01",
    "profile": "REF-MAC/darwin-native",
    "kernel": os.uname().release,
    "machine": os.uname().machine,
    "mechanism": "BSM kernel audit via /dev/auditpipe",
    "entry_points": ["annulon.collectors.bsm.sensor:BsmAuditSensor"],
    "questions": {},
    "measurements": {},
    "limitations": [],
}

sensor = BsmAuditSensor(host_id=os.uname().nodename)
ok, detail = sensor.preflight()
report["preflight"] = {"ok": ok, "detail": detail}
if not ok:
    report["questions"]["records_arrive"] = "BLOCKED: preflight refused"
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    sys.exit(1)

sensor.start()
report["configuration"] = sensor.configuration()
report["ioctl_support"] = dict(sensor._pipe.ioctl_support)
stats0 = sensor.kernel_stats()
report["kernel_stats_at_start"] = stats0

# Question 3, and it decides whether this tier can ever attest anything.
measurable = stats0.get("loss_is_measurable")
report["questions"]["drop_counter_readable"] = bool(measurable)
if not measurable:
    report["limitations"].append(
        "the kernel drop counter is not readable on this pipe, so loss is "
        "unknown rather than zero and absence from this tier proves "
        "nothing")

# ---- workload A: a long-lived connect, the easy case ---------------
def connect_and_hold(seconds: float) -> int:
    code = (
        "import socket,time,os\n"
        f"s=socket.create_connection(('127.0.0.1',{port}),timeout=2)\n"
        f"time.sleep({seconds})\n"
        "s.close()\n"
        "print(os.getpid())\n"
    )
    proc = subprocess.run([sys.executable, "-c", code],
                          capture_output=True, text=True)
    return int(proc.stdout.strip() or -1)

# ---- workload B: connect and exit immediately ----------------------
# THE point of the tier. On the Linux tracefs tier this process is gone
# before /proc can be read and carries no uid.
def connect_and_die() -> int:
    code = (
        "import socket,os\n"
        f"s=socket.create_connection(('127.0.0.1',{port}),timeout=2)\n"
        "os.write(1, str(os.getpid()).encode())\n"
        "os._exit(0)\n"
    )
    proc = subprocess.run([sys.executable, "-c", code],
                          capture_output=True, text=True)
    return int(proc.stdout.strip() or -1)

sensor._pipe.flush()
time.sleep(0.2)

held_pid = connect_and_hold(0.5)
quick_pids = [connect_and_die() for _ in range(20)]

# ---- IPv6, for KF-107 ----------------------------------------------
ipv6_port = 0
try:
    v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    v6.bind(("::1", 0))
    v6.listen(4)
    ipv6_port = v6.getsockname()[1]
    code = (
        "import socket\n"
        f"s=socket.create_connection(('::1',{ipv6_port}),timeout=2)\n"
        "s.close()\n"
    )
    subprocess.run([sys.executable, "-c", code], capture_output=True)
except OSError as exc:
    report["limitations"].append(f"IPv6 probe unavailable: {exc}")

time.sleep(0.5)

# ---- drain -----------------------------------------------------------
records = 0
connects = []
process_events = 0
deadline = time.time() + 5.0
while time.time() < deadline:
    batch = sensor.drain_all(timeout=0.3, limit=20000)
    records += batch.records
    process_events += len(batch.events)
    connects.extend(batch.observations)
    if not batch.records and connects:
        break

health = sensor.health()
report["measurements"] = {
    "records_read": records,
    "process_events": process_events,
    "connect_observations": len(connects),
    "decode_errors": health.stats.decode_errors,
    "partial_tails": sensor._pipe.partial_tails,
    "backpressure_events": sensor._pipe.backpressure_events,
    "attests_completeness": health.attests_completeness,
    "trustworthy_absence": health.trustworthy_absence,
    "blind_spot": health.blind_spot,
    "kernel_stats_at_end": sensor.kernel_stats(),
}

# Question 1.
report["questions"]["records_arrive"] = records > 0
report["questions"]["connect_records_arrive"] = len(connects) > 0

# Question 5: the one that matters.
observed = {o.process.pid for o in connects}
attributed_quick = [p for p in quick_pids if p in observed]
report["measurements"]["short_lived_workloads"] = len(quick_pids)
report["measurements"]["short_lived_attributed"] = len(attributed_quick)
report["questions"]["short_lived_attributed"] = (
    f"{len(attributed_quick)} of {len(quick_pids)}")
report["questions"]["long_lived_attributed"] = held_pid in observed

# Question 4: KF-107.
v6_seen = [o for o in connects
           if o.remote and ":" in (o.remote.address or "")]
if v6_seen and ipv6_port:
    reported_ports = sorted({o.remote.port for o in v6_seen})
    swapped = ((ipv6_port & 0xFF) << 8) | (ipv6_port >> 8)
    report["questions"]["kf_107_ipv6_port"] = {
        "listener_port": ipv6_port,
        "ports_reported": reported_ports,
        "big_endian_matches": ipv6_port in reported_ports,
        "byte_swapped_matches": swapped in reported_ports,
        "verdict": (
            "big-endian confirmed; the parser is right and libbsm is the "
            "outlier" if ipv6_port in reported_ports else
            "byte-swapped; the kernel agrees with libbsm and the parser "
            "must change" if swapped in reported_ports else
            "inconclusive: no IPv6 connect record matched either reading"),
    }
else:
    report["questions"]["kf_107_ipv6_port"] = (
        "NOT_RUN: no IPv6 connect record was captured")

sample = []
for o in connects[:5]:
    sample.append({
        "pid": o.process.pid,
        "confidence": o.process.confidence.value,
        "remote": f"{o.remote.address}:{o.remote.port}" if o.remote else None,
        "transport": o.transport.value,
        "outcome": o.outcome.value,
        "destination_semantic": o.destination_semantic,
    })
report["sample_observations"] = sample

if not report["questions"]["records_arrive"]:
    report["limitations"].append(
        "no audit records were read at all: the subsystem may be present "
        "but inert on this release, which would make the whole mechanism "
        "unavailable regardless of the adapter's correctness")

sensor.stop()
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(report, indent=2) + "\n")
print(json.dumps(report, indent=2))
PY
RC=$?
log "probe exited ${RC}; evidence at ${EVIDENCE}"
exit ${RC}
