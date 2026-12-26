#!/bin/bash
# DETECT -> DECIDE -> CONTAIN -> VERIFY -> RECOVER through the SHIPPED CLIs.
#
# Run as root inside REF-VM:
#   sudo bash development/infra/lab/refvm_chain_verify.sh [evidence.json]
#
# Why this exists beside `infra/local/fullchain_experiment.py`: that harness
# wires its own core and feeds the process table by calling `note_start` on
# a pid it chose, which is the shortcut KF-65 names. It also depends on a
# fixed 0.15s sleep to catch setpriv's privilege drop, which held on
# REF-HOST and does not hold here (KF-105). This script starts
# `annulon.cli.broker` and `annulon.cli.agent` as a deployment would and
# touches neither.
#
# Two independence rules, the same ones the older harness is built around:
#
#   The harness never tells the detector anything. It starts a workload and
#   lets it connect. Whether a finding appears is the detector's own
#   conclusion from sensor evidence.
#
#   The prober never consults Annulon. It opens sockets and reports what
#   happened. Annulon's belief about whether it contained something and the
#   network's behaviour are two measurements.
#
# Controls, because an experiment that cannot fail has measured nothing:
#
#   positive  the service is reachable at baseline, so BLOCKED is a result
#             rather than the only thing that was ever possible. An earlier
#             run aimed at 203.0.113.9 -- TEST-NET-3, unroutable -- where a
#             failed connect proves nothing.
#   negative  a bystander uid must stay reachable while the workload is
#             contained, or the rule is not scoped to the workload.
#   recovery  measured by traffic returning, not by the rule being absent.
#
# Loopback cannot be the destination: it is a protected scope and the broker
# rightly refuses to restrict the path its own IPC runs over (KF-50).
set -uo pipefail
export PYTHONPATH=/Users/bharadwajmahanthi/Downloads/SDN-ML/development/src
U=$(id -u bharadwajmahanthi)
HOST_ID=$(uname -n)
TTL=25
ADDR=$(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -1)
PORT=9999
echo "host address: ${ADDR}  port: ${PORT}  workload uid: ${U}"

install -d -m 0755 /run/annulon /var/lib/annulon /etc/annulon
rm -f /var/lib/annulon/actions.jsonl
nft delete table inet annulon 2>/dev/null

cat > /etc/annulon/policy.json <<JSON
{"max_ttl_seconds": 60, "permitted_uids": [${U}]}
JSON
cat > /etc/annulon/broker.json <<JSON
{"socket_path": "/run/annulon/broker.sock",
 "journal_path": "/var/lib/annulon/actions.jsonl",
 "policy_file": "/etc/annulon/policy.json",
 "caller_uids": {"0": "annulon-core"},
 "require_privilege": true, "sweep_seconds": 0.5}
JSON
cat > /etc/annulon/agent.json <<JSON
{"host_id": "${HOST_ID}",
 "boot_id": "$(cat /proc/sys/kernel/random/boot_id)",
 "process_table": true, "liveness_enabled": true,
 "liveness_interval_seconds": 60,
 "propose_containment": true, "containment_seconds": ${TTL},
 "broker_socket": "/run/annulon/broker.sock",
 "workloads": [{"uid": ${U}, "service": "lima-user",
   "permitted_destinations": ["10.0.0.0/24"], "permitted_ports": [443]}]}
JSON

# --- an ordinary TCP service, nothing to do with Annulon ---------------
python3 -c "
import socket, threading
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('0.0.0.0', ${PORT})); srv.listen(64)
def serve():
    while True:
        try: c, _ = srv.accept(); c.close()
        except OSError: break
threading.Thread(target=serve, daemon=True).start()
import time; time.sleep(180)
" & SERVICE=$!
sleep 1

# --- the prober. Never consults Annulon -------------------------------
# What the prober reports, and why it is more than OPEN or BLOCKED.
#
# The backend's rule is a *drop*, so a contained connection must TIME
# OUT. Any other failure is something else: REFUSED means the service is
# not listening (an outage, not containment), UNREACHABLE means routing,
# ERROR_<errno> is anything unanticipated. Calling all of those BLOCKED
# let a service outage pass for containment. And a probe that printed
# nothing at all -- setpriv or python missing, the outer timeout firing,
# a crash -- used to be reported as BLOCKED too, the answer the
# containment step hopes for (KF-134). That is now PROBE_ERROR.
probe() {   # probe <uid> -> OPEN | TIMEOUT | REFUSED | UNREACHABLE | ERROR_<n> | PROBE_ERROR
  local as_uid="$1"
  local out
  out=$(setpriv --reuid="${as_uid}" --regid="${as_uid}" --clear-groups \
        timeout 4 python3 -c "
import errno, socket
s = socket.socket(); s.settimeout(1.5)
try:
    s.connect(('${ADDR}', ${PORT})); print('OPEN')
except (socket.timeout, TimeoutError):
    print('TIMEOUT')
except ConnectionRefusedError:
    print('REFUSED')
except OSError as exc:
    if exc.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH):
        print('UNREACHABLE')
    else:
        print('ERROR_%s' % exc.errno)
finally:
    s.close()" 2>/dev/null)
  case "${out}" in
    OPEN|TIMEOUT|REFUSED|UNREACHABLE|ERROR_*) echo "${out}" ;;
    *)                                        echo "PROBE_ERROR" ;;
  esac
}

echo "=== BASELINE (no agent running) ==="
BASELINE_WORKLOAD=$(probe "${U}")
BASELINE_BYSTANDER=$(probe 0)
echo "  uid ${U}: ${BASELINE_WORKLOAD}"
echo "  uid 0  : ${BASELINE_BYSTANDER}"

python3 -m annulon.cli.broker --config /etc/annulon/broker.json >/tmp/broker.log 2>&1 &
BROKER=$!
for _ in $(seq 1 40); do [ -S /run/annulon/broker.sock ] && break; sleep 0.25; done
python3 -m annulon.cli.agent --config /etc/annulon/agent.json --interval 1 \
  >/tmp/agent.jsonl 2>/tmp/agent.err &
AGENT=$!
sleep 4

# The attempting workload stays alive after connecting.
#
# The quick prober above exits within milliseconds of a local connect
# succeeding, so `/proc` is already gone when the table tries to enrich the
# pid: measured, 22 of 29 starts unenriched and nothing attributable. That
# is the window the table documents and only an in-kernel capture closes.
# It is also not the threat being modelled -- a workload making
# unauthorized egress is a service that keeps running -- so the attempting
# process here holds for two seconds, as a real one would.
echo "=== generating the unauthorized attempts (workload persists) ==="
for i in 1 2 3; do
  setpriv --reuid="${U}" --regid="${U}" --clear-groups \
    timeout 6 python3 -c "
import socket, time
s = socket.socket(); s.settimeout(1.5)
try:
    s.connect(('${ADDR}', ${PORT}))
except OSError:
    pass
time.sleep(2.0)
s.close()" >/dev/null 2>&1 &
  ATTEMPTS="${ATTEMPTS:-} $!"
  sleep 1.5
done
wait ${ATTEMPTS} 2>/dev/null
sleep 3

echo "=== CONTAINED ==="
nft list table inet annulon 2>/dev/null | grep -c "drop" | sed 's/^/  drop rules: /'
CONTAINED_WORKLOAD=$(probe "${U}")
CONTAINED_BYSTANDER=$(probe 0)
echo "  uid ${U} (should be TIMEOUT): ${CONTAINED_WORKLOAD}"
echo "  uid 0   (should be OPEN)   : ${CONTAINED_BYSTANDER}"

echo "=== agent outcomes ==="
python3 -c "
import json
for i, line in enumerate(open('/tmp/agent.jsonl')):
    r = json.loads(line)
    if r['outcomes']:
        print(f\"  turn {i}: findings={r['findings']} {r['outcomes']}\")
" | head -6

echo "=== waiting out the TTL ==="
sleep $((TTL + 8))
echo "=== RECOVERED ==="
nft list table inet annulon 2>/dev/null | grep -c "drop" | sed 's/^/  drop rules: /'
RECOVERED_WORKLOAD=$(probe "${U}")
echo "  uid ${U} (should be OPEN): ${RECOVERED_WORKLOAD}"
export ANNULON_TRAFFIC="{\"baseline_workload\":\"${BASELINE_WORKLOAD}\",
  \"baseline_bystander\":\"${BASELINE_BYSTANDER}\",
  \"contained_workload\":\"${CONTAINED_WORKLOAD}\",
  \"contained_bystander\":\"${CONTAINED_BYSTANDER}\",
  \"recovered_workload\":\"${RECOVERED_WORKLOAD}\"}"

PROBE_ERRORS=0
for answer in "${BASELINE_WORKLOAD}" "${BASELINE_BYSTANDER}" \
              "${CONTAINED_WORKLOAD}" "${CONTAINED_BYSTANDER}" \
              "${RECOVERED_WORKLOAD}"; do
  [ "${answer}" = "PROBE_ERROR" ] && PROBE_ERRORS=$((PROBE_ERRORS + 1))
done
export ANNULON_PROBE_ERRORS="${PROBE_ERRORS}"
if [ "${PROBE_ERRORS}" -gt 0 ]; then
  echo "!! ${PROBE_ERRORS} probe(s) produced no answer. Nothing below may be"
  echo "!! read as containment working or failing: the instrument did not run."
fi

# --- evidence -------------------------------------------------------
EVIDENCE="${1:-/tmp/refvm-chain-evidence.json}"
python3 - "${EVIDENCE}" <<'PYJSON'
import json, os, pathlib, subprocess, sys

def attested():
    try:
        return json.loads(pathlib.Path("/etc/annulon/profile.json").read_text())
    except (OSError, ValueError):
        return {}

turns = []
for line in pathlib.Path("/tmp/agent.jsonl").read_text().splitlines():
    try:
        turns.append(json.loads(line))
    except ValueError:
        pass
applied = [o for t in turns for o in t["outcomes"] if o.get("action") == "applied"]
journal = []
for line in pathlib.Path("/var/lib/annulon/actions.jsonl").read_text().splitlines():
    try:
        journal.append(json.loads(line))
    except ValueError:
        pass
last = turns[-1] if turns else {}
record = {
    "experiment": "refvm_agent_chain_verify",
    "obligations": ["SAFE-FULLCHAIN-01 on REF-VM"],
    "environment": {
        "profile": attested().get("profile", "unclassified/unattested"),
        "kernel": os.uname().release,
        "machine": os.uname().machine,
        "attested_by": attested().get("attested_by", ""),
        "sys_vendor": attested().get("sys_vendor", ""),
        "entry_points": ["annulon.cli.broker", "annulon.cli.agent"],
    },
    "measurements": {
        "turns": len(turns),
        "supported_findings": sum(t.get("findings", 0) for t in turns),
        "broker_applied": len(applied),
        "journal_states": sorted({r.get("state") for r in journal}),
        "liveness": last.get("liveness"),
        "trustworthy_absence": last.get("trustworthy_absence"),
        "attribution_tier": last.get("attribution_tier"),
        "process_table": (last.get("attribution") or {}).get("stats"),
    },
    "traffic": json.loads(os.environ.get("ANNULON_TRAFFIC", "{}")),
    "probe_errors": int(os.environ.get("ANNULON_PROBE_ERRORS", "0")),
    # Both processes are started by this script as uid 0, and the broker
    # is configured to accept uid 0 as the core. So this run exercises
    # the chain -- detect, request, enforce, expire -- and NOT the
    # privilege boundary between core and broker (KF-132).
    "core_uid": 0, "broker_uid": 0,
    "privilege_separation_exercised": False,
    "note": "Traffic was measured by a prober that never consults Annulon. "
            "Attribution is CORRELATED, never INSTANCE_BOUND: the table "
            "captures at process start and reads /proc shortly after, so the "
            "residual race only an in-kernel capture closes remains open "
            "(NETWORK_TELEMETRY_INKERNEL, NOT_RUN).",
}
traffic = record["traffic"]
# The bystander reading taken during containment is the independent
# control for "the service was up": it reaches the same address and
# port at the same moment. Without it OPEN, a TIMEOUT proves nothing.
expected = {"baseline_workload": "OPEN", "baseline_bystander": "OPEN",
            "contained_workload": "TIMEOUT", "contained_bystander": "OPEN",
            "recovered_workload": "OPEN"}
if record["probe_errors"] or set(traffic) != set(expected) \
        or "PROBE_ERROR" in traffic.values():
    record["verdict"] = "INCONCLUSIVE"       # the instrument did not run
elif traffic == expected:
    record["verdict"] = "VERIFIED"
else:
    record["verdict"] = "REFUTED"
record["verdict_covers"] = ("the containment chain only; privilege "
                            "separation was not exercised")
pathlib.Path(sys.argv[1]).write_text(
    json.dumps(record, indent=2, sort_keys=True) + "\n")
print(f"evidence written to {sys.argv[1]}")
print(f"verdict: {record['verdict']} ({record['verdict_covers']})")
pathlib.Path("/tmp/refvm-chain-verdict").write_text(record["verdict"])
PYJSON
VERDICT=$(cat /tmp/refvm-chain-verdict 2>/dev/null || echo INCONCLUSIVE)

kill "${AGENT}" "${BROKER}" "${SERVICE}" 2>/dev/null
wait "${AGENT}" "${BROKER}" "${SERVICE}" 2>/dev/null
echo "=== agent stderr ==="; tail -3 /tmp/agent.err
# The exit status is the verdict. It used to be whatever the last
# command returned, so a refuted or broken run exited 0.
[ "${VERDICT}" = "VERIFIED" ]
