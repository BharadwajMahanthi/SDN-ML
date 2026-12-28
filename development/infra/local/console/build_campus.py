"""An editable Netlab program. Run from any directory, then open the JSON in the studio."""

import argparse
from pathlib import Path

from annulon_netlab import Network


def campus(hosts_per_site: int, *, tunnel: bool = True) -> Network:
    """Two routed VLANs with a dedicated link between the two gateways."""
    net = Network()
    for site in (1, 2):
        switch = net.add_switch(f"floor-{site}")
        router = net.add_router(f"edge-{site}")
        lan = f"10.0.{site}"
        gateway = f"{lan}.1"
        vlan = 10 * site
        net.add_link(switch, router, port1=24, port2=1, vlan=vlan)
        net.interface(router, 1, f"{gateway}/24")
        net.interface(router, 7, f"10.0.12.{site}/30")
        net.route(router, f"10.0.{3 - site}.0/24", f"10.0.12.{3 - site}")
        for desk in range(1, hosts_per_site + 1):
            host = net.add_host(
                f"pc-{site}-{desk}", ip=f"{lan}.{desk + 1}/24", gateway=gateway
            )
            net.add_link(host, switch, port1=0, port2=desk, vlan=vlan)
    net.add_link("edge-1", "edge-2", port1=7, port2=7, tunnel=tunnel)
    return net


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hosts-per-site", type=int, choices=range(1, 17), default=3)
    parser.add_argument("--save", type=Path, help="create a new project JSON")
    args = parser.parse_args()
    net = campus(args.hosts_per_site)
    if args.save:
        try:
            net.save(args.save)
        except OSError:
            parser.error("Choose a new writable JSON file.")
    result = net.ping_all()
    pairs = result.get("metrics", {}).get("pairs")
    if not pairs:
        print(result["output"][-240:])
        return 1
    print(f"All pairs: {pairs['replies']}/{pairs['sent']} replies")
    if not result["ok"]:
        return 1
    link = ("edge-1", "edge-2")
    for up, label in ((True, "Baseline"), (False, "Outage"), (True, "Recovery")):
        net.set_link(*link, up)
        run = net.ping("pc-1-1", "pc-2-1", tap=link)
        print(
            label,
            next(
                (line for line in run["output"].splitlines() if "ICMP" in line),
                "No ICMP result",
            ),
        )
        if run["ok"] != up or (not up and "timeout" not in run["output"]):
            return 1
        if up:
            protocols = [
                p["protocol"] for p in run.get("decode", {}).get("packets", [])
            ]
            print("Transit frames", protocols)
            if "UDP" not in protocols or set(protocols) - {"ARP", "UDP"}:
                return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
