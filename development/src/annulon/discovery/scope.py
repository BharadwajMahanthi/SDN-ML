"""What discovery may contact: an operator-written allowlist, and nothing else.

Neighbour tables name addresses the operator never wrote down, and a hostile
neighbour chooses what it advertises. So an address learned from the network
passes through :meth:`Scope.permits` before a packet is sent, exactly like a
seed does, and a refusal is recorded rather than dropped silently.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

__all__ = ["Scope", "ScopeError", "MAX_NETWORKS", "MIN_PREFIX"]

MAX_NETWORKS = 64
#: A shorter prefix is more likely a mistake than an intent.
MIN_PREFIX = 16


class ScopeError(ValueError):
    """The allowlist is not something this module will act on."""


@dataclass(frozen=True)
class Scope:
    """IPv4 networks that may be contacted. Empty is refused, not 'everything'."""

    networks: tuple[ipaddress.IPv4Network, ...]

    @classmethod
    def parse(cls, entries: object) -> "Scope":
        if not isinstance(entries, (list, tuple)) or not 1 <= len(entries) <= MAX_NETWORKS:
            raise ScopeError(f"expected 1..{MAX_NETWORKS} networks")
        networks = []
        for entry in entries:
            if not isinstance(entry, str):
                raise ScopeError("a network must be a string")
            try:
                # strict: 10.0.0.5/24 is ambiguous between a host and its network.
                network = ipaddress.IPv4Network(entry)
            except ValueError as exc:
                raise ScopeError(f"not an IPv4 network: {entry!r}") from exc
            if network.prefixlen < MIN_PREFIX:
                raise ScopeError(f"{entry} is wider than /{MIN_PREFIX}")
            if (network.is_loopback or network.is_multicast or network.is_link_local
                    or network.is_unspecified):
                raise ScopeError(f"{entry} is not a routable device network")
            networks.append(network)
        return cls(tuple(networks))

    def permits(self, address: object) -> bool:
        """True only for one canonical unicast IPv4 address inside the list."""
        if not isinstance(address, str):
            return False
        try:
            ip = ipaddress.IPv4Address(address)
        except ValueError:
            return False
        for network in self.networks:
            if ip in network:
                edges = (network.network_address, network.broadcast_address)
                return network.prefixlen >= 31 or ip not in edges
        return False
