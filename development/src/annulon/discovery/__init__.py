"""Read-only discovery of a network the operator has authorised (ADR-072, layers 1-2).

``scope`` decides what may be contacted, ``snmp`` asks, ``model`` decides what
the answers support, ``crawl`` ties them together. Nothing here writes to a
device, and nothing here reaches the broker.
"""
