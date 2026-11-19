# Flow identification

Sampling is by flow coverage: every recognized flow should appear in the output, limited to the first N packets of that flow (default 10).

## Direction

Each direction is a separate flow. Traffic from A to B and from B to A have independent sampling budgets.

Example:

```text
192.168.1.10:5000 -> 192.168.1.20:443 TCP   # flow 1
192.168.1.20:443  -> 192.168.1.10:5000 TCP   # flow 2
```

## Keys

| Packet category | Flow key |
|---|---|
| TCP | IP version, protocol, source address:port, destination address:port |
| UDP | IP version, protocol, source address:port, destination address:port |
| Other IP | IP version, protocol identifier, source address, destination address |
| Non-IP Ethernet | Link-layer context, source MAC, destination MAC, EtherType |

Detector order: TCP, UDP, other IP protocol, Ethernet.

## Unclassifiable packets

If a packet cannot be classified at the current layer, try a lower-layer key (for example TCP without ports may fall back to IP addresses and protocol, then to Ethernet). If the bytes are malformed or truncated, or no key can be produced, drop the packet and account for it in the reserved `__summary__` report row. Non-initial fragments are classified using IP addresses and protocol because transport ports are unavailable.
