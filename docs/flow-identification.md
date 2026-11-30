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
| Non-IP Ethernet | Link type, PCAPNG section ID, interface ID, source MAC, destination MAC, EtherType |

Detector order: TCP, UDP, other IP protocol, Ethernet. Ethernet flow keys retain link-type/interface context and are directional as well.

## Unclassifiable packets

If transport decoding fails but the IP header is valid, classify the packet by IP addresses and protocol. If the IP header is invalid but a valid Ethernet header remains, fall back to directional MAC endpoints and EtherType. Snaplen-truncated records can still receive a transport or IP key if the needed headers are complete. Drop only packets for which no validated flow layer is available, and account for them in the reserved `__summary__` report row. Non-initial fragments use IP addresses and the encapsulated protocol because transport ports are unavailable.
