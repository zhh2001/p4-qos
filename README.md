# IPv4 QoS with P4Runtime

This lab runs a P4_16 v1model program on BMv2 `simple_switch_grpc`. [P4Net](https://github.com/zhh2001/p4net) creates the network and an external Go controller programs the switch through P4Runtime. The P4 data plane classifies IPv4 packets, meters each class, marks DSCP by meter color, drops RED packets, and forwards the remaining traffic.

## Topology

```text
                 h3 receiver
                 10.0.3.1/24
                       |
                    3  |
                     [s1]
                    /    \
                 1 /      \ 2
                  /        \
       h1 premium          h2 best effort
       10.0.1.1/24         10.0.2.1/24
```

Switch ports, addresses, and MAC addresses are fixed:

| Host | Switch port | Host MAC | Gateway MAC |
| --- | ---: | --- | --- |
| `h1` | 1 | `02:00:00:00:01:01` | `02:00:00:00:01:fe` |
| `h2` | 2 | `02:00:00:00:02:01` | `02:00:00:00:02:fe` |
| `h3` | 3 | `02:00:00:00:03:01` | `02:00:00:00:03:fe` |

Each host runs in its own Linux network namespace with a static default route and a permanent neighbor entry for its gateway. IPv4 forwarding is disabled inside each host so traffic to unused addresses does not trigger additional forwarding attempts. The controller installs `/24` routes for all three host networks. The switch rewrites both Ethernet addresses. ARP is not handled in P4.

## Classification and marking

`qos_classifier` is a P4Runtime-configurable ternary table. The controller installs these rules:

| Priority | Match | Class | Class ID |
| ---: | --- | --- | ---: |
| 30 | port 1, `10.0.1.0/24` to `10.0.3.0/24`, TCP destination 443 | HIGH | 1 |
| 30 | port 2, `10.0.2.0/24` to `10.0.3.0/24`, UDP destination 5000 | NORMAL | 2 |
| 10 | port 2, `10.0.2.0/24` to `10.0.3.0/24`, other UDP traffic | SCAVENGER | 3 |

A classifier miss selects NORMAL. Classification uses packet fields and table entries; it is not hardcoded as imperative policy in the P4 ingress control.

The color policy is:

| Class | GREEN DSCP | YELLOW DSCP | RED |
| --- | ---: | ---: | --- |
| HIGH | 46 | 10 | drop |
| NORMAL | 0 | 8 | drop |
| SCAVENGER | 8 | 8 | drop |

GREEN packets are forwarded with the preferred class marking. YELLOW packets
are remarked and forwarded. RED packets are dropped.

The IPv4 header declares DSCP and ECN as separate 6-bit and 2-bit fields. Changing DSCP therefore preserves the ECN bits exactly. Tests cover Not-ECT, ECT(1), ECT(0), and CE inputs. Queue-depth congestion marking is not part of this baseline; the data plane never changes ECN.

## Metering and policing

`class_meter` is an indirect v1model packet meter. Meter indexes 1, 2, and 3 belong to HIGH, NORMAL, and SCAVENGER respectively, so token state is class-based rather than per-flow and is independent between classes. Index 0 is unused.

All three meter entries are configured through P4Runtime with these test-friendly parameters:

| Parameter | Value |
| --- | ---: |
| Committed information rate | 5 packets/s |
| Committed burst | 2 packets |
| Peak information rate | 10 packets/s |
| Peak burst | 4 packets |

The tests allow `max(2 / 5, 4 / 10) = 0.4 seconds` for both buckets to refill, plus a 0.1-second margin. BMv2 credits tokens at 100 ms intervals for the peak rate and 200 ms intervals for the committed rate. A burst that spans a refill can use an extra token even when both buckets were full at the start.

The sender uses P4Net's switch launch timestamp to estimate the midpoint between successive 100 ms ticks. It waits after binding the raw socket, then sends all eight packets together. If it wakes more than 25 ms late, it waits for another midpoint before sending any frames. Each burst is sent once. The color test requires exactly two GREEN, two YELLOW, and four RED packets and reports the wake-up delay and send duration on a mismatch. Separate tests check refill and independence between classes.

This is policing, not shaping. The meter classifies packets by rate, after which the policy forwards, remarks, or drops them. It never delays excess packets for later release.

## IPv4 behavior

Forwarded packets have TTL decremented exactly once and receive a recomputed IPv4 header checksum after DSCP and TTL changes. The switch rejects incoming IPv4 checksum failures, TTL values of zero or one, versions other than 4, IHL values other than 5, total lengths below the base header or beyond the received frame, and route misses.

IPv4 options and fragmentation are unsupported. Packets with MF set or a nonzero fragment offset are dropped. IPv4 source and destination addresses, TCP/UDP fields, transport checksums, and payload are otherwise unchanged. A zero UDP checksum remains zero.

## P4Runtime controller

The Go controller uses [`p4runtime-go-controller`](https://github.com/zhh2001/p4runtime-go-controller) for arbitration, pipeline installation, table programming, and meter access. It becomes primary for device ID 1, installs the pipeline, three routes, three classifier entries, the NORMAL default action, and three meter configurations. It then reads back and compares the P4Info, BMv2 device configuration, route entries, classifier entries and default, and every meter entry.

`lab/qos_topology.py` starts P4Net in [external controller mode](https://zhh2001.github.io/p4net/cli/#using-an-external-controller). BMv2 starts with `--no-p4`. The Go controller installs the pipeline built by Make, then checks the switch state. The lab runs the controller again with `--verify-only` for an independent readback before opening the P4Net shell.

## Prerequisites

- Linux 5.4 or newer with root privileges for network namespaces and raw packet sockets
- `p4c-bm2-ss` with P4_16 and v1model support
- BMv2 `simple_switch_grpc`
- Go 1.25 or newer
- Python 3.10 or newer with `venv` and `pip`
- `iproute2`, `procps`, `iputils-ping`, and `ethtool`

Install P4Net and Scapy in the project environment from the repository root.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Make uses the absolute path to `.venv/bin/python` for both local and privileged commands. To use another environment, set `PYTHON` to its Python executable's absolute path.

The lab uses namespaces `h1`, `h2`, `h3`, interfaces `h1-eth0` through `h3-eth0` and `s1-eth1` through `s1-eth3`, P4Runtime at `127.0.0.1:50051`, and Thrift on port 9090. Reserve these resources for one lab or integration test run at a time.

## Build, run, and test

```sh
make build
```

This writes the P4Info, BMv2 JSON, and controller binary under the ignored `build/` directory.

```sh
make run
```

At the `p4net>` prompt, inspect the switch, check the default route, and send a ping.

```text
switches
h1 cmd ip route show default
h1 ping h3
exit
```

`exit` or Ctrl+D stops BMv2 and removes the lab's namespaces, links, and temporary logs. To use different service ports after `make build`, run the lab directly.

```sh
sudo .venv/bin/python -B lab/qos_topology.py --grpc-port 50052 --thrift-port 9091
```

```sh
make test
```

`make test` runs both test targets. `make test-unit` builds the P4 and Go programs, runs Go tests and `go vet`, checks the generated pipeline and burst timing, and compiles the Python sources.

`make test-integration` starts the same P4Net topology as `make run`. The tests send raw frames from the host namespaces and capture outgoing traffic on all three switch ports. Unique payload tokens track classification, DSCP and ECN, GREEN/YELLOW/RED counts, duplicate packets, forwarding fields, checksums, meter refill, class independence, and invalid-packet drops. The suite also checks interface configuration, port conflicts, and cleanup after normal and failed controller runs. Both `make run` and `make test-integration` use `sudo` through the `SUDO` make variable.

```sh
make clean
```

This removes `build/` and Python caches under `lab/` and `tests/`. It leaves the virtual environment intact.

## Limitations

This is a basic QoS reference implementation, not a complete DiffServ policy engine. The markings are a small demonstration policy and do not claim a complete RFC-defined per-hop behavior.

There is no traffic shaping, queue scheduler, priority-queue baseline, queue-depth ECN marking, WFQ, DRR, HTB, hierarchical QoS, per-flow meter or queue state, IPv4 fragmentation, IPv4 options, IPv6, or ARP processing. Priority queue behavior is intentionally outside the implemented and tested baseline.
