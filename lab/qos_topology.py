"""Run the IPv4 QoS lab with P4Net and the external Go controller."""

import argparse
import os
import signal
import socket
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

from p4net import Network
from p4net.cli import P4NetShell
from p4net.runtime import BMv2StartupError, P4NetError
from p4net.topo import Topology


DEVICE_ID = 1
DEFAULT_GRPC_PORT = 50051
DEFAULT_THRIFT_PORT = 9090
BUILD = Path(__file__).resolve().parents[1] / "build"
CONTROLLER = BUILD / "qos-controller"
P4INFO = BUILD / "qos.p4info.txtpb"
DEVICE_CONFIG = BUILD / "qos.json"

HOSTS = {
    "h1": {
        "ip": "10.0.1.1/24",
        "mac": "02:00:00:00:01:01",
        "gateway_ip": "10.0.1.254",
        "gateway_mac": "02:00:00:00:01:fe",
        "port": 1,
    },
    "h2": {
        "ip": "10.0.2.1/24",
        "mac": "02:00:00:00:02:01",
        "gateway_ip": "10.0.2.254",
        "gateway_mac": "02:00:00:00:02:fe",
        "port": 2,
    },
    "h3": {
        "ip": "10.0.3.1/24",
        "mac": "02:00:00:00:03:01",
        "gateway_ip": "10.0.3.254",
        "gateway_mac": "02:00:00:00:03:fe",
        "port": 3,
    },
}


def build_topology(grpc_port=DEFAULT_GRPC_PORT, thrift_port=DEFAULT_THRIFT_PORT):
    topology = Topology()
    switch = topology.add_switch(
        "s1",
        device_id=DEVICE_ID,
        grpc_port=grpc_port,
        thrift_port=thrift_port,
        log_level="warn",
    )
    for name, config in HOSTS.items():
        host = topology.add_host(
            name,
            ip=config["ip"],
            mac=config["mac"],
            default_route=config["gateway_ip"],
        )
        topology.add_link(
            host,
            switch,
            port_a=0,
            port_b=config["port"],
            mac_b=config["gateway_mac"],
        )
    return topology


def _check_resources(topology):
    existing = {name for _, name in socket.if_nameindex()}
    for link in topology.links:
        for endpoint in (link.a, link.b):
            if endpoint.iface_name in existing:
                raise RuntimeError(f"interface {endpoint.iface_name} already exists")

    switch = topology.switches["s1"]
    for address in (("127.0.0.1", switch.grpc_port), ("0.0.0.0", switch.thrift_port)):
        with socket.socket() as probe:
            try:
                probe.bind(address)
            except OSError as error:
                raise RuntimeError(
                    f"cannot bind {address[0]}:{address[1]}: {error}"
                ) from error


def _offload_command(interface):
    command = ["ethtool", "-K", interface]
    for feature in ("rx", "tx", "sg", "tso", "gso", "gro", "lro"):
        command.extend((feature, "off"))
    return command


def _configure_interfaces(net):
    for name, config in HOSTS.items():
        host = net.host(name)
        interface = f"{name}-eth0"
        # A host forwarding packets to unused addresses can generate ICMP
        # errors that consume the switch's NORMAL meter.
        host.exec(["sysctl", "-qw", "net.ipv4.ip_forward=0"], timeout=5)
        host.exec(_offload_command(interface), timeout=5, capture_output=True)
        subprocess.run(
            _offload_command(f"s1-eth{config['port']}"),
            timeout=5,
            check=True,
            capture_output=True,
        )
        host.exec(
            [
                "ip",
                "neigh",
                "replace",
                config["gateway_ip"],
                "lladdr",
                config["gateway_mac"],
                "nud",
                "permanent",
                "dev",
                interface,
            ],
            timeout=5,
        )


@contextmanager
def qos_network(grpc_port=DEFAULT_GRPC_PORT, thrift_port=DEFAULT_THRIFT_PORT):
    if os.geteuid() != 0:
        raise PermissionError("P4Net requires root privileges")
    topology = build_topology(grpc_port, thrift_port)
    _check_resources(topology)
    with tempfile.TemporaryDirectory(prefix="p4-qos-") as directory:
        log_dir = Path(directory)
        try:
            with Network(topology, external_controller=True, log_dir=log_dir) as net:
                _configure_interfaces(net)
                yield net
        except BMv2StartupError as error:
            log = log_dir / "s1.log"
            if log.is_file():
                detail = log.read_text(encoding="utf-8", errors="replace").strip()
                raise RuntimeError(f"{error}\n{detail}") from error
            raise


def program(
    net,
    controller=CONTROLLER,
    p4info=P4INFO,
    device_config=DEVICE_CONFIG,
    *,
    verify_only=False,
):
    switch = net.switch("s1").bmv2
    if not switch.is_running():
        raise RuntimeError("switch is not running")
    command = [
        str(Path(controller).resolve()),
        "--address",
        switch.grpc_address,
        "--device-id",
        str(switch.device_id),
        "--p4info",
        str(Path(p4info).resolve()),
        "--device-config",
        str(Path(device_config).resolve()),
    ]
    if verify_only:
        command.append("--verify-only")
    result = subprocess.run(
        command,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
    )
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(f"controller exited with status {result.returncode}: {detail}")
    return result.stdout.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--controller", type=Path, default=CONTROLLER)
    parser.add_argument("--p4info", type=Path, default=P4INFO)
    parser.add_argument("--device-config", type=Path, default=DEVICE_CONFIG)
    parser.add_argument("--grpc-port", type=int, default=DEFAULT_GRPC_PORT)
    parser.add_argument("--thrift-port", type=int, default=DEFAULT_THRIFT_PORT)
    args = parser.parse_args()

    def terminate(signum, _frame):
        # The interactive shell treats KeyboardInterrupt as command cancellation.
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, terminate)
    try:
        with qos_network(args.grpc_port, args.thrift_port) as net:
            paths = (args.controller, args.p4info, args.device_config)
            print(program(net, *paths), flush=True)
            print(program(net, *paths, verify_only=True), flush=True)
            P4NetShell(net, history_file=net.log_dir / "history").run()
    except KeyboardInterrupt:
        raise SystemExit(128 + signal.SIGINT) from None
    except (OSError, P4NetError, RuntimeError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error)) from error


if __name__ == "__main__":
    main()
