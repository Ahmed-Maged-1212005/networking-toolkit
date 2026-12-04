"""Command line front end: netkit subnet | vlsm | scan | convert."""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys

from . import __version__
from .scan import grab_banner, parse_ports, scan_host
from .subnet import ip_details, subnet_info, vlsm


def _print_table(row: dict) -> None:
    width = max(len(key) for key in row)
    for key, value in row.items():
        print(f"  {key.ljust(width)}  {value}")


def cmd_subnet(args) -> int:
    info = subnet_info(args.cidr)
    if args.json:
        print(json.dumps(info, indent=2))
        return 0
    print(f"Subnet {info['cidr']}")
    _print_table(info)
    return 0


def cmd_vlsm(args) -> int:
    hosts = [int(part) for part in args.hosts.split(",") if part.strip()]
    allocations = vlsm(args.cidr, hosts)
    if args.json:
        print(json.dumps(allocations, indent=2))
        return 0
    header = f"{'subnet':<20}{'mask':<18}{'first host':<16}{'last host':<16}{'usable':>7}"
    print(header)
    print("-" * len(header))
    for item in allocations:
        print(
            f"{item['cidr']:<20}{item['netmask']:<18}{item['first_host']:<16}"
            f"{item['last_host']:<16}{item['usable_hosts']:>7}"
        )
    return 0


def cmd_scan(args) -> int:
    ports = parse_ports(args.ports)
    hosts = []
    for target in args.targets:
        if "/" in target:
            network = ipaddress.IPv4Network(target, strict=False)
            if network.num_addresses > 4096:
                print(f"{target} is too large; scan a /20 or smaller", file=sys.stderr)
                return 2
            hosts.extend(str(host) for host in network.hosts())
        else:
            hosts.append(target)

    findings = []
    for host in hosts:
        open_ports = scan_host(host, ports, timeout=args.timeout)
        if open_ports:
            findings.append({"host": host, "open": open_ports})
            if not args.json:
                print(f"{host}")
                for entry in open_ports:
                    line = f"  {entry['port']:>5}/tcp  {entry['service']}"
                    if args.banner:
                        banner = grab_banner(host, entry["port"])
                        line += f"  {banner}" if banner else ""
                    print(line)

    if args.json:
        print(json.dumps(findings, indent=2))
    elif not findings:
        print("no open ports found on the scanned ports")
    return 0


def cmd_convert(args) -> int:
    details = ip_details(args.address)
    if args.json:
        print(json.dumps(details, indent=2))
        return 0
    _print_table(details)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netkit",
        description="IPv4 subnetting, VLSM planning and TCP port scanning.",
    )
    parser.add_argument("--version", action="version", version=f"netkit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_subnet = sub.add_parser("subnet", help="details for one CIDR block")
    p_subnet.add_argument("cidr")
    p_subnet.add_argument("--json", action="store_true")
    p_subnet.set_defaults(func=cmd_subnet)

    p_vlsm = sub.add_parser("vlsm", help="split a block by host requirements")
    p_vlsm.add_argument("cidr")
    p_vlsm.add_argument("hosts", help="comma separated host counts, e.g. 50,20,10,5")
    p_vlsm.add_argument("--json", action="store_true")
    p_vlsm.set_defaults(func=cmd_vlsm)

    p_scan = sub.add_parser("scan", help="TCP connect scan of hosts or one CIDR")
    p_scan.add_argument("targets", nargs="+", help="IPs or a single CIDR such as 192.168.1.0/24")
    p_scan.add_argument("-p", "--ports", default="22,80,443",
                        help="ports, e.g. 22,80,8000-8100 (default 22,80,443)")
    p_scan.add_argument("--timeout", type=float, default=0.5)
    p_scan.add_argument("--banner", action="store_true", help="try to read a service banner")
    p_scan.add_argument("--json", action="store_true")
    p_scan.set_defaults(func=cmd_scan)

    p_convert = sub.add_parser("convert", help="binary / hex / class for an address")
    p_convert.add_argument("address")
    p_convert.add_argument("--json", action="store_true")
    p_convert.set_defaults(func=cmd_convert)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
