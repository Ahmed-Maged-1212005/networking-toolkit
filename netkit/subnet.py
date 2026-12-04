"""IPv4 subnet arithmetic: CIDR details, VLSM allocation, address conversion."""

from __future__ import annotations

import ipaddress


def parse_network(cidr: str) -> ipaddress.IPv4Network:
    """Parse a CIDR string, rejecting anything that is not IPv4."""
    try:
        return ipaddress.IPv4Network(str(cidr).strip(), strict=False)
    except ValueError as exc:
        raise ValueError(f"invalid IPv4 network '{cidr}': {exc}") from None


def subnet_info(cidr: str) -> dict:
    """Return the facts you need about one subnet.

    /31 and /32 are handled as point-to-point / host routes: every address
    counts as usable there, because the network and broadcast addresses are
    not reserved.
    """
    net = parse_network(cidr)
    total = net.num_addresses
    if net.prefixlen >= 31:
        usable = total
        first_host = net.network_address
        last_host = net.broadcast_address
    else:
        usable = total - 2
        first_host = net.network_address + 1
        last_host = net.broadcast_address - 1

    return {
        "cidr": str(net),
        "network": str(net.network_address),
        "broadcast": str(net.broadcast_address),
        "netmask": str(net.netmask),
        "wildcard": str(net.hostmask),
        "prefix": net.prefixlen,
        "addresses": total,
        "usable_hosts": usable,
        "first_host": str(first_host),
        "last_host": str(last_host),
    }


def _prefix_for_hosts(hosts: int) -> int:
    """Smallest prefix length that still fits ``hosts`` usable addresses."""
    if hosts < 1:
        raise ValueError("host requirement must be at least 1")
    needed_bits = (hosts + 2 - 1).bit_length()  # 2 ** bits >= hosts + 2
    prefix = 32 - needed_bits
    if prefix < 0:
        raise ValueError(f"{hosts} hosts do not fit in a single IPv4 network")
    return prefix


def vlsm(base_cidr: str, host_requirements) -> list:
    """Split ``base_cidr`` into subnets sized for each host requirement.

    Largest requirement first, which is what keeps the small ones from
    fragmenting the space. Returns one dict per requirement, in the order the
    requirements were given.
    """
    base = parse_network(base_cidr)
    pool = [base]
    allocations = []

    ordered = sorted(enumerate(host_requirements), key=lambda item: (-int(item[1]), item[0]))

    for index, hosts in ordered:
        hosts = int(hosts)
        needed = _prefix_for_hosts(hosts)

        position = None
        for pos, candidate in enumerate(pool):
            if candidate.prefixlen <= needed:
                position = pos
                break
        if position is None:
            raise ValueError(f"no room left in {base} for {hosts} hosts")

        while pool[position].prefixlen < needed:
            pool[position:position + 1] = list(pool[position].subnets(prefixlen_diff=1))

        subnet = pool.pop(position)
        info = subnet_info(str(subnet))
        info["index"] = index
        info["requested_hosts"] = hosts
        allocations.append(info)

    allocations.sort(key=lambda item: item["index"])
    return allocations


def ip_details(address: str) -> dict:
    """Binary, hex, class and scope details for a single IPv4 address."""
    try:
        ip = ipaddress.IPv4Address(str(address).strip())
    except ValueError as exc:
        raise ValueError(f"invalid IPv4 address '{address}': {exc}") from None

    octets = [int(part) for part in str(ip).split(".")]
    first = octets[0]
    if first < 128:
        ip_class = "A"
    elif first < 192:
        ip_class = "B"
    elif first < 224:
        ip_class = "C"
    elif first < 240:
        ip_class = "D (multicast)"
    else:
        ip_class = "E (reserved)"

    if ip.is_loopback:
        scope = "loopback"
    elif ip.is_link_local:
        scope = "link-local"
    elif ip.is_private:
        scope = "private (RFC 1918)"
    elif ip.is_multicast:
        scope = "multicast"
    elif ip.is_global:
        scope = "public"
    else:
        scope = "reserved"

    return {
        "address": str(ip),
        "binary": ".".join(format(part, "08b") for part in octets),
        "hex": "0x" + "".join(f"{part:02X}" for part in octets),
        "integer": int(ip),
        "class": ip_class,
        "scope": scope,
        "reverse_dns": ip.reverse_pointer,
    }
