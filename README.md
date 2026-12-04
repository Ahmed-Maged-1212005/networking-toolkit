# networking-toolkit

Small IPv4 and network tools I wrote while studying for the CCNA. Pure Python 3
standard library, no dependencies, so it runs anywhere Python runs.

```text
netkit subnet 192.168.10.0/26        # network, mask, wildcard, usable range
netkit vlsm 192.168.1.0/24 50,20,10  # plan subnets from host requirements
netkit scan 192.168.1.0/24 -p 22,80,443,3389
netkit convert 192.168.1.10          # binary, hex, class, scope
```

## Why

Subnetting is the part of CCNA that is easy to follow on paper and easy to get
wrong in your head. I wrote these to check my own answers: give it the block and
it prints the network address, broadcast, wildcard mask, first and last usable
host. `vlsm` does the same thing backwards, from a list of host counts.

## What is in it

| File | What it does |
| --- | --- |
| `netkit/subnet.py` | CIDR details, VLSM allocation, address conversion |
| `netkit/scan.py` | threaded TCP connect scan, port list parser, banner grab |
| `netkit/cli.py` | the `netkit` command |

## Install and run

```bash
git clone https://github.com/Ahmed-Maged-1212005/networking-toolkit.git
cd networking-toolkit
python3 -m netkit subnet 10.0.0.0/22
python3 -m netkit vlsm 172.16.0.0/24 100,50,20,10,2
```

Example output:

```text
$ python3 -m netkit subnet 192.168.10.0/26
Subnet 192.168.10.0/26
  cidr            192.168.10.0/26
  network         192.168.10.0
  broadcast       192.168.10.63
  netmask         255.255.255.192
  wildcard        0.0.0.63
  prefix          26
  addresses       64
  usable_hosts    62
  first_host      192.168.10.1
  last_host       192.168.10.62
```

```text
$ python3 -m netkit vlsm 192.168.1.0/24 50,20,10,5
subnet              mask              first host      last host        usable
-----------------------------------------------------------------------------
192.168.1.0/26      255.255.255.192   192.168.1.1     192.168.1.62          62
192.168.1.64/27     255.255.255.224   192.168.1.65    192.168.1.94          30
192.168.1.96/28     255.255.255.240   192.168.1.97    192.168.1.110         14
192.168.1.112/29    255.255.255.248   192.168.1.113   192.168.1.118          6
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Notes and limits

- IPv4 only. `ipaddress` does the bit maths; the VLSM planner is mine.
- `/31` and `/32` are treated as point-to-point / host routes, so both addresses
  count as usable there.
- `scan` is a TCP connect scan: no root needed, and it is noisy by design. Only
  point it at networks you own or have written permission to test.

Written by Ahmed Maged.
