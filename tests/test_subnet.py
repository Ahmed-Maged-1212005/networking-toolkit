import unittest

from netkit.scan import parse_ports
from netkit.subnet import ip_details, subnet_info, vlsm


class SubnetInfoTests(unittest.TestCase):
    def test_slash_26(self):
        info = subnet_info("192.168.10.0/26")
        self.assertEqual(info["network"], "192.168.10.0")
        self.assertEqual(info["broadcast"], "192.168.10.63")
        self.assertEqual(info["netmask"], "255.255.255.192")
        self.assertEqual(info["wildcard"], "0.0.0.63")
        self.assertEqual(info["usable_hosts"], 62)
        self.assertEqual(info["first_host"], "192.168.10.1")
        self.assertEqual(info["last_host"], "192.168.10.62")

    def test_host_bits_are_cleared(self):
        self.assertEqual(subnet_info("10.1.2.3/24")["network"], "10.1.2.0")

    def test_slash_30_has_two_hosts(self):
        self.assertEqual(subnet_info("172.16.0.0/30")["usable_hosts"], 2)

    def test_slash_31_counts_both_addresses(self):
        info = subnet_info("10.0.0.0/31")
        self.assertEqual(info["usable_hosts"], 2)
        self.assertEqual(info["first_host"], "10.0.0.0")
        self.assertEqual(info["last_host"], "10.0.0.1")

    def test_rejects_bad_input(self):
        with self.assertRaises(ValueError):
            subnet_info("192.168.1.0/33")
        with self.assertRaises(ValueError):
            subnet_info("not-an-address")


class VlsmTests(unittest.TestCase):
    def test_allocations_are_sized_and_do_not_overlap(self):
        result = vlsm("192.168.1.0/24", [50, 20, 10, 5])
        self.assertEqual([item["requested_hosts"] for item in result], [50, 20, 10, 5])
        self.assertEqual([item["prefix"] for item in result], [26, 27, 28, 29])
        for item in result:
            self.assertGreaterEqual(item["usable_hosts"], item["requested_hosts"])

        networks = [item["cidr"] for item in result]
        self.assertEqual(len(networks), len(set(networks)))
        self.assertEqual(networks[0], "192.168.1.0/26")
        self.assertEqual(networks[1], "192.168.1.64/27")

    def test_largest_first_keeps_order_of_answers(self):
        result = vlsm("10.0.0.0/24", [10, 100, 10])
        self.assertEqual(result[1]["requested_hosts"], 100)
        self.assertEqual(result[1]["prefix"], 25)
        self.assertEqual([item["index"] for item in result], [0, 1, 2])

    def test_rejects_oversized_request(self):
        with self.assertRaises(ValueError):
            vlsm("192.168.1.0/28", [100])


class IpDetailTests(unittest.TestCase):
    def test_private_address(self):
        details = ip_details("192.168.1.10")
        self.assertEqual(details["binary"], "11000000.10101000.00000001.00001010")
        self.assertEqual(details["hex"], "0xC0A8010A")
        self.assertEqual(details["class"], "C")
        self.assertEqual(details["scope"], "private (RFC 1918)")
        self.assertEqual(details["reverse_dns"], "10.1.168.192.in-addr.arpa")

    def test_public_address(self):
        self.assertEqual(ip_details("8.8.8.8")["scope"], "public")


class PortParserTests(unittest.TestCase):
    def test_ranges_and_singles(self):
        self.assertEqual(parse_ports("22,80,8000-8002"), [22, 80, 8000, 8001, 8002])

    def test_rejects_out_of_range(self):
        with self.assertRaises(ValueError):
            parse_ports("70000")


if __name__ == "__main__":
    unittest.main()
