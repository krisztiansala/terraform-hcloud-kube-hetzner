#!/usr/bin/env python3
"""Source contract for first-control-plane SSH routing.

The v2 module has no credential-free Terraform fixture harness. This test keeps
the security-sensitive SSH/endpoint split explicit: SSH connections may prefer
private networking, while Kubernetes endpoint/SAN/kubeconfig/ingress fallback
semantics must remain the historical public-first behavior.
"""

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def read(name):
    return (ROOT / name).read_text()


class FirstControlPlaneSshRoutingTest(unittest.TestCase):
    def test_private_ssh_route_is_decoupled_from_kubernetes_endpoints(self):
        errors = []

        def check(condition, message):
            if not condition:
                errors.append(message)

        control_planes = read("control_planes.tf")
        init = read("init.tf")
        kubeconfig = read("kubeconfig.tf")
        output = read("output.tf")

        endpoint_start = control_planes.find("control_plane_default_endpoint_ips = {")
        check(endpoint_start >= 0, "control_plane_default_endpoint_ips local is missing")
        if endpoint_start >= 0:
            endpoint_end = control_planes.find("\n  }", endpoint_start)
            endpoint_block = control_planes[endpoint_start:endpoint_end]
            check(
                "ssh_use_private_network" not in endpoint_block,
                "endpoint IP selection must not depend on ssh_use_private_network",
            )
            positions = [
                endpoint_block.find("v.ipv4_address"),
                endpoint_block.find("v.ipv6_address"),
                endpoint_block.find("v.private_ipv4_address"),
            ]
            check(
                all(pos >= 0 for pos in positions) and positions == sorted(positions),
                "endpoint IP fallback must stay public IPv4, then IPv6, then private IPv4",
            )

        check(
            re.search(
                r"first_control_plane_ip\s*=\s*local\.control_plane_ips\[keys\(local\.control_plane_ips\)\[0\]\]",
                init,
            )
            is not None,
            "first_control_plane_ip must reuse control_plane_ips so SSH honors ssh_use_private_network",
        )
        check(
            re.search(
                r"first_control_plane_endpoint_ip\s*=\s*local\.control_plane_default_endpoint_ips\[keys\(local\.control_plane_default_endpoint_ips\)\[0\]\]",
                init,
            )
            is not None,
            "first_control_plane_endpoint_ip must use the public-first endpoint map",
        )

        first_cp_start = init.find('resource "terraform_data" "first_control_plane"')
        first_cp_end = init.find("\n}\nmoved {", first_cp_start)
        check(first_cp_start >= 0 and first_cp_end > first_cp_start, "first control-plane resource not found")
        if first_cp_start >= 0 and first_cp_end > first_cp_start:
            first_cp_block = init[first_cp_start:first_cp_end]
            tls_windows = [
                first_cp_block[match.start() : match.start() + 300]
                for match in re.finditer(r"tls-san\s*=", first_cp_block)
            ]
            check(tls_windows, "first control-plane tls-san block not found")
            check(
                any("local.first_control_plane_endpoint_ip" in window for window in tls_windows),
                "tls-san must use first_control_plane_endpoint_ip",
            )
            check(
                all("local.first_control_plane_ip" not in window for window in tls_windows),
                "tls-san must not use the SSH routing IP",
            )

        server_start = kubeconfig.find("kubeconfig_server_address =")
        server_end = kubeconfig.find("kubeconfig_external", server_start)
        check(server_start >= 0 and server_end > server_start, "kubeconfig_server_address local not found")
        if server_start >= 0 and server_end > server_start:
            server_block = kubeconfig[server_start:server_end]
            check(
                "local.first_control_plane_endpoint_ip" in server_block,
                "kubeconfig fallback endpoint must use first_control_plane_endpoint_ip",
            )
            check(
                "local.first_control_plane_ip" not in server_block,
                "kubeconfig fallback endpoint must not use the SSH routing IP",
            )
        check(
            re.search(r"host\s*=\s*can\(ipv6\(local\.first_control_plane_ip\)\)", kubeconfig) is not None,
            "kubeconfig fetching must still SSH through first_control_plane_ip",
        )

        ingress_match = re.search(
            r'output "ingress_public_ipv4"\s*\{(?P<body>.*?)\n\}',
            output,
            re.S,
        )
        check(ingress_match is not None, "ingress_public_ipv4 output not found")
        if ingress_match:
            ingress_block = ingress_match.group("body")
            check(
                "local.first_control_plane_endpoint_ip" in ingress_block,
                "ingress fallback must use first_control_plane_endpoint_ip",
            )
            check(
                "local.first_control_plane_ip" not in ingress_block,
                "ingress fallback must not use the SSH routing IP",
            )

        self.assertEqual([], errors)


if __name__ == "__main__":
    unittest.main()
