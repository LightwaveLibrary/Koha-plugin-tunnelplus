"""Tests for the parts of tunnelplus-helper that don't need root or WireGuard.
Run from the repository root: python3 -m unittest discover -s helper/tests
"""
import importlib.machinery
import importlib.util
import ipaddress
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PATH = os.path.join(HERE, "..", "tunnelplus-helper")
loader = importlib.machinery.SourceFileLoader("tunnelplus_helper", PATH)
spec = importlib.util.spec_from_loader("tunnelplus_helper", loader)
h = importlib.util.module_from_spec(spec)
loader.exec_module(h)

KEY_A = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
KEY_B = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="


class Names(unittest.TestCase):
    def test_short_names_stay_readable(self):
        self.assertEqual(h.iface_name("library"), "tp-library")

    def test_long_names_fit_linux_limit(self):
        a = h.iface_name("springfield-public-library")
        b = h.iface_name("springfield-county-library")
        self.assertLessEqual(len(a), 15)
        self.assertNotEqual(a, b)

    def test_matches_perl_version(self):
        perl = ("use Koha::Plugin::Pro::Koha::TunnelPlus::Net qw(iface_name);"
                "print iface_name($_), qq{\\n} for @ARGV")
        plugin = os.path.join(HERE, "..", "..", "plugin")
        names = ["library", "springfield-public-library", "a" * 63]
        try:
            out = subprocess.run(["perl", "-I" + plugin, "-I" + os.path.join(plugin, "t", "lib"), "-e", perl] + names,
                                 capture_output=True, text=True, check=True).stdout.split()
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("perl not available")
        self.assertEqual(out, [h.iface_name(n) for n in names])


class Validation(unittest.TestCase):
    def test_keys(self):
        self.assertTrue(h.valid_key(KEY_A))
        self.assertFalse(h.valid_key("not a key"))
        self.assertFalse(h.valid_key(KEY_A[:-2] + "B="))  # padding bits must be zero
        self.assertFalse(h.valid_key(None))

    def test_ports(self):
        self.assertEqual(h.check_port(51820), 51820)
        self.assertEqual(h.check_port("51820"), 51820)
        for bad in (80, 70000, "x", True, None):
            with self.assertRaises(h.Fail):
                h.check_port(bad)

    def test_subnets(self):
        self.assertEqual(str(h.check_subnet("10.66.0.0/24")), "10.66.0.0/24")
        for bad in ("10.66.0.5/24", "8.8.8.0/24", "10.0.0.0/8", "10.66.0.0/30", "nope", None):
            with self.assertRaises(h.Fail):
                h.check_subnet(bad)

    def test_hosts(self):
        self.assertTrue(h.valid_host("vpn.example.org"))
        self.assertTrue(h.valid_host("203.0.113.5"))
        self.assertFalse(h.valid_host("vpn.example.org; rm -rf /"))
        self.assertFalse(h.valid_host("localhost"))


class Peers(unittest.TestCase):
    net = ipaddress.IPv4Network("10.66.0.0/24")

    def test_good_list(self):
        out = h.check_peers([{"public_key": KEY_A, "ip": "10.66.0.2", "label": "Front desk\n[Peer]"},
                             {"public_key": KEY_B, "ip": "10.66.0.3"}], self.net)
        self.assertEqual(len(out), 2)
        self.assertNotIn("\n", out[0]["label"])
        self.assertNotIn("[", out[0]["label"])

    def test_rejects(self):
        cases = [
            [{"public_key": KEY_A, "ip": "10.67.0.2"}],                      # other subnet
            [{"public_key": KEY_A, "ip": "10.66.0.1"}],                      # the server
            [{"public_key": KEY_A, "ip": "10.66.0.255"}],                    # broadcast
            [{"public_key": KEY_A, "ip": "10.66.0.2"}, {"public_key": KEY_A, "ip": "10.66.0.3"}],
            [{"public_key": KEY_A, "ip": "10.66.0.2"}, {"public_key": KEY_B, "ip": "10.66.0.2"}],
            [{"public_key": "x", "ip": "10.66.0.2"}],
            [{"public_key": KEY_A, "ip": "10.66.0.2", "preshared_key": "x"}],
            "not a list",
        ]
        for c in cases:
            with self.assertRaises(h.Fail, msg=repr(c)):
                h.check_peers(c, self.net)


class Config(unittest.TestCase):
    def test_render(self):
        reg = {"subnet": "10.66.0.0/24", "listen_port": 51820}
        conf = h.render_conf("library", reg, [{"public_key": KEY_A, "ip": "10.66.0.2", "label": "Desk"}], KEY_B)
        self.assertIn("Address = 10.66.0.1/24", conf)
        self.assertIn("ListenPort = 51820", conf)
        self.assertIn("PrivateKey = " + KEY_B, conf)
        self.assertIn("AllowedIPs = 10.66.0.2/32", conf)
        self.assertIn("SaveConfig = false", conf)


class Removal(unittest.TestCase):
    """Deleting the plugin must leave the server as it was before install.sh."""

    def setUp(self):
        import tempfile
        self.tmp = tempfile.mkdtemp()
        j = lambda *p: os.path.join(self.tmp, *p)
        self.saved = {k: getattr(h, k) for k in ("ETC", "INSTANCES", "STATE", "WG_DIR", "SELF", "SUDOERS_DIR", "VAR", "UNIT_DIR", "run", "iface_up")}
        h.VAR, h.UNIT_DIR = j("var", "tunnelplus"), j("etc", "systemd")
        h.ETC, h.INSTANCES, h.STATE = j("etc", "tunnelplus"), j("etc", "tunnelplus", "instances"), j("etc", "tunnelplus", "state.json")
        h.WG_DIR, h.SELF, h.SUDOERS_DIR = j("etc", "wireguard"), j("sbin", "tunnelplus-helper"), j("etc", "sudoers.d")
        for d in (h.INSTANCES, h.WG_DIR, h.SUDOERS_DIR, j("sbin"), h.UNIT_DIR):
            os.makedirs(d)
        for u in h.TIMER_UNITS:
            open(os.path.join(h.UNIT_DIR, u), "w").close()
        self.calls = []
        h.run = lambda args, stdin=None, check=True: (self.calls.append(args), subprocess.CompletedProcess(args, 0, "", ""))[1]
        h.iface_up = lambda iface: False
        open(h.SELF, "w").close()
        with open(h.STATE, "w") as f:
            f.write('{"installed_packages": ["wireguard-tools"], "created_wg_dir": true}')

    def tearDown(self):
        import shutil
        for k, v in self.saved.items():
            setattr(h, k, v)
        shutil.rmtree(self.tmp)

    def add_instance(self, name):
        os.makedirs(h.var_dir(name), exist_ok=True)
        open(os.path.join(h.var_dir(name), "sessions.json"), "w").close()
        with open(h.registry_path(name), "w") as f:
            f.write('{"enabled": true, "listen_port": 51820, "subnet": "10.66.0.0/24"}')
        open(os.path.join(h.SUDOERS_DIR, "tunnelplus-" + name), "w").close()
        open(h.conf_path(name), "w").close()
        open(h.key_path(name), "w").close()

    def test_needs_confirmation(self):
        self.add_instance("library")
        with self.assertRaises(h.Fail):
            h.cmd_uninstall("library", {})
        self.assertTrue(os.path.exists(h.conf_path("library")))

    def test_last_instance_removes_everything(self):
        self.add_instance("library")
        out = h.cmd_uninstall("library", {"confirm": "library"})
        self.assertTrue(out["last_instance"])
        for p in (h.conf_path("library"), h.key_path("library"), h.ETC, h.SELF, h.WG_DIR, h.VAR,
                  os.path.join(h.SUDOERS_DIR, "tunnelplus-library"), os.path.join(h.UNIT_DIR, "tunnelplus-collect.timer")):
            self.assertFalse(os.path.exists(p), p)
        self.assertTrue(any(any("dpkg" in x for x in a) and "wireguard-tools" in a for a in self.calls), "package removed")
        self.assertTrue(any(a[:3] == [h.SYSTEMCTL, "disable", "--now"] for a in self.calls), "service disabled")

    def test_other_instances_keep_the_helper(self):
        self.add_instance("library")
        self.add_instance("county")
        out = h.cmd_uninstall("library", {"confirm": "library"})
        self.assertFalse(out["last_instance"])
        self.assertFalse(os.path.exists(h.conf_path("library")))
        self.assertTrue(os.path.exists(h.conf_path("county")))
        self.assertTrue(os.path.exists(h.SELF))
        self.assertTrue(os.path.exists(os.path.join(h.SUDOERS_DIR, "tunnelplus-county")))
        self.assertTrue(os.path.exists(h.var_dir("county")), "other instance's logs kept")
        self.assertFalse(os.path.exists(h.var_dir("library")))
        self.assertTrue(os.path.exists(os.path.join(h.UNIT_DIR, "tunnelplus-collect.timer")), "timer kept for others")
        self.assertFalse(any(any("dpkg" in x for x in a) for a in self.calls))

    def test_keeps_wireguard_if_something_else_uses_it(self):
        self.add_instance("library")
        open(os.path.join(h.WG_DIR, "wg0.conf"), "w").close()
        h.cmd_uninstall("library", {"confirm": "library"})
        self.assertFalse(any(any("dpkg" in x for x in a) for a in self.calls))
        self.assertTrue(os.path.exists(os.path.join(h.WG_DIR, "wg0.conf")))

    def test_stop_keeps_config_and_start_restores(self):
        self.add_instance("library")
        h.cmd_stop("library", {})
        self.assertTrue(os.path.exists(h.conf_path("library")))
        self.assertTrue(h.load_registry("library")["stopped"])
        out = h.cmd_start("library", {})
        self.assertTrue(out["started"])
        self.assertNotIn("stopped", h.load_registry("library"))


class Access(unittest.TestCase):
    """Staff interface through the tunnel: DNS, firewall, UFW, reachability checks."""

    REQ = {"staff_host": "Staff.Example.org", "staff_ports": [443, 80], "staff_tls": True, "vpn_dns": True,
           "upstream_dns": [], "extra_networks": [], "full_tunnel": False}

    def reg(self, **over):
        req = dict(self.REQ, **over)
        return {"subnet": "10.66.0.0/16", "listen_port": 51820, "access": h.check_access(req)}

    def test_validation(self):
        a = h.check_access(self.REQ)
        self.assertEqual(a["staff_host"], "staff.example.org")
        self.assertEqual(a["staff_ports"], [80, 443])
        for bad in ({"staff_host": "not a host"}, {"staff_ports": [0]}, {"staff_ports": [True]},
                    {"staff_ports": [1, 2, 3, 4, 5]}, {"upstream_dns": ["8.8.8"]}, {"extra_networks": ["10.0.0.0/33"]},
                    {"staff_ports": "443"}):
            with self.assertRaises(h.Fail, msg=bad):
                h.check_access(dict(self.REQ, **bad))
        self.assertFalse(h.check_access(dict(self.REQ, staff_host=None))["vpn_dns"], "no DNS without a name to answer")

    def test_split_tunnel_firewall(self):
        nft = h.render_nft("library", self.reg())
        self.assertIn('iifname "tp-library" ip daddr 10.66.0.1 tcp dport { 53, 80, 443 } accept', nft)
        self.assertIn('iifname "tp-library" ip daddr 10.66.0.1 udp dport 53 accept', nft)
        self.assertIn('iifname "tp-library" oifname "tp-library" drop', nft, "devices can't reach each other")
        self.assertTrue(nft.rstrip().endswith("}"))
        self.assertNotIn("masquerade", nft)
        self.assertNotIn('!= "tp-*"', nft)
        # Every rule only matches this interface: other instances and the server are untouched.
        for line in nft.splitlines():
            if line.strip().endswith(("accept", "drop")) and "policy" not in line:
                self.assertIn('"tp-library"', line)

    def test_full_tunnel_and_extra_networks(self):
        nft = h.render_nft("library", self.reg(full_tunnel=True, extra_networks=["192.168.10.7/24"]))
        self.assertIn('ip daddr { 192.168.10.0/24 } accept', nft)
        self.assertIn('oifname != "tp-*" accept', nft, "full tunnel goes out, but never into another instance's VPN")
        self.assertIn('ip saddr 10.66.0.0/16 oifname != "tp-library" masquerade', nft)

    def test_firewall_syntax(self):
        if os.geteuid() != 0 or not os.access(h.NFT, os.X_OK):
            self.skipTest("needs root and nft")
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".nft") as f:
            f.write(h.render_nft("library", self.reg(full_tunnel=True, extra_networks=["192.168.10.0/24"])))
            f.flush()
            r = subprocess.run([h.NFT, "-c", "-f", f.name], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_conf_loads_firewall_with_interface(self):
        conf = h.render_conf("library", self.reg(), [], KEY_B)
        if os.access(h.NFT, os.X_OK):
            self.assertIn("PostUp = %s -f %s || true" % (h.NFT, h.nft_path("library")), conf)
            self.assertIn("PostDown = %s delete table inet tunnelplus_tp_library" % h.NFT, conf)
        self.assertNotIn("PostUp", h.render_conf("library", {"subnet": "10.66.0.0/16", "listen_port": 1}, [], KEY_B))

    def test_dns_config(self):
        dns = h.render_dns("library", self.reg(upstream_dns=["9.9.9.9"]))
        self.assertIn("listen-address=10.66.0.1", dns)
        self.assertIn("bind-dynamic", dns, "never binds 0.0.0.0, so it can't clash with systemd-resolved or other instances")
        self.assertIn("host-record=staff.example.org,10.66.0.1", dns)
        self.assertIn("local=/staff.example.org/", dns, "nothing about the staff name is forwarded, IPv6 included")
        self.assertIn("local-ttl=300", dns, "answers are cached, so clients don't keep asking other resolvers")
        self.assertIn("no-resolv\nserver=9.9.9.9", dns)

    def test_dns_answers(self):
        if os.geteuid() != 0 or not os.access(h.DNSMASQ, os.X_OK):
            self.skipTest("needs root and dnsmasq")
        import tempfile
        import time as _t
        with tempfile.NamedTemporaryFile("w", suffix=".conf") as f:
            f.write(h.render_dns("library", self.reg()).replace("listen-address=10.66.0.1", "listen-address=127.0.0.3")
                    .replace("port=53", "port=5399") + "no-resolv\nserver=192.0.2.1\n")
            f.flush()
            p = subprocess.Popen([h.DNSMASQ, "--keep-in-foreground", "--conf-file=" + f.name],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(20):
                    try:
                        rcode, ips = h.dns_query("127.0.0.3", "STAFF.example.org", port=5399, timeout=0.5)
                        break
                    except OSError:
                        _t.sleep(0.2)
                self.assertEqual(ips, ["10.66.0.1"])
                self.assertEqual(h.dns_query("127.0.0.3", "mask.icloud.com", port=5399)[0], 3,
                                 "iCloud Private Relay told to stay off on the VPN (NXDOMAIN)")
                self.assertEqual(h.dns_query("127.0.0.3", "use-application-dns.net", port=5399)[0], 3,
                                 "Firefox's automatic DNS over HTTPS told to stay off")
                self.assertEqual(h.dns_query("127.0.0.3", "staff.example.org", port=5399, qtype=28), (0, []),
                                 "no IPv6 answer: browsers can't go around the VPN over IPv6")
            finally:
                p.terminate()
                p.wait()

    def test_probe_staff(self):
        import http.server
        import threading
        srv = http.server.HTTPServer(("127.0.0.1", 0), http.server.SimpleHTTPRequestHandler)
        srv.RequestHandlerClass.log_message = lambda *a: None
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        port = srv.server_address[1]
        try:
            self.assertEqual(h.probe_staff("127.0.0.1", "staff.example.org", port, False)[0], "ok")
            self.assertEqual(h.probe_staff("127.0.0.1", "staff.example.org", port, True, timeout=2)[0], "notls",
                             "plain HTTP where HTTPS is expected: the WAF has the certificate, not the server")
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(h.probe_staff("127.0.0.1", "staff.example.org", port, False, timeout=1)[0], "refused")

    def test_missing_firewall_is_reloaded_by_the_checks(self):
        import tempfile
        saved = (h.run, h.iface_up, h.ETC, h.ufw_active)
        tmp = tempfile.mkdtemp()
        calls = []

        def fake_run(args, stdin=None, check=True):
            calls.append(args)
            missing = args[1:3] == ["list", "table"] and not any(c[1:2] == ["-f"] for c in calls)
            return subprocess.CompletedProcess(args, 1 if missing else 0, "", "Error: No such file or directory" if missing else "")
        h.run, h.iface_up, h.ETC, h.ufw_active = fake_run, (lambda i: True), tmp, (lambda: False)
        try:
            reg = self.reg(vpn_dns=False)
            os.makedirs(os.path.dirname(h.nft_path("library")))
            open(h.nft_path("library"), "w").close()
            checks = []
            h.access_checks("library", reg, lambda *a, **k: checks.append(a))
            fw = [c for c in checks if c[0] == "vpn_firewall"][0]
            if os.access(h.NFT, os.X_OK):
                self.assertEqual(fw[1], "ok")
                self.assertIn([h.NFT, "-f", h.nft_path("library")], calls)
        finally:
            h.run, h.iface_up, h.ETC, h.ufw_active = saved

    def test_ufw_rules_follow_settings(self):
        saved = (h.run, h.ufw_active)
        calls = []
        h.run = lambda args, stdin=None, check=True: (calls.append(args), subprocess.CompletedProcess(args, 0, "", ""))[1]
        h.ufw_active = lambda: True
        try:
            reg = self.reg()
            h.sync_ufw("library", reg, h.wanted_ufw_rules(reg))
            self.assertIn([h.UFW, "allow", "in", "on", "tp-library", "to", "10.66.0.1", "port", "443", "proto", "tcp",
                           "comment", "Koha TunnelPlus library"], calls)
            self.assertEqual(len(calls), 4)    # 80, 443, DNS over UDP and TCP
            calls.clear()
            reg["access"]["vpn_dns"] = False
            h.sync_ufw("library", reg, h.wanted_ufw_rules(reg))
            self.assertEqual(sorted(c[-3] for c in calls), ["53", "53"])
            self.assertTrue(all(c[1] == "delete" for c in calls), "only the rules it added are removed")
            calls.clear()
            h.ufw_active = lambda: False
            h.sync_ufw("library", reg, h.wanted_ufw_rules(reg))
            self.assertEqual(reg["ufw_rules"], [])
            self.assertTrue(all(c[1] == "delete" for c in calls))
        finally:
            h.run, h.ufw_active = saved


class EC2(unittest.TestCase):
    meta = {"instance_id": "i-0abc", "region": "us-east-2", "local_ipv4": "172.31.5.9",
            "public_ipv4": "203.0.113.92", "security_groups": ["sg-0123abcd"]}

    def ids(self, checks):
        return {c["id"]: c for c in checks}

    def test_security_group_named(self):
        c = self.ids(h.ec2_checks(self.meta, "vpn.example.org", ["203.0.113.92"], 51820))
        self.assertIn("sg-0123abcd", c["ec2_security_group"]["admin_action"])
        self.assertIn("Custom UDP, Port 51820", c["ec2_security_group"]["admin_action"])
        self.assertEqual(c["ec2_security_group"]["status"], "info", "a reminder, not a failure")
        self.assertEqual(c["ec2_elastic_ip"]["status"], "info")
        self.assertEqual(c["ec2_endpoint"]["status"], "ok")
        self.assertIn("no port forwarding", c["ec2_endpoint"]["detail"])
        self.assertIn("Elastic IP", c["ec2_elastic_ip"]["admin_action"])

    def test_connected_device_proves_port_open(self):
        c = self.ids(h.ec2_checks(self.meta, "vpn.example.org", ["203.0.113.92"], 51820, handshake_seen=True))
        self.assertEqual(c["ec2_security_group"]["status"], "ok")
        self.assertEqual(c["ec2_security_group"]["admin_action"], "")

    def test_private_address_in_dns(self):
        c = self.ids(h.ec2_checks(self.meta, "vpn.example.org", ["172.31.5.9"], 51820))
        self.assertEqual(c["ec2_endpoint"]["status"], "fail")
        self.assertIn("203.0.113.92", c["ec2_endpoint"]["admin_action"])

    def test_unresolved_name(self):
        c = self.ids(h.ec2_checks(self.meta, "vpn.example.org", [], 51820))
        self.assertEqual(c["ec2_endpoint"]["status"], "fail")

    def test_no_public_ip(self):
        c = self.ids(h.ec2_checks(dict(self.meta, public_ipv4=None), "vpn.example.org", [], 51820))
        self.assertEqual(c["ec2_public_ip"]["status"], "fail")
        self.assertIn("Elastic IP", c["ec2_public_ip"]["admin_action"])

    def test_not_ec2_is_quick(self):
        import time
        old = h.IMDS
        h.IMDS = "http://127.0.0.1:9/latest/"  # nothing listens here
        try:
            t = time.time()
            self.assertIsNone(h.ec2_metadata(timeout=0.5))
            self.assertLess(time.time() - t, 3)
        finally:
            h.IMDS = old


class Sessions(unittest.TestCase):
    def sample(self, data, now, hs, rx=0, endpoint="198.51.100.23:5000"):
        return h.update_sessions(data, [{"public_key": KEY_A, "endpoint": endpoint, "latest_handshake": hs,
                                         "rx_bytes": rx, "tx_bytes": rx // 2}], now)

    def test_a_session_from_handshakes(self):
        d = {"open": {}, "events": [], "next_id": 1}
        self.sample(d, 1000, 1000, rx=100)
        self.sample(d, 1060, 1000, rx=500)
        self.sample(d, 1120, 1120, rx=900)       # renewed handshake: same session
        self.assertEqual(len(d["open"]), 1)
        self.assertEqual(d["events"], [])
        self.sample(d, 1400, 1120, rx=900)       # quiet for over 3 minutes: closed
        self.assertEqual(d["open"], {})
        e = d["events"][0]
        self.assertEqual((e["id"], e["started"], e["last_seen"], e["rx_bytes"]), (1, 1000, 1120, 800))
        self.assertEqual(e["endpoint"], "198.51.100.23:5000")

    def test_reconnect_after_gap_is_a_new_session(self):
        d = {"open": {}, "events": [], "next_id": 1}
        self.sample(d, 1000, 1000)
        self.sample(d, 1500, 1500)               # missed samples, but the gap shows a new session
        self.assertEqual(len(d["events"]), 1)
        self.assertEqual(d["open"][KEY_A]["started"], 1500)

    def test_old_handshake_is_not_a_connection(self):
        d = {"open": {}, "events": [], "next_id": 1}
        self.sample(d, 5000, 1000)
        self.assertEqual(d["open"], {})
        self.assertEqual(d["events"], [])

    def test_counter_reset(self):
        d = {"open": {}, "events": [], "next_id": 1}
        self.sample(d, 1000, 1000, rx=10000)
        self.sample(d, 1060, 1060, rx=300)       # interface restarted: counters start again
        self.sample(d, 1400, 1060, rx=300)
        self.assertEqual(d["events"][0]["rx_bytes"], 300)


class Caller(unittest.TestCase):
    def test_refuses_without_root(self):
        if os.geteuid() == 0:
            self.skipTest("running as root")
        with self.assertRaises(h.Fail) as e:
            h.caller_instance([])
        self.assertEqual(e.exception.code, "not_root")

    def with_sites(self, *names):
        import tempfile
        tmp = tempfile.mkdtemp()
        saved = (h.KOHA_SITES, h.INSTANCES)
        h.KOHA_SITES, h.INSTANCES = os.path.join(tmp, "sites"), os.path.join(tmp, "instances")
        os.makedirs(h.INSTANCES)
        for n in names:
            os.makedirs(os.path.join(h.KOHA_SITES, n))
            open(h.registry_path(n), "w").close()
        self.addCleanup(lambda: setattr(h, "KOHA_SITES", saved[0]) or setattr(h, "INSTANCES", saved[1]))
        old_env = os.environ.get("SUDO_USER")
        self.addCleanup(lambda: os.environ.__setitem__("SUDO_USER", old_env) if old_env is not None else os.environ.pop("SUDO_USER", None))

    def test_koha_user_is_its_own_instance(self):
        self.with_sites("central", "county")
        os.environ["SUDO_USER"] = "central-koha"
        self.assertEqual(h.koha_sudo_user(), "central")
        if os.geteuid() == 0:
            self.assertEqual(h.caller_instance(["--instance", "county", "status"]), "central", "--instance is ignored for Koha users")

    def test_admin_with_sudo_names_the_instance(self):
        if os.geteuid() != 0:
            self.skipTest("needs root")
        self.with_sites("central")
        os.environ["SUDO_USER"] = "ubuntu"
        self.assertIsNone(h.koha_sudo_user())
        self.assertEqual(h.caller_instance(["--instance", "central", "uninstall"]), "central")

    def test_unknown_koha_user_refused(self):
        if os.geteuid() != 0:
            self.skipTest("needs root")
        self.with_sites("central")
        os.environ["SUDO_USER"] = "gone-koha"
        with self.assertRaises(h.Fail) as e:
            h.caller_instance(["--instance", "central", "status"])
        self.assertEqual(e.exception.code, "forbidden")

    def test_unlock_is_not_for_koha(self):
        self.with_sites("central")
        os.environ["SUDO_USER"] = "central-koha"
        with self.assertRaises(h.Fail) as e:
            h.cmd_unlock("central", {})
        self.assertEqual(e.exception.code, "forbidden")

    def test_main_answers_json(self):
        r = subprocess.run([sys.executable, "-I", PATH, "bogus"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn('"ok": false', r.stdout)


if __name__ == "__main__":
    unittest.main()
