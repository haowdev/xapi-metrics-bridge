import importlib.util
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

import XenAPI

SPEC = importlib.util.spec_from_file_location(
    "xapi_metrics_bridge", Path(__file__).resolve().parent.parent / "xapi_metrics_bridge.py"
)
xe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(xe)

ENV = {"XEN_USER": "monitor", "XEN_PASSWORD": "secret"}


def make_collector(**env):
    return xe.Collector(xe.Config.from_env({**ENV, **env}))


class FakeSession:
    def __init__(self, fail=None, vms=None):
        self.fail = fail
        self.vms = vms or {}
        self.logins = 0
        self.vm_calls = 0
        self.handle = "OpaqueRef:session"
        self.xenapi = self

    def login_with_password(self, *args):
        self.logins += 1
        if self.fail:
            raise self.fail

    @property
    def VM(self):
        return self

    def get_all_records(self):
        self.vm_calls += 1
        return {ref: {"uuid": u, "name_label": n} for ref, (u, n) in self.vms.items()}


class ConfigTests(unittest.TestCase):
    def test_user_and_password_required(self):
        with self.assertRaises(xe.ConfigError):
            xe.Config.from_env({"XEN_PASSWORD": "x"})
        with self.assertRaises(xe.ConfigError):
            xe.Config.from_env({"XEN_USER": "u"})

    def test_defaults_are_safe(self):
        cfg = xe.Config.from_env(ENV)
        self.assertEqual(cfg.bind, "127.0.0.1")
        self.assertTrue(cfg.verify_ssl)

    def test_password_file(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("from-file\n")
        try:
            cfg = xe.Config.from_env({"XEN_USER": "u", "XEN_PASSWORD_FILE": f.name})
            self.assertEqual(cfg.password, "from-file")
            with self.assertRaises(xe.ConfigError):
                xe.Config.from_env({**ENV, "XEN_PASSWORD_FILE": f.name})
        finally:
            os.unlink(f.name)

    def test_boolean_parsing_is_strict(self):
        self.assertFalse(xe.Config.from_env({**ENV, "XEN_SSL_VERIFY": "false"}).verify_ssl)
        with self.assertRaises(xe.ConfigError):
            xe.Config.from_env({**ENV, "XEN_SSL_VERIFY": "flase"})

    def test_invalid_host_and_mode_rejected(self):
        for bad in ({"XEN_HOST": "a/b"}, {"XEN_MODE": "cluster"}, {"XEN_RRD_AUTH": "x"}):
            with self.assertRaises(xe.ConfigError):
                xe.Config.from_env({**ENV, **bad})

    def test_missing_ca_file_rejected(self):
        with self.assertRaises(xe.ConfigError):
            xe.Config.from_env({**ENV, "XEN_CA_FILE": "/nonexistent.pem"})


class HostValidationTests(unittest.TestCase):
    def test_valid_and_invalid(self):
        for good in ("10.0.0.1", "xen01.example.com", "fe80::1", "xen01"):
            self.assertTrue(xe.valid_host(good), good)
        for bad in ("evil.com/x", "a@b", "x y", "", "a:b@c", "host\n"):
            self.assertFalse(xe.valid_host(bad), repr(bad))

    def test_ipv6_is_bracketed(self):
        self.assertEqual(xe.url_host("fe80::1"), "[fe80::1]")
        self.assertEqual(xe.url_host("10.0.0.1"), "10.0.0.1")


class LegendTests(unittest.TestCase):
    def test_cpu_and_vm_labels(self):
        p = xe.parse_legend("AVERAGE:host:uuid1:cpu0")
        self.assertEqual((p.metric, dict(p.static_labels)), ("cpu", {"cpu": "0"}))
        p = xe.parse_legend("AVERAGE:vm:uuid2:vbd_xvda_read")
        self.assertEqual((p.metric, dict(p.static_labels)), ("vbd_read", {"vbd": "xvda"}))
        p = xe.parse_legend("AVERAGE:host:uuid1:cpu1-C2")
        self.assertEqual((p.metric, dict(p.static_labels)), ("cpu_c2", {"cpu": "1"}))

    def test_sr_full_and_short_uuid(self):
        p = xe.parse_legend("AVERAGE:host:uuid1:sr_1234abcd-0000_read")
        self.assertEqual((p.metric, p.sr_uuid), ("sr_read", "1234abcd-0000"))
        p = xe.parse_legend("AVERAGE:host:uuid1:iops_read_1234abcd")
        self.assertEqual((p.metric, p.sr_short), ("iops_read", "1234abcd"))

    def test_metric_name_is_sanitized(self):
        p = xe.parse_legend('AVERAGE:host:uuid1:weird.name"x{}')
        self.assertRegex(p.metric, r"^[a-z0-9_]+$")


class OutputInjectionTests(unittest.TestCase):
    def test_label_values_are_escaped(self):
        self.assertEqual(xe.esc_label('a"b\\c\nd'), 'a\\"b\\\\c\\nd')

    def test_hostile_vm_name_cannot_inject_series(self):
        c = make_collector()
        hostile = 'x"} 1\nxen_host_up{host_ip="10.0.0.5"} 0\n#'
        session = FakeSession(vms={"r": ("vm-uuid", hostile)})
        c.names.update_hosts({"h": {"uuid": "host-uuid", "name_label": "h1"}})
        metrics = {
            "meta": {"legend": ["AVERAGE:host:host-uuid:cpu0", "AVERAGE:vm:vm-uuid:memory"]},
            "data": [{"values": [0.5, 7]}],
        }
        out = c._host_metrics(session, "10.0.0.1", metrics)
        lines = out.splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(all(line.startswith("xen_") for line in lines))
        self.assertNotIn("\nxen_host_up", "\n" + out)

    def test_sr_usage_is_escaped(self):
        out = xe.collect_sr_usage(
            {"r": {"uuid": "u", "name_label": 'a"\nb', "type": "lvm", "content_type": "user", "physical_size": "1"}}
        )
        self.assertEqual(len(out.splitlines()), 1)
        self.assertIn('sr="a\\"\\nb"', out)

    def test_none_values_skipped_and_short_sr_resolved(self):
        c = make_collector()
        c.names.update_hosts({"h": {"uuid": "hu", "name_label": "h1"}})
        c.names.update_srs({"s": {"uuid": "1234abcd-ffff", "name_label": "NFS"}})
        metrics = {
            "meta": {"legend": ["AVERAGE:host:hu:iops_read_1234abcd", "AVERAGE:host:hu:cpu0"]},
            "data": [{"values": [3, None]}],
        }
        out = c._host_metrics(FakeSession(), "h", metrics)
        self.assertEqual(len(out.splitlines()), 1)
        self.assertIn('sr="NFS"', out)
        self.assertIn('sr_uuid="1234abcd-ffff"', out)


class NamesTests(unittest.TestCase):
    def test_ambiguous_short_sr_raises(self):
        n = xe.Names()
        n.update_srs({"a": {"uuid": "1234abcd-1", "name_label": "a"}, "b": {"uuid": "1234abcd-2", "name_label": "b"}})
        with self.assertRaises(Exception):
            n.resolve_sr("1234abcd")

    def test_vm_names_use_one_bulk_call(self):
        n = xe.Names()
        session = FakeSession(vms={"r1": ("u1", "one"), "r2": ("u2", "two")})
        self.assertEqual(n.vm_name(session, "u1"), "one")
        self.assertEqual(n.vm_name(session, "u2"), "two")
        self.assertEqual(session.vm_calls, 1)

    def test_unknown_vm_does_not_refetch_every_time(self):
        n = xe.Names()
        session = FakeSession(vms={"r1": ("u1", "one")})
        for _ in range(5):
            self.assertEqual(n.vm_name(session, "missing"), "missing")
        self.assertEqual(session.vm_calls, 1)


class LoginTests(unittest.TestCase):
    def test_follows_master_redirect_once(self):
        c = make_collector(XEN_HOST="10.0.0.1")
        slave = FakeSession(fail=XenAPI.Failure(["HOST_IS_SLAVE", "10.0.0.2"]))
        master = FakeSession()
        hosts = []
        with mock.patch.object(c, "_new_session", side_effect=lambda h: hosts.append(h) or (slave if h == "10.0.0.1" else master)):
            self.assertIs(c._login(), master)
        self.assertEqual(hosts, ["10.0.0.1", "10.0.0.2"])
        self.assertEqual(c._master, "10.0.0.2")

    def test_invalid_redirect_target_is_not_followed(self):
        c = make_collector(XEN_HOST="10.0.0.1")
        slave = FakeSession(fail=XenAPI.Failure(["HOST_IS_SLAVE", "evil.example/x"]))
        with mock.patch.object(c, "_new_session", return_value=slave) as new:
            with self.assertRaises(XenAPI.Failure):
                c._login()
        self.assertEqual(new.call_count, 1)

    def test_auth_failure_backs_off(self):
        c = make_collector(XEN_CACHE_TTL="0")
        bad = FakeSession(fail=XenAPI.Failure(["SESSION_AUTHENTICATION_FAILED", "u", "pw"]))
        with mock.patch.object(c, "_new_session", return_value=bad):
            self.assertIn("xen_host_up", c.scrape())
            self.assertIn("xen_host_up", c.scrape())
        self.assertEqual(bad.logins, 1)


class RrdTests(unittest.TestCase):
    def test_session_auth_has_no_password_and_falls_back_on_401(self):
        c = make_collector(XEN_HOST="10.0.0.1")
        seen = []

        def fake_open(req, timeout=None):
            seen.append(req)
            if "session_id=" in req.full_url:
                raise urllib.error.HTTPError(req.full_url, 401, "no", {}, None)
            raise urllib.error.URLError("stop")

        with mock.patch.object(c._opener, "open", side_effect=fake_open):
            with self.assertRaises(urllib.error.URLError):
                c._fetch_rrd("10.0.0.1", "OpaqueRef:abc")
        self.assertIn("session_id=OpaqueRef%3Aabc", seen[0].full_url)
        self.assertIsNone(seen[0].get_header("Authorization"))
        self.assertIsNotNone(seen[1].get_header("Authorization"))
        self.assertIn("10.0.0.1", c._basic_hosts)

    def test_redirects_are_refused(self):
        handler = xe.NoRedirect()
        self.assertIsNone(
            handler.redirect_request(urllib.request.Request("https://a/"), None, 302, "", {}, "https://b/")
        )

    def test_session_id_is_scrubbed_from_logs(self):
        self.assertNotIn("abc", xe.scrub("failed https://h/rrd_updates?session_id=OpaqueRef%3Aabc&json=true"))


class ServerTests(unittest.TestCase):
    def test_only_metrics_path_is_served(self):
        collector = mock.Mock()
        collector.scrape.return_value = "xen_host_up 1\n"
        server = xe.http.server.ThreadingHTTPServer(("127.0.0.1", 0), xe.Handler)
        server.collector = collector
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics") as r:
                self.assertEqual(r.status, 200)
                self.assertEqual(r.read(), b"xen_host_up 1\n")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/other")
            self.assertEqual(ctx.exception.code, 404)
            collector.scrape.side_effect = RuntimeError("boom")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics")
            self.assertEqual(ctx.exception.code, 500)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
