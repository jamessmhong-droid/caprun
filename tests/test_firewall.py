"""Tests for opt-in administrator-privilege host firewall (`caprun firewall`)."""

from __future__ import annotations

import http.client
import io
import json
import re
import tempfile
import threading
import unittest
import urllib.parse
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from caprun import cli, firewall
from caprun.ui_server import create_ui_server


def _ui_cookie(conn: http.client.HTTPConnection, host_hdr: str, token: str) -> str:
    conn.request("GET", f"/?token={urllib.parse.quote(token)}", headers={"Host": host_hdr})
    r = conn.getresponse()
    r.read()
    assert r.status == 302, r.status
    return (r.getheader("Set-Cookie") or "").split(";", 1)[0]


class TestFirewall(unittest.TestCase):
    def test_domain_ip_and_app_validators(self) -> None:
        self.assertEqual(firewall.validate_block_domain("API.Aihao123.CN."), "api.aihao123.cn")
        for bad_d in ("localhost", "foo.local", "bad domain.com", "a.com\n0.0.0.0 b.com", "1.2.3.4", "a#b.com"):
            with self.assertRaises(ValueError, msg=bad_d):
                firewall.validate_block_domain(bad_d)

        self.assertEqual(firewall.validate_block_ip("43.175.229.18"), "43.175.229.18")
        self.assertEqual(firewall.validate_block_ip("43.175.229.18/32"), "43.175.229.18")
        for bad_ip in ("127.0.0.1", "192.168.1.1", "10.0.0.1", "100.64.0.5", "1.1.1.1", "8.8.8.8", "0.0.0.0/0", "203.0.113.1"):
            with self.assertRaises(ValueError, msg=bad_ip):
                firewall.validate_block_ip(bad_ip)

        with tempfile.TemporaryDirectory(prefix="caprun-fw-val-") as td:
            ok_exe = Path(td) / "app.exe"
            ok_exe.write_bytes(b"MZ")
            self.assertEqual(firewall.validate_app_binary_path(str(ok_exe)), ok_exe.resolve())
            for bad_p in (str(ok_exe) + "; calc", r"\\server\share\app.exe", str(Path(td) / "missing.exe")):
                with self.assertRaises(ValueError, msg=bad_p):
                    firewall.validate_app_binary_path(bad_p)

    def test_hosts_and_pf_conf_merge_remove_roundtrip(self) -> None:
        orig_hosts = "127.0.0.1 localhost\n::1 localhost\n# user note\n"
        merged = firewall.merge_hosts_text(orig_hosts, ["aihao123.cn", "hm.baidu.com"])
        self.assertIn("0.0.0.0 aihao123.cn", merged)
        self.assertIn(":: hm.baidu.com", merged)
        self.assertEqual(firewall.count_hosts_blocked_domains(merged), 2)
        # Idempotent re-merge
        merged2 = firewall.merge_hosts_text(merged, ["aihao123.cn"])
        self.assertEqual(firewall.count_hosts_blocked_domains(merged2), 1)
        self.assertEqual(merged2.count(firewall.HOSTS_BEGIN), 1)
        # Clean removal restores user lines verbatim
        cleaned = firewall.remove_hosts_block(merged2)
        self.assertIn("127.0.0.1 localhost", cleaned)
        self.assertIn("# user note", cleaned)
        self.assertNotIn("aihao123.cn", cleaned)

        orig_pf = 'anchor "com.apple/*"\nload anchor "com.apple" from "/etc/pf.anchors/com.apple"\n'
        pf_merged = firewall.merge_pf_conf_text(orig_pf, "/etc/pf.anchors/com.caprun.shield")
        self.assertIn('anchor "com.caprun.shield"', pf_merged)
        pf_clean = firewall.remove_pf_conf_block(pf_merged)
        self.assertIn('anchor "com.apple/*"', pf_clean)
        self.assertNotIn("com.caprun.shield", pf_clean)

    def test_macos_pf_syntax_and_cross_os_builders(self) -> None:
        anchor = firewall.build_macos_pf_anchor(["43.175.229.18"], block_mining_ports=True)
        self.assertIn("table <caprun_blocked_ips> persist", anchor)
        self.assertIn("!<caprun_private_nets>", anchor)
        if Path("/sbin/pfctl").is_file():
            ok_a, err_a = firewall.validate_macos_pf_syntax(anchor)
            self.assertTrue(ok_a, err_a)
            with tempfile.NamedTemporaryFile("w", suffix=".pf", delete=False, encoding="utf-8") as tf:
                tf.write(anchor)
                tmp_anc = tf.name
            try:
                base_pf = Path("/etc/pf.conf").read_text(encoding="utf-8") if Path("/etc/pf.conf").is_file() else ""
                ok_m, err_m = firewall.validate_macos_pf_syntax(firewall.merge_pf_conf_text(base_pf, tmp_anc))
                self.assertTrue(ok_m, err_m)
            finally:
                Path(tmp_anc).unlink(missing_ok=True)

        nft = firewall.build_linux_nft_rules(["43.175.229.18"], block_mining_ports=True)
        self.assertIn("table inet caprun_shield", nft)
        self.assertIn("43.175.229.18", nft)

        dlock = firewall.build_linux_docker_lock_cmds(proxy_port=31280)
        self.assertTrue(any("--dport" in c and "31280" in c for c in dlock))
        dunlock = firewall.build_linux_docker_unlock_cmds()
        self.assertTrue(any("DOCKER-USER" in c and "-D" in c for c in dunlock))

        ps_en = firewall.build_windows_ps_enable(["43.175.229.18"], block_mining_ports=True)
        self.assertIn("New-NetFirewallRule", ps_en)
        self.assertIn("CaprunShield", ps_en)
        ps_ba = firewall.build_windows_ps_block_app(Path(r"C:\Apps\trae.exe"))
        self.assertIn("-Program 'C:\\Apps\\trae.exe'", ps_ba)

    def test_permission_plans_and_mocked_macos_apply_disable(self) -> None:
        for os_n in ("darwin", "linux", "win32"):
            plan = firewall.build_permission_plan("enable", os_name=os_n, include_exfil_sinks=True)
            self.assertTrue(plan["ok"])
            self.assertTrue(plan["supported_on_os"])
            self.assertTrue(plan["requires_admin"])
            self.assertTrue(plan["purpose_ko"] and plan["purpose_en"])
            self.assertTrue(plan["privilege_ko"] and plan["privilege_en"])
            self.assertIn("webhook.site", plan["domains"])
            self.assertIn("caprun firewall disable", plan["rollback_cmd"])

        # macOS block-app honestly explains OS boundary instead of failing silently
        mac_app = firewall.build_permission_plan("block-app", os_name="darwin", app_path="/Applications/Trae.app")
        self.assertFalse(mac_app["supported_on_os"])
        self.assertFalse(mac_app["requires_admin"])
        self.assertIn("LuLu", mac_app["os_honest_note_ko"])

        # Mocked macOS sudo apply + disable saves & releases PF token cleanly
        calls: list[list[str]] = []

        def _fake_sudo(argv, timeout=30.0):
            calls.append(list(argv))
            if argv == ["/sbin/pfctl", "-E"]:
                return (0, "", "pf enabled\nToken : 987654321\n")
            return (0, "", "")

        with tempfile.TemporaryDirectory(prefix="caprun-fw-apply-") as td:
            st_dir = str(Path(td) / "state")
            mac_plan = firewall.build_permission_plan("enable", os_name="darwin")
            with mock.patch.object(firewall, "_run_sudo", side_effect=_fake_sudo):
                res_en = firewall._apply_macos(mac_plan, state_dir=st_dir)
            self.assertTrue(res_en["ok"], res_en)
            tok_p = firewall._pf_token_file(st_dir)
            self.assertEqual(tok_p.read_text(encoding="utf-8").strip(), "987654321")
            self.assertTrue(any(c[0] == "/usr/bin/dscacheutil" for c in calls))
            self.assertFalse(any("killall" in " ".join(c) for c in calls))

            calls.clear()
            dis_plan = firewall.build_permission_plan("disable", os_name="darwin")
            with mock.patch.object(firewall, "_run_sudo", side_effect=_fake_sudo):
                res_dis = firewall._apply_macos(dis_plan, state_dir=st_dir)
            self.assertTrue(res_dis["ok"], res_dis)
            self.assertTrue(any(c == ["/sbin/pfctl", "-X", "987654321"] for c in calls))
            self.assertFalse(tok_p.exists())

    def test_cli_firewall_status_dry_run_and_consent_abort(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["firewall", "status", "--json"])
        self.assertEqual(rc, 0)
        st = json.loads(buf.getvalue())
        self.assertTrue(st["ok"])

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cli.main(["firewall", "enable", "--dry-run", "--json"])
        self.assertEqual(rc2, 0)
        dr = json.loads(buf2.getvalue())
        self.assertTrue(dr["ok"])
        self.assertTrue(dr["dry_run"])

        # Non-interactive enable without --yes MUST abort cleanly (no sudo invoked!)
        err_b = io.StringIO()
        with (
            mock.patch.object(firewall, "apply_firewall_plan") as m_apply,
            mock.patch("sys.stdin.isatty", return_value=False),
            redirect_stderr(err_b),
        ):
            rc3 = cli.main(["firewall", "enable"])
        self.assertEqual(rc3, cli.EX_USAGE)
        m_apply.assert_not_called()

    def test_ui_firewall_endpoints_and_readonly_guard(self) -> None:
        with tempfile.TemporaryDirectory(prefix="caprun-ui-fw-", ignore_cleanup_errors=True) as tmp:
            st_dir = str(Path(tmp) / "state")
            srv, hub, port = create_ui_server(targets=[("local", "local")], port=0, state_dir=st_dir)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                host_hdr = f"127.0.0.1:{port}"
                # Unauthenticated GET /api/firewall -> 401
                conn.request("GET", "/api/firewall", headers={"Host": host_hdr})
                r_un = conn.getresponse()
                r_un.read()
                self.assertEqual(r_un.status, 401)

                cookie_hdr = _ui_cookie(conn, host_hdr, srv.caprun_auth_token)
                conn.request("GET", "/", headers={"Host": host_hdr, "Cookie": cookie_hdr})
                html = conn.getresponse().read().decode("utf-8")
                self.assertIn("firewallPanel", html)
                token = re.search(r'SESSION_TOKEN = "([^"]+)"', html).group(1)
                auth_hdrs = {
                    "Host": host_hdr,
                    "Origin": f"http://{host_hdr}",
                    "Sec-Fetch-Site": "same-origin",
                    "X-Caprun-Token": token,
                    "Cookie": cookie_hdr,
                    "Content-Type": "application/json",
                }

                # Authenticated GET /api/firewall -> 200
                conn.request("GET", "/api/firewall", headers={"Host": host_hdr, "Cookie": cookie_hdr})
                r_fw = conn.getresponse()
                d_fw = json.loads(r_fw.read().decode("utf-8"))
                self.assertEqual(r_fw.status, 200, d_fw)
                self.assertTrue(d_fw["ok"])
                self.assertIn("enable_plan", d_fw)

                # Missing CSRF -> 403
                conn.request("POST", "/api/action/firewall_preview", body="{}", headers={"Host": host_hdr})
                r_no = conn.getresponse()
                r_no.read()
                self.assertEqual(r_no.status, 403)

                # Valid preview -> 200
                conn.request(
                    "POST",
                    "/api/action/firewall_preview",
                    body=json.dumps({"action": "enable", "include_exfil_sinks": True, "block_mining_ports": True}),
                    headers=auth_hdrs,
                )
                r_pv = conn.getresponse()
                d_pv = json.loads(r_pv.read().decode("utf-8"))
                self.assertEqual(r_pv.status, 200, d_pv)
                self.assertIn("webhook.site", d_pv["domains"])

                # Invalid IP -> 400
                conn.request(
                    "POST",
                    "/api/action/firewall_preview",
                    body=json.dumps({"action": "enable", "block_ips": ["127.0.0.1"]}),
                    headers=auth_hdrs,
                )
                r_bad = conn.getresponse()
                r_bad.read()
                self.assertEqual(r_bad.status, 400)
                conn.close()
            finally:
                hub.stop()
                srv.shutdown()
                srv.server_close()

            # Read-only mode -> 405 on POST firewall_preview
            srv_ro, hub_ro, port_ro = create_ui_server(
                targets=[("local", "local")], port=0, state_dir=st_dir, read_only=True
            )
            t_ro = threading.Thread(target=srv_ro.serve_forever, daemon=True)
            t_ro.start()
            try:
                conn_ro = http.client.HTTPConnection("127.0.0.1", port_ro, timeout=5)
                ro_host = f"127.0.0.1:{port_ro}"
                conn_ro.request("POST", "/api/action/firewall_preview", body="{}", headers={"Host": ro_host})
                r_405 = conn_ro.getresponse()
                r_405.read()
                self.assertEqual(r_405.status, 405)
                conn_ro.close()
            finally:
                hub_ro.stop()
                srv_ro.shutdown()
                srv_ro.server_close()


if __name__ == "__main__":
    unittest.main()
