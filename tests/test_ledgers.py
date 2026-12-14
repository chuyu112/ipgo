import copy
import unittest
from contextlib import ExitStack
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient
from openpyxl import Workbook, load_workbook

import matrix_ip_auditor as app


def workbook(ip, account, status="使用中"):
    book = Workbook()
    book.active.append(["窗口编号", "静态 IP", "Google 账号", "窗口状态"])
    book.active.append([21, ip, account, status])
    data = BytesIO()
    book.save(data)
    return data.getvalue()


def window(ip, account):
    return {"window_no": 21, "ip": ip, "google": account, "window_status": "使用中"}


class LedgerIsolationTests(unittest.TestCase):
    def setUp(self):
        contexts = ExitStack()
        self.addCleanup(contexts.close)
        folder = contexts.enter_context(TemporaryDirectory())
        self.data_file = Path(folder) / "matrix_nodes.json"
        contexts.enter_context(patch.object(app, "DATA_FILE", self.data_file))
        self.client = contexts.enter_context(TestClient(app.app, base_url="http://127.0.0.1", headers={"X-IP-Auditor": "1"}))
        response = self.client.post("/api/windows", json=window("8.8.8.8", "原账号"))
        self.assertEqual(response.status_code, 201, response.text)

    def put_workbook(self, content, name="项目"):
        response = self.client.post("/api/windows.xlsx", params={"name": name}, content=content)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["ledger"]

    def windows(self, ledger_id=None, view=None):
        headers = {"X-IPgo-Ledger": ledger_id} if ledger_id else None
        response = self.client.get("/api/nodes", headers=headers, params={"view": view} if view else None)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["windows"]

    def test_conflicting_imports_create_new_ledgers(self):
        original = self.data_file.read_bytes()
        first = self.put_workbook(workbook("1.1.1.1", "新账号"))
        second = self.put_workbook(workbook("9.9.9.9", "另一账号", "弃用"))
        self.assertNotEqual(first["id"], second["id"])
        self.assertEqual(second["name"], "项目 (2)")
        self.assertEqual(self.client.get("/api/ledgers").json()["active"], second["id"])
        self.assertEqual(self.windows(view="working"), [])
        self.assertEqual(self.windows(view="archive")[0]["google"], "另一账号")
        self.assertEqual(self.windows(first["id"])[0]["google"], "新账号")
        self.assertEqual(self.windows("default")[0]["google"], "原账号")
        self.assertEqual(self.data_file.read_bytes(), original)
        result = self.client.post("/api/windows.xlsx", content=b"truncated zip")
        self.assertEqual(result.status_code, 422)
        self.assertEqual(len(self.client.get("/api/ledgers").json()["ledgers"]), 3)

    def test_select_edit_rename_and_delete_with_scoped_requests(self):
        new = self.put_workbook(workbook("1.1.1.1", "新账号"))["id"]
        self.assertEqual(self.client.patch(f"/api/ledgers/{new}", json={"name": "独立台账"}).json()["name"], "独立台账")
        self.assertEqual(self.client.post("/api/ledgers/default/select").status_code, 204)
        change = self.client.put("/api/windows/21", headers={"X-IPgo-Ledger": new}, json=window("1.1.1.1", "新账号已编辑"))
        self.assertEqual(change.status_code, 200, change.text)
        self.assertEqual(self.windows()[0]["google"], "原账号")
        self.assertEqual(self.windows(new)[0]["google"], "新账号已编辑")
        original = self.data_file.read_bytes()
        self.assertEqual(self.client.delete(f"/api/ledgers/{new}").status_code, 204)
        self.assertEqual(self.data_file.read_bytes(), original)
        self.assertFalse(app.ledger_file(new).exists())
        self.assertEqual(self.client.get("/api/nodes", headers={"X-IPgo-Ledger": new}).status_code, 410)
        self.assertEqual(self.client.delete("/api/ledgers/default").status_code, 204)
        self.assertFalse(self.data_file.exists())
        self.assertNotEqual(self.client.get("/api/ledgers").json()["active"], "default")
        self.assertEqual(self.windows(), [])

    def test_credentials_are_selected_by_ledger_and_window(self):
        new = self.put_workbook(workbook("1.1.1.1", "新账号"))["id"]
        with patch.object(app, "desktop_helper", return_value=b"{}") as keychain:
            for profile in ("default", new):
                response = self.client.get("/api/windows/21/credentials", headers={"X-IPgo-Ledger": profile})
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json()["social_password"], "")
        self.assertEqual(keychain.call_args_list[0].args, ("--window-credentials", "read", "21"))
        self.assertEqual(keychain.call_args_list[1].args, ("--window-credentials", "read", "21", new))

        with patch.object(app, "desktop_helper", return_value=b'{"google_password":"orig","social_password":"","authenticator_address":"","recovery_email":""}') as keychain:
            payload = {**window("8.8.8.8", "原账号"), "credentials": {"google_password": "orig", "social_password": "ABCDabcd9"}}
            saved = self.client.put("/api/windows/21", json=payload)
            self.assertEqual(saved.status_code, 200, saved.text)
        written = keychain.call_args_list[1].kwargs["payload"]
        self.assertIn(b'"google_password":"orig"', written)
        self.assertIn(b'"social_password":"ABCDabcd9"', written)

    def test_phone_column_removed_from_ui_and_export(self):
        fields = [field["key"] for field in self.client.get("/api/nodes").json()["window_fields"]]
        self.assertNotIn("device_name", fields)
        exported = self.client.get("/api/windows.xlsx")
        with BytesIO(exported.content) as data:
            book = load_workbook(data, read_only=True)
            headers = next(book["工作窗口"].values)
            self.assertNotIn("手机编号", headers)
            book.close()

    def test_full_export_restores_working_and_archived_windows(self):
        for entry in (
            {"window_no": 22, "window_status": "弃用", "ip": "8.8.8.8"},
            {"window_no": 23, "window_status": "使用中", "ip_status": "已弃用", "ip": "9.9.9.9"},
            {"window_no": 24, "window_status": "作废"},
        ):
            self.assertEqual(self.client.post("/api/windows", json=entry).status_code, 201)
        source = app.load_db()
        for ip in ("8.8.8.8", "9.9.9.9"):
            sources = {key: {"status": "error"} for key, _, _ in app.ROUNDS}
            sources["ping0"] = {"status": "manual", "risk_pct": 13}
            source["nodes"][ip] = {"ip": ip, "network": app.network_of(ip), "target_region": "SG",
                                   "checked_at": "2026-11-25T00:00:00+08:00", "sources": sources}
        app.save_db(source)
        before = self.data_file.read_bytes()

        for view, titles in (("working", ["工作窗口"]), ("archive", ["作废与弃用存档"])):
            response = self.client.get("/api/windows.xlsx", params={"view": view})
            with BytesIO(response.content) as data:
                book = load_workbook(data, read_only=True)
                self.assertEqual(book.sheetnames, titles + [app.XLSX_AUDIT_SHEET])
                book.close()
        self.assertEqual(self.client.get("/api/nodes?view=working").json()["total_windows"], 4)
        file = self.client.get("/api/windows.xlsx")
        self.assertEqual(file.status_code, 200, file.text if not file.is_success else "")
        with BytesIO(file.content) as data:
            book = load_workbook(data, read_only=True)
            self.assertEqual(book.sheetnames, ["工作窗口", "作废与弃用存档", app.XLSX_AUDIT_SHEET])
            self.assertEqual([row[0] for row in list(book["工作窗口"].values)[1:]], [21])
            self.assertEqual([row[0] for row in list(book["作废与弃用存档"].values)[1:]], [22, 23, 24])
            self.assertEqual(book[app.XLSX_AUDIT_SHEET].max_row, 3)
            book.close()

        restored_id = self.put_workbook(file.content, "完整回导")["id"]
        self.assertEqual(self.windows(restored_id, "working")[0]["window_no"], 21)
        self.assertEqual([row["window_no"] for row in self.windows(restored_id, "archive")], [22, 23, 24])
        self.assertEqual(app.load_db(restored_id)["windows"], source["windows"])
        self.assertEqual(set(app.load_db(restored_id)["nodes"]), set(source["nodes"]))
        self.assertEqual(app.load_db(restored_id)["nodes"]["9.9.9.9"]["sources"]["ping0"]["risk_pct"], 13)
        self.assertEqual(self.data_file.read_bytes(), before)

    def test_archived_device_bindings_are_cleared(self):
        archive = {"window_no": 22, "window_status": "弃用", "ip": "8.8.8.8", "device_name": "手机 2"}
        reply = self.client.post("/api/windows", json=archive)
        self.assertEqual(reply.status_code, 201, reply.text)
        self.assertEqual(reply.json()["device_name"], "")

        state = app.load_db()
        state["windows"]["21"]["device_name"] = "在用手机"
        state["windows"]["22"]["device_name"] = "历史手机 2"
        state["windows"]["23"] = app.window_payload(app.WindowInput(window_no=23, ip="9.9.9.9", ip_status="被弃用"))
        state["windows"]["23"]["device_name"] = "历史手机 3"
        for ip, device in (("8.8.8.8", "在用手机"), ("9.9.9.9", "历史节点手机")):
            state["nodes"][ip] = {"device_name": device}
        app.save_json(self.data_file, state)

        loaded = app.load_db()
        self.assertEqual(loaded["windows"]["21"]["device_name"], "在用手机")
        self.assertEqual([loaded["windows"][key]["device_name"] for key in ("22", "23")], ["", ""])
        self.assertEqual(loaded["nodes"]["8.8.8.8"]["device_name"], "在用手机")
        self.assertEqual(loaded["nodes"]["9.9.9.9"]["device_name"], "")
        app.save_db(state)
        self.assertNotIn("历史手机", self.data_file.read_text(encoding="utf-8"))

    def test_test_windows_stay_archived_when_exported_and_imported(self):
        row = {"window_no": 1, "window_status": "作废（测试）", "device_name": "旧手机"}
        self.assertEqual(self.client.post("/api/windows", json=row).status_code, 201)
        archived = self.windows(view="archive")[0]
        self.assertEqual((archived["window_status"], archived["device_name"]), ("测试", ""))
        restored = self.put_workbook(self.client.get("/api/windows.xlsx").content)["id"]
        self.assertEqual([row["window_no"] for row in self.windows(restored, "working")], [21])
        self.assertEqual(self.windows(restored, "archive")[0]["window_status"], "测试")

    def test_archived_rows_accept_google_edits_and_normalize_status_labels(self):
        archived = {"window_no": 22, "window_status": "使用中", "ip_status": "被弃用（IP被污染）",
                    "google": "被弃用", "instagram": "风控（需要手机号）", "x": "正常"}
        reply = self.client.post("/api/windows", json=archived)
        self.assertEqual(reply.status_code, 201, reply.text)
        row = self.windows(view="archive")[0]
        self.assertEqual((row["ip_status"], row["google"], row["instagram"], row["x"]),
                         ("IP污染", "", "风控（手机短信验证）", "正常"))
        reply = self.client.put("/api/windows/22", json={**row, "google": "new@example.test", "instagram": "风控（真人检测）"})
        self.assertEqual(reply.status_code, 200, reply.text)
        self.assertEqual(self.windows(view="archive")[0]["google"], "new@example.test")
        self.assertEqual(self.windows(view="archive")[0]["instagram"], "风控（检测真人）")
        self.assertEqual(self.windows(view="working")[0]["google"], "原账号")

    def test_excel_highlight_empty_audit_row_keychain_purge_and_backup_normalize(self):
        source = app.load_db()
        sources = {
            "rdap": {"status": "ok", "registry": "APNIC", "country": "SG", "allocation_type": "ASSIGNED PORTABLE",
                     "holder": "NETPLUZ HOLDINGS PRIVATE LIMITED", "holder_address": "380 Jalan Besar ARC380",
                     "registered_at": "2023-11-24"},
            "ipinfo": {"status": "ok", "country": "SG", "org": "AS174 Cogent", "asn": "AS174", "asn_type": "ISP",
                       "hosting": False, "hostname": "sample.netpluz.asia", "hosted_domains": 0,
                       "privacy": False, "anycast": False, "vpn": False, "proxy": False, "tor": False, "relay": False},
            "scamalytics": {"status": "ok", "country": "SG", "score": 0, "server": "No",
                           "residential_proxy": "No", "vpn": "No", "public_proxy": "No", "web_proxy": "No", "tor": "No",
                           "blacklist_checks": {"spamhaus": False, "ip2proxylite": False, "ipsum": False, "x4bnet spambot": False}},
            "ping0": {"status": "ok", "risk_pct": 3, "native_type": "原生 IP", "ip_category": "家庭宽带 IP",
                      "shared_users": "1 - 10"},
        }
        source["nodes"]["8.8.8.8"] = {"ip": "8.8.8.8", "network": app.network_of("8.8.8.8"), "target_region": "SG",
                                      "checked_at": "2026-11-25T00:00:00+08:00", "sources": sources}
        source["windows"]["21"]["static_region"] = "新加坡"
        source["windows"]["21"]["instagram"] = "风控（手机短信验证）"
        app.save_db(source)

        exported = self.client.get("/api/windows.xlsx")
        self.assertEqual(exported.status_code, 200)
        book = load_workbook(BytesIO(exported.content))
        ws = book["工作窗口"]
        headers = [cell.value for cell in ws[1]]
        analysis_col = headers.index("IP 实际状态（实测分析）") + 1
        ig_col = headers.index("Instagram") + 1
        self.assertNotEqual(ws.cell(2, analysis_col).fill.fgColor.rgb, "00FCE5EA")
        self.assertEqual(ws.cell(2, ig_col).fill.fgColor.rgb, "00FCE5EA")

        # Empty trailing row in hidden audit sheet must not crash import
        book[app.XLSX_AUDIT_SHEET].append([])
        buf = BytesIO()
        book.save(buf)
        book.close()
        imported_id = self.put_workbook(buf.getvalue(), "含空行回导")["id"]
        self.assertIn("8.8.8.8", app.load_db(imported_id)["nodes"])

        with patch.object(app, "desktop_helper", return_value=b"") as helper:
            self.assertEqual(self.client.delete(f"/api/ledgers/{imported_id}").status_code, 204)
        helper.assert_called_once_with("--window-credentials", "purge", imported_id)

        # Backup parse writes back normalized nodes
        legacy_node = {"ip": "2606:4700:4700:0000:0000:0000:0000:1111", "target_region": "SG",
                       "checked_at": "2026-11-25T00:00:00+08:00",
                       "ipinfo": {"raw_ok": True, "country": "SG"}}
        raw_backup = app.json.dumps({"version": 1, "ledger": {"windows": {}, "nodes": {"2606:4700:4700::1111": legacy_node}},
                                     "credentials": {}}).encode()
        parsed_data, _ = app.parse_backup(raw_backup)
        self.assertIn("sources", parsed_data["nodes"]["2606:4700:4700::1111"])
        self.assertEqual(parsed_data["nodes"]["2606:4700:4700::1111"]["ip"], "2606:4700:4700::1111")

        # Batch stop endpoint is safe when idle
        stop_reply = self.client.post("/api/audit/batch/stop")
        self.assertEqual(stop_reply.status_code, 200)

    def test_publisher_sync_updates_metadata_without_overwriting_manual_cells(self):
        reply = self.client.post("/api/windows/21/publisher-sync", json={
            "bitbrowser_id": "bit-win-21",
            "bitbrowser_name": "021",
            "bitbrowser_seq": 21,
            "platforms": {
                "tiktok": {
                    "status": "ready",
                    "remote_id": "creator21",
                    "channel_name": "Creator 21",
                    "followers": 1280,
                    "last_checked_at": "2026-11-26T02:00:00+08:00",
                },
                "instagram": {
                    "status": "needs_action",
                    "last_error": "登录失效，需重新验证",
                },
            },
        })
        self.assertEqual(reply.status_code, 200, reply.text)
        body = reply.json()
        self.assertEqual(body["publisher_sync"]["bitbrowser_id"], "bit-win-21")
        self.assertEqual(body["publisher_sync"]["platforms"]["tiktok"]["followers"], 1280)
        self.assertEqual(body["publisher_sync"]["platforms"]["instagram"]["last_error"], "登录失效，需重新验证")
        # Manual columns remain untouched
        row = self.windows(view="working")[0]
        self.assertEqual(row["google"], "原账号")
        self.assertEqual(row["ip"], "8.8.8.8")
        self.assertEqual(row["publisher_sync"]["bitbrowser_seq"], 21)
        # Subsequent ready sync clears last_error automatically
        reply2 = self.client.post("/api/windows/21/publisher-sync", json={
            "platforms": {"instagram": {"status": "ready", "remote_id": "ig21"}},
        })
        self.assertEqual(reply2.status_code, 200)
        self.assertEqual(reply2.json()["publisher_sync"]["platforms"]["instagram"]["last_error"], "")
        self.assertEqual(self.client.post("/api/windows/999/publisher-sync", json={}).status_code, 404)

    def test_served_app_js_parses_cleanly_and_all_dom_ids_exist(self):
        import re
        import subprocess
        from pathlib import Path
        js_reply = self.client.get("/app.js")
        self.assertEqual(js_reply.status_code, 200)
        js_text = js_reply.text
        jsc = Path("/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc")
        if jsc.exists():
            check = subprocess.run([str(jsc), "-e", "new Function(arguments[0])", "--", js_text],
                                   capture_output=True, text=True)
            self.assertEqual(check.returncode, 0, f"/app.js syntax error:\n{check.stderr}\n{check.stdout}")
        html = self.client.get("/").text
        self.assertIn(f"v{app.APP_VERSION}", html)
        html_ids = set(re.findall(r'\bid="([^"]+)"', html))
        for dom_id in sorted(set(re.findall(r"byId\('([^']+)'\)", js_text))):
            self.assertIn(dom_id, html_ids, f"DOM id '{dom_id}' referenced in /app.js is missing from PAGE")

    def test_credentials_support_sms_phone_birthday_and_gender_and_stay_out_of_json(self):
        ten_codes = "\n".join([
            "1. 1234 5678    6. 6789 0123",
            "2. 2345 6789    7. 7890 1234",
            "3. 3456 7890    8. 8901 2345",
            "4. 4567 8901    9. 9012 3456",
            "5. 5678 9012   10. 0123 4567",
        ])
        creds = app.GoogleCredentials(
            google_password="gp",
            social_password="sp",
            twofa_url="https://2fa.example.test/secret-token",
            backup_codes=ten_codes,
            sms_phone="+1 555-0199",
            register_name="Alice Chen",
            birthday="1996-05-18",
            gender="女",
        )
        stored = {}

        def fake_keychain(number, update=None, ledger_id="default"):
            if update is None:
                return stored.get((ledger_id, number), app.GoogleCredentials())
            stored[(ledger_id, number)] = update

        with patch.object(app, "keychain_credentials", side_effect=fake_keychain):
            row = self.windows(view="working")[0]
            reply = self.client.put("/api/windows/21", json={**row, "credentials": creds.model_dump()})
            self.assertEqual(reply.status_code, 200, reply.text)
            got = self.client.get("/api/windows/21/credentials").json()
            self.assertEqual(got["twofa_url"], "https://2fa.example.test/secret-token")
            self.assertEqual(got["backup_codes"], ten_codes)
            self.assertEqual(got["sms_phone"], "+1 555-0199")
            self.assertEqual(got["register_name"], "Alice Chen")
            self.assertEqual(got["birthday"], "1996-05-18")
            self.assertEqual(got["gender"], "女")
        raw_disk = self.data_file.read_text(encoding="utf-8")
        self.assertNotIn("secret-token", raw_disk)
        self.assertNotIn("1234 5678", raw_disk)
        self.assertNotIn("0123 4567", raw_disk)
        self.assertNotIn("+1 555-0199", raw_disk)
        self.assertNotIn("1996-05-18", raw_disk)
        # Verify JS parseBackupCodes extracts all 10 groups from Google's 2-column numbered printout
        import json as _json
        import subprocess
        jsc = Path("/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc")
        if jsc.exists():
            js_text = self.client.get("/app.js").text
            fn_start = js_text.index("function parseBackupCodes(")
            fn_end = js_text.index("function bindBackupCodesControl(")
            probe = js_text[fn_start:fn_end] + f"\nprint(JSON.stringify(parseBackupCodes({_json.dumps(ten_codes)})));\n"
            res = subprocess.run([str(jsc), "-e", probe], capture_output=True, text=True, check=True)
            parsed = _json.loads(res.stdout.strip())
            self.assertEqual(len(parsed), 10)
            self.assertEqual(parsed[0]["copy"], "12345678")
            self.assertEqual(parsed[9]["copy"], "01234567")
        # Legacy credentials without new fields validate cleanly
        legacy = app.GoogleCredentials.model_validate({"google_password": "old", "recovery_email": "r@e.com"})
        self.assertEqual((legacy.twofa_url, legacy.backup_codes, legacy.sms_phone, legacy.register_name, legacy.birthday, legacy.gender), ("", "", "", "", "", ""))

    def test_offline_totp_matches_rfc6238_vectors_and_extracts_2fa_url(self):
        import json as _json
        import subprocess
        from pathlib import Path
        jsc = Path("/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc")
        if not jsc.exists():
            self.skipTest("JavaScriptCore unavailable")
        js_text = self.client.get("/app.js").text
        start = js_text.index("function base32Decode(")
        end = js_text.index("function stopTotpTimer(")
        totp_lib = js_text[start:end]
        probe = r"""
        if (typeof URL === 'undefined') {
          globalThis.URL = class URL {
            constructor(s) {
              const m = /^([a-zA-Z][a-zA-Z0-9+.-]*:)\/\/[^/?#]*(\/[^?#]*)?(?:\?([^#]*))?/.exec(s);
              if (!m) throw new Error('bad url');
              this.protocol = m[1].toLowerCase();
              this.pathname = m[2] || '/';
              const qs = m[3] || '';
              const map = new Map();
              for (const part of qs.split('&').filter(Boolean)) {
                const [k, v = ''] = part.split('=');
                map.set(decodeURIComponent(k), decodeURIComponent(v));
              }
              this.searchParams = { get: k => map.has(k) ? map.get(k) : null };
            }
          };
        }
        """ + totp_lib + r"""
        const rfcKey = extractTotpParams('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
        const urlKey = extractTotpParams('https://2fa.org.cn/GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
        const otpKey = extractTotpParams('otpauth://totp/Google:test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30');
        const badKey = extractTotpParams('https://example.com/not-a-secret');
        print(JSON.stringify({
          v59: computeTotp({...rfcKey, digits: 8}, 59).code,
          v1111111109: computeTotp({...rfcKey, digits: 8}, 1111111109).code,
          v6_59: computeTotp(urlKey, 59).code,
          otp8_59: computeTotp(otpKey, 59).code,
          badNull: badKey === null,
          rem59: computeTotp(urlKey, 59).remaining,
        }));
        """
        run = subprocess.run([str(jsc), "-e", probe], capture_output=True, text=True, check=True)
        out = _json.loads(run.stdout.strip())
        # Official RFC 6238 Appendix B SHA-1 test vectors
        self.assertEqual(out["v59"], "94287082")
        self.assertEqual(out["v1111111109"], "07081804")
        self.assertEqual(out["v6_59"], "287082")
        self.assertEqual(out["otp8_59"], "94287082")
        self.assertTrue(out["badNull"])
        self.assertEqual(out["rem59"], 1)

    def test_window_status_cell_stacks_risk_phone_verification_compactly(self):
        import json as _json
        import subprocess
        from pathlib import Path
        jsc = Path("/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc")
        if not jsc.exists():
            self.skipTest("JavaScriptCore unavailable")
        js_text = self.client.get("/app.js").text
        start = js_text.index("const STATUS_COLUMNS =")
        end = js_text.index("function renderWindows(")
        helper_src = js_text[start:end]
        probe = helper_src + r"""
        print(JSON.stringify({
          igNeedPhone: formatWindowStatusCell('instagram', '风控（需要手机号）'),
          igSpacedHalf: formatWindowStatusCell('instagram', '风控 (手机短信验证)'),
          igSms: formatWindowStatusCell('instagram', '风控（手机收码）'),
          igSpaceOnly: formatWindowStatusCell('tiktok', '风控 需要手机号'),
          igHuman: formatWindowStatusCell('instagram', '风控（真人检测）'),
          igNormal: formatWindowStatusCell('instagram', '正常'),
          tkMuted: formatWindowStatusCell('tiktok', '地区禁用'),
          googleIgnored: formatWindowStatusCell('google', 'user(1)@gmail.com'),
        }));
        """
        run = subprocess.run([str(jsc), "-e", probe], capture_output=True, text=True, check=True)
        out = _json.loads(run.stdout.strip())
        self.assertEqual(out["igNeedPhone"], {"main": "风控", "sub": "手机收码"})
        self.assertEqual(out["igSpacedHalf"], {"main": "风控", "sub": "手机收码"})
        self.assertEqual(out["igSms"], {"main": "风控", "sub": "手机收码"})
        self.assertEqual(out["igSpaceOnly"], {"main": "风控", "sub": "手机收码"})
        self.assertEqual(out["igHuman"], {"main": "风控", "sub": "检测真人"})
        self.assertIsNone(out["igNormal"])
        self.assertIsNone(out["tkMuted"])
        self.assertIsNone(out["googleIgnored"])

    def test_ippure_manual_exit_sync_preserves_scoring_and_roundtrips_export_backup(self):
        source = app.load_db()
        sources = {
            "rdap": {"status": "ok", "registry": "APNIC", "country": "SG", "allocation_type": "ASSIGNED PORTABLE",
                     "holder": "NETPLUZ HOLDINGS PRIVATE LIMITED", "holder_address": "380 Jalan Besar ARC380",
                     "registered_at": "2023-11-24"},
            "ipinfo": {"status": "ok", "country": "SG", "org": "AS174 Cogent", "asn": "AS174", "asn_type": "ISP",
                       "hosting": False, "hostname": "sample.netpluz.asia", "hosted_domains": 0,
                       "privacy": False, "anycast": False, "vpn": False, "proxy": False, "tor": False, "relay": False},
            "scamalytics": {"status": "ok", "country": "SG", "score": 0, "server": "No",
                           "residential_proxy": "No", "vpn": "No", "public_proxy": "No", "web_proxy": "No", "tor": "No",
                           "blacklist_checks": {"spamhaus": False, "ip2proxylite": False, "ipsum": False, "x4bnet spambot": False}},
            "ping0": {"status": "ok", "risk_pct": 3, "native_type": "原生 IP", "ip_category": "家庭宽带 IP",
                      "shared_users": "1 - 10"},
        }
        source["nodes"]["8.8.8.8"] = {"ip": "8.8.8.8", "network": app.network_of("8.8.8.8"), "target_region": "SG",
                                      "checked_at": "2026-11-27T10:00:00+08:00", "sources": sources}
        source["windows"]["21"]["static_region"] = "新加坡"
        app.save_db(source)

        baseline = self.client.get("/api/nodes?view=working").json()
        base_grade = baseline["nodes"][0]["evaluation"]["grading"]

        # Reject empty manual IPPure payload
        empty_reply = self.client.patch("/api/nodes/8.8.8.8/ippure", json={})
        self.assertEqual(empty_reply.status_code, 422)

        # Manual IPPure supplement does not affect 4-source score or verdict
        manual_reply = self.client.patch("/api/nodes/8.8.8.8/ippure", json={
            "fraud_score": 82,
            "cf_score": 15,
            "is_residential": False,
            "is_broadcast": True,
            "asn": "15169",
            "as_organization": "Google LLC",
            "country_code": "US",
            "location": "US · Mountain View",
            "note": "WebRTC 无泄露",
        })
        self.assertEqual(manual_reply.status_code, 200, manual_reply.text)
        updated = manual_reply.json()
        self.assertEqual(updated["evaluation"]["grading"]["total_score"], base_grade["total_score"])
        self.assertEqual(updated["evaluation"]["grading"]["verdict"], base_grade["verdict"])
        self.assertEqual(updated["evaluation"]["grading"]["provisional"], base_grade["provisional"])
        self.assertEqual(updated["sources"]["ippure"]["status"], "manual")
        self.assertEqual(updated["sources"]["ippure"]["asn"], "AS15169")
        self.assertEqual(updated["sources"]["ippure"]["fraud_score"], 82)

        # Appears in analysis lines, markdown report, and Excel export/import roundtrip
        after_manual = self.client.get("/api/nodes?view=working").json()
        analysis_lines = after_manual["windows"][0]["analysis"]["lines"]
        self.assertTrue(any("IPPure 参考" in line and "风险系数 82%" in line for line in analysis_lines))

        report_md = self.client.get("/api/report?ip=8.8.8.8").text
        self.assertIn("参考复核 [IPPure](https://ippure.com/)", report_md)
        self.assertIn("82%", report_md)

        exported = self.client.get("/api/windows.xlsx")
        self.assertEqual(exported.status_code, 200)
        book = load_workbook(BytesIO(exported.content))
        ws = book["工作窗口"]
        headers = [cell.value for cell in ws[1]]
        ipp_col = headers.index("IPPure · 参考分") + 1
        self.assertIn("风险系数 82%", ws.cell(2, ipp_col).value)
        book.close()

        reimported_id = self.put_workbook(exported.content, "含IPPure回导")["id"]
        reimported_node = app.load_db(reimported_id)["nodes"]["8.8.8.8"]
        self.assertEqual(reimported_node["sources"]["ippure"]["fraud_score"], 82)
        self.assertEqual(reimported_node["sources"]["ippure"]["note"], "WebRTC 无泄露")
        self.assertEqual(self.client.post("/api/ledgers/default/select").status_code, 204)

        # Backup parse preserves IPPure cleanly
        raw_backup = app.json.dumps({
            "version": 1,
            "ledger": app.load_db("default"),
            "credentials": {},
        }, ensure_ascii=False).encode("utf-8")
        parsed_data, _ = app.parse_backup(raw_backup)
        self.assertEqual(parsed_data["nodes"]["8.8.8.8"]["sources"]["ippure"]["fraud_score"], 82)

        # Current exit check auto-syncs to matching node without changing score
        async def fake_exit_match():
            return app.parse_ippure_api({
                "ip": "8.8.8.8", "asn": 22773, "asOrganization": "Cox Communications, LLC",
                "countryCode": "US", "region": "California", "city": "Los Angeles",
                "timezone": "America/Los_Angeles", "fraudScore": 9,
                "isResidential": True, "isBroadcast": False,
            })

        with patch.object(app, "fetch_ippure_exit", side_effect=fake_exit_match):
            sync_reply = self.client.post("/api/ippure/exit")
        self.assertEqual(sync_reply.status_code, 200, sync_reply.text)
        body = sync_reply.json()
        self.assertTrue(body["synced"])
        self.assertEqual(body["matched_windows"], [21])
        self.assertEqual(body["suggested_region"], "SG")
        self.assertEqual(body["node"]["sources"]["ippure"]["status"], "ok")
        self.assertEqual(body["node"]["sources"]["ippure"]["fraud_score"], 9)
        self.assertEqual(body["node"]["evaluation"]["grading"]["total_score"], base_grade["total_score"])

        # Re-auditing preserves existing IPPure reference
        fresh_sources = copy.deepcopy(sources)
        node_copy = {
            "ip": "8.8.8.8", "network": app.network_of("8.8.8.8"), "target_region": "SG",
            "checked_at": "2026-11-27T11:00:00+08:00", "sources": fresh_sources,
        }
        persisted = app.persist_checked_node("default", "8.8.8.8", node_copy, fresh_sources)
        self.assertEqual(persisted["sources"]["ippure"]["fraud_score"], 9)

        # Current exit check for an IP not in nodes returns synced=False cleanly
        async def fake_exit_other():
            return app.parse_ippure_api({
                "ip": "1.1.1.1", "asn": 13335, "asOrganization": "Cloudflare, Inc.",
                "countryCode": "US", "fraudScore": 75, "isResidential": False, "isBroadcast": False,
            })

        with patch.object(app, "fetch_ippure_exit", side_effect=fake_exit_other):
            other_reply = self.client.post("/api/ippure/exit")
        self.assertEqual(other_reply.status_code, 200)
        self.assertFalse(other_reply.json()["synced"])
        self.assertEqual(other_reply.json()["suggested_region"], "US")

        # Delete clears IPPure reference cleanly
        cleared = self.client.delete("/api/nodes/8.8.8.8/ippure")
        self.assertEqual(cleared.status_code, 200)
        self.assertNotIn("ippure", cleared.json()["sources"])

    def test_window_number_can_be_renamed_with_keychain_and_sync_migration(self):
        stored = {}

        def fake_keychain(number, update=None, ledger_id="default"):
            key = (ledger_id, str(number))
            if update is None:
                return stored.get(key, app.GoogleCredentials())
            if not any(update.model_dump().values()):
                stored.pop(key, None)
            else:
                stored[key] = update

        with patch.object(app, "keychain_credentials", side_effect=fake_keychain):
            self.assertEqual(
                self.client.put("/api/windows/21", json={
                    **window("8.8.8.8", "alice@gmail.com"),
                    "credentials": {"google_password": "secret-21", "twofa_url": "JBSWY3DPEHPK3PXP"},
                }).status_code,
                200,
            )
            self.assertEqual(
                self.client.post("/api/windows/21/publisher-sync", json={
                    "bitbrowser_id": "bit-21", "bitbrowser_seq": 21,
                }).status_code,
                200,
            )
            # Create another window #99 to test collision detection
            self.assertEqual(
                self.client.post("/api/windows", json={**window("1.1.1.1", "bob@gmail.com"), "window_no": 99}).status_code,
                201,
            )
            # Collision returns 409
            conflict = self.client.put("/api/windows/21", json={**window("8.8.8.8", "alice@gmail.com"), "window_no": 99})
            self.assertEqual(conflict.status_code, 409)

            # Rename 21 -> 88 migrates row, publisher_sync, and keychain credentials
            renamed = self.client.put("/api/windows/21", json={**window("8.8.8.8", "alice@gmail.com"), "window_no": 88})
            self.assertEqual(renamed.status_code, 200, renamed.text)
            self.assertEqual(renamed.json()["window_no"], 88)
            self.assertEqual(renamed.json()["previous_window_no"], 21)

            working = {w["window_no"]: w for w in self.windows(view="working")}
            self.assertNotIn(21, working)
            self.assertIn(88, working)
            self.assertEqual(working[88]["publisher_sync"]["bitbrowser_id"], "bit-21")
            self.assertEqual(self.client.get("/api/windows/88/credentials").json()["google_password"], "secret-21")
            self.assertNotIn(("default", "21"), stored)
            self.assertEqual(self.client.get("/api/windows/21/credentials").status_code, 404)

    def test_retire_google_account_keeps_window_and_ip_and_roundtrips_excel_and_backup(self):
        import base64 as _b64
        stored = {}

        def fake_keychain(number, update=None, ledger_id="default"):
            key = (ledger_id, str(number))
            if update is None:
                return stored.get(key, app.GoogleCredentials())
            if not any(update.model_dump().values()):
                stored.pop(key, None)
            else:
                stored[key] = update

        with patch.object(app, "keychain_credentials", side_effect=fake_keychain):
            self.assertEqual(
                self.client.put("/api/windows/21", json={
                    **window("8.8.8.8", "banned@gmail.com"),
                    "static_region": "美国",
                    "youtube": "正常",
                    "tiktok": "风控（手机收码）",
                    "credentials": {
                        "google_password": "banned-pass",
                        "twofa_url": "JBSWY3DPEHPK3PXP",
                        "backup_codes": "1122 3344\n5566 7788",
                        "sms_phone": "+1 555-0101",
                    },
                }).status_code,
                200,
            )
            retire = self.client.post("/api/windows/21/retire-google", json={
                "reason": "谷歌封号",
                "notes": "申诉失败，窗口和IP继续保留",
                "clear_social": True,
            })
            self.assertEqual(retire.status_code, 201, retire.text)
            retired = retire.json()["retired"]
            record_id = retired["id"]
            self.assertEqual(retired["google"], "banned@gmail.com")
            self.assertEqual(retired["origin_window_no"], 21)
            self.assertEqual(retired["origin_ip"], "8.8.8.8")
            self.assertEqual(retired["youtube"], "正常")
            self.assertEqual(retired["tiktok"], "风控（手机收码）")

            # Window #21 & clean IP stay in working view, with Google & social cleared
            working = self.windows(view="working")
            self.assertEqual(len(working), 1)
            self.assertEqual(working[0]["window_no"], 21)
            self.assertEqual(working[0]["ip"], "8.8.8.8")
            self.assertEqual(working[0]["window_status"], "使用中")
            self.assertEqual(working[0]["google"], "")
            self.assertEqual(working[0]["youtube"], "")
            self.assertEqual(self.windows(view="archive"), [])

            # Credentials migrated to retired Google keychain slot and cleared from window #21
            self.assertEqual(self.client.get("/api/windows/21/credentials").json()["google_password"], "")
            rg_creds = self.client.get(f"/api/retired-google/{record_id}/credentials").json()
            self.assertEqual(rg_creds["google_password"], "banned-pass")
            self.assertEqual(rg_creds["backup_codes"], "1122 3344\n5566 7788")
            self.assertEqual(rg_creds["sms_phone"], "+1 555-0101")
            raw_disk = self.data_file.read_text(encoding="utf-8")
            self.assertNotIn("banned-pass", raw_disk)
            self.assertNotIn("1122 3344", raw_disk)
            self.assertNotIn("+1 555-0101", raw_disk)

            # Archive API exposes retired_google_accounts list
            archive_payload = self.client.get("/api/nodes", params={"view": "archive"}).json()
            self.assertEqual(len(archive_payload["retired_google_accounts"]), 1)
            self.assertEqual(archive_payload["retired_google_accounts"][0]["google"], "banned@gmail.com")

            # Manual CRUD on /api/retired-google
            manual = self.client.post("/api/retired-google", json={
                "google": "manual-dead@gmail.com",
                "reason": "弃用换新",
                "origin_window_no": 55,
                "origin_ip": "1.1.1.1",
                "credentials": {"google_password": "m-pw"},
            })
            self.assertEqual(manual.status_code, 201, manual.text)
            manual_id = manual.json()["id"]
            self.assertEqual(
                self.client.put(f"/api/retired-google/{manual_id}", json={
                    "google": "manual-dead@gmail.com", "reason": "手机验证失败",
                }).status_code,
                200,
            )

            # Excel export includes 作废谷歌账号 sheet and re-importing skips it cleanly
            xlsx_reply = self.client.get("/api/windows.xlsx")
            self.assertEqual(xlsx_reply.status_code, 200)
            with BytesIO(xlsx_reply.content) as buf:
                book = load_workbook(buf, read_only=True)
                self.assertIn("作废谷歌账号", book.sheetnames)
                rg_rows = list(book["作废谷歌账号"].values)
                self.assertEqual(len(rg_rows), 3)  # header + 2 retired accounts
                book.close()
            reimport = self.client.post("/api/windows.xlsx", params={"name": "含作废谷歌回导"}, content=xlsx_reply.content)
            self.assertEqual(reimport.status_code, 200, reimport.text)
            self.assertEqual(self.client.post("/api/ledgers/default/select").status_code, 204)

            # Encrypted backup export + import into a fresh ledger restores retired Google accounts + credentials
            with patch.object(app, "backup_crypto", side_effect=lambda _op, payload, _pw: payload):
                exported_backup = self.client.post("/api/backup/export", json={"passphrase": "long-passphrase-1234"})
                self.assertEqual(exported_backup.status_code, 200, exported_backup.text)
                fresh = self.put_workbook(workbook("9.9.9.9", "fresh@gmail.com"), name="恢复测试")
                restored = self.client.post("/api/backup/import", headers={"X-IPgo-Ledger": fresh["id"]}, json={
                    "passphrase": "long-passphrase-1234",
                    "backup": _b64.b64encode(exported_backup.content).decode("ascii"),
                })
                self.assertEqual(restored.status_code, 200, restored.text)
                self.assertEqual(restored.json()["retired_google"], 2)
                got_restored_creds = self.client.get(
                    f"/api/retired-google/{record_id}/credentials",
                    headers={"X-IPgo-Ledger": fresh["id"]},
                ).json()
                self.assertEqual(got_restored_creds["google_password"], "banned-pass")

            # Delete retired Google account in default ledger removes record and keychain slot without touching fresh ledger
            self.assertEqual(
                self.client.delete(f"/api/retired-google/{manual_id}", headers={"X-IPgo-Ledger": "default"}).status_code,
                204,
            )
            self.assertNotIn(("default", f"rg-{manual_id}"), stored)
            self.assertIn((fresh["id"], f"rg-{manual_id}"), stored)

    def test_standalone_google_accounts_page_and_status_tags(self):
        # /google page renders with google view and status filter controls
        page = self.client.get("/google")
        self.assertEqual(page.status_code, 200)
        self.assertIn('data-view="google"', page.text)
        self.assertIn("停用（可申诉）", page.text)

        # Window-bound Google account defaults to 正常 and can switch to 停用（可申诉） / 封号
        self.assertEqual(self.windows(view="google")[0]["google_status"], "正常")
        patch_win = self.client.patch("/api/windows/21/google-status", json={"status": "停用（可申诉）"})
        self.assertEqual(patch_win.status_code, 200, patch_win.text)
        self.assertEqual(patch_win.json()["google_status"], "停用（可申诉）")
        self.assertEqual(self.client.patch("/api/windows/21/google-status", json={"status": "无效状态"}).status_code, 422)

        # Standalone Google account supports browser_name, origin_window_no, 3 tags + 1-click PATCH status
        created = self.client.post("/api/retired-google", json={
            "google": "spare-ok@gmail.com", "status": "正常", "browser_name": "AdsPower", "origin_window_no": 88, "notes": "备用新号",
        })
        self.assertEqual(created.status_code, 201, created.text)
        rid = created.json()["id"]
        self.assertEqual(created.json()["status"], "正常")
        self.assertEqual(created.json()["browser_name"], "AdsPower")
        self.assertEqual(created.json()["origin_window_no"], 88)
        updated_win = self.client.put("/api/windows/21", json={
            "window_no": 21, "browser_name": "比特浏览器", "ip": "1.1.1.1", "static_region": "美国", "google": "live@gmail.com", "google_status": "停用（可申诉）",
        })
        self.assertEqual(updated_win.status_code, 200, updated_win.text)
        self.assertEqual(updated_win.json()["browser_name"], "比特浏览器")
        patched = self.client.patch(f"/api/retired-google/{rid}/status", json={"status": "封号"})
        self.assertEqual(patched.status_code, 200, patched.text)
        self.assertEqual(patched.json()["status"], "封号")

        # view=google returns both window-bound and standalone Google accounts together
        payload = self.client.get("/api/nodes", params={"view": "google"}).json()
        self.assertEqual(payload["windows"][0]["google_status"], "停用（可申诉）")
        self.assertEqual(payload["retired_google_accounts"][0]["status"], "封号")

    def test_archived_and_multi_browser_windows_can_reuse_window_no_one(self):
        stored = {}

        def fake_keychain(number, update=None, ledger_id="default"):
            key = (ledger_id, str(number))
            if update is None:
                return stored.get(key, app.GoogleCredentials())
            if not any(update.model_dump().values()):
                stored.pop(key, None)
            else:
                stored[key] = update

        with patch.object(app, "keychain_credentials", side_effect=fake_keychain):
            # 1. Archived BitBrowser #1
            archived = self.client.post("/api/windows", json={
                "window_no": 1, "browser_name": "比特浏览器", "window_status": "被弃用",
                "ip": "8.8.8.8", "static_region": "美国", "google": "old@gmail.com",
                "credentials": {"google_password": "old-pw", "register_name": "Old Name"},
            })
            self.assertEqual(archived.status_code, 201, archived.text)
            archived_id = archived.json()["id"]

            # 2. New working AdsPower #1 (reuses #1!)
            adspower = self.client.post("/api/windows", json={
                "window_no": 1, "browser_name": "AdsPower", "window_status": "正常",
                "ip": "1.1.1.1", "static_region": "新加坡", "google": "ads@gmail.com",
                "credentials": {"google_password": "ads-pw", "register_name": "Ads Name"},
            })
            self.assertEqual(adspower.status_code, 201, adspower.text)
            ads_id = adspower.json()["id"]
            self.assertNotEqual(archived_id, ads_id)

            # 3. Another working browser HubStudio #1 also allowed!
            hub = self.client.post("/api/windows", json={
                "window_no": 1, "browser_name": "HubStudio", "window_status": "正常",
                "ip": "9.9.9.9", "static_region": "台湾", "google": "hub@gmail.com",
            })
            self.assertEqual(hub.status_code, 201, hub.text)

            # 4. Duplicate (working, AdsPower, #1) still returns 409
            dup = self.client.post("/api/windows", json={
                "window_no": 1, "browser_name": "AdsPower", "window_status": "正常",
                "ip": "8.8.8.8",
            })
            self.assertEqual(dup.status_code, 409)

            # 5. Independent credentials & leak check per window ID
            self.assertEqual(self.client.get(f"/api/windows/{archived_id}/credentials").json()["google_password"], "old-pw")
            self.assertEqual(self.client.get(f"/api/windows/{ads_id}/credentials").json()["google_password"], "ads-pw")
            self.assertEqual(self.client.get(f"/api/windows/{ads_id}/credentials").json()["register_name"], "Ads Name")
            leak = self.client.post(f"/api/windows/{ads_id}/leak-check/browser", json={
                "exit_ip": "1.1.1.1", "dns_servers": [{"ip": "1.1.1.1", "country": "Singapore", "isp": "Cloudflare"}],
            })
            self.assertEqual(leak.status_code, 200, leak.text)
            self.assertEqual(leak.json()["window_no"], 1)

    def test_ping0_browser_reuses_existing_chrome_tab_and_surfaces_permission_hint(self):
        import asyncio

        sample_html = """<!doctype html><html><head><title>8.8.8.8 - Ping0</title></head><body>
        <div class="info asninfo">
          <div class="line"><div class="name">风控值</div><div class="content">15% 极度纯净</div></div>
          <div class="line"><div class="name">原生 IP</div><div class="content">原生 IP</div></div>
          <div class="line"><div class="name">IP 位置</div><div class="content">美国</div></div>
        </div></body></html>"""

        async def run_cases():
            # Case 1: Reuses already-open Chrome tab without calling open/playwright
            browser = app.Ping0Browser()
            browser.chrome_available = True
            calls = []

            async def fake_cmd_reuse(op, url):
                calls.append(op)
                if op == "find_and_read":
                    return sample_html
                raise AssertionError(f"unexpected op {op}")

            browser.command = fake_cmd_reuse
            res = await browser.read("https://ping0.cc/ip/8.8.8.8", "8.8.8.8")
            self.assertEqual(res["status"], "ok")
            self.assertEqual(res["risk_pct"], 15)
            self.assertEqual(calls, ["find_and_read"])
            self.assertIn("已打开的 Ping0", res["message"])

            # Case 2: Chrome Apple Events JS disabled surfaces clear hint instead of Playwright fallback
            browser2 = app.Ping0Browser()
            browser2.chrome_available = True
            pw_called = False

            async def fake_pw(_url, _ip):
                nonlocal pw_called
                pw_called = True
                return app.result("blocked", "should not run")

            async def fake_cmd_perm(op, _url):
                if op == "find_and_read":
                    raise app.ChromePermissionError(app.classify_chrome_script_error(
                        "execution error: Google Chrome got an error: Executing JavaScript through AppleScript is turned off."
                    ))
                return ""

            browser2.command = fake_cmd_perm
            browser2.read_playwright = fake_pw
            res2 = await browser2.read("https://ping0.cc/ip/8.8.8.8", "8.8.8.8")
            self.assertFalse(pw_called)
            self.assertEqual(res2["status"], "error")
            self.assertIn("允许 Apple 事件中的 JavaScript", res2["message"])

            # Case 3: Automation permission (-1743) hint classifier
            auto_hint = app.classify_chrome_script_error("Not authorized to send Apple events to Google Chrome. (-1743)")
            self.assertIn("隐私与安全性", auto_hint)

        asyncio.run(run_cases())

    def test_leak_check_summarizes_cn_dns_and_webrtc_leaks(self):
        # Pure DNS leak verdict checks
        cn_servers = [
            {"ip": "219.128.130.110", "country_code": "CN", "country": "中国大陆", "isp": "China Telecom"},
            {"ip": "172.253.237.27", "country_code": "HK", "country": "香港", "isp": "Google"},
            {"ip": "74.125.41.30", "country_code": "TW", "country": "台湾", "isp": "Google"},
        ]
        dns_cn = app.evaluate_dns_leak(cn_servers, exit_country="TW")
        self.assertEqual(dns_cn["verdict"], "reject")
        self.assertEqual(len(dns_cn["cn_servers"]), 1)
        self.assertIn("中国大陆", dns_cn["summary"])

        dns_cross = app.evaluate_dns_leak(cn_servers[1:], exit_country="TW")
        self.assertEqual(dns_cross["verdict"], "warn")

        dns_clean = app.evaluate_dns_leak([cn_servers[2]], exit_country="TW")
        self.assertEqual(dns_clean["verdict"], "pass")

        # Pure WebRTC leak verdict checks
        wr_leak = app.evaluate_webrtc_leak(
            exit_ip="210.65.177.177",
            public_ips=["14.121.242.145"],
            private_ips=[],
            ip_meta={"14.121.242.145": {"country": "CN", "org": "AS4134 ChinaNet"}},
        )
        self.assertEqual(wr_leak["verdict"], "reject")
        self.assertIn("14.121.242.145", wr_leak["summary"])
        self.assertIn("中国大陆", wr_leak["summary"])

        wr_ok = app.evaluate_webrtc_leak(exit_ip="210.65.177.177", public_ips=["210.65.177.177"], private_ips=[])
        self.assertEqual(wr_ok["verdict"], "pass")

        # HTTP endpoint /api/leak/check end-to-end
        async def fake_dns():
            return cn_servers

        async def fake_ipinfo(_client, ip):
            return {"status": "ok", "country": "CN", "org": "AS4134 ChinaNet"}

        with patch.object(app, "fetch_dns_leak_servers", side_effect=fake_dns), \
             patch.object(app, "fetch_ipinfo", side_effect=fake_ipinfo):
            reply = self.client.post("/api/leak/check", json={
                "exit_ip": "210.65.177.177",
                "exit_country": "TW",
                "webrtc_public_ips": ["14.121.242.145"],
                "webrtc_private_ips": ["192.168.1.10"],
            })
        self.assertEqual(reply.status_code, 200, reply.text)
        body = reply.json()
        self.assertEqual(body["overall_verdict"], "reject")
        self.assertEqual(body["webrtc"]["verdict"], "reject")
        self.assertEqual(body["dns"]["verdict"], "reject")
        self.assertEqual(body["dns"]["total"], 3)

        # Browser-supplied DNS servers take priority (tests actual Chrome/Edge/Firefox proxy stack)
        browser_reply = self.client.post("/api/leak/check", json={
            "exit_ip": "210.65.177.177",
            "exit_country": "TW",
            "browser_env": "Windows · Edge",
            "browser_timezone": "Asia/Taipei",
            "dns_servers": [{"IP": "74.125.41.30", "CountryCode": "TW", "Country": "Taiwan", "ISP": "Google"}],
            "webrtc_public_ips": ["210.65.177.177"],
        })
        self.assertEqual(browser_reply.status_code, 200, browser_reply.text)
        bbody = browser_reply.json()
        self.assertEqual(bbody["overall_verdict"], "pass")
        self.assertEqual(bbody["dns_source"], "browser")
        self.assertEqual(bbody["browser_env"], "Windows · Edge")

    def test_universal_probe_page_and_window_leak_persistence(self):
        # /probe page serves cleanly for any fingerprint browser
        probe_html = self.client.get("/probe?window=21")
        self.assertEqual(probe_html.status_code, 200)
        self.assertIn("窗口防泄漏体检", probe_html.text)

        # Universal fingerprint browser submits SOCKS5 window leak check -> persists to window #21
        saved = self.client.post("/api/windows/21/leak-check/browser", json={
            "exit_ip": "8.8.8.8",
            "exit_country": "US",
            "browser_env": "macOS · Chrome（窗口 #21）",
            "browser_timezone": "America/Los_Angeles",
            "dns_servers": [{"IP": "172.253.5.22", "CountryCode": "US", "Country": "United States", "ISP": "Google"}],
            "webrtc_public_ips": ["8.8.8.8"],
        })
        self.assertEqual(saved.status_code, 200, saved.text)
        sbody = saved.json()
        self.assertTrue(sbody["exit_ip_match"])
        self.assertEqual(sbody["overall_verdict"], "pass")

        # Window #21 in /api/nodes carries persisted leak_check summary
        row = self.windows(view="working")[0]
        self.assertEqual(row["leak_check"]["overall_verdict"], "pass")
        self.assertTrue(row["leak_check"]["exit_ip_match"])

        # BitBrowser profile matching helper
        profiles = [{"id": "p1", "seq": 21, "name": "021"}, {"id": "p2", "seq": 22, "name": "022"}]
        self.assertEqual(app.match_bitbrowser_profile({"window_no": 21}, profiles)["id"], "p1")
        self.assertEqual(app.match_bitbrowser_profile({"window_no": 22, "publisher_sync": {"bitbrowser_id": "p2"}}, profiles)["id"], "p2")

    def test_scamalytics_chrome_fallback_and_manual_supplement_and_preservation(self):
        import asyncio

        # 1. ScamalyticsBrowser reuses already-open Chrome tab
        sample_html = (
            "<!doctype html><html><head><title>61.216.80.156 ( Chunghwa Telecom ) Fraud Risk</title></head><body>"
            "<div class='panel_title high_risk'>Low Risk</div>"
            "<div class='score'>Fraud Score: 0</div>"
            "<table><tr><th>Country Code</th><td>TW</td></tr>"
            "<tr><th>Server</th><td>No</td></tr>"
            "<tr><th>Residential Proxy</th><td>No</td></tr>"
            "<tr><th>Anonymizing VPN</th><td>No</td></tr>"
            "<tr><th>Public Proxy</th><td>No</td></tr>"
            "<tr><th>Web Proxy</th><td>No</td></tr>"
            "<tr><th>Tor Exit Node</th><td>No</td></tr>"
            "<tr><th>Spamhaus</th><td>No</td></tr>"
            "<tr><th>IP2ProxyLite</th><td>No</td></tr>"
            "<tr><th>IPsum</th><td>No</td></tr>"
            "<tr><th>X4Bnet Spambot</th><td>No</td></tr></table></body></html>"
        )

        async def run_chrome_reuse():
            browser = app.ScamalyticsBrowser()
            browser.chrome_available = True
            calls = []

            async def fake_cmd(op, _url):
                calls.append(op)
                if op == "find_and_read":
                    return sample_html
                raise AssertionError(f"unexpected op {op}")

            browser.command = fake_cmd
            res = await browser.read("https://scamalytics.com/ip/61.216.80.156", "61.216.80.156")
            self.assertEqual(res["status"], "ok")
            self.assertEqual(res["score"], 0)
            self.assertEqual(res["server"], "No")
            self.assertEqual(calls, ["find_and_read"])
            self.assertIn("已打开的 Scamalytics", res["message"])

        asyncio.run(run_chrome_reuse())

        # 2. Manual Scamalytics supplement restores full score & is preserved if re-audit fails
        source = app.load_db()
        sources = {
            "rdap": {"status": "ok", "registry": "APNIC", "country": "SG", "allocation_type": "ASSIGNED PORTABLE",
                     "holder": "NETPLUZ HOLDINGS PRIVATE LIMITED", "holder_address": "380 Jalan Besar ARC380",
                     "registered_at": "2023-11-24"},
            "ipinfo": {"status": "ok", "country": "SG", "org": "AS174 Cogent", "asn": "AS174", "asn_type": "ISP",
                       "hosting": False, "hostname": "sample.netpluz.asia", "hosted_domains": 0,
                       "privacy": False, "anycast": False, "vpn": False, "proxy": False, "tor": False, "relay": False},
            "scamalytics": {"status": "error", "message": "来源响应超时。", "url": "https://scamalytics.com/ip/8.8.8.8"},
            "ping0": {"status": "ok", "risk_pct": 3, "native_type": "原生 IP", "ip_category": "家庭宽带 IP",
                      "shared_users": "1 - 10"},
        }
        source["nodes"]["8.8.8.8"] = {"ip": "8.8.8.8", "network": app.network_of("8.8.8.8"), "target_region": "SG",
                                      "checked_at": "2026-12-01T19:22:00+08:00", "sources": sources}
        app.save_db(source)

        patched = self.client.patch("/api/nodes/8.8.8.8/scamalytics", json={
            "score": 0, "risk": "Low Risk", "country": "SG", "server": "No",
            "residential_proxy": "No", "vpn": "No", "public_proxy": "No",
            "web_proxy": "No", "tor": "No", "blacklisted": False,
        })
        self.assertEqual(patched.status_code, 200, patched.text)
        body = patched.json()
        self.assertEqual(body["sources"]["scamalytics"]["status"], "manual")
        self.assertFalse(body["evaluation"]["grading"]["provisional"])
        self.assertEqual(body["evaluation"]["grading"]["breakdown"]["scamalytics"]["score"], 25)

        # Re-audit failure preserves manual Scamalytics
        retry_sources = copy.deepcopy(sources)
        node_copy = {
            "ip": "8.8.8.8", "network": app.network_of("8.8.8.8"), "target_region": "SG",
            "checked_at": "2026-12-01T19:30:00+08:00", "sources": retry_sources,
        }
        persisted = app.persist_checked_node("default", "8.8.8.8", node_copy, retry_sources)
        self.assertEqual(persisted["sources"]["scamalytics"]["status"], "manual")
        self.assertEqual(persisted["sources"]["scamalytics"]["score"], 0)
        self.assertIn("来源响应超时", persisted["sources"]["scamalytics"]["latest_check"])


if __name__ == "__main__":
    unittest.main()
