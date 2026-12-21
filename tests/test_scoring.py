import copy
import unittest

from bs4 import BeautifulSoup

import matrix_ip_auditor as app
from ipgo_scoring import BLACKLISTS, PRIVACY_FLAGS, country_code_from_label, history_regions, share_points


def sample(ip, region="SG"):
    return {"ip": ip, "target_region": region, "checked_at": "2026-11-25T00:00:00+08:00", "sources": {
        "rdap": {"status": "ok", "registry": "APNIC", "country": region, "allocation_type": "ASSIGNED PORTABLE",
                 "holder": "NETPLUZ HOLDINGS PRIVATE LIMITED", "holder_address": "380 Jalan Besar ARC380",
                 "registered_at": "2023-11-24"},
        "ipinfo": {"status": "ok", "country": region, "org": "AS174 Cogent", "asn": "AS174", "asn_type": "ISP",
                   "hosting": False, "hostname": "sample.netpluz.asia", "hosted_domains": 0,
                   "privacy": False, **dict.fromkeys(PRIVACY_FLAGS, False)},
        "scamalytics": {"status": "ok", "country": region, "score": 0, "server": "No",
                       "residential_proxy": "No", "vpn": "No", "public_proxy": "No", "web_proxy": "No", "tor": "No",
                       "blacklist_checks": dict.fromkeys(BLACKLISTS, False)},
        "ping0": {"status": "ok", "risk_pct": 3, "native_type": "原生 IP", "ip_category": "家庭宽带 IP",
                  "shared_users": "1 - 10"},
    }}


def grading(node):
    return app.evaluate(node)["grading"]


class ScoringStandardTests(unittest.TestCase):
    def test_six_benchmarks(self):
        hk = sample("222.167.136.79", "HK")
        hk["sources"]["rdap"].update(holder="Hong Kong Cable Television Limited", holder_address="Tsuen Wan, Hong Kong")
        hk["sources"]["ipinfo"].update(org="AS9908 HK Cable TV Ltd", asn="AS9908", hostname="cm222-167-136-79.hkcable.com.hk")
        hk["sources"]["scamalytics"]["score"] = 3
        hk["sources"]["ping0"]["risk_pct"] = 7
        singapore = sample("202.52.118.253")
        singapore["sources"]["scamalytics"]["country"] = "US"
        singapore["sources"]["ping0"]["risk_pct"] = 12
        server = sample("61.13.169.237")
        server["sources"]["scamalytics"]["server"] = "Yes"
        hosting = sample("74.120.123.235", "TW")
        hosting["sources"]["rdap"].update(holder="Taipei Data Center", holder_address="Taipei, Taiwan")
        hosting["sources"]["ipinfo"].update(asn_type="Hosting", hosting=True)
        hosting["sources"]["scamalytics"]["server"] = "Yes"
        hosting["sources"]["ping0"]["risk_pct"] = 33
        mainland = sample("101.193.91.90")
        mainland["sources"]["rdap"].update(country="CN", holder="Beijing Bosheng", abuse_email="ipas@cnnic.cn")
        overseas = sample("201.24.184.242")
        overseas["sources"]["rdap"].update(country="US", registry="RIPE", holder="Ace Data Centers II, LLC")

        for node, label, verdict, points in ((hk, "香港偏住宅", "PASS", 98), (singapore, "新加坡商宽", "PASS", 91),
                                             (server, "新加坡商宽", "PASS", 91), (hosting, "台湾机房托管", "CONDITIONAL", 67),
                                             (mainland, "跨区广播（伪原生）", "FAIL", 45), (overseas, "异地机房", "FAIL", 45)):
            with self.subTest(ip=node["ip"]):
                grade = grading(node)
                self.assertEqual((grade["status_label"], grade["verdict"], grade["total_score"]), (label, verdict, points))
        self.assertEqual([part["score"] for part in grading(server)["breakdown"].values()], [22, 22, 22, 25])

    def test_rounding_and_missing_fields(self):
        node = sample("61.13.169.237")
        node["sources"]["scamalytics"]["server"] = "Yes"
        node["sources"]["ping0"] = {"status": "blocked"}
        grade = grading(node)
        self.assertEqual((grade["total_score"], grade["measured_max"], grade["verdict"]), (88, 75, "CONDITIONAL"))
        self.assertEqual(grade["missing"], ["Ping0"])
        del node["sources"]["ipinfo"]["privacy"]
        grade = grading(node)
        self.assertEqual(grade["status_label"], "新加坡商宽")
        self.assertIn("服务器属性", grade["missing_details"]["scamalytics"])
        self.assertEqual((grade["total_score"], grade["scoring_max"], grade["verdict"]), (73, 75, "CONDITIONAL"))
        self.assertEqual([share_points(value) for value in ("1 - 10", "11–50", "50+", "1,000+", "1-100")], [5, 3, 0, 0, None])

    def test_missing_holder_and_hosting_labels_never_stay_pending(self):
        node = sample("61.13.169.237")
        rdap = node["sources"]["rdap"]
        self.assertEqual(grading(node)["total_score"], 94)
        del rdap["registered_at"]
        grade = grading(node)
        self.assertEqual((grade["total_score"], grade["scoring_max"], grade["verdict"]), (92, 100, "PASS"))
        self.assertFalse(grade["provisional"])
        self.assertIn("联系方式与历史 3/5", grade["breakdown"]["rdap"]["summary"])
        del rdap["holder"]
        grade = grading(node)
        self.assertEqual((grade["total_score"], grade["verdict"], grade["status_label"]), (92, "PASS", "新加坡商宽"))
        self.assertIn("登记主体 5/8", grade["breakdown"]["rdap"]["summary"])
        del rdap["holder_address"]
        grade = grading(node)
        self.assertEqual((grade["total_score"], grade["scoring_max"], grade["verdict"]), (89, 100, "PASS"))
        self.assertIn("联系方式与历史 0/5（缺项）", grade["breakdown"]["rdap"]["summary"])

        tw_hosting = sample("160.191.4.49", "TW")
        tw_hosting["sources"]["rdap"].update(holder="", name="IMYKL", holder_address="Taipei, Taiwan")
        tw_hosting["sources"]["ipinfo"].update(asn="AS148996", asn_type="HOSTING", hosting=True, privacy=True)
        tw_hosting["sources"]["scamalytics"].update(server="No")
        tw_hosting["sources"]["ping0"].update(risk_pct=16)
        grade = grading(tw_hosting)
        self.assertEqual((grade["status_label"], grade["verdict"], grade["total_score"]), ("台湾机房托管", "CONDITIONAL", 70))
        self.assertEqual(grade["missing_details"], {})
        self.assertTrue(any("70 分" in reason for reason in grade["cap_reasons"]))

        tw_server = copy.deepcopy(tw_hosting)
        tw_server["ip"] = "202.160.74.208"
        tw_server["sources"]["rdap"]["name"] = "SILKERA-NET"
        tw_server["sources"]["scamalytics"]["server"] = "Yes"
        tw_server["sources"]["ping0"]["risk_pct"] = 33
        grade = grading(tw_server)
        self.assertEqual((grade["status_label"], grade["verdict"], grade["total_score"]), ("台湾机房托管", "CONDITIONAL", 67))
        self.assertEqual(grade["missing_details"], {})

    def test_independent_veto_signals(self):
        node = sample("61.13.169.237")
        for change in ({"score": 50}, {"tor": "Yes"}, {"web_proxy": "Yes"}, {"vpn": "Yes"},
                       {"residential_proxy": "Yes"}, {"blacklist_checks": {"ipsum": True}}):
            with self.subTest(change=change):
                modified = copy.deepcopy(node)
                modified["sources"]["scamalytics"].update(change)
                grade = grading(modified)
                self.assertTrue(grade["is_vetoed"])
                self.assertLessEqual(grade["total_score"], 45)
        node["sources"]["scamalytics"]["country"] = "US"
        self.assertFalse(grading(node)["is_vetoed"])
        node["sources"]["ipinfo"]["country"] = "HK"
        self.assertTrue(grading(node)["is_vetoed"])
        node["sources"]["ipinfo"]["country"] = "SG"
        node["sources"]["ping0"]["risk_pct"] = 40
        self.assertTrue(grading(node)["is_vetoed"])

    def test_verified_allocation_history_can_supply_the_missing_rdap_date(self):
        node = sample("61.13.169.237")
        rdap = node["sources"]["rdap"]
        del rdap["registered_at"]
        self.assertEqual(grading(node)["breakdown"]["rdap"]["score"], 20)
        rdap["allocation_history_date"] = "2004-01-20"
        self.assertEqual(grading(node)["breakdown"]["rdap"]["score"], 22)
        self.assertNotIn("rdap", grading(node)["missing_details"])
        del rdap["allocation_history_date"]
        del rdap["holder_address"]
        self.assertIn("联系方式与历史", grading(node)["missing_details"]["rdap"])

    def test_taiwan_hinet_corporate_suballocation_scores_tier2_commercial(self):
        node = sample("210.65.177.177", "TW")
        node["sources"]["rdap"].update(
            registry="APNIC", country="TW", allocation_type="ASSIGNED NON-PORTABLE",
            holder="", holder_address="",
            contact_address="Oriental Union Chemical Corp. 28th fl., Taipei Metro, Taipei Taiwan",
            network_description="Oriental Union Chemical Corp.",
            address_regions=["TW"], phone_codes=["886"],
        )
        del node["sources"]["rdap"]["registered_at"]
        node["sources"]["ipinfo"].update(
            country="TW", org="AS3462 Data Communication Business Group", asn="AS3462",
            asn_type="ISP", hosting=False, hostname="210-65-177-177.hinet-ip.hinet.net", hosted_domains=0,
        )
        node["sources"]["scamalytics"].update(country="TW", score=0, server="No")
        node["sources"]["ping0"].update(
            risk_pct=23, native_type="原生 IP", ip_category="家庭宽带 IP", shared_users="1 - 10",
        )
        grade = grading(node)
        self.assertEqual((grade["status_label"], grade["verdict"], grade["tier"], grade["total_score"]),
                         ("台湾商宽", "PASS", "TIER_2_COMMERCIAL_ISP", 90))
        self.assertEqual([part["score"] for part in grade["breakdown"].values()], [20, 25, 25, 20])

    def test_taiwan_pitfalls_lease_pool_drift_and_non_residential_asns(self):
        # 1. IPDeep 74.120.123.235: ARIN + Internet Utilities NA + JP/US/GB + AS148996 + 3-country drift + 8 ASNs
        ipdeep = sample("74.120.123.235", "TW")
        ipdeep["sources"]["rdap"].update(
            registry="ARIN", country="", holder="NTT America, Inc. / Internet Utilities NA LLC",
            holder_address="5-13-13 Nishi-Koiwa Tokyo Japan / 2711 Centerville Road Wilmington DE 19808 United States",
            contact_address="251 Little Falls Drive Wilmington DE 19808 United States / 9 Appold Street London United Kingdom",
            address_regions=["JP", "US"], abuse_email="report@abuseradar.com",
        )
        ipdeep["sources"]["ipinfo"].update(
            country="TW", asn="AS148996", org="AS148996 GLOBAL COMMUNICATION NETWORK LIMITED",
            asn_type="HOSTING", hosting=True, hostname="",
        )
        ipdeep["sources"]["scamalytics"].update(country="TW", score=0, server="Yes")
        ipdeep["sources"]["ping0"].update(
            risk_pct=33, native_type="原生 IP", ip_category="家庭宽带 IP",
            location="中国 台湾 台北市", registered_country="TW",
            location_history=["台湾", "美国", "香港"], asn_history_count=8,
            asn_type="ISP", org_type="ISP",
        )
        ipdeep["evaluation"] = app.evaluate(ipdeep)
        grade = ipdeep["evaluation"]["grading"]
        self.assertTrue(grade["is_vetoed"])
        self.assertEqual(grade["verdict"], "FAIL")
        self.assertLessEqual(grade["total_score"], 45)
        analysis = "\n".join(app.node_analysis(ipdeep)["lines"])
        self.assertNotIn("定位与登记一致", analysis)
        self.assertNotIn("未见跨区迹象", analysis)
        self.assertIn("明确跨区", analysis)
        self.assertIn("避坑名单 · AS148996", analysis)
        self.assertIn("租赁伪装警告", analysis)
        self.assertIn("漂流轨迹警告", analysis)
        self.assertIn("风控以 IPinfo 商用库为准", analysis)

        # 2. Private Customer + abuseradar disguise even if Scamalytics=0 and Ping0 looks clean
        disguised = sample("74.120.122.185", "TW")
        disguised["sources"]["rdap"].update(
            registry="APNIC", country="TW", holder="Private Customer",
            holder_address="Taipei, Taiwan", abuse_email="report@abuseradar.com",
        )
        disguised["sources"]["ping0"].update(risk_pct=10, location_history=["台湾"], asn_history_count=1)
        self.assertTrue(grading(disguised)["is_vetoed"])
        self.assertEqual(grading(disguised)["verdict"], "FAIL")

        # 3. Chunghwa Telecom non-residential AS9505 (TWGATE) and Chief Telecom AS10133 cannot pass as residential
        twgate = sample("202.39.1.1", "TW")
        twgate["sources"]["rdap"].update(holder="Chunghwa Telecom Co., Ltd.", holder_address="Taipei, Taiwan")
        twgate["sources"]["ipinfo"].update(
            asn="AS9505", org="AS9505 Chunghwa Telecom Co., Ltd.", asn_type="ISP", hosting=False,
            hostname="202-39-1-1.hinet.net", hosted_domains=0,
        )
        twgate_grade = grading(twgate)
        self.assertEqual(twgate_grade["status_label"], "台湾机房托管")
        self.assertLessEqual(twgate_grade["total_score"], 70)

        # 4. Legitimate Taiwan Fixed Network (AS9924 TFN) residential ISP is recognized in TW whitelist
        tfn = sample("61.31.1.1", "TW")
        tfn["sources"]["rdap"].update(holder="Taiwan Fixed Network Co., Ltd.", holder_address="Taipei, Taiwan")
        tfn["sources"]["ipinfo"].update(
            asn="AS9924", org="AS9924 Taiwan Fixed Network", asn_type="ISP", hosting=False,
            hostname="61-31-1-1.static.tfn.net.tw", hosted_domains=0,
        )
        tfn["sources"]["ping0"].update(risk_pct=5, native_type="原生 IP", ip_category="家庭宽带 IP", shared_users="1 - 10")
        tfn_grade = grading(tfn)
        self.assertEqual((tfn_grade["status_label"], tfn_grade["verdict"], tfn_grade["total_score"]),
                         ("台湾偏住宅", "PASS", 100))

        # 5. Global Communication Network Limited new ASN (e.g. AS152179) & broadcast IPs cannot exceed 70
        gcn_new = sample("165.101.86.9", "TW")
        gcn_new["sources"]["rdap"].update(holder="MingDing Co., Ltd.", holder_address="Taipei, Taiwan")
        gcn_new["sources"]["ipinfo"].update(
            asn="AS152179", org="AS152179 GLOBAL COMMUNICATION NETWORK LIMITED", asn_type="ISP", hosting=False,
            hostname="", hosted_domains=0,
        )
        gcn_new["sources"]["ping0"].update(risk_pct=14, native_type="原生 IP", ip_category="家庭宽带 IP")
        gcn_grade = grading(gcn_new)
        self.assertEqual(gcn_grade["status_label"], "台湾机房托管")
        self.assertLessEqual(gcn_grade["total_score"], 70)

        broadcast_node = sample("203.0.113.10", "TW")
        broadcast_node["sources"]["ping0"].update(risk_pct=5, native_type="广播 IP", ip_category="家庭宽带 IP")
        b_grade = grading(broadcast_node)
        self.assertLessEqual(b_grade["total_score"], 70)

    def test_parsers_keep_new_evidence(self):
        ip = "61.13.169.237"
        parsed = app.rdap_data({
            "startAddress": "61.13.128.0", "endAddress": "61.13.191.255", "country": "SG", "type": "ASSIGNED PORTABLE",
            "events": [{"eventAction": "registration", "eventDate": "2023-11-24T11:08:00Z"}],
            "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [
                ["fn", {}, "text", "NETPLUZ HOLDINGS PRIVATE LIMITED"],
                ["adr", {"label": "380 Jalan Besar\nARC380"}, "text", [""] * 7],
                ["tel", {}, "uri", "tel:+65-62221234"],
            ]]}],
        }, ip, "https://rdap.apnic.net/ip/" + ip)
        self.assertEqual((parsed["registry"], parsed["holder_address"], parsed["registered_at"]),
                         ("APNIC", "380 Jalan Besar ARC380", "2023-11-24T11:08:00Z"))
        self.assertEqual(parsed["phone_codes"], ["65"])
        page = BeautifulSoup(f"<title>{ip} lookup</title><div class='score'>Fraud Score: 0</div>"
                             "<table><tr><th>IPsum</th><td>No</td></tr><tr><th>Tor Exit Node</th><td>Yes</td></tr></table>",
                             "html.parser")
        parsed = app.parse_scamalytics(page, ip)
        self.assertEqual((parsed["blacklist_checks"], parsed["tor"]), ({"ipsum": False}, "Yes"))

        ping_page = BeautifulSoup(
            f"<title>{ip} - Ping0</title>"
            "<div class='line'><div class='name'>风控值</div><div class='content'>15% 纯净</div></div>"
            "<div class='line'><div class='name'>共享人数</div><div class='content'>1,000+ 人</div></div>",
            "html.parser",
        )
        parsed_ping = app.parse_ping0(ping_page, ip)
        self.assertEqual((parsed_ping["status"], parsed_ping["risk_pct"], parsed_ping["shared_users"]), ("ok", 15, "1,000+"))
        self.assertEqual(share_points(parsed_ping["shared_users"]), 0)

        null_rdap = app.rdap_data({"startAddress": "61.13.128.0", "endAddress": "61.13.191.255",
                                   "country": "SG", "events": None, "links": None, "entities": ["ignored"]}, ip)
        self.assertEqual(null_rdap["status"], "ok")

        info_page = BeautifulSoup(f"<title>{ip} | IPinfo</title>"
                                  "<table><tr><th>Hosted Domains</th><td>1,234</td></tr></table>", "html.parser")
        self.assertEqual(app.ipinfo_page_flags(info_page, ip)["hosted_domains"], 1234)
        self.assertEqual([app.location_region(v) for v in ("Tokyo, Japan", "London, United Kingdom", "Frankfurt, Germany")],
                         ["JP", "GB", "DE"])
        dawson = sample("61.13.169.237")
        dawson["sources"]["rdap"]["holder"] = "Dawson Telecom Private Limited"
        self.assertNotEqual(grading(dawson)["status_label"], "新加坡机房托管")

    def test_us_arin_residential_and_high_share_cap(self):
        # 1. Real-world Cox node 24.249.245.218: ARIN without top-level country + Cox residential + 1000-10000 shared
        cox_shared = sample("24.249.245.218", "US")
        cox_shared["sources"]["rdap"].update(
            registry="ARIN", country="", holder="Cox Communications, LLC",
            holder_address="6175 S. Willow Dr Greenwood Village CO 80111 United States",
            name="NETBLK-OC-OHFC-24-249-240-0", registered_at="2005-03-01",
        )
        cox_shared["sources"]["ipinfo"].update(
            country="US", org="AS22773 Cox Communications, LLC", asn="AS22773",
            asn_type="ISP", hosting=False, hostname="ip24-249-245-218.oc.oc.cox.net", hosted_domains=0,
        )
        cox_shared["sources"]["scamalytics"].update(country="US", score=4, server="No")
        cox_shared["sources"]["ping0"].update(
            risk_pct=30, native_type="原生 IP", ip_category="家庭宽带 IP", shared_users="1000 - 10000",
        )
        grade_shared = grading(cox_shared)
        self.assertEqual(grade_shared["breakdown"]["rdap"]["score"], 25)
        self.assertEqual(grade_shared["status_label"], "美国偏住宅")
        self.assertEqual(grade_shared["total_score"], 75)
        self.assertEqual(grade_shared["verdict"], "CONDITIONAL")
        self.assertEqual(grade_shared["verdict_text"], "有条件通过（高共享风险）")
        self.assertTrue(grade_shared["high_shared"])
        self.assertTrue(grade_shared["cap_reasons"])

        # 2. Same Cox IP if truly exclusive (1 - 10 shared, 5% risk) reaches Tier 1 PASS
        cox_clean = copy.deepcopy(cox_shared)
        cox_clean["sources"]["ping0"].update(risk_pct=5, shared_users="1 - 10")
        grade_clean = grading(cox_clean)
        self.assertEqual(grade_clean["status_label"], "美国偏住宅")
        self.assertEqual(grade_clean["verdict"], "PASS")
        self.assertEqual(grade_clean["tier"], "TIER_1_RESIDENTIAL")
        self.assertEqual(grade_clean["total_score"], 98)
        self.assertFalse(grade_clean["high_shared"])

    def test_twnic_mirrored_rdap_description_supplies_taiwan_contact_region(self):
        ip = "61.216.80.156"
        parsed_rdap = app.rdap_data({
            "startAddress": "61.216.80.0",
            "endAddress": "61.216.80.255",
            "country": "TW",
            "name": "HINET-NET",
            "type": "ASSIGNED NON-PORTABLE",
            "remarks": [
                {
                    "title": "description",
                    "description": [
                        "Network Technology Group, Chunghwa Telecom Co., Ltd., 中文地址:台北市信義路一段21號",
                        "No.21, Hsin-Yi Rd., sec. 1",
                        "Taipei Taiwan",
                    ],
                },
            ],
            "entities": [{"roles": ["administrative", "technical"]}],
        }, ip, "https://twnic.rdap.apnic.net/ip/" + ip)
        self.assertEqual(parsed_rdap["status"], "ok")
        self.assertEqual(parsed_rdap["registry"], "APNIC")
        self.assertIn("TW", parsed_rdap["address_regions"])

        node = sample(ip, "TW")
        node["sources"]["rdap"] = parsed_rdap
        node["sources"]["ipinfo"].update(
            country="TW", org="AS3462 Data Communication Business Group", asn="AS3462",
            asn_type="ISP", hosting=False, hostname="61-216-80-156.hinet-ip.hinet.net", hosted_domains=0,
        )
        node["sources"]["scamalytics"].update(country="TW", score=0, server="No")
        node["sources"]["ping0"].update(risk_pct=6, native_type="原生 IP", ip_category="家庭宽带 IP", shared_users="1 - 10")
        grade = grading(node)
        self.assertEqual(grade["breakdown"]["rdap"]["score"], 23)
        self.assertEqual(grade["missing_details"], {})
        self.assertEqual((grade["status_label"], grade["verdict"], grade["tier"], grade["total_score"]),
                         ("台湾偏住宅", "PASS", "TIER_1_RESIDENTIAL", 98))

    def test_ping0_falls_back_to_browser_on_timeout_and_http_error(self):
        import asyncio
        import httpx

        class TimeoutClient:
            async def get(self, url, **kwargs):
                raise httpx.ReadTimeout("timed out")

        class FakePingBrowser:
            def __init__(self):
                self.calls = []

            async def read(self, url, ip):
                self.calls.append((url, ip))
                return {"status": "ok", "risk_pct": 12, "message": "由 Chrome 自动打开并读取。"}

        browser = FakePingBrowser()
        res = asyncio.run(app.fetch_site(TimeoutClient(), "https://ping0.cc/ip/1.1.1.1", "1.1.1.1", app.parse_ping0, browser))
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["risk_pct"], 12)
        self.assertEqual(browser.calls, [("https://ping0.cc/ip/1.1.1.1", "1.1.1.1")])

    def test_raw_score_and_cap_label_exposed_on_veto_and_cap(self):
        node = sample("203.28.195.94", "AU")
        node["sources"]["rdap"].update(country="AU", registry="APNIC", holder="Phoenix Business Solutions")
        node["sources"]["ipinfo"].update(country="AU", asn="AS154329", asn_type="HOSTING", hosting=True)
        node["sources"]["scamalytics"].update(country="AU", score=0, server="No")
        node["sources"]["ping0"].update(risk_pct=23, native_type="原生 IP", ip_category="家庭宽带 IP",
                                        shared_users="1 - 10", location_history=["澳大利亚", "罗马尼亚"],
                                        asn_history_count=4)
        grade = grading(node)
        self.assertEqual(grade["total_score"], 45)
        self.assertGreater(grade["raw_score"], 45)
        self.assertEqual(grade["cap_label"], "红线封顶")
        analysis = app.node_analysis(app.normalize_node(node))
        self.assertIn(f"原始 {grade['raw_score']} → 红线封顶", app.grade_label(analysis))

    def test_thailand_and_vietnam_regions_supported(self):
        self.assertEqual(app.window_region("泰国"), "TH")
        self.assertEqual(app.window_region("越南"), "VN")
        self.assertEqual(app.location_region("泰国 曼谷"), "TH")
        self.assertEqual(app.location_region("越南 河内"), "VN")
        self.assertEqual(app.location_region("曼谷"), "TH")
        self.assertEqual(app.location_region("胡志明"), "VN")
        self.assertEqual(app.registry_for("https://rdap.vnnic.vn/ip/163.227.2.149"), "APNIC")
        self.assertIn("VN", app.address_regions("Ha Noi, VietNam"))
        self.assertIn("TH", app.address_regions("Bangkok, Thailand"))
        self.assertIn('<option value="TH">泰国 · TH</option>', app.PAGE)
        self.assertIn('<option value="VN">越南 · VN</option>', app.PAGE)

        thailand = sample("180.128.16.0", "TH")
        thailand["sources"]["rdap"].update(holder="World Internetwork Corporation", holder_address="Bangkok, Thailand")
        thailand["sources"]["ipinfo"].update(org="AS23932 World Internetwork", asn="AS23932")
        thailand["sources"]["ping0"]["location"] = "泰国 曼谷"
        th_grade = grading(thailand)
        self.assertEqual(th_grade["target_region"], "TH")
        self.assertIn("泰国", th_grade["status_label"])

        vietnam = sample("14.160.1.1", "VN")
        vietnam["sources"]["rdap"].update(holder="Vietnam Posts and Telecommunications", holder_address="Ha Noi, Viet Nam")
        vietnam["sources"]["ipinfo"].update(org="AS45899 VNPT", asn="AS45899")
        vietnam["sources"]["ping0"]["location"] = "越南 河内"
        vn_grade = grading(vietnam)
        self.assertEqual(vn_grade["target_region"], "VN")
        self.assertIn("越南", vn_grade["status_label"])

    def test_parse_ippure_page_text_and_rdap_paste(self):
        import json
        sample_text = """
        180.128.16.0
        AS23932 - Internet Service Provider
        180.128.16.0 - 180.128.17.255
        人机流量比
        human 66.55%
        bot 33.45%
        IPInfo.io
        Thailand, Bangkok, Bangkok
        IP来源
        原生IP
        IP属性
        住宅IP
        IPPure系数
        1% 极度纯净
        """
        parsed = app.parse_ippure_page_text(sample_text, "180.128.16.0")
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["fraud_score"], 1)
        self.assertTrue(parsed["is_residential"])
        self.assertFalse(parsed["is_broadcast"])
        self.assertEqual(parsed["human_pct"], 66.55)
        self.assertEqual(parsed["bot_pct"], 33.45)
        self.assertEqual(parsed["asn"], "AS23932")
        self.assertEqual(parsed["country_code"], "TH")

        raw_rdap = {
            "country": "TH",
            "name": "WORLDINTH",
            "startAddress": "180.128.0.0",
            "endAddress": "180.128.255.255",
            "links": [{"rel": "self", "href": "https://rdap.apnic.net/ip/180.128.0.0/16"}],
            "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "World Internetwork Corporation Co., Ltd"]]]}],
        }
        rdap = app.rdap_data(raw_rdap, "180.128.16.0")
        self.assertEqual((rdap["status"], rdap["country"], rdap["registry"], rdap["name"]),
                         ("ok", "TH", "APNIC", "WORLDINTH"))

    def test_history_country_names_include_romania(self):
        self.assertEqual(country_code_from_label("罗马尼亚"), "RO")
        self.assertEqual(country_code_from_label("罗马尼耶"), "RO")
        self.assertEqual(country_code_from_label("Romania"), "RO")
        self.assertEqual(country_code_from_label("romaniya"), "RO")
        self.assertEqual(country_code_from_label("România"), "RO")
        self.assertEqual(history_regions(["澳大利亚", "罗马尼亚"]), {"AU", "RO"})
        self.assertEqual(history_regions(["Australia", "romaniya"]), {"AU", "RO"})

    def test_recent_cross_country_drift_still_vetoes(self):
        node = sample("203.21.65.0", "AU")
        node["checked_at"] = "2026-06-01T00:00:00+08:00"
        node["sources"]["rdap"].update(country="AU", holder="Phoenix Business Solutions Australia Pty Ltd",
                                      holder_address="73 Discovery Drive Helensvale Queensland")
        node["sources"]["ipinfo"].update(country="AU", asn="AS154329", asn_type="HOSTING", hosting=True,
                                         org="AS154329 Phoenix Business Solutions Australia Pty Ltd")
        node["sources"]["scamalytics"]["country"] = "AU"
        node["sources"]["ping0"].update(
            location="澳大利亚 维多利亚州 墨尔本",
            location_history=["澳大利亚", "罗马尼亚"],
            location_history_events=[
                {"location": "澳大利亚", "region": "AU", "seen_at": "2026-05-01"},
                {"location": "罗马尼亚", "region": "RO", "seen_at": "2025-11-02"},
            ],
            asn_history_count=4,
            asn_history=[
                {"asn": "AS154329", "region": "AU", "country": "澳大利亚", "first_seen": "2025-12-01", "last_seen": "2026-06-01"},
                {"asn": "AS208185", "region": "RO", "country": "罗马尼亚", "first_seen": "2025-10-01", "last_seen": "2025-11-12"},
            ],
        )
        grade = grading(node)
        self.assertTrue(grade["is_vetoed"])
        self.assertEqual((grade["status_label"], grade["verdict"], grade["total_score"]), ("漂流广播段", "FAIL", 45))
        self.assertIn("罗马尼亚", grade["veto_reasons"][0])

    def test_stale_cross_country_and_asn_churn_are_not_redlined(self):
        node = sample("203.21.65.0", "AU")
        node["checked_at"] = "2026-12-21T17:39:14+08:00"
        node["sources"]["rdap"].update(
            country="AU", holder="Phoenix Business Solutions Australia Pty Ltd",
            holder_address="73 Discovery Drive", contact_address="73 Discovery Drive, Helensvale Queensland 4212",
            registered_at="2023-08-17", abuse_email="abuse@mountford.org", abuse_verified=True,
        )
        node["sources"]["ipinfo"].update(
            country="AU", city="Adelaide", asn="AS154329", asn_type="HOSTING", hosting=True, privacy=True,
            org="AS154329 Phoenix Business Solutions Australia Pty Ltd", hostname="", hosted_domains=0,
        )
        node["sources"]["scamalytics"].update(country="AU", score=0, server="No")
        node["sources"]["ping0"].update(
            risk_pct=23, native_type="原生 IP", ip_category="家庭宽带 IP", shared_users="1 - 10",
            location="澳大利亚 维多利亚州 墨尔本",
            location_history=["澳大利亚", "罗马尼亚"],
            location_history_events=[
                {"location": "澳大利亚", "region": "AU", "seen_at": "2025-11-27"},
                {"location": "罗马尼亚", "region": "RO", "seen_at": "2025-11-02"},
                {"location": "澳大利亚", "region": "AU", "seen_at": "2025-08-31"},
            ],
            asn_history_count=4,
            asn_history=[
                {"asn": "AS154329", "region": "AU", "country": "澳大利亚", "first_seen": "2025-12-01", "last_seen": "2026-12-21"},
                {"asn": "AS208185", "region": "RO", "country": "罗马尼亚", "first_seen": "2025-10-01", "last_seen": "2025-11-12"},
                {"asn": "AS34450", "region": "RO", "country": "罗马尼亚", "first_seen": "2025-09-24", "last_seen": "2025-09-29"},
                {"asn": "AS17728", "region": "AU", "country": "澳大利亚", "first_seen": "", "last_seen": "2025-09-22"},
            ],
        )
        node["evaluation"] = app.evaluate(node)
        grade = node["evaluation"]["grading"]
        self.assertFalse(grade["is_vetoed"])
        self.assertEqual(grade["verdict"], "CONDITIONAL")
        self.assertEqual(grade["total_score"], 70)
        analysis = "\n".join(app.node_analysis(node)["lines"])
        self.assertIn("过户轨迹", analysis)
        self.assertNotIn("漂流轨迹警告", analysis)
        self.assertTrue(any("超过 365 天" in note or "多次过户" in note for note in grade["cap_reasons"]))

    def test_same_country_asn_churn_caps_without_failing(self):
        node = sample("61.13.169.237")
        node["sources"]["ping0"].update(
            asn_history_count=4,
            asn_history=[
                {"asn": "AS1", "region": "SG", "last_seen": "2026-11-01"},
                {"asn": "AS2", "region": "SG", "last_seen": "2026-10-01"},
                {"asn": "AS3", "region": "SG", "last_seen": "2026-09-01"},
                {"asn": "AS4", "region": "SG", "last_seen": "2026-08-01"},
            ],
            location_history=["新加坡"],
            location_history_events=[{"location": "新加坡", "region": "SG", "seen_at": "2026-11-01"}],
        )
        grade = grading(node)
        self.assertFalse(grade["is_vetoed"])
        self.assertEqual(grade["total_score"], 75)
        self.assertEqual(grade["verdict"], "CONDITIONAL")

    def test_undated_multi_country_history_still_vetoes(self):
        node = sample("61.13.169.237")
        node["sources"]["ping0"].update(location_history=["新加坡", "罗马尼亚"], asn_history_count=2)
        grade = grading(node)
        self.assertTrue(grade["is_vetoed"])
        self.assertEqual(grade["total_score"], 45)

    def test_us_canada_history_is_not_cross_market_drift(self):
        node = sample("38.110.196.184", "US")
        node["checked_at"] = "2026-12-21T17:47:35+08:00"
        node["sources"]["rdap"].update(
            registry="ARIN", country="", holder="Cogent Communications, LLC",
            holder_address="2450 N Street NW Washington DC 20037 United States",
            contact_address="2450 N street, NW Washington DC 20037 United States",
            name="COGENT-A", registered_at="1991-04-16", allocation_type="DIRECT ALLOCATION",
            abuse_email="abuse@cogentco.com", address_regions=["US"],
        )
        node["sources"]["ipinfo"].update(
            country="US", city="Washington", asn="AS6079", org="AS6079 RCN", asn_type="ISP",
            hosting=False, privacy=False, hostname="", hosted_domains=0,
        )
        node["sources"]["scamalytics"].update(country="US", score=0, server="Yes")
        node["sources"]["ping0"].update(
            risk_pct=9, native_type="原生 IP", ip_category="家庭宽带 IP", shared_users="1 - 10",
            location="美国 马里兰州 拉纳姆", registered_country="US",
            location_history=["美国", "加拿大"], asn_history_count=2,
            asn_type="ISP", org_type="ISP", company="ISP Cogent Communications, LLC",
        )
        node["evaluation"] = app.evaluate(node)
        grade = node["evaluation"]["grading"]
        self.assertFalse(grade["is_vetoed"])
        self.assertEqual(grade["subtotal"], 91)
        self.assertEqual((grade["status_label"], grade["verdict"], grade["total_score"]),
                         ("美国商宽", "PASS", 91))
        analysis = "\n".join(app.node_analysis(node)["lines"])
        self.assertIn("邻区记录", analysis)
        self.assertNotIn("漂流轨迹警告", analysis)

    def test_ping0_parser_keeps_dated_asn_and_location_history(self):
        ip = "203.21.65.0"
        page = BeautifulSoup(
            f"<title>{ip} - Ping0</title>"
            "<div class='line'><div class='name'>风控值</div><div class='content'>23% 纯净</div></div>"
            "<div class='line'><div class='name'>原生 IP</div><div class='content'>原生 IP</div></div>"
            "<div class='line'><div class='name'>IP 位置</div><div class='content'>澳大利亚 维多利亚州 墨尔本</div></div>"
            "<div class='asninfo prefixes'>"
            "<div class='line valid'><div>AS154329</div><div>203.21.65.0/24</div><div>Phoenix</div>"
            "<div class='country'><img src='https://cdn.ping0.cc/images/flags/au.png'>澳大利亚</div>"
            "<div>📅 2025-12-01 20:26</div><div>📅 2026-12-21 08:36</div></div>"
            "<div class='line invalid'><div>AS208185</div><div>203.21.65.0/24</div><div>Net Gate</div>"
            "<div class='country'><img src='https://cdn.ping0.cc/images/flags/ro.png'>罗马尼亚</div>"
            "<div>📅 2025-10-01 08:34</div><div>📅 2025-11-12 20:26</div></div>"
            "</div>"
            "<div class='asninfo prefixes geohistory'>"
            "<div class='line valid'><div>203.21.65.0/24</div>"
            "<div class='country'><img src='https://cdn.ping0.cc/images/flags/ro.png'>罗马尼亚</div>"
            "<div>📅 2025-11-02</div></div>"
            "</div>",
            "html.parser",
        )
        parsed = app.parse_ping0(page, ip)
        self.assertEqual(parsed["asn_history_count"], 2)
        self.assertEqual([item["region"] for item in parsed["asn_history"]], ["AU", "RO"])
        self.assertEqual(parsed["asn_history"][1]["last_seen"], "2025-11-12")
        self.assertEqual(parsed["location_history"], ["罗马尼亚"])
        self.assertEqual(parsed["location_history_events"][0]["seen_at"], "2025-11-02")
        self.assertEqual(app.location_region("罗马尼亚"), "RO")


if __name__ == "__main__":
    unittest.main()
