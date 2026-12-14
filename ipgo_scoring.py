import re
from datetime import date
from urllib.parse import urlsplit


WEIGHTS = {"rdap": 25, "ipinfo": 25, "scamalytics": 25, "ping0": 25}
SOURCE_NAMES = {"rdap": "RDAP", "ipinfo": "IPinfo", "scamalytics": "Scamalytics", "ping0": "Ping0"}
BLACKLISTS = ("spamhaus", "ip2proxylite", "ipsum", "x4bnet spambot")
PROXIES = {
    "residential_proxy": "住宅代理", "vpn": "匿名 VPN", "public_proxy": "公共代理",
    "web_proxy": "网页代理", "tor": "Tor 出口",
}
PRIVACY_FLAGS = ("anycast", "vpn", "proxy", "tor", "relay")
TRANSIT_ASNS = {"AS174", "AS3356", "AS1299", "AS2914", "AS6453"}
TW_NON_RESIDENTIAL_ASNS = {
    "AS10133": "是方电讯 Chief Telecom（台湾 IDC 机房）",
    "AS131606": "是方电讯 Chief Telecom（台湾 IDC 机房）",
    "AS150762": "是方电讯 Chief Telecom（台湾 IDC 机房）",
    "AS17408": "宏远电讯 AboveNet Taiwan（企业与机房托管）",
    "AS17651": "宏远电讯 AboveNet Taiwan（企业与机房托管）",
    "AS9676": "安碁 SaveCom（台湾 IDC / 商业网络）",
    "AS7656": "安碁 SaveCom（台湾 IDC / 商业网络）",
    "AS9678": "HostingInside（台湾 VPS 机房主机商）",
    "AS9505": "中华电信 TWGATE（国际骨干网，非民用家宽）",
    "AS10126": "中华电信 CHTI（非民用家宽子网）",
    "AS4782": "中华电信 GSNET（政企网，非民用家宽）",
    "AS148996": "Global Communication Network HK（香港跨境 BGP 托管商）",
    "AS152179": "Global Communication Network HK（香港跨境 BGP 托管商）",
    "AS21859": "Zenlayer（跨境云 / BGP 托管机房）",
    "AS983": "Akari Networks（跨境 BGP 托管机房）",
    "AS138915": "Kaopu Cloud HK（香港跨境云托管）",
    "AS139327": "UCloud HK（香港跨境云托管）",
    "AS9244": "第一线 Diyixian（跨境商用托管网络）",
    "AS206092": "IPXO（全球 IPv4 租赁池）",
}
NON_RESIDENTIAL_ORG_MARKERS = (
    ("global communication network", "Global Communication Network HK（香港跨境 BGP 托管商）"),
    ("hkglobalnetwork", "Global Communication Network HK（香港跨境 BGP 托管商）"),
    ("zenlayer", "Zenlayer（跨境云 / BGP 托管机房）"),
    ("akari networks", "Akari Networks（跨境 BGP 托管机房）"),
    ("kaopu cloud", "Kaopu Cloud HK（香港跨境云托管）"),
    ("ucloud", "UCloud（跨境云托管）"),
    ("diyixian", "第一线 Diyixian（跨境商用托管网络）"),
    ("chief telecom", "是方电讯 Chief Telecom（台湾 IDC 机房）"),
    ("hostinginside", "HostingInside（台湾 VPS 机房主机商）"),
)
TW_ACADEMIC_ASNS = {
    "AS1659": "TANet 台湾学术网络（教育网，非住宅）",
    "AS7539": "TWAREN 台湾研究网络（科研教育网，非住宅）",
}
LEASE_POOL_MARKERS = (
    ("ipxo", "IPXO IPv4 租赁池"),
    ("internet utilities na", "Internet Utilities NA（IPXO 关联租赁池）"),
    ("heficed", "Heficed / IPXO 租赁池"),
    ("abuseradar.com", "abuseradar.com（租赁池统一投诉邮箱）"),
    ("larus limited", "Larus Limited（香港 IPv4 租赁转租商）"),
    ("larus cloud", "Larus IPv4 租赁转租商"),
    ("private customer", "Private Customer（典型租赁池伪装登记名）"),
    ("private residence", "Private Residence（典型租赁池伪装登记名）"),
    ("2711 centerville road", "美国特拉华州代理注册壳地址（2711 Centerville Rd）"),
    ("251 little falls drive", "美国特拉华州代理注册壳地址（251 Little Falls Dr）"),
    ("9 appold street", "伦敦金融城代理注册壳地址（9 Appold St）"),
)
OVERSEAS_HOSTING_RESELLERS = (
    "cogent", "ntt america", "gtt communications", "leaseweb",
    "quadranet", "colocrossing", "stark industries", "m247",
)
HOSTING_RDNS_RE = re.compile(r"(?:^|[.-])(?:vps|cloud|idc|server|host|hosting|colocation)(?:[.-]|\d|$)")
REGISTRY_REGIONS = {
    "APNIC": set("SG TW HK JP KR CN AU NZ IN ID MY PH TH VN MO BD PK KH MM LK NP MN".split()),
    "ARIN": {"US", "CA"},
    "RIPE": set("GB DE FR NL IT ES PT IE BE CH AT SE NO FI DK PL CZ RO UA RU TR IL AE SA".split()),
    "LACNIC": set("BR MX AR CL UY CO PE VE EC BO PY CR PA GT HN NI SV".split()),
    "AFRINIC": set("ZA NG KE GH EG MA TN DZ UG TZ RW ET CM SN".split()),
}
REGISTRY_HOSTS = {
    "APNIC": ("apnic.net", "jprs.jp", "nic.ad.jp", "twnic.tw", "nic.or.kr", "cnnic.cn", "vnnic.vn", "thnic.or.th"),
    "ARIN": ("arin.net",), "RIPE": ("ripe.net",),
    "LACNIC": ("lacnic.net", "registro.br"), "AFRINIC": ("afrinic.net",),
}
RESIDENTIAL = {
    "HK": (
        (("hong kong cable television", "hk cable tv", "i-cable"), ("hkcable.com.hk",)),
        (("pccw", "hkt limited", "hong kong telecommunications"), ("netvigator.com", "pccw.com")),
        (("hong kong broadband network", "hkbn"), ("hkbn.net",)),
    ),
    "TW": (
        (("chunghwa telecom", "hinet", "data communication business group", "中華電信", "中华电信"), ("hinet.net",)),
        (("taiwan fixed network", "taiwan mobile", "tfn", "台灣固網", "台湾固网", "台灣大哥大", "台湾大哥大"), ("tfn.net.tw",)),
        (("far eastone", "seednet", "digital united", "遠傳電信", "远传电信", "速博"), ("seed.net.tw", "fetnet.net")),
        (("kbro", "凱擘", "凯擘"), ("kbro.com.tw",)),
        (("china network systems", "homeplus", "bbtv", "中嘉"), ("homeplus.net.tw", "bbtv.tw")),
        (("taiwan broadband", "tbc", "台灣寬頻", "台湾宽频"), ("tbc.net.tw",)),
    ),
    "SG": (
        (("singtel", "singapore telecommunications"), ("singnet.com.sg", "singtel.com")),
        (("starhub",), ("starhub.com", "starhub.net.sg")),
        (("m1 limited",), ("m1.com.sg",)),
    ),
    "US": (
        (("cox communications",), ("cox.net",)),
        (("comcast", "xfinity"), ("comcast.net", "comcastbusiness.net")),
        (("charter communications", "spectrum", "time warner cable"), ("charter.com", "spectrum.com", "rr.com")),
        (("at&t", "att services", "sbc internet", "bellsouth"), ("sbcglobal.net", "att.net", "bellsouth.net")),
        (("verizon",), ("verizon.net",)),
        (("t-mobile usa", "t-mobile"), ("t-mobile.com", "tmus.net")),
        (("frontier communications",), ("frontiernet.net",)),
        (("optimum", "altice usa", "cablevision"), ("optonline.net", "cv.net")),
        (("centurylink", "lumen", "qwest"), ("qwest.net", "centurylink.net")),
    ),
    "TH": (
        (("advanced wireless network", "ais fibre", "ais broadband"), ("aisfibre.com", "ais.co.th")),
        (("true internet", "true online", "true corporation"), ("asianet.co.th", "trueinternet.co.th")),
        (("triple t broadband", "3bb", "jasmine internet"), ("3bb.co.th", "tttmaxnet.com")),
        (("national telecom", "tot public", "cat telecom"), ("totbb.net", "cattelecom.com")),
    ),
    "VN": (
        (("vietnam posts and telecommunications", "vnpt"), ("vnpt.vn",)),
        (("viettel group", "viettel corporation", "viettel telecom"), ("viettel.vn", "vietteltelecom.vn")),
        (("fpt telecom",), ("fpt.vn", "fpt.net")),
        (("cmc telecom",), ("cmctelecom.vn",)),
    ),
}
ADDRESS_MARKERS = {
    "SG": ("singapore", "新加坡", "jalan besar", "ang mo kio"),
    "HK": ("hong kong", "香港", "tsuen wan", "kowloon", "hoi shing"),
    "TW": ("taiwan", "taipei", "kaohsiung", "taichung", "tainan", "taoyuan", "台灣", "臺灣", "台湾", "台北", "臺北", "新北", "台中", "臺中", "台南", "臺南", "高雄", "桃園", "桃园"),
    "CN": ("beijing", "china", "北京", "中国"),
    "JP": ("japan", "tokyo", "日本"), "US": ("united states", "美国", "美國", "u.s.a."),
    "CA": ("canada", "加拿大"),
    "GB": ("united kingdom", "london", "英国", "英國"),
    "DE": ("germany", "frankfurt", "德国", "德國"),
    "FR": ("france", "paris", "法国", "法國"),
    "NL": ("netherlands", "amsterdam", "荷兰", "荷蘭"),
    "KR": ("south korea", "seoul", "韩国", "韓國"),
    "AU": ("australia", "sydney", "澳大利亚", "澳洲"),
    "TH": ("thailand", "bangkok", "chiang mai", "nonthaburi", "泰国", "泰國", "曼谷"),
    "VN": ("vietnam", "viet nam", "hanoi", "ha noi", "ho chi minh", "da nang", "越南", "河内", "河內", "胡志明"),
    "UY": ("uruguay", "montevideo", "乌拉圭"),
}
US_STATE_ZIP_RE = re.compile(
    r"\b(?:AL|AK|AZ|AR|CA|CO|CT|DE|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|MA|MI|MN|MS|MO|MT|NE|NV|NH|NJ|NM|NY|NC|ND|OH|OK|OR|PA|RI|SC|SD|TN|TX|UT|VT|VA|WA|WV|WI|WY|DC)\s+\d{5}(?:-\d{4})?\b"
)
COUNTRY_CALLING_CODES = {"SG": "65", "TW": "886", "HK": "852", "JP": "81", "KR": "82",
                         "TH": "66", "VN": "84", "CN": "86", "US": "1", "CA": "1", "GB": "44", "AU": "61", "DE": "49"}


def text(value):
    return str(value or "").strip()


def code(value):
    value = text(value).upper()
    return value if re.fullmatch(r"[A-Z]{2}", value) else ""


def flag(value):
    if type(value) is bool:
        return value
    return {"yes": True, "no": False}.get(text(value).lower())


def percent(value):
    return value if type(value) is int and 0 <= value <= 100 else None


def registry_for(url):
    try:
        host = urlsplit(text(url)).hostname or ""
    except ValueError:
        return ""
    return next((registry for registry, hosts in REGISTRY_HOSTS.items()
                 if any(host == domain or host.endswith("." + domain) for domain in hosts)), "")


def address_regions(address):
    raw = text(address)
    value = raw.casefold()
    regions = {region for region, markers in ADDRESS_MARKERS.items() if any(mark in value for mark in markers)}
    if not regions and US_STATE_ZIP_RE.search(raw):
        regions.add("US")
    if regions & {"HK", "TW"} and not re.search(r"\bbeijing\b|中国大陆|北京", value):
        regions.discard("CN")
    return regions


def history_regions(locations):
    regions = set()
    for item in locations or []:
        regions.update(address_regions(item))
    return regions


def detect_lease_pool_hits(rdap_identity):
    return [desc for marker, desc in LEASE_POOL_MARKERS if marker in rdap_identity]


def match_non_residential_org(*texts):
    joined = " ".join(text(part).casefold() for part in texts if part)
    return next((desc for marker, desc in NON_RESIDENTIAL_ORG_MARKERS if marker in joined), "")


def detect_pitfalls(node):
    target = code(node.get("target_region"))
    sources = node.get("sources") or {}
    rdap = sources.get("rdap") or {}
    info = sources.get("ipinfo") or {}
    ping = sources.get("ping0") or {}
    rdap_identity = " ".join(text(rdap.get(key)).casefold() for key in
                             ("holder", "network_description", "admin", "abuse_name", "abuse_email",
                              "name", "holder_address", "contact_address"))
    asn_code = text(info.get("asn")).upper()
    org_text = " ".join(text(info.get(key)) for key in ("org", "asn_name"))
    non_res_asn_desc = TW_NON_RESIDENTIAL_ASNS.get(asn_code, "") or match_non_residential_org(
        org_text, ping.get("company"), rdap.get("holder"), rdap.get("network_description")
    )
    hostname = text(info.get("hostname")).casefold().rstrip(".")
    registry = text(rdap.get("registry")).upper() or registry_for(rdap.get("registry_url"))
    expected_registry = next((name for name, regions in REGISTRY_REGIONS.items() if target in regions), "")
    address = " / ".join(text(rdap.get(key)) for key in ("holder_address", "contact_address"))
    addr_regs = address_regions(address)
    if isinstance(rdap.get("address_regions"), list):
        addr_regs.update(code(value) for value in rdap["address_regions"])
    addr_regs.discard("")
    hist_regs = history_regions(ping.get("location_history"))
    asn_hist = ping.get("asn_history_count") if type(ping.get("asn_history_count")) is int else 0
    return {
        "asn_code": asn_code,
        "non_residential_asn": non_res_asn_desc,
        "academic_asn": TW_ACADEMIC_ASNS.get(asn_code, ""),
        "lease_hits": detect_lease_pool_hits(rdap_identity),
        "overseas_reseller": bool(target and expected_registry == "APNIC"
                                  and (registry and registry != expected_registry or addr_regs and target not in addr_regs)
                                  and any(mark in rdap_identity for mark in OVERSEAS_HOSTING_RESELLERS)),
        "hosting_rdns": bool(hostname and HOSTING_RDNS_RE.search(hostname)),
        "registry": registry,
        "expected_registry": expected_registry,
        "address_regions": addr_regs,
        "history_regions": hist_regs,
        "asn_history_count": asn_hist,
    }


def share_lower_bound(value):
    match = re.fullmatch(r"(\d+)\s*(?:([-–—~～])\s*(\d+)|(\+))?", text(value).replace(",", ""))
    if not match:
        return None
    low, high = int(match[1]), int(match[3] or match[1])
    if not match[4] and low > high:
        return None
    return low


def share_points(value):
    match = re.fullmatch(r"(\d+)\s*(?:([-–—~～])\s*(\d+)|(\+))?", text(value).replace(",", ""))
    if not match:
        return None
    low, high = int(match[1]), int(match[3] or match[1])
    if match[4]:
        return 0 if low >= 50 else None
    if low <= high <= 10:
        return 5
    if 11 <= low <= high <= 50:
        return 3
    return 0 if 50 <= low <= high and high > 50 else None


def privacy_points(info):
    values = [flag(info.get(key)) for key in PRIVACY_FLAGS]
    privacy = flag(info.get("privacy"))
    hosting = flag(info.get("hosting"))
    if True in values:
        return 0
    if hosting is True and all(value is False for value in values):
        return 4
    if privacy is True and hosting is not True:
        return 0
    if hosting is False and privacy is False and all(value is False for value in values):
        return 10
    return None


def rdap_age(registration, observed):
    try:
        registered = date.fromisoformat(text(registration)[:10])
    except ValueError:
        return None
    try:
        check_date = date.fromisoformat(text(observed)[:10])
    except ValueError:
        check_date = date.today()
    return (check_date - registered).days


def score_ip(node, region_label):
    target = code(node.get("target_region"))
    raw = node["sources"]
    sources = {key: raw.get(key, {}) for key in WEIGHTS}
    missing = [SOURCE_NAMES[key] for key, source in sources.items() if source.get("status") not in ("ok", "manual")]
    rdap, info, scam, ping = (source if source.get("status") in ("ok", "manual") else {}
                             for source in sources.values())

    registry = text(rdap.get("registry")).upper() or registry_for(rdap.get("registry_url"))
    expected_registry = next((name for name, regions in REGISTRY_REGIONS.items() if target in regions), "")
    rdap_country = code(rdap.get("country"))
    address = " / ".join(text(rdap.get(key)) for key in ("holder_address", "contact_address"))
    address_locations = address_regions(address)
    reported_regions = rdap.get("address_regions")
    if isinstance(reported_regions, list):
        address_locations.update(code(value) for value in reported_regions)
    address_locations.discard("")
    local_holder = bool(target and (rdap_country == target or (not rdap_country and target in address_locations)))
    registered_holder = text(rdap.get("holder")).casefold()
    network_desc = text(rdap.get("network_description")).casefold()
    rdap_subject = " ".join(part for part in (registered_holder, network_desc) if part)
    rdap_identity = " ".join(text(rdap.get(key)).casefold() for key in
                             ("holder", "network_description", "admin", "abuse_name", "abuse_email",
                              "name", "holder_address", "contact_address"))
    rdap_owner = " ".join(part for part in (registered_holder, network_desc, text(rdap.get("name")).casefold()) if part)
    asn_code = text(info.get("asn")).upper()
    known_non_res_asn = (
        TW_NON_RESIDENTIAL_ASNS.get(asn_code, "")
        or match_non_residential_org(info.get("org"), info.get("asn_name"), ping.get("company"), rdap_owner)
    )
    known_academic_asn = TW_ACADEMIC_ASNS.get(asn_code, "")
    carrier = None if (known_non_res_asn or known_academic_asn) else next(
        ((aliases, domains) for aliases, domains in RESIDENTIAL.get(target, ())
         if local_holder and any(alias in rdap_subject for alias in aliases)), None
    )
    commercial = local_holder and any(marker in rdap_subject for marker in
                                      ("netpluz", "business broadband", "commercial broadband", "企业宽带", "商業寬頻"))
    cloud = bool(re.search(r"\b(?:amazon web services|aws|digitalocean|vultr|hetzner|ace data centers)\b", rdap_owner))
    local_idc = local_holder and any(marker in rdap_owner for marker in
                                     ("data center", "data centre", "datacenter", "colocation", "hosting", "数据中心", "機房"))
    allocation = text(rdap.get("allocation_type")).casefold()
    portable_alloc = allocation == "assigned portable" or "allocat" in allocation

    rdap_geo = None
    if target and rdap:
        if rdap_country and rdap_country != target:
            rdap_geo = 0
        elif not rdap_country and address_locations:
            if registry == "ARIN" and expected_registry == "ARIN" and address_locations == {target}:
                rdap_geo = 12
            else:
                rdap_geo = 7 if target in address_locations else 0
        elif rdap_country == target and registry:
            rdap_geo = 12 if (not expected_registry or registry == expected_registry) else 0

    history = rdap_age(rdap.get("registered_at") or rdap.get("allocation_history_date"),
                       rdap.get("checked_at") or node.get("checked_at"))
    calling_code = COUNTRY_CALLING_CODES.get(target)
    phone_codes = rdap.get("phone_codes") or []
    has_contact = (target in address_locations or (calling_code and calling_code in phone_codes)
                   or (rdap.get("abuse_verified") is True and bool(rdap.get("abuse_email"))))
    if history is not None:
        contact = 5 if has_contact and history > 365 else 2
    elif has_contact:
        contact = 3
    else:
        contact = None

    info_country, scam_country = code(info.get("country")), code(scam.get("country"))
    info_geo = None if not (info_country and target) else 6 if info_country == target else 0
    privacy = privacy_points(info)
    role = text(info.get("asn_type")).upper().split()
    role = role[0] if role else ""
    if known_academic_asn and not role:
        role = "EDUCATION"
    org = " ".join(text(info.get(key)).casefold() for key in ("org", "asn_name"))
    hostname = text(info.get("hostname")).casefold().rstrip(".")
    ipinfo_carrier = None if (known_non_res_asn or known_academic_asn) else next(
        ((aliases, domains) for aliases, domains in RESIDENTIAL.get(target, ())
         if local_holder and role == "ISP" and any(alias in org for alias in aliases)), None
    )
    own_asn = bool(carrier and role == "ISP" and any(alias in org for alias in carrier[0]))
    matched_rdns = bool(carrier and any(hostname.endswith("." + domain) for domain in carrier[1]))
    info_own_asn = bool(ipinfo_carrier and any(hostname.endswith("." + domain) for domain in ipinfo_carrier[1]))
    domain_count = info.get("hosted_domains")
    asn = {"HOSTING": 2, "IDC": 2, "BUSINESS": 5, "EDUCATION": 5}.get(role)
    if (own_asn and matched_rdns) or info_own_asn:
        if type(domain_count) is int and domain_count >= 0:
            asn = 9 if domain_count == 0 else 6
    elif role == "ISP" and (commercial and text(info.get("asn")).upper() in TRANSIT_ASNS or local_holder):
        asn = 6
    elif role == "ISP" and rdap:
        asn = 2

    fraud = percent(scam.get("score"))
    fraud_points = (12 if fraud == 0 else 10 if fraud <= 15 else 6 if fraud <= 29
                    else 2 if fraud <= 49 else 0) if fraud is not None else None
    proxy_flags = {key: flag(scam.get(key)) for key in PROXIES}
    checks = scam.get("blacklist_checks")
    blacklist_flags = [flag(checks.get(key)) for key in BLACKLISTS] if isinstance(checks, dict) else []
    legacy_hits = scam.get("blacklisted")
    blacklisted = (bool(legacy_hits) if isinstance(legacy_hits, list)
                   else text(legacy_hits).casefold().startswith("yes")) or True in blacklist_flags
    risky_proxies = [PROXIES[key] for key, value in proxy_flags.items() if value is True]
    proxy_points = None
    if blacklisted or risky_proxies:
        proxy_points = 0
    elif blacklist_flags and all(value is False for value in blacklist_flags + list(proxy_flags.values())):
        proxy_points = 9
    server = flag(scam.get("server"))
    hosting = cloud or local_idc or bool(known_non_res_asn) or role in ("HOSTING", "IDC") or info.get("hosting") is True

    risk = percent(ping.get("risk_pct"))
    ping_risk = (12 if risk <= 10 else 9 if risk <= 20 else 7 if risk <= 25
                 else 5 if risk <= 30 else 1 if risk < 40 else 0) if risk is not None else None
    native, category = ping.get("native_type"), text(ping.get("ip_category"))
    broadcast = native == "广播 IP"
    idc = not category.startswith("非") and ("idc" in category.casefold() or "机房" in category)
    home = category == "家庭宽带 IP"
    profile = None
    if broadcast or idc:
        profile = 0 if broadcast and idc else 1
    elif native == "原生 IP" and home:
        profile = 8
    elif native == "原生 IP" and any(mark in category for mark in ("商宽", "商业宽带", "商用宽带", "企业宽带", "非 IDC")):
        profile = 5

    rdap_mismatch = bool(target and (rdap_country and rdap_country != target
                                     or address_locations and target not in address_locations))
    strong_local_isp = bool(
        local_holder and not rdap_mismatch and not hosting
        and role == "ISP" and flag(info.get("privacy")) is False
        and (native == "原生 IP" or portable_alloc)
    )
    ownership = None
    if rdap:
        if cloud:
            ownership = 1
        elif rdap_mismatch:
            ownership = 0
        elif carrier:
            ownership = 8
        elif commercial and allocation and address_locations:
            ownership = 5 if target in address_locations and portable_alloc else 0
        elif local_idc or (local_holder and hosting):
            ownership = 3
        elif strong_local_isp:
            ownership = 5
        elif local_holder:
            ownership = 4

    server_points = 4 if server is False else None
    if server is True:
        if (commercial or strong_local_isp) and role == "ISP" and flag(info.get("privacy")) is False and proxy_flags["residential_proxy"] is False:
            server_points = 1
        elif hosting:
            server_points = 0
        elif info and flag(info.get("privacy")) is not None and proxy_flags["residential_proxy"] is not None:
            server_points = 0

    vetoes = []
    domestic_identity = any(marker in rdap_identity for marker in
                            ("cnnic", "beijing", "bosheng", "alibaba", "tencent", "huawei", "ctexcel"))
    domestic_identity |= "china" in rdap_identity and (not local_holder or rdap_country == "CN")
    if target and target != "CN" and domestic_identity:
        vetoes.append(("跨区广播（伪原生）", "RDAP 命中非目标区的国内注册主体或联系信息。"))
    if expected_registry == "APNIC" and (registry in {"LACNIC", "RIPE", "AFRINIC"} or "UY" in address_locations):
        evidence = "登记地址在乌拉圭" if "UY" in address_locations else f"注册局为 {registry}"
        vetoes.append(("异地机房", f"RDAP {evidence}，与亚太目标地区不符。"))
    if expected_registry == "APNIC" and registry == "ARIN":
        vetoes.append(("跨区租借广播", f"RDAP 注册局为 ARIN（北美段），与亚太目标地区 {target} 不符，属跨区广播/租借段。"))
    lease_hits = detect_lease_pool_hits(rdap_identity)
    if lease_hits:
        vetoes.append(("租借广播池", "RDAP 命中 IPv4 租赁池/壳公司伪装特征：" + "、".join(lease_hits[:3]) + "。"))
    hist_regs = history_regions(ping.get("location_history"))
    asn_hist = ping.get("asn_history_count") if type(ping.get("asn_history_count")) is int else 0
    if len(hist_regs) >= 2:
        vetoes.append(("漂流广播段", f"Ping0 历史定位跨 {len(hist_regs)} 个国家/地区（{'、'.join(sorted(hist_regs))}），存在频繁跨区漂流风险。"))
    elif asn_hist >= 3:
        vetoes.append(("漂流广播段", f"Ping0 记录到 {asn_hist} 个 ASN 历史变更，存在租借频繁转手风险。"))
    if target and info_country and scam_country and info_country != target and scam_country != target:
        vetoes.append(("地区不符", f"IPinfo（{info_country}）与 Scamalytics（{scam_country}）均偏离目标地区 {target}。"))
    if risky_proxies:
        vetoes.append(("高危代理池", "Scamalytics 命中" + "、".join(risky_proxies) + "。"))
    if blacklisted:
        vetoes.append(("高危代理池", "Scamalytics 命中外部黑名单。"))
    if fraud is not None and fraud >= 50:
        vetoes.append(("高风控", f"Scamalytics 欺诈分 {fraud}，达到 50 分红线。"))
    if risk is not None and risk >= 40:
        vetoes.append(("高风控", f"Ping0 风控值 {risk}%，达到 40% 红线。"))

    parts = {
        "rdap": [("注册局与地区", rdap_geo, 12), ("登记主体", ownership, 8), ("联系方式与历史", contact, 5)],
        "ipinfo": [("地理定位", info_geo, 6), ("隐私与匿名检测", privacy, 10), ("ASN 与反向解析", asn, 9)],
        "scamalytics": [("欺诈分", fraud_points, 12), ("代理与黑名单", proxy_points, 9), ("服务器属性", server_points, 4)],
        "ping0": [("风控值", ping_risk, 12), ("原生与宽带属性", profile, 8), ("共享人数", share_points(ping.get("shared_users")), 5)],
    }
    details = {key: [label for label, points, _ in entries if points is None]
               for key, entries in parts.items() if SOURCE_NAMES[key] not in missing}
    details = {key: values for key, values in details.items() if values}
    breakdown = {}
    for key, entries in parts.items():
        returned = SOURCE_NAMES[key] not in missing
        if returned:
            source_score = sum(points or 0 for _, points, _ in entries)
            measured_max = sum(weight for _, points, weight in entries if points is not None)
            summary = " · ".join(f"{label} {points}/{weight}" if points is not None else f"{label} 0/{weight}（缺项）"
                                 for label, points, weight in entries)
        else:
            source_score, measured_max, summary = None, 0, "来源未返回"
        breakdown[key] = {"score": source_score, "max": WEIGHTS[key], "measured_max": measured_max,
                          "summary": summary}
    subtotal = sum(part["score"] or 0 for part in breakdown.values())
    measured_max = sum(part["measured_max"] for part in breakdown.values())
    scoring_max = sum(part["max"] for part in breakdown.values() if part["score"] is not None)
    score = (subtotal * 200 + scoring_max) // (2 * scoring_max) if measured_max else None
    raw_score = score
    provisional = bool(missing or not target)

    prefix = region_label if (target and (info_country == target or local_holder)) else ""
    if own_asn and native == "原生 IP" and home and server is False:
        label = region_label + "偏住宅"
    elif (commercial or strong_local_isp) and role == "ISP":
        label = region_label + "商宽"
    elif hosting or idc:
        label = prefix + "机房托管"
    elif role == "BUSINESS" and prefix:
        label = prefix + "商宽"
    elif broadcast:
        label = (prefix + "广播") if prefix else "跨区广播"
    elif server is True:
        label = prefix + "机房托管"
    elif prefix:
        label = prefix + ("宽带" if (role == "ISP" or home) else "本地线路")
    elif info_country and target and info_country != target:
        label = "地区偏差"
    elif score is None:
        label = "资料不足"
    else:
        label = "普通线路"
    cap_label = ""
    if vetoes:
        label = vetoes[0][0]
        if score is not None and score > 45:
            score = 45
            cap_label = "红线封顶"

    shared_raw = text(ping.get("shared_users"))
    shared_low = share_lower_bound(shared_raw)
    high_shared = bool(shared_low is not None and shared_low >= 1000)
    cap_reasons = []
    if high_shared and not vetoes and score is not None:
        if score > 75:
            score = 75
            cap_label = "高共享封顶"
        cap_reasons.append(f"Ping0 共享人数达到 1000+（{shared_raw}），存在高共享连坐风险，最高封顶 75 分并锁定为有条件通过。")
    is_hosting_ip = bool(hosting or idc or (not vetoes and label.endswith("机房托管")))
    if is_hosting_ip and not vetoes and score is not None and score > 70:
        score = 70
        cap_label = "机房封顶"
        cap_reasons.append("检测到机房托管 / IDC 属性，最高封顶 70 分（第三梯队 · 有条件通过）。")
    is_broadcast_ip = bool(broadcast or (not vetoes and "广播" in label))
    if is_broadcast_ip and not vetoes and score is not None and score > 70:
        score = 70
        cap_label = "广播封顶"
        cap_reasons.append("检测到广播 IP 属性，最高封顶 70 分（第三梯队 · 有条件通过）。")

    if vetoes or score is not None and score < 60:
        verdict, verdict_text, tier = "FAIL", "不通过（建议退换）", "TIER_4_REJECT"
    elif score is None:
        verdict, verdict_text, tier = "INCOMPLETE", "资料不足", "PENDING"
    elif high_shared:
        verdict, verdict_text, tier = "CONDITIONAL", "有条件通过（高共享风险）", "TIER_3_HOSTING"
    elif provisional:
        verdict, verdict_text, tier = "CONDITIONAL", "有条件通过（缺项待补测）", "PENDING"
    elif score >= 85:
        tier = "TIER_1_RESIDENTIAL" if score >= 95 else "TIER_2_COMMERCIAL_ISP"
        verdict, verdict_text = "PASS", "符合验收条件"
    else:
        verdict, verdict_text, tier = "CONDITIONAL", "有条件通过", "TIER_3_HOSTING"
    return {"ip": node["ip"], "target_region": target, "total_score": score, "raw_score": raw_score,
            "cap_label": cap_label, "tier": tier,
            "is_vetoed": bool(vetoes), "veto_reasons": [reason for _, reason in vetoes],
            "high_shared": high_shared, "cap_reasons": cap_reasons, "status_label": label,
            "verdict": verdict, "verdict_text": verdict_text, "breakdown": breakdown,
            "missing": missing, "missing_details": details, "provisional": provisional,
            "subtotal": subtotal, "measured_max": measured_max, "scoring_max": scoring_max}
