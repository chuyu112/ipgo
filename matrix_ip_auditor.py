"""在本机运行的 ipgo。使用启动IP验货台.command，或运行 python matrix_ip_auditor.py。"""

import argparse
import asyncio
import base64
import binascii
import copy
import errno
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from contextlib import asynccontextmanager
from contextvars import ContextVar
from uuid import uuid4
from datetime import datetime
from io import BytesIO
from pathlib import Path
from typing import Literal, Optional
from urllib.request import ProxyHandler, build_opener
from xml.etree.ElementTree import ParseError
from zipfile import BadZipFile, ZipFile

import httpx
import uvicorn
from bs4 import BeautifulSoup
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from openpyxl import Workbook, load_workbook
from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.utils.exceptions import InvalidFileException
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from ipgo_scoring import (BLACKLISTS, COUNTRY_LABELS, PRIVACY_FLAGS, SOURCE_NAMES, address_regions,
                          country_code_from_label, detect_pitfalls, registry_for, score_ip)


DATA_FILE = Path(os.environ.get("IP_AUDITOR_DATA_FILE", Path(__file__).with_name("matrix_nodes.json")))
APP_VERSION = os.environ.get("IP_AUDITOR_VERSION", "").strip() or "1.2.33"
MAC_CHROME = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
HOST = "127.0.0.1"
IPPURE_HOME = "https://ippure.com/"
IPPURE_EXIT_API = "https://my.ippure.com/v1/info"
ROUNDS = (
    ("ipinfo", "IPinfo", "https://ipinfo.io/"),
    ("scamalytics", "Scamalytics", "https://scamalytics.com/ip/"),
    ("ping0", "Ping0", "https://ping0.cc/ip/"),
    ("rdap", "RDAP", "https://rdap.org/ip/"),
)
REGIONS = {"SG": "新加坡", "TW": "台湾", "HK": "香港", "US": "美国", "JP": "日本", "KR": "韩国",
           "TH": "泰国", "VN": "越南", "GB": "英国", "DE": "德国", "CA": "加拿大", "AU": "澳大利亚", "CN": "中国大陆"}
GRADE_VERDICTS = {"PASS": "pass", "CONDITIONAL": "warn", "FAIL": "reject", "INCOMPLETE": "incomplete"}
GRADE_TIERS = {"TIER_1_RESIDENTIAL": "第一梯队", "TIER_2_COMMERCIAL_ISP": "第二梯队",
               "TIER_3_HOSTING": "第三梯队", "TIER_4_REJECT": "第四梯队", "PENDING": "待补测"}
STATUS = {"ok": "已获取", "manual": "手动复核", "blocked": "需人工验证", "error": "查询失败"}
WINDOW_COLUMNS = (
    ("window_no", "指纹浏览器窗口", 17), ("window_status", "窗口状态", 16),
    ("ip", "静态 IP", 23), ("static_region", "静态 IP 区域", 15),
    ("actual_analysis", "IP 实际状态（实测分析）", 57), ("ip_status", "静态 IP 状态", 22),
    ("google", "谷歌账号", 23), ("youtube", "YouTube", 16), ("tiktok", "TikTok", 26),
    ("instagram", "Instagram", 27), ("facebook", "Facebook", 25), ("x", "X", 15),
)
XLSX_TYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
XLSX_MAX_UPLOAD = 20_000_000
XLSX_AUDIT_SHEET = "IP狗检测数据"
XLSX_RETIRED_GOOGLE_SHEET = "作废谷歌账号"
XLSX_AUDIT_HEADER = ("静态 IP", "IP狗检测记录 v1")
AUDIT_SLOTS = asyncio.Semaphore(2)
DB_LOCK = threading.Lock()
KEYCHAIN_LOCK = threading.Lock()
REQUEST_LEDGER = ContextVar("request_ledger", default="")
WindowView = Literal["working", "archive", "google"]
GoogleStatus = Literal["正常", "封号", "停用（可申诉）"]
GOOGLE_STATUSES = ("正常", "封号", "停用（可申诉）")
BATCH: dict = {"status": "idle"}
BATCH_TASK: Optional[asyncio.Task] = None
ACTIVE_AUDITS = 0


@asynccontextmanager
async def lifespan(_app):
    try:
        yield
    finally:
        if BATCH_TASK and not BATCH_TASK.done():
            BATCH_TASK.cancel()
            await asyncio.gather(BATCH_TASK, return_exceptions=True)


app = FastAPI(title="ipgo", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=[HOST])


class NodeInput(BaseModel):
    ip: str = Field(max_length=80)
    target_region: str = Field(default="SG", max_length=12)
    device_name: str = Field(default="", max_length=120)
    accounts: str = Field(default="", max_length=600)
    protocol_note: str = Field(default="", max_length=300)
    batch_note: str = Field(default="", max_length=300)
    skip_ping0: bool = False


class ManualRDAP(BaseModel):
    raw_json: str = Field(default="", max_length=250_000)
    country: str = Field(default="", max_length=12)
    registry: str = Field(default="", max_length=16)
    name: str = Field(default="", max_length=120)
    holder: str = Field(default="", max_length=200)
    holder_address: str = Field(default="", max_length=240)
    abuse_email: str = Field(default="", max_length=160)
    network_description: str = Field(default="", max_length=240)


class ManualPing(BaseModel):
    risk_pct: int = Field(ge=0, le=100, strict=True)
    risk_label: str = Field(default="", max_length=24)
    native_type: str = Field(default="", max_length=24)
    ip_category: str = Field(default="", max_length=40)
    shared_users: str = Field(default="", max_length=40)
    location: str = Field(default="", max_length=160)
    registered_country: str = Field(default="", max_length=12)
    asn_type: str = Field(default="", max_length=24)
    org_type: str = Field(default="", max_length=24)
    location_history: list[str] = Field(default_factory=list, max_length=30)
    asn_history_count: int = Field(default=0, ge=0, le=500, strict=True)


class ManualScamalytics(BaseModel):
    score: int = Field(ge=0, le=100, strict=True)
    risk: str = Field(default="", max_length=32)
    country: str = Field(default="", max_length=12)
    server: Literal["Yes", "No", ""] = "No"
    residential_proxy: Literal["Yes", "No", ""] = "No"
    vpn: Literal["Yes", "No", ""] = "No"
    public_proxy: Literal["Yes", "No", ""] = "No"
    web_proxy: Literal["Yes", "No", ""] = "No"
    tor: Literal["Yes", "No", ""] = "No"
    blacklisted: bool = False


class ManualIPPure(BaseModel):
    fraud_score: Optional[int] = Field(default=None, ge=0, le=100, strict=True)
    is_residential: Optional[bool] = None
    is_broadcast: Optional[bool] = None
    asn: str = Field(default="", max_length=32)
    as_organization: str = Field(default="", max_length=160)
    country_code: str = Field(default="", max_length=12)
    location: str = Field(default="", max_length=160)
    cf_score: Optional[int] = Field(default=None, ge=0, le=100, strict=True)
    human_pct: Optional[float] = Field(default=None, ge=0, le=100)
    bot_pct: Optional[float] = Field(default=None, ge=0, le=100)
    note: str = Field(default="", max_length=300)


class LeakCheckInput(BaseModel):
    exit_ip: str = Field(default="", max_length=80)
    exit_country: str = Field(default="", max_length=12)
    expected_ip: str = Field(default="", max_length=80)
    browser_env: str = Field(default="", max_length=120)
    browser_timezone: str = Field(default="", max_length=80)
    browser_language: str = Field(default="", max_length=40)
    dns_servers: Optional[list[dict]] = Field(default=None, max_length=60)
    webrtc_public_ips: list[str] = Field(default_factory=list, max_length=20)
    webrtc_private_ips: list[str] = Field(default_factory=list, max_length=20)
    webrtc_error: str = Field(default="", max_length=240)


class GoogleCredentials(BaseModel):
    google_password: str = Field(default="", max_length=512, repr=False)
    social_password: str = Field(default="", max_length=512, repr=False)
    authenticator_address: str = Field(default="", max_length=4096, repr=False)
    twofa_url: str = Field(default="", max_length=2048, repr=False)
    backup_codes: str = Field(default="", max_length=4096, repr=False)
    recovery_email: str = Field(default="", max_length=320, repr=False)
    sms_phone: str = Field(default="", max_length=64, repr=False)
    register_name: str = Field(default="", max_length=120, repr=False)
    birthday: str = Field(default="", max_length=32, repr=False)
    gender: str = Field(default="", max_length=32, repr=False)


class BackupPassphrase(BaseModel):
    passphrase: str = Field(min_length=12, max_length=256, repr=False)


class BackupImport(BackupPassphrase):
    backup: str = Field(min_length=1, max_length=32_000_000, repr=False)


class LedgerName(BaseModel):
    name: str = Field(min_length=1, max_length=64)


class WindowInput(BaseModel):
    window_no: int = Field(ge=1, le=99999, strict=True)
    browser_name: str = Field(default="", max_length=80)
    window_status: str = Field(default="", max_length=120)
    device_name: str = Field(default="", max_length=120)
    ip: str = Field(default="", max_length=80)
    static_region: str = Field(default="", max_length=120)
    ip_status: str = Field(default="", max_length=120)
    google: str = Field(default="", max_length=240)
    google_status: str = Field(default="", max_length=40)
    youtube: str = Field(default="", max_length=120)
    tiktok: str = Field(default="", max_length=120)
    instagram: str = Field(default="", max_length=120)
    facebook: str = Field(default="", max_length=120)
    x: str = Field(default="", max_length=120)
    credentials: Optional[GoogleCredentials] = Field(default=None, repr=False)


class RetiredGoogleInput(BaseModel):
    google: str = Field(min_length=1, max_length=240)
    status: str = Field(default="封号", max_length=40)
    reason: str = Field(default="", max_length=200)
    browser_name: str = Field(default="", max_length=80)
    origin_window_no: Optional[int] = Field(default=None, ge=1, le=99999, strict=True)
    origin_ip: str = Field(default="", max_length=80)
    static_region: str = Field(default="", max_length=120)
    youtube: str = Field(default="", max_length=120)
    tiktok: str = Field(default="", max_length=120)
    instagram: str = Field(default="", max_length=120)
    facebook: str = Field(default="", max_length=120)
    x: str = Field(default="", max_length=120)
    notes: str = Field(default="", max_length=500)
    retired_at: str = Field(default="", max_length=64)
    credentials: Optional[GoogleCredentials] = Field(default=None, repr=False)


class RetireWindowGoogleInput(BaseModel):
    status: str = Field(default="封号", max_length=40)
    reason: str = Field(default="", max_length=200)
    notes: str = Field(default="", max_length=500)
    clear_social: bool = True
    google_override: str = Field(default="", max_length=240)
    credentials: Optional[GoogleCredentials] = Field(default=None, repr=False)


class GoogleStatusPatch(BaseModel):
    status: GoogleStatus


class PublisherPlatformSync(BaseModel):
    status: str = Field(default="", max_length=40)
    remote_id: str = Field(default="", max_length=120)
    channel_name: str = Field(default="", max_length=160)
    followers: Optional[int] = Field(default=None, ge=0, le=10_000_000_000)
    last_checked_at: str = Field(default="", max_length=64)
    last_published_at: str = Field(default="", max_length=64)
    last_error: str = Field(default="", max_length=400)


class PublisherSyncUpdate(BaseModel):
    bitbrowser_id: Optional[str] = Field(default=None, max_length=128)
    bitbrowser_name: Optional[str] = Field(default=None, max_length=200)
    bitbrowser_seq: Optional[int] = Field(default=None, ge=0, le=999999)
    platforms: dict[str, PublisherPlatformSync] = Field(default_factory=dict)


def now():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def canonical_ip(value):
    try:
        ip = ipaddress.ip_address(value.strip())
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global or ip.is_multicast or "%" in str(ip):
            raise ValueError
    except ValueError:
        raise HTTPException(422, "请输入有效的公网 IPv4 或 IPv6 地址。")
    return str(ip)


def region_code(value):
    code = str(value or "").strip().upper()
    return code if re.fullmatch(r"[A-Z]{2}", code) else ""


def window_region(value):
    if value in ("台灣", "臺灣"):
        return "TW"
    return next((code for code, name in REGIONS.items() if name == value), region_code(value))


def location_region(value):
    text = str(value or "").strip()
    aliases = {
        "TW": ("台灣", "臺灣", "taiwan", "taipei", "kaohsiung", "taichung"),
        "HK": ("hong kong",),
        "SG": ("singapore",),
        "US": ("united states", "america"),
        "JP": ("japan", "tokyo", "osaka"),
        "KR": ("korea", "seoul"),
        "GB": ("united kingdom", "great britain", "england", "london"),
        "DE": ("germany", "frankfurt", "berlin"),
        "CA": ("canada", "toronto", "vancouver"),
        "AU": ("australia", "sydney", "melbourne"),
        "TH": ("thailand", "bangkok", "chiang mai", "泰國", "曼谷"),
        "VN": ("vietnam", "viet nam", "hanoi", "ha noi", "ho chi minh", "河内", "河內", "胡志明"),
        "CN": ("china", "中国"),
    }
    return next((code for code, name in REGIONS.items()
                 if name in text or any(alias in text.casefold() for alias in aliases.get(code, ()))),
                country_code_from_label(text) or window_region(text))


def network_role(value):
    match = re.match(r"^\s*(ISP|IDC|Hosting|Business|Education)\b", str(value or ""), re.I)
    return match[1].upper() if match else ""


def normalize_google_status(value, default="正常"):
    text = str(value or "").strip()
    if not text:
        return default
    if text in GOOGLE_STATUSES:
        return text
    if "申诉" in text or "停用" in text:
        return "停用（可申诉）"
    if "封" in text or "作废" in text or "弃用" in text:
        return "封号"
    return default


def window_payload(item):
    entry = {key: value.strip() if isinstance(value, str) else value
             for key, value in item.model_dump(exclude={"credentials"}).items()}
    if entry["ip"]:
        entry["ip"] = canonical_ip(entry["ip"])
    if entry.get("google"):
        entry["google_status"] = normalize_google_status(entry.get("google_status"), default="正常")
    else:
        entry["google_status"] = ""
    if is_archived(entry):
        normalize_archived_window(entry)
    return entry


RETIRED_GOOGLE_ID_RE = re.compile(r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")


def retired_google_keychain_key(record_id):
    cleaned = str(record_id or "").strip().lower()
    if not RETIRED_GOOGLE_ID_RE.fullmatch(cleaned):
        raise HTTPException(404, "找不到该作废谷歌账号记录。")
    return f"rg-{cleaned}"


def window_keychain_arg(win_key):
    cleaned = str(win_key or "").strip()
    if re.fullmatch(r"[0-9]{1,5}", cleaned):
        return int(cleaned)
    lowered = cleaned.lower()
    if RETIRED_GOOGLE_ID_RE.fullmatch(lowered):
        return f"win-{lowered}"
    raise HTTPException(404, "台账里找不到这个窗口。")


def resolve_window_key(windows, ref):
    ref_str = str(ref or "").strip()
    if not ref_str:
        return None
    if ref_str in windows:
        return ref_str
    lowered = ref_str.lower()
    if lowered in windows:
        return lowered
    if re.fullmatch(r"[0-9]{1,5}", ref_str):
        target_no = int(ref_str)
        matches = [key for key, row in windows.items() if isinstance(row, dict) and row.get("window_no") == target_no]
        if matches:
            working = [key for key in matches if not is_archived(windows[key])]
            return working[0] if working else matches[0]
    return None


def window_conflict(windows, entry, exclude_key=None):
    target_archived = is_archived(entry)
    target_browser = (entry.get("browser_name") or "").strip().casefold()
    target_no = entry.get("window_no")
    for key, row in windows.items():
        if key == exclude_key or not isinstance(row, dict):
            continue
        if is_archived(row) != target_archived:
            continue
        if row.get("window_no") != target_no:
            continue
        if (row.get("browser_name") or "").strip().casefold() == target_browser:
            return key
    return None


def retired_google_payload(item, record_id, existing=None):
    entry = {key: value.strip() if isinstance(value, str) else value
             for key, value in item.model_dump(exclude={"credentials"}).items()}
    if not entry["google"]:
        raise HTTPException(422, "请填写 Google 账号。")
    if entry["origin_ip"]:
        entry["origin_ip"] = canonical_ip(entry["origin_ip"])
    entry["status"] = normalize_google_status(entry.get("status"), default=(existing or {}).get("status") or "封号")
    if not entry["reason"] and entry["status"] != "正常":
        entry["reason"] = entry["status"]
    entry["id"] = record_id
    entry["retired_at"] = entry.get("retired_at") or (existing or {}).get("retired_at") or now()
    return entry


def retired_google_credentials(record_id, update=None, ledger_id="default"):
    return keychain_credentials(retired_google_keychain_key(record_id), update=update, ledger_id=ledger_id)


def desktop_helper(*args, payload=b"", timeout=20):
    default = Path(__file__).parent / "dist" / "ipgo.app" / "Contents" / "MacOS" / "ipgo"
    helper = Path(os.environ.get("IP_AUDITOR_KEYCHAIN_HELPER") or default)
    return subprocess.run(
        [str(helper), *args], input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        check=True, timeout=timeout,
    ).stdout


def keychain_credentials(number, update=None, ledger_id="default"):
    operation = "read" if update is None else "write"
    try:
        scope = [] if ledger_id == "default" else [ledger_id]
        with KEYCHAIN_LOCK:
            output = desktop_helper(
                "--window-credentials", operation, str(number), *scope,
                payload=b"" if update is None else update.model_dump_json().encode(),
            )
        if update is None:
            return GoogleCredentials.model_validate_json(output)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise HTTPException(503, "无法访问本机钥匙串。请在桌面版中确认钥匙串已解锁。")


def purge_ledger_credentials(ledger_id):
    scope = [] if ledger_id == "default" else [ledger_id]
    try:
        with KEYCHAIN_LOCK:
            desktop_helper("--window-credentials", "purge", *scope)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass


def backup_crypto(operation, contents, passphrase):
    payload = json.dumps({"passphrase": passphrase, "contents": base64.b64encode(contents).decode("ascii")}).encode()
    try:
        return desktop_helper("--backup-crypto", operation, payload=payload, timeout=30)
    except subprocess.CalledProcessError:
        if operation == "open":
            raise HTTPException(422, "无法解密备份。请核对口令和备份文件。")
        raise HTTPException(500, "无法生成加密备份。")
    except (OSError, subprocess.TimeoutExpired):
        raise HTTPException(503, "无法启动桌面版备份组件。")


def network_of(ip):
    prefix = 24 if ipaddress.ip_address(ip).version == 4 else 64
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


def ledger_index_path():
    return DATA_FILE.with_suffix(".ledgers.json")


def ledger_index():
    try:
        with ledger_index_path().open(encoding="utf-8") as source:
            index = json.load(source)
        if not isinstance(index["names"], dict) or index["active"] not in index["names"]:
            raise ValueError
        return index
    except FileNotFoundError:
        return {"active": "default", "names": {"default": "原台账" if DATA_FILE.exists() else "我的台账"}}
    except (ValueError, TypeError, KeyError, OSError):
        raise HTTPException(500, "无法读取本地台账列表。")


def current_ledger_id():
    index = ledger_index()
    ledger_id = REQUEST_LEDGER.get() or index["active"]
    if ledger_id not in index["names"]:
        raise HTTPException(410, "该台账已删除，请刷新后切换台账。")
    return ledger_id


def ledger_file(ledger_id=None):
    ledger_id = ledger_id or current_ledger_id()
    if ledger_id == "default":
        return DATA_FILE
    if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", ledger_id):
        raise HTTPException(404, "找不到该台账。")
    return DATA_FILE.with_suffix(f".{ledger_id}.json")


def load_db(ledger_id=None):
    try:
        with ledger_file(ledger_id).open(encoding="utf-8") as source:
            data = json.load(source)
        if (not isinstance(data, dict) or not isinstance(data.get("nodes"), dict)
                or not isinstance(data.get("windows", {}), dict)
                or not isinstance(data.get("retired_google_accounts", {}), dict)):
            raise ValueError("invalid ledger")
        normalize_archived_windows(data)
        return data
    except FileNotFoundError:
        return {"nodes": {}}
    except (ValueError, OSError):
        raise HTTPException(500, "无法读取本地台账，请检查文件格式和访问权限。")


def save_json(target, data):
    path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=target.parent,
                                         prefix=".ipgo.", delete=False) as output:
            path = Path(output.name)
            json.dump(data, output, ensure_ascii=False, indent=2)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(path, target)
    except OSError:
        raise HTTPException(500, "无法保存本地台账，请检查目录写入权限。")
    finally:
        if path and path.exists():
            path.unlink(missing_ok=True)


def save_db(data, ledger_id=None):
    normalize_archived_windows(data)
    save_json(ledger_file(ledger_id), data)


def create_ledger(name, data):
    index = ledger_index()
    ledger_id = str(uuid4())
    base = "".join(char for char in name if char.isprintable()).strip()[:55] or "导入台账"
    name = base
    sequence = 2
    while name in index["names"].values():
        name = f"{base} ({sequence})"
        sequence += 1
    save_db(data, ledger_id)
    index["names"][ledger_id] = name
    index["active"] = ledger_id
    try:
        save_json(ledger_index_path(), index)
    except HTTPException:
        ledger_file(ledger_id).unlink(missing_ok=True)
        raise
    return {"id": ledger_id, "name": name}


def result(status, message="", **fields):
    return {"status": status, "message": message, **fields}


def request_status(status):
    if status in (401, 403, 429):
        return result("blocked", f"来源限制访问（HTTP {status}），可打开原站核对。")
    return result("error", f"来源返回 HTTP {status}。")


async def fetch_json(client, url, parser, attempts=2):
    last_error = None
    for attempt in range(attempts):
        try:
            response = await client.get(url)
            if response.status_code != 200:
                last_error = request_status(response.status_code)
                if attempt + 1 < attempts and response.status_code >= 500:
                    await asyncio.sleep(0.6)
                    continue
                return last_error
            data = response.json()
            if not isinstance(data, dict):
                return result("error", "来源返回的格式无法读取。")
            return parser(data, str(response.url))
        except httpx.TimeoutException:
            last_error = result("error", "来源响应超时。")
            if attempt + 1 < attempts:
                await asyncio.sleep(0.6)
                continue
        except httpx.RequestError:
            last_error = result("error", "无法连接来源，请检查本机网络。")
            if attempt + 1 < attempts:
                await asyncio.sleep(0.6)
                continue
        except ValueError:
            return result("error", "来源返回的格式无法读取。")
    return last_error or result("error", "无法获取来源结果。")


def ipinfo_data(data, ip):
    country = region_code(data.get("country"))
    if not country or not matches_ip(data.get("ip"), ip):
        return result("error", "未取得该 IP 的地区数据。")
    org = str(data.get("org") or "")
    privacy = data.get("privacy") if isinstance(data.get("privacy"), dict) else {}
    network = data.get("as") if isinstance(data.get("as"), dict) else {}
    asn = re.match(r"AS\d+\b", org or str(network.get("asn") or data.get("asn") or ""), re.I)
    hosting = next((flag for flag in (data.get("is_hosting"), privacy.get("hosting"), data.get("hosting"))
                    if type(flag) is bool), None)
    markers = {}
    for key in (*PRIVACY_FLAGS, "privacy"):
        values = (data.get(key), data.get(f"is_{key}"), privacy.get(key))
        if key == "privacy":
            values += (data.get("is_anonymous"),)
        markers[key] = next((value for value in values if type(value) is bool), None)
    domains = data.get("hosted_domains")
    markers["hosted_domains"] = domains if type(domains) is int and domains >= 0 else None
    return result("ok", country=country, city=data.get("city"), region=data.get("region"),
                  org=org, asn=asn.group().upper() if asn else "", hostname=data.get("hostname"),
                  asn_name=network.get("name"), hosting=hosting,
                  asn_type=network_role(network.get("type") or data.get("asn_type")), **markers)


def ipinfo_page_flags(soup, ip):
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    if not matches_ip(title.partition(" | ")[0], ip):
        return {}
    flags = {}
    for item in soup.select("li, tr"):
        tags = ("span",) if item.name == "li" else ("th", "td")
        fields = item.find_all(tags, recursive=False, limit=2)
        if len(fields) != 2:
            continue
        label, value = (field.get_text(" ", strip=True).casefold() for field in fields)
        if label in (*PRIVACY_FLAGS, "privacy", "hosting"):
            detected = {"detected": True, "not detected": False, "yes": True, "no": False,
                        "true": True, "false": False}.get(value)
            if detected is not None:
                flags.setdefault(label, detected)
        if label == "hosted domains" and re.fullmatch(r"[0-9][0-9,]{0,14}", value):
            flags.setdefault("hosted_domains", int(value.replace(",", "")))
    for label in soup.find_all("span", string=lambda text: text and text.strip().lower() in ("asn type", "as type")):
        sibling = label.find_next_sibling("span")
        cell = label.find_parent("td") or label.find_parent("th")
        field = sibling if sibling else cell.find_next_sibling("td") if cell else None
        if field:
            role = network_role(field.get_text(" ", strip=True))
            if role:
                flags["asn_type"] = role
                break
    return flags


async def fetch_ipinfo(client, ip):
    url = ROUNDS[0][2] + ip
    info = await fetch_json(client, url + "/json", lambda data, _: ipinfo_data(data, ip))
    needed = ("hosting", "privacy", "hosted_domains", "asn_type", *PRIVACY_FLAGS)
    if info["status"] != "ok" or all(info.get(key) not in (None, "") for key in needed):
        return info
    try:
        response = await client.get(url, headers={"Accept": "text/html", "User-Agent": "IP-Auditor/1.0"})
        if response.status_code == 200 and "text/html" in response.headers.get("Content-Type", ""):
            flags = ipinfo_page_flags(BeautifulSoup(response.text, "html.parser"), ip)
            for key, value in flags.items():
                if info.get(key) is None or info[key] == "":
                    info[key] = value
    except httpx.RequestError:
        pass
    return info


def matches_ip(value, ip):
    try:
        cleaned = value.strip() if isinstance(value, str) else value
        return ipaddress.ip_address(cleaned) == ipaddress.ip_address(ip)
    except (TypeError, ValueError):
        return False


def rdap_vcard_address(row):
    label = row[1].get("label") if isinstance(row[1], dict) else None
    if isinstance(label, str) and label.strip():
        return " ".join(label.split())
    parts = row[3] if isinstance(row[3], list) else [row[3]]
    return " ".join(part for value in parts if isinstance(value, str) for part in value.split())


def rdap_data(data, ip, source_url=""):
    try:
        address = ipaddress.ip_address(ip)
        if not ipaddress.ip_address(data["startAddress"]) <= address <= ipaddress.ip_address(data["endAddress"]):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        return result("error", "注册局未返回覆盖该 IP 的地址范围。")
    holders, admin_names, abuse_names, abuse_emails = [], [], [], []
    holder_addresses, contact_addresses = [], []
    regions, phone_codes = set(), set()
    abuse_verified = False
    entities = list(data.get("entities") or [])
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        roles = entity.get("roles") or []
        vcard = entity.get("vcardArray") or []
        nested = entity.get("entities") or []
        if isinstance(nested, list) and len(entities) < 200:
            entities.extend(nested[:200 - len(entities)])
        if "abuse" in roles:
            for remark in entity.get("remarks") or []:
                if not isinstance(remark, dict):
                    continue
                descriptions = remark.get("description") or []
                if any("was validated on" in str(line).casefold() for line in descriptions):
                    abuse_verified = True
        for row in vcard[1] if len(vcard) == 2 and isinstance(vcard[1], list) else []:
            if not isinstance(row, list) or len(row) < 4:
                continue
            if row[0] == "adr":
                postal_address = rdap_vcard_address(row)
                if postal_address:
                    (holder_addresses if "registrant" in roles else contact_addresses).append(postal_address)
                    regions.update(address_regions(postal_address))
                components = row[3]
                if isinstance(components, list) and len(components) >= 7:
                    country = region_code(components[6])
                    if country:
                        regions.add(country)
                continue
            if not isinstance(row[3], str):
                continue
            if row[0] == "fn" and "registrant" in roles:
                holders.append(row[3])
            if row[0] == "fn" and "administrative" in roles:
                admin_names.append(row[3])
            if row[0] == "fn" and "abuse" in roles:
                abuse_names.append(row[3])
            if row[0] == "email" and "abuse" in roles:
                abuse_emails.append(row[3])
            if row[0] == "tel":
                phone = re.search(r"\+([0-9][0-9 ()-]*)", row[3])
                if phone:
                    number = re.sub(r"\D", "", phone[1])
                    for code in ("1", "44", "49", "61", "65", "66", "81", "82", "84", "86", "852", "886"):
                        if number.startswith(code) and len(number) >= len(code) + 6:
                            phone_codes.add(code)
    registered_at = next((event.get("eventDate") for event in (data.get("events") or [])
                          if isinstance(event, dict) and event.get("eventAction") == "registration" and event.get("eventDate")), None)
    description_lines = [line.strip() for remark in data.get("remarks") or []
                         if isinstance(remark, dict) and str(remark.get("title") or "").strip().casefold() == "description"
                         for line in remark.get("description") or [] if isinstance(line, str) and line.strip()]
    description = description_lines[0] if description_lines else ""
    if not holder_addresses and not contact_addresses and description_lines:
        regions.update(address_regions(" / ".join(description_lines)))
    registry = registry_for(source_url) or next((name for link in (data.get("links") or [])
                                                 if isinstance(link, dict) and link.get("rel") == "self"
                                                 and (name := registry_for(link.get("href")))), "")
    return result("ok", country=region_code(data.get("country")), name=data.get("name"), handle=data.get("handle"),
                  start=data["startAddress"], end=data["endAddress"],
                  holder=" / ".join(dict.fromkeys(holders)), holder_address=" / ".join(dict.fromkeys(holder_addresses)),
                  contact_address=" / ".join(value for value in dict.fromkeys(contact_addresses) if value not in holder_addresses),
                  registry=registry, allocation_type=data.get("type"), registered_at=registered_at,
                  network_description=description,
                  address_regions=sorted(regions), phone_codes=sorted(phone_codes), abuse_verified=abuse_verified,
                  admin=" / ".join(dict.fromkeys(admin_names)), abuse_name=" / ".join(dict.fromkeys(abuse_names)),
                  abuse_email=" / ".join(dict.fromkeys(abuse_emails)))


def is_challenge(soup):
    return bool(soup.select_one(".cf-turnstile, #captcha-element, #challenge-form, .g-recaptcha, .h-captcha"))


def parse_scamalytics(soup, ip):
    score = soup.select_one(".score")
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    returned_ip = title.partition(" ")[0]
    match = re.search(r"Fraud Score:\s*(\d{1,3})\b", score.get_text(" ", strip=True), re.I) if score else None
    if not match or int(match[1]) > 100 or not matches_ip(returned_ip, ip):
        return result("error", "页面未返回该 IP 的欺诈分。")
    risk = soup.select_one(".panel_title.high_risk, .panel_title.low_risk")
    fields = {}
    for row in soup.select("tr"):
        label, value = row.find("th"), row.find("td")
        if label and value:
            fields[label.get_text(" ", strip=True).lower()] = value.get_text(" ", strip=True)
    checked = {name: fields[name].casefold() == "yes" for name in BLACKLISTS
               if fields.get(name, "").casefold() in ("yes", "no")}
    return result("ok", score=int(match[1]), risk=risk.get_text(" ", strip=True) if risk else "",
                  country=region_code(fields.get("country code")), residential_proxy=fields.get("residential proxy"),
                  server=fields.get("server"), vpn=fields.get("anonymizing vpn"), public_proxy=fields.get("public proxy"),
                  tor=fields.get("tor exit node"), web_proxy=fields.get("web proxy"), blacklist_checks=checked,
                  datacenter=fields.get("datacenter"), connection_type=fields.get("connection type"),
                  blacklisted=[name for name, hit in checked.items() if hit] if checked else None)


PING0_DATE_RE = re.compile(r"(20\d{2}-\d{2}-\d{2})")
PING0_FLAG_RE = re.compile(r"/flags/([a-z]{2})\.png", re.I)


def ping0_date(value):
    match = PING0_DATE_RE.search(str(value or ""))
    return match[1] if match else ""


def ping0_country(tag):
    name = tag.get_text(" ", strip=True) if tag else ""
    region = ""
    image = tag.select_one("img[src*='/flags/']") if tag else None
    if image:
        match = PING0_FLAG_RE.search(image.get("src") or "")
        if match:
            region = match.group(1).upper()
    return name, region or country_code_from_label(name) or location_region(name)


def ping0_history_root(soup, desktop_selector, fallback_selector):
    return soup.select_one(desktop_selector) or soup.select_one(fallback_selector)


def ping0_location_history(soup):
    root = ping0_history_root(soup, ".asninfo.geohistory", ".geohistory")
    events = []
    if not root:
        return events
    for row in root.select(":scope > .line"):
        location, region = ping0_country(row.select_one(".country"))
        stamps = [ping0_date(cell.get_text(" ", strip=True)) for cell in row.find_all("div", recursive=False)]
        seen_at = next((stamp for stamp in reversed(stamps) if stamp), "")
        if location or region:
            events.append({"location": location, "region": region, "seen_at": seen_at})
    return events


def ping0_asn_history(soup):
    root = ping0_history_root(soup, ".asninfo.prefixes:not(.geohistory):not(.rirs)",
                              ".asninfo.prefixes:not(.geohistory):not(.rirs)")
    events = []
    if not root:
        return events
    for row in root.select(":scope > .line"):
        cells = row.find_all("div", recursive=False)
        asn = cells[0].get_text(" ", strip=True) if cells else ""
        if not re.fullmatch(r"AS\d+", asn):
            continue
        country, region = ping0_country(row.select_one(".country"))
        first_seen = ping0_date(cells[4].get_text(" ", strip=True)) if len(cells) > 4 else ""
        last_seen = ping0_date(cells[5].get_text(" ", strip=True)) if len(cells) > 5 else first_seen
        events.append({
            "asn": asn,
            "org": cells[2].get_text(" ", strip=True) if len(cells) > 2 else "",
            "country": country,
            "region": region,
            "first_seen": first_seen,
            "last_seen": last_seen or first_seen,
        })
    return events


def parse_ping0(soup, ip):
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    if not matches_ip(title.partition("-")[0], ip):
        return result("error", "页面未返回该 IP 的查询信息。")
    fields = {}
    for row in soup.select(".line"):
        label, value = row.select_one(".name"), row.select_one(".content")
        if label and value:
            name = label.get_text(" ", strip=True).split("(", 1)[0].strip()
            fields[name] = value.get_text(" ", strip=True)
    risk_text = fields.get("风控值", "")
    match = re.search(r"(?<!\d)(\d{1,3})\s*%", risk_text)
    if not match or int(match[1]) > 100:
        return result("error", "页面未返回可识别的风控值。")
    labels = [tag.get_text(" ", strip=True) for tag in soup.select(".label")]
    native = fields.get("原生 IP", "")
    shared = re.search(r"\b\d[\d,]*\s*(?:[-–—~～]\s*\d[\d,]*|\+)?", fields.get("共享人数", ""))
    location = re.split(r"错误提交|探测时间", fields.get("IP 位置", ""), maxsplit=1)[0].strip()
    location_events = ping0_location_history(soup)
    asn_events = ping0_asn_history(soup)
    locations = dict.fromkeys(event["location"] for event in location_events if event.get("location"))
    if not locations:
        locations = dict.fromkeys(tag.get_text(" ", strip=True)
                                  for tag in soup.select(".geohistory > .line > .country"))
    asns = {event["asn"] for event in asn_events if event.get("asn")}
    if not asns:
        asns = {tag.get_text(" ", strip=True) for tag in soup.select(".prefixes > .line > div:first-child")}
    registered = set()
    for row in soup.select(".rirs > .line.valid"):
        columns = row.select(".country")
        if len(columns) >= 2:
            code = location_region(columns[-1].get_text(" ", strip=True))
            if code:
                registered.add(code)
    owner = fields.get("ASN 所有者", "")
    company = fields.get("企业", "")
    return result("ok", risk_pct=int(match[1]), risk_label=risk_text[match.end():].strip(),
                  native_type=next((tag for tag in ("原生 IP", "广播 IP") if tag in native), ""),
                  ip_category=next((tag for tag in labels if tag in ("家庭宽带 IP", "IDC机房 IP", "商业宽带 IP", "企业宽带 IP")), ""),
                  shared_users=shared[0].strip() if shared else "", location=location,
                  location_history=list(filter(None, locations)),
                  location_history_events=location_events,
                  asn_history=asn_events,
                  asn_history_count=sum(bool(re.fullmatch(r"AS\d+", value)) for value in asns),
                  registered_country=next(iter(registered)) if len(registered) == 1 else "",
                  asn_type=network_role(owner), org_type=network_role(company),
                  company=company.split("—", 1)[0].strip())


def ping0_api_data(data, ip):
    score = data.get("iprisk")
    if not matches_ip(data.get("ip"), ip) or type(score) is not int or not 0 <= score <= 100:
        return result("error", "Ping0 官方接口未返回该 IP 的风控值，请检查接口状态或密钥。")
    native, idc = data.get("isnative"), data.get("isidc")
    return result("ok", "Ping0 官方 API", risk_pct=score, location=data.get("location"), company=data.get("org"),
                  asn_type=network_role(data.get("asntype")), org_type=network_role(data.get("orgtype")),
                  native_type={True: "原生 IP", False: "广播 IP"}.get(native, ""),
                  ip_category={True: "IDC机房 IP", False: "非 IDC"}.get(idc, ""))


CHROME_PING0_JS = (
    "(() => {"
    " const root = document.querySelector('.info.asninfo') || document.body;"
    " const text = root ? root.innerText : '';"
    " if (text.includes('风控值') && /[0-9]{1,3}[ ]*%/.test(text)) return document.documentElement.outerHTML;"
    " return document.querySelector('.cf-turnstile, #captcha-element, #challenge-form, .g-recaptcha, .h-captcha') ? 'verification' : 'waiting';"
    " })()"
)

CHROME_PING0_SCRIPT = r'''
on run argv
    set operation to item 1 of argv
    set requestedURL to item 2 of argv
    set jsCode to item 5 of argv
    with timeout of 5 seconds
        tell application "Google Chrome"
            if operation is "find_and_read" then
                if not running then return "not_found"
                repeat with w in windows
                    repeat with t in tabs of w
                        set tabURL to URL of t
                        if tabURL is requestedURL or tabURL starts with (requestedURL & "/") or tabURL starts with (requestedURL & "?") then
                            return execute t javascript jsCode
                        end if
                    end repeat
                end repeat
                return "not_found"
            end if
            if operation is "open" then
                set lookupWindow to make new window
                set URL of active tab of lookupWindow to requestedURL
                return id of lookupWindow
            end if
            set lookupID to (item 3 of argv) as integer
            if not (exists window id lookupID) then return "gone"
            set lookupWindow to window id lookupID
            if (count of tabs of lookupWindow) is not 1 then return "gone"
            set lookupTab to active tab of lookupWindow
            if URL of lookupTab does not start with "https://ping0.cc/" then return "different"
            if operation is "navigate" then
                set URL of lookupTab to requestedURL
                return "navigated"
            end if
            if operation is "close" then
                close lookupWindow
                return "closed"
            end if
            return execute lookupTab javascript jsCode
        end tell
    end timeout
end run
'''


class ChromePermissionError(RuntimeError):
    pass


def classify_chrome_script_error(stderr_text):
    lower = (stderr_text or "").casefold()
    if any(token in lower for token in ("-1743", "not authorized", "未获授权", "not permitted")):
        return (
            "macOS 未授权 ipgo 控制 Chrome：请到「系统设置 → 隐私与安全性 → 自动化」"
            "中允许 ipgo 控制 Google Chrome 后重试。"
        )
    if any(token in lower for token in (
        "turned off", "已关闭", "allow javascript from apple events",
        "允许 apple 事件中的 javascript", "?p=applescript",
    )):
        return (
            "Chrome 未开启 AppleScript 读取权限：请在 Google Chrome 顶部菜单点击"
            "「查看 → 开发者 → 允许 Apple 事件中的 JavaScript」，勾选后重新检测。"
        )
    return ""


async def launch_playwright_browser(driver):
    from playwright.async_api import Error as PlaywrightError

    if MAC_CHROME.is_file():
        try:
            return await driver.chromium.launch(channel="chrome")
        except PlaywrightError:
            pass
    return await driver.chromium.launch()


async def read_playwright_page(browser, url, ip):
    from playwright.async_api import Error as PlaywrightError

    page = await browser.new_page()
    try:
        response = await page.goto(url, wait_until="domcontentloaded", timeout=20000)
        if response and response.status != 200:
            return request_status(response.status)
        try:
            await page.locator(".line").filter(has_text="风控值").filter(
                has_text=re.compile(r"\b\d{1,3}\s*%")
            ).first.wait_for(timeout=15000)
        except PlaywrightError:
            pass
        soup = BeautifulSoup(await page.content(), "html.parser")
        parsed = parse_ping0(soup, ip)
        if parsed["status"] == "ok":
            return parsed
        if is_challenge(soup):
            return result("blocked", "浏览器等待结束后仍显示验证页，可打开原站继续。")
        return parsed
    finally:
        await page.close()


class Ping0Browser:
    def __init__(self):
        self.chrome_available = MAC_CHROME.is_file()
        self.window_id = ""
        self.current_url = ""
        self._pw_manager = None
        self._pw_browser = None

    async def __aenter__(self):
        return self

    async def close_chrome(self):
        if self.window_id:
            try:
                await self.command("close", self.current_url)
            except (OSError, RuntimeError, asyncio.TimeoutError):
                pass
            self.window_id = ""
            self.current_url = ""

    async def __aexit__(self, *exception):
        await self.close_chrome()
        if self._pw_browser is not None:
            try:
                await self._pw_browser.close()
            except Exception:
                pass
            self._pw_browser = None
        if self._pw_manager is not None:
            try:
                await self._pw_manager.__aexit__(None, None, None)
            except Exception:
                pass
            self._pw_manager = None

    async def command(self, operation, url):
        process = await asyncio.create_subprocess_exec(
            "/usr/bin/osascript", "-e", CHROME_PING0_SCRIPT, operation, url, self.window_id, self.current_url, CHROME_PING0_JS,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            output, err_bytes = await asyncio.wait_for(process.communicate(), timeout=12)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            if process.returncode is None:
                try:
                    process.terminate()
                except ProcessLookupError:
                    pass
                await process.wait()
            raise
        if process.returncode:
            err_text = err_bytes.decode("utf-8", errors="ignore").strip()
            hint = classify_chrome_script_error(err_text)
            if hint:
                raise ChromePermissionError(hint)
            raise RuntimeError(err_text or "Chrome Apple Events command failed")
        return output.decode("utf-8").strip()

    async def read_playwright(self, url, ip):
        from playwright.async_api import Error as PlaywrightError, async_playwright

        try:
            if self._pw_browser is None:
                self._pw_manager = async_playwright()
                driver = await self._pw_manager.__aenter__()
                self._pw_browser = await launch_playwright_browser(driver)
            return await read_playwright_page(self._pw_browser, url, ip)
        except PlaywrightError:
            return result("error", "未能加载 Ping0 的浏览器页面，可打开原站核对。")

    async def read(self, url, ip):
        if not self.chrome_available:
            return await self.read_playwright(url, ip)
        try:
            # First reuse any Ping0 tab the user already opened in Chrome for this IP
            existing = await self.command("find_and_read", url)
            if existing.startswith("<"):
                parsed = parse_ping0(BeautifulSoup(existing, "html.parser"), ip)
                if parsed["status"] == "ok":
                    return {**parsed, "message": "已直接读取 Chrome 已打开的 Ping0 页面。"}
            if existing == "verification":
                return result("blocked", "Chrome 中已打开的 Ping0 页面正停留在人机验证页，通过验证后重测即可自动读取。")
            if existing == "waiting":
                wait_deadline = time.monotonic() + 8
                while time.monotonic() < wait_deadline:
                    await asyncio.sleep(0.65)
                    existing = await self.command("find_and_read", url)
                    if existing.startswith("<"):
                        parsed = parse_ping0(BeautifulSoup(existing, "html.parser"), ip)
                        if parsed["status"] == "ok":
                            return {**parsed, "message": "已直接读取 Chrome 已打开的 Ping0 页面。"}
                    if existing in ("not_found", "verification"):
                        break
                if existing == "verification":
                    return result("blocked", "Chrome 中已打开的 Ping0 页面正停留在人机验证页，通过验证后重测即可自动读取。")

            if self.window_id:
                nav = await self.command("navigate", url)
                if nav != "navigated":
                    self.window_id = ""
                    self.current_url = ""
            if not self.window_id:
                window_id = await self.command("open", url)
                if not window_id.isdigit():
                    raise RuntimeError("Chrome did not return a window ID")
                self.window_id = window_id
            self.current_url = url
            deadline = time.monotonic() + 25
            verification = False
            while time.monotonic() < deadline:
                state = await self.command("read", url)
                if state.startswith("<"):
                    parsed = parse_ping0(BeautifulSoup(state, "html.parser"), ip)
                    if parsed["status"] == "ok":
                        return {**parsed, "message": "由 Chrome 自动打开并读取。"}
                verification = state == "verification"
                if state in ("gone", "different"):
                    self.window_id = ""
                    self.current_url = ""
                    return result("error", "Ping0 查询窗口已关闭或切换页面。")
                await asyncio.sleep(0.65)
            if verification:
                return result("blocked", "浏览器等待结束后仍显示验证页，可打开原站继续。")
            return result("error", "浏览器等待结束后，Ping0 页面仍未返回风控值。")
        except ChromePermissionError as error:
            await self.close_chrome()
            return result("error", str(error))
        except (OSError, RuntimeError, asyncio.TimeoutError):
            await self.close_chrome()
            self.chrome_available = False
            return await self.read_playwright(url, ip)


async def render_public_page(url, ip):
    from playwright.async_api import Error as PlaywrightError, async_playwright

    try:
        async with async_playwright() as driver:
            browser = await launch_playwright_browser(driver)
            try:
                return await read_playwright_page(browser, url, ip)
            finally:
                await browser.close()
    except PlaywrightError:
        return result("error", "未能加载 Ping0 的浏览器页面，可打开原站核对。")


BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

CHROME_SCAMALYTICS_JS = (
    "(() => {"
    " const score = document.querySelector('.score');"
    " if (score && /Fraud Score:\\s*[0-9]{1,3}\\b/i.test(score.innerText || '')) return document.documentElement.outerHTML;"
    " return document.querySelector('.cf-turnstile, #captcha-element, #challenge-form, .g-recaptcha, .h-captcha') ? 'verification' : 'waiting';"
    " })()"
)

CHROME_SCAMALYTICS_SCRIPT = r'''
on run argv
    set operation to item 1 of argv
    set requestedURL to item 2 of argv
    set jsCode to item 4 of argv
    with timeout of 5 seconds
        tell application "Google Chrome"
            if operation is "find_and_read" then
                if not running then return "not_found"
                repeat with w in windows
                    repeat with t in tabs of w
                        set tabURL to URL of t
                        if tabURL is requestedURL or tabURL starts with (requestedURL & "/") or tabURL starts with (requestedURL & "?") then
                            return execute t javascript jsCode
                        end if
                    end repeat
                end repeat
                return "not_found"
            end if
            if operation is "open" then
                set lookupWindow to make new window
                set URL of active tab of lookupWindow to requestedURL
                return id of lookupWindow
            end if
            set lookupID to (item 3 of argv) as integer
            if not (exists window id lookupID) then return "gone"
            set lookupWindow to window id lookupID
            if (count of tabs of lookupWindow) is not 1 then return "gone"
            set lookupTab to active tab of lookupWindow
            if URL of lookupTab does not start with "https://scamalytics.com/" then return "different"
            if operation is "close" then
                close lookupWindow
                return "closed"
            end if
            return execute lookupTab javascript jsCode
        end tell
    end timeout
end run
'''


class ScamalyticsBrowser:
    def __init__(self):
        self.chrome_available = MAC_CHROME.is_file()
        self.window_id = ""

    async def command(self, operation, url):
        process = await asyncio.create_subprocess_exec(
            "/usr/bin/osascript", "-e", CHROME_SCAMALYTICS_SCRIPT, operation, url, self.window_id, CHROME_SCAMALYTICS_JS,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            output, err_bytes = await asyncio.wait_for(process.communicate(), timeout=12)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            if process.returncode is None:
                try:
                    process.terminate()
                except ProcessLookupError:
                    pass
                await process.wait()
            raise
        if process.returncode:
            err_text = err_bytes.decode("utf-8", errors="ignore").strip()
            hint = classify_chrome_script_error(err_text)
            if hint:
                raise ChromePermissionError(hint)
            raise RuntimeError(err_text or "Chrome Apple Events command failed")
        return output.decode("utf-8").strip()

    async def close_chrome(self):
        if self.window_id:
            try:
                await self.command("close", "https://scamalytics.com/")
            except (OSError, RuntimeError, asyncio.TimeoutError):
                pass
            self.window_id = ""

    async def read(self, url, ip):
        if not self.chrome_available:
            return None
        try:
            existing = await self.command("find_and_read", url)
            if existing.startswith("<"):
                parsed = parse_scamalytics(BeautifulSoup(existing, "html.parser"), ip)
                if parsed["status"] == "ok":
                    return {**parsed, "message": "已直接读取 Chrome 已打开的 Scamalytics 页面。"}
            if existing == "verification":
                return result("blocked", "Chrome 中已打开的 Scamalytics 页面正停留在人机验证页，通过验证后重测即可自动读取。")
            if existing == "waiting":
                wait_deadline = time.monotonic() + 6
                while time.monotonic() < wait_deadline:
                    await asyncio.sleep(0.6)
                    existing = await self.command("find_and_read", url)
                    if existing.startswith("<"):
                        parsed = parse_scamalytics(BeautifulSoup(existing, "html.parser"), ip)
                        if parsed["status"] == "ok":
                            return {**parsed, "message": "已直接读取 Chrome 已打开的 Scamalytics 页面。"}
                    if existing in ("not_found", "verification"):
                        break
                if existing == "verification":
                    return result("blocked", "Chrome 中已打开的 Scamalytics 页面正停留在人机验证页，通过验证后重测即可自动读取。")

            window_id = await self.command("open", url)
            if not window_id.isdigit():
                return None
            self.window_id = window_id
            deadline = time.monotonic() + 14
            verification = False
            while time.monotonic() < deadline:
                state = await self.command("read", url)
                if state.startswith("<"):
                    parsed = parse_scamalytics(BeautifulSoup(state, "html.parser"), ip)
                    if parsed["status"] == "ok":
                        return {**parsed, "message": "由 Chrome 自动打开并读取 Scamalytics 页面。"}
                verification = state == "verification"
                if state in ("gone", "different"):
                    self.window_id = ""
                    return None
                await asyncio.sleep(0.65)
            if verification:
                return result("blocked", "Scamalytics 页面需要人工验证，可打开原站核对或点击补录。")
            return None
        except (ChromePermissionError, OSError, RuntimeError, asyncio.TimeoutError):
            return None
        finally:
            await self.close_chrome()


async def read_chrome_scamalytics(url, ip):
    return await ScamalyticsBrowser().read(url, ip)


async def fetch_site(client, url, ip, parser, ping_browser=None):
    is_scam = parser is parse_scamalytics
    is_ping0 = parser is parse_ping0
    attempts = 2 if is_scam else 1
    req_headers = BROWSER_HEADERS if (is_scam or is_ping0) else None
    req_timeout = httpx.Timeout(10.0, connect=6.0) if is_ping0 else None
    last_error = None
    for attempt in range(attempts):
        try:
            kwargs = {"headers": req_headers}
            if req_timeout is not None:
                kwargs["timeout"] = req_timeout
            response = await client.get(url, **kwargs)
            if response.status_code != 200:
                last_error = request_status(response.status_code)
                if is_scam and attempt + 1 < attempts and response.status_code >= 500:
                    await asyncio.sleep(0.6)
                    continue
                break
            soup = BeautifulSoup(response.text, "html.parser")
            challenged = is_challenge(soup)
            if challenged and not is_ping0:
                last_error = result("blocked", "页面要求人工验证，可打开原站核对。")
                break
            parsed = parser(soup, ip)
            if parsed["status"] == "ok":
                return parsed
            last_error = parsed
            if not is_scam and not is_ping0:
                return parsed
            break
        except httpx.TimeoutException:
            last_error = result("error", "来源响应超时。")
            if attempt + 1 < attempts:
                await asyncio.sleep(0.6)
                continue
        except httpx.RequestError:
            last_error = result("error", "无法连接来源，请检查本机网络。")
            if attempt + 1 < attempts:
                await asyncio.sleep(0.6)
                continue
    if is_ping0:
        if ping_browser:
            return await ping_browser.read(url, ip)
        async with Ping0Browser() as browser:
            return await browser.read(url, ip)
    if is_scam:
        chrome_result = await read_chrome_scamalytics(url, ip)
        if chrome_result and chrome_result["status"] in ("ok", "blocked"):
            return chrome_result
    return last_error or result("error", "无法获取来源结果。")


def parse_ippure_page_text(page_text, ip):
    lines = [line.strip() for line in (page_text or "").splitlines() if line.strip()]
    if not any(matches_ip(line, ip) or ip in line for line in lines):
        return None
    fraud_score = None
    is_residential = None
    is_broadcast = None
    human_pct = None
    bot_pct = None
    asn = ""
    as_org = ""
    location = ""
    for i, line in enumerate(lines):
        if not asn:
            m_asn = re.match(r"^(AS\d+)\s*[-—–]\s*(.+)$", line, re.I)
            if m_asn:
                asn = normalize_asn_text(m_asn.group(1))
                as_org = m_asn.group(2).strip()[:160]
        if human_pct is None:
            m_h = re.search(r"human\s+(\d+(?:\.\d+)?)\s*%", line, re.I)
            if m_h:
                human_pct = round(float(m_h.group(1)), 2)
        if bot_pct is None:
            m_b = re.search(r"bot\s+(\d+(?:\.\d+)?)\s*%", line, re.I)
            if m_b:
                bot_pct = round(float(m_b.group(1)), 2)
        if line in ("IP来源", "IP Source") and i + 1 < len(lines):
            nxt = lines[i + 1]
            if "原生" in nxt or "native" in nxt.casefold():
                is_broadcast = False
            elif "广播" in nxt or "broadcast" in nxt.casefold():
                is_broadcast = True
        if line in ("IP属性", "IP Type", "IP Attribute") and i + 1 < len(lines):
            nxt = lines[i + 1]
            if "住宅" in nxt or "residential" in nxt.casefold():
                is_residential = True
            elif "机房" in nxt or "hosting" in nxt.casefold() or "datacenter" in nxt.casefold():
                is_residential = False
        if ("IPPure系数" in line or "IPPure Score" in line or "IPPure 系数" in line) and fraud_score is None:
            window = " ".join(lines[i:i + 3])
            m_f = re.search(r"\b(\d{1,3})\s*%", window)
            if m_f and 0 <= int(m_f.group(1)) <= 100:
                fraud_score = int(m_f.group(1))
        if line in ("IPInfo.io", "IP2Location") and i + 1 < len(lines) and not location:
            cand = lines[i + 1]
            if cand and not cand.startswith(("IP", "AS", "MaxMind", "DB-IP", "Bilibili")):
                location = cand[:160]
    if fraud_score is None and is_residential is None and is_broadcast is None:
        return None
    cc = location_region(location) if location else ""
    return result(
        "ok", "已通过 IPPure 自动检测。",
        url=IPPURE_HOME,
        reviewed_at=now(),
        fraud_score=fraud_score,
        is_residential=is_residential,
        is_broadcast=is_broadcast,
        human_pct=human_pct,
        bot_pct=bot_pct,
        asn=asn,
        as_organization=as_org,
        country_code=cc,
        location=location,
        timezone="",
        cf_score=None,
        note="",
    )


async def fetch_ippure_lookup(ip):
    from playwright.async_api import Error as PlaywrightError, async_playwright

    try:
        async with async_playwright() as driver:
            browser = await launch_playwright_browser(driver)
            try:
                page = await browser.new_page()
                try:
                    await page.goto(IPPURE_HOME, wait_until="domcontentloaded", timeout=15000)
                    inp = page.locator('input[placeholder*="IP"]').first
                    await inp.wait_for(state="visible", timeout=10000)
                    await inp.fill(ip)
                    await inp.press("Enter")
                    deadline = time.monotonic() + 14
                    parsed = None
                    while time.monotonic() < deadline:
                        txt = await page.locator("body").inner_text()
                        parsed = parse_ippure_page_text(txt, ip)
                        if parsed and parsed.get("fraud_score") is not None and (
                            parsed.get("human_pct") is not None or time.monotonic() > deadline - 4
                        ):
                            return parsed
                        await asyncio.sleep(0.5)
                    return parsed
                finally:
                    await page.close()
            finally:
                await browser.close()
    except (PlaywrightError, OSError, asyncio.TimeoutError):
        return None


async def _skipped_ping0():
    return result("error", "已手动跳过 Ping0 检测。")


async def audit_sources(ip, ping_browser=None, skip_ping0=False):
    key = os.environ.get("PING0_API_KEY", "").strip()
    async with httpx.AsyncClient(timeout=httpx.Timeout(20.0, connect=10.0), follow_redirects=True, max_redirects=5) as client:
        if skip_ping0:
            ping = _skipped_ping0()
        elif key and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", key):
            ping = fetch_json(client, f"https://ping0.cc/apiloc/apikey({key})/ip({ip})",
                              lambda data, _: ping0_api_data(data, ip))
        else:
            ping = fetch_site(client, ROUNDS[2][2] + ip, ip, parse_ping0, ping_browser)
        responses = await asyncio.gather(
            fetch_ipinfo(client, ip),
            fetch_site(client, ROUNDS[1][2] + ip, ip, parse_scamalytics),
            ping,
            fetch_json(client, ROUNDS[3][2] + ip, lambda data, url: rdap_data(data, ip, url)),
            fetch_ippure_lookup(ip),
            return_exceptions=True,
        )
    sources = {}
    for (name, _, base), response in zip(ROUNDS, responses[:4]):
        if isinstance(response, BaseException):
            print(f"{name}: {type(response).__name__}", file=sys.stderr)
            response = result("error", "无法处理来源响应，可打开原站核对。")
        sources[name] = {**response, "url": base + ip}
    ipp_resp = responses[4]
    if isinstance(ipp_resp, dict) and ipp_resp.get("status") == "ok":
        sources["ippure"] = ipp_resp
    return sources


def normalize_asn_text(value):
    text = str(value or "").strip().upper()
    if not text:
        return ""
    if text.isdigit():
        return "AS" + text
    if re.fullmatch(r"AS\d+", text):
        return text
    return text[:32]


def normalize_ippure(raw):
    if not isinstance(raw, dict):
        return None
    status = raw.get("status")
    if status not in ("ok", "manual"):
        return None
    fraud = raw.get("fraud_score")
    fraud_score = fraud if type(fraud) is int and 0 <= fraud <= 100 else None
    cf = raw.get("cf_score")
    cf_score = cf if type(cf) is int and 0 <= cf <= 100 else None
    is_res = raw.get("is_residential") if type(raw.get("is_residential")) is bool else None
    is_broad = raw.get("is_broadcast") if type(raw.get("is_broadcast")) is bool else None
    raw_human = raw.get("human_pct")
    human_pct = round(float(raw_human), 2) if isinstance(raw_human, (int, float)) and not isinstance(raw_human, bool) and 0 <= raw_human <= 100 else None
    raw_bot = raw.get("bot_pct")
    bot_pct = round(float(raw_bot), 2) if isinstance(raw_bot, (int, float)) and not isinstance(raw_bot, bool) and 0 <= raw_bot <= 100 else None
    return result(
        status,
        str(raw.get("message") or ("已通过 IPPure 自动检测。" if status == "ok" else "已在 IPPure 原站核对后补录。"))[:200],
        url=IPPURE_HOME,
        reviewed_at=str(raw.get("reviewed_at") or "").strip()[:64],
        fraud_score=fraud_score,
        is_residential=is_res,
        is_broadcast=is_broad,
        human_pct=human_pct,
        bot_pct=bot_pct,
        asn=normalize_asn_text(raw.get("asn")),
        as_organization=str(raw.get("as_organization") or "").strip()[:160],
        country_code=region_code(raw.get("country_code")),
        location=str(raw.get("location") or "").strip()[:160],
        timezone=str(raw.get("timezone") or "").strip()[:80],
        cf_score=cf_score,
        note=str(raw.get("note") or "").strip()[:300],
    )


def ippure_summary_text(source):
    parts = []
    if type(source.get("fraud_score")) is int:
        parts.append(f"风险系数 {source['fraud_score']}%")
    if type(source.get("is_residential")) is bool:
        parts.append("住宅 IP" if source["is_residential"] else "机房 IP")
    if type(source.get("is_broadcast")) is bool:
        parts.append("广播 IP" if source["is_broadcast"] else "原生 IP")
    if source.get("human_pct") is not None and source.get("bot_pct") is not None:
        parts.append(f"人机比 human {source['human_pct']}% / bot {source['bot_pct']}%")
    if type(source.get("cf_score")) is int:
        parts.append(f"Cloudflare 风险 {source['cf_score']}%")
    org = " ".join(filter(None, (source.get("asn"), source.get("as_organization"))))
    if org:
        parts.append(org)
    loc = source.get("location") or source.get("country_code")
    if loc:
        parts.append(loc)
    if source.get("note"):
        parts.append(source["note"])
    return " · ".join(parts) if parts else "已复核"


def parse_ippure_api(data):
    if not isinstance(data, dict) or not data.get("ip"):
        raise HTTPException(502, "IPPure 接口返回格式异常，请稍后重试。")
    ip = canonical_ip(str(data["ip"]))
    raw_score = data.get("fraudScore")
    fraud_score = raw_score if type(raw_score) is int and 0 <= raw_score <= 100 else None
    is_res = data.get("isResidential") if type(data.get("isResidential")) is bool else None
    is_broad = data.get("isBroadcast") if type(data.get("isBroadcast")) is bool else None
    raw_asn = data.get("asn")
    asn = normalize_asn_text(raw_asn) if (type(raw_asn) is int and raw_asn > 0) or isinstance(raw_asn, str) else ""
    country_code = region_code(data.get("countryCode"))
    location_parts = [str(data.get(key) or "").strip() for key in ("countryCode", "region", "city")]
    location = " · ".join(dict.fromkeys(part for part in location_parts if part))
    record = result(
        "ok", "已通过 IPPure 官方接口检测本机当前出口。",
        url=IPPURE_HOME,
        reviewed_at=now(),
        fraud_score=fraud_score,
        is_residential=is_res,
        is_broadcast=is_broad,
        asn=asn,
        as_organization=str(data.get("asOrganization") or "").strip()[:160],
        country_code=country_code,
        location=location[:160],
        timezone=str(data.get("timezone") or "").strip()[:80],
        cf_score=None,
        note="",
    )
    return ip, record


async def fetch_ippure_exit():
    try:
        async with httpx.AsyncClient(
            timeout=12.0, follow_redirects=True, max_redirects=5,
            headers={"Accept": "application/json", "User-Agent": f"ipgo/{APP_VERSION}"},
        ) as client:
            response = await client.get(IPPURE_EXIT_API)
    except httpx.TimeoutException as error:
        raise HTTPException(504, "IPPure 官方接口响应超时，请检查当前网络或代理后重试。") from error
    except httpx.RequestError as error:
        raise HTTPException(502, "无法连接 IPPure 官方接口，请检查本机网络或代理。") from error
    if response.status_code != 200:
        raise HTTPException(502, f"IPPure 官方接口返回异常状态（HTTP {response.status_code}）。")
    try:
        payload = response.json()
    except ValueError as error:
        raise HTTPException(502, "IPPure 官方接口未返回有效 JSON。") from error
    return parse_ippure_api(payload)


def normalize_dns_server_item(raw):
    if not isinstance(raw, dict):
        return None
    ip_text = str(raw.get("IP") or raw.get("ip") or "").strip()
    if not ip_text:
        return None
    try:
        ip_norm = canonical_ip(ip_text)
    except HTTPException:
        return None
    code = region_code(raw.get("CountryCode") or raw.get("country_code") or raw.get("country"))
    country_name = str(raw.get("Country") or raw.get("country_name") or "").strip()
    if not code and country_name:
        code = location_region(country_name)
    isp = str(raw.get("ISP") or raw.get("org") or raw.get("asn") or "").strip()
    city = str(raw.get("City") or raw.get("city") or "").strip()
    return {
        "ip": ip_norm,
        "country_code": code,
        "country": REGIONS.get(code, country_name or code or "未知"),
        "city": city,
        "isp": isp[:120],
    }


async def fetch_dns_leak_servers():
    servers = {}
    headers = {"Accept": "application/json", "User-Agent": f"ipgo/{APP_VERSION}"}
    async with httpx.AsyncClient(timeout=8.0, follow_redirects=True, max_redirects=5, headers=headers) as client:
        # Primary: Surfshark public DNS leak endpoint (same provider ippure.com uses)
        tokens = [uuid4().hex[:16], uuid4().hex[:16]]
        responses = await asyncio.gather(
            *(client.get(f"https://{tok}.ipv4.surfsharkdns.com") for tok in tokens),
            return_exceptions=True,
        )
        for resp in responses:
            if isinstance(resp, BaseException) or resp.status_code != 200:
                continue
            try:
                body = resp.json()
            except ValueError:
                continue
            if isinstance(body, dict):
                for entry in body.values():
                    norm = normalize_dns_server_item(entry)
                    if norm and norm["ip"] not in servers:
                        servers[norm["ip"]] = norm
        # Fallback: bash.ws public DNS leak JSON API
        if not servers:
            test_id = str(int(uuid4().hex[:7], 16) % 9000000 + 1000000)
            await asyncio.gather(
                client.get(f"https://1.{test_id}.bash.ws"),
                client.get(f"https://2.{test_id}.bash.ws"),
                return_exceptions=True,
            )
            try:
                res = await client.get(f"https://bash.ws/dnsleak/test/{test_id}?json")
                if res.status_code == 200:
                    rows = res.json()
                    if isinstance(rows, list):
                        for row in rows:
                            if isinstance(row, dict) and row.get("type") == "dns":
                                norm = normalize_dns_server_item(row)
                                if norm and norm["ip"] not in servers:
                                    servers[norm["ip"]] = norm
            except (httpx.HTTPError, ValueError):
                pass
    return list(servers.values())


def evaluate_dns_leak(servers, exit_country=""):
    target_cc = region_code(exit_country)
    dedup = []
    seen = set()
    for s in servers or []:
        ip = s.get("ip")
        if ip and ip not in seen:
            seen.add(ip)
            dedup.append(s)
    if not dedup:
        return {
            "verdict": "incomplete",
            "label": "DNS 检测未返回",
            "summary": "暂未获取到 DNS 出口节点，请检查当前网络后重试。",
            "advice": "",
            "total": 0,
            "country_counts": [],
            "cn_servers": [],
            "servers": [],
        }
    counts_map = {}
    for s in dedup:
        cc = s.get("country_code") or "??"
        name = REGIONS.get(cc, s.get("country") or cc)
        if cc not in counts_map:
            counts_map[cc] = {"code": cc, "name": name, "count": 0}
        counts_map[cc]["count"] += 1
    country_counts = sorted(counts_map.values(), key=lambda x: (0 if x["code"] == "CN" else 1, -x["count"], x["code"]))
    cn_servers = [s for s in dedup if s.get("country_code") == "CN"]
    region_brief = " · ".join(f"{c['name']}({c['code']}) {c['count']}" for c in country_counts[:5])
    if cn_servers:
        cn_isps = list(dict.fromkeys(s["isp"] for s in cn_servers if s.get("isp")))[:3]
        isp_part = f"（{'、'.join(cn_isps)}）" if cn_isps else ""
        return {
            "verdict": "reject",
            "label": f"存在国内 DNS 泄漏（{len(cn_servers)} 个）",
            "summary": f"共测得 {len(dedup)} 个 DNS 节点，其中 {len(cn_servers)} 个漏回中国大陆{isp_part}；分布：{region_brief}。",
            "advice": "请开启代理软件的「远程 DNS / Fake-IP / TUN 模式」，或在比特浏览器内使用代理远程 DNS，避免本地宽带直连解析。",
            "total": len(dedup),
            "country_counts": country_counts,
            "cn_servers": cn_servers,
            "servers": dedup,
        }
    foreign_mismatch = [s for s in dedup if target_cc and s.get("country_code") and s.get("country_code") != target_cc]
    if foreign_mismatch:
        exit_label = f"{REGIONS.get(target_cc, target_cc)}({target_cc})"
        return {
            "verdict": "warn",
            "label": "DNS 跨区（未漏国内）",
            "summary": f"共 {len(dedup)} 个 DNS 节点均未漏回中国大陆，但解析地区（{region_brief}）与出口地区 {exit_label} 不完全一致。",
            "advice": "未暴露国内真实网络，常规使用风险低；如需更高地区一致性，可切换代理走同区远程 DNS。",
            "total": len(dedup),
            "country_counts": country_counts,
            "cn_servers": [],
            "servers": dedup,
        }
    return {
        "verdict": "pass",
        "label": "未见 DNS 泄漏",
        "summary": f"共 {len(dedup)} 个 DNS 节点全部位于 {region_brief}，未发现国内或异常跨区解析。",
        "advice": "当前 DNS 出口干净一致，可直接放心使用。",
        "total": len(dedup),
        "country_counts": country_counts,
        "cn_servers": [],
        "servers": dedup,
    }


def evaluate_webrtc_leak(exit_ip="", public_ips=None, private_ips=None, webrtc_error="", ip_meta=None):
    ip_meta = ip_meta or {}
    clean_exit = ""
    if exit_ip:
        try:
            clean_exit = canonical_ip(exit_ip)
        except HTTPException:
            clean_exit = exit_ip.strip()
    valid_pub = []
    for raw in public_ips or []:
        try:
            norm = canonical_ip(str(raw))
            if norm not in valid_pub:
                valid_pub.append(norm)
        except HTTPException:
            continue
    clean_priv = list(dict.fromkeys(str(p).strip() for p in (private_ips or []) if str(p).strip()))[:8]
    leaked_list = [ip for ip in valid_pub if not clean_exit or ip != clean_exit]
    if leaked_list:
        enriched = []
        labels = []
        for lip in leaked_list:
            meta = ip_meta.get(lip) or {}
            cc = region_code(meta.get("country"))
            cname = REGIONS.get(cc, cc) if cc else ""
            org = str(meta.get("org") or "").strip()
            enriched.append({"ip": lip, "country_code": cc, "country": cname, "org": org})
            labels.append(f"{lip}（{cname or '异地公网'}）" if cname else lip)
        return {
            "verdict": "reject",
            "label": "存在 WebRTC 泄漏",
            "summary": f"WebRTC STUN 暴露了与当前出口（{clean_exit or '代理出口'}）不同的真实公网 IP：{'、'.join(labels)}！",
            "advice": "普通 Chrome 代理常会直连 UDP 暴露本机真实 IP。请在比特浏览器中将 WebRTC 设为「替换 / 禁用」，或开启代理客户端 TUN / UDP 转发。",
            "leaked_ips": enriched,
            "private_ips": clean_priv,
        }
    if clean_priv:
        return {
            "verdict": "warn",
            "label": "仅暴露局域网 IP",
            "summary": f"未漏出真实公网 IP，仅检测到内网地址（{'、'.join(clean_priv[:3])}）。",
            "advice": "公网 IP 安全；如需隐藏内网地址，可在比特浏览器将 WebRTC 设为「替换」或开启 mDNS。",
            "leaked_ips": [],
            "private_ips": clean_priv,
        }
    if webrtc_error:
        return {
            "verdict": "incomplete",
            "label": "WebRTC 已限制 / 不可测",
            "summary": webrtc_error[:180],
            "advice": "如果浏览器已主动禁用 WebRTC，通常不会通过 WebRTC 泄漏真实公网 IP。",
            "leaked_ips": [],
            "private_ips": [],
        }
    return {
        "verdict": "pass",
        "label": "未见 WebRTC 泄漏",
        "summary": f"已测多组公共 STUN 服务器，未暴露与出口（{clean_exit or '当前出口'}）不一致的公网 IP。",
        "advice": "WebRTC 通道安全，未暴露本机真实 IP。",
        "leaked_ips": [],
        "private_ips": [],
    }


BITBROWSER_PROBE_JS = r"""
async () => {
  const randomHex = () => Array.from(crypto.getRandomValues(new Uint8Array(8)), b => b.toString(16).padStart(2, '0')).join('');
  const isPrivV4 = ip => {
    const p = ip.split('.').map(Number);
    if (p.length !== 4 || p.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return false;
    return p[0] === 10 || p[0] === 127 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31)
      || (p[0] === 192 && p[1] === 168) || (p[0] === 169 && p[1] === 254)
      || (p[0] === 100 && p[1] >= 64 && p[1] <= 127);
  };
  const detectWebRtc = () => new Promise(resolve => {
    const RTCPC = window.RTCPeerConnection || window.webkitRTCPeerConnection;
    if (!RTCPC) return resolve({ publicIps: [], privateIps: [], error: '该窗口已禁用或不支持 WebRTC。' });
    const pub = new Set(), priv = new Set();
    let done = false, pc = null;
    const finish = (err = '') => {
      if (done) return;
      done = true;
      try { pc && pc.close(); } catch {}
      resolve({ publicIps: [...pub], privateIps: [...priv], error: err });
    };
    const timer = setTimeout(() => finish(), 2800);
    try {
      pc = new RTCPC({
        iceServers: [
          { urls: 'stun:stun.l.google.com:19302' },
          { urls: 'stun:stun.cloudflare.com:3478' },
          { urls: 'stun:global.stun.twilio.com:3478' },
        ],
      });
      pc.createDataChannel('ipgo-bit-probe');
      pc.onicecandidate = ev => {
        if (!ev.candidate) { clearTimeout(timer); finish(); return; }
        const cand = ev.candidate.candidate || '';
        for (const ip of (cand.match(/(?:\d{1,3}\.){3}\d{1,3}/g) || [])) {
          if (ip === '0.0.0.0') continue;
          if (isPrivV4(ip)) priv.add(ip); else pub.add(ip);
        }
        const m6 = /candidate:\S+\s+\d+\s+\S+\s+\d+\s+([0-9a-fA-F:]+)\s+\d+\s+typ\s+(\S+)/.exec(cand);
        if (m6 && m6[1].includes(':')) {
          const v6 = m6[1].toLowerCase();
          if (v6.startsWith('fe80:') || v6.startsWith('fc') || v6.startsWith('fd') || v6 === '::1') priv.add(v6);
          else pub.add(v6);
        }
      };
      pc.createOffer().then(o => pc.setLocalDescription(o)).catch(() => { clearTimeout(timer); finish('该窗口已限制或禁用 WebRTC。'); });
    } catch {
      clearTimeout(timer);
      finish('该窗口已限制或禁用 WebRTC。');
    }
  });
  const fetchJson = async (url, timeoutMs = 7000) => {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const r = await fetch(url, { signal: ctrl.signal, cache: 'no-store' });
      if (!r.ok) return null;
      return await r.json();
    } catch {
      return null;
    } finally {
      clearTimeout(t);
    }
  };
  const [ipify, dns1, dns2, webrtc] = await Promise.all([
    fetchJson('https://api64.ipify.org?format=json', 7000),
    fetchJson(`https://${randomHex()}.ipv4.surfsharkdns.com`, 7000),
    fetchJson(`https://${randomHex()}.ipv4.surfsharkdns.com`, 7000),
    detectWebRtc(),
  ]);
  const dnsServers = [];
  for (const raw of [dns1, dns2]) {
    if (raw && typeof raw === 'object') {
      for (const v of Object.values(raw)) {
        if (v && typeof v === 'object') dnsServers.push(v);
      }
    }
  }
  let timezone = '';
  try { timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch {}
  return {
    exit_ip: (ipify && typeof ipify.ip === 'string') ? ipify.ip.trim() : '',
    dns_servers: dnsServers,
    webrtc_public_ips: webrtc.publicIps || [],
    webrtc_private_ips: webrtc.privateIps || [],
    webrtc_error: webrtc.error || '',
    timezone,
    language: navigator.language || '',
    user_agent: navigator.userAgent || '',
  };
}
"""


def bitbrowser_api_base():
    port_raw = os.environ.get("BITBROWSER_API_PORT", "54345").strip()
    try:
        port = int(port_raw)
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError as error:
        raise HTTPException(500, "BITBROWSER_API_PORT 端口配置无效。") from error
    return f"http://127.0.0.1:{port}"


async def bitbrowser_request(path, body, timeout=12.0, allow_missing_data=False):
    base = bitbrowser_api_base()
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            response = await client.post(f"{base}{path}", json=body)
            response.raise_for_status()
            payload = response.json()
    except (httpx.HTTPError, ValueError) as error:
        raise HTTPException(
            503,
            "无法连接比特浏览器本机接口（127.0.0.1:54345）。请先打开并登录比特浏览器；或直接在该指纹窗口中访问本页点击「测当前出口 / 防泄漏」。",
        ) from error
    if not isinstance(payload, dict) or payload.get("success") is not True:
        msg = str((payload or {}).get("msg") or (payload or {}).get("message") or "").strip()
        if path == "/browser/close" and any(k in msg for k in ("未打开", "不存在", "已关闭")):
            return {"closed": True}
        raise HTTPException(502, f"比特浏览器接口返回失败：{msg or '请检查客户端登录状态与窗口是否存在。'}")
    if payload.get("data") is None and not allow_missing_data:
        raise HTTPException(502, "比特浏览器本机接口未返回有效数据。")
    return payload.get("data") or {}


def match_bitbrowser_profile(window_entry, profiles):
    win_no = int(window_entry["window_no"])
    sync_id = str((window_entry.get("publisher_sync") or {}).get("bitbrowser_id") or "").strip()
    if sync_id:
        for prof in profiles:
            if str(prof.get("id") or "").strip() == sync_id:
                return prof
    for prof in profiles:
        seq = prof.get("seq")
        try:
            if seq is not None and str(seq).strip() != "" and int(seq) == win_no:
                return prof
        except (TypeError, ValueError):
            pass
    for prof in profiles:
        name = str(prof.get("name") or "").strip()
        m = re.fullmatch(r"#?\s*0*([0-9]{1,5})", name)
        if m and int(m[1]) == win_no:
            return prof
    return None


async def probe_bitbrowser_window(window_entry):
    from playwright.async_api import Error as PlaywrightError, async_playwright

    profiles = []
    for page in range(10):
        listing = await bitbrowser_request("/browser/list", {"page": page, "pageSize": 50}, timeout=8.0)
        chunk = listing.get("list") if isinstance(listing, dict) else None
        if not isinstance(chunk, list):
            break
        profiles.extend(chunk)
        total = listing.get("totalNum")
        if len(chunk) < 50 or (isinstance(total, int) and (page + 1) * 50 >= total):
            break
    profile = match_bitbrowser_profile(window_entry, profiles)
    if not profile:
        raise HTTPException(
            404,
            f"在比特浏览器里未找到窗口 #{window_entry['window_no']} 对应的档案（按序号 seq 或窗口名匹配）。请确认比特浏览器中的窗口序号一致。",
        )
    profile_id = str(profile["id"]).strip()
    profile_name = str(profile.get("name") or f"#{window_entry['window_no']}").strip()

    was_open = False
    try:
        pids = await bitbrowser_request("/browser/pids", {"ids": [profile_id]}, timeout=4.0, allow_missing_data=True)
        was_open = bool(isinstance(pids, dict) and pids.get(profile_id))
    except HTTPException:
        was_open = False

    session = await bitbrowser_request("/browser/open", {"id": profile_id, "loadExtensions": False}, timeout=25.0)
    ws_url = str(session.get("ws") or "").strip()
    if not re.match(r"^ws://(?:127\.0\.0\.1|localhost|\[::1\]):[1-9][0-9]{0,4}/", ws_url):
        raise HTTPException(502, "比特浏览器未返回有效的本机 CDP 调试地址。")

    probe_data = None
    ippure_parsed = None
    try:
        async with async_playwright() as driver:
            browser = await driver.chromium.connect_over_cdp(ws_url, timeout=15000)
            context = browser.contexts[0] if browser.contexts else await browser.new_context()
            page = await context.new_page()
            try:
                await page.goto("about:blank")
                probe_data = await page.evaluate(BITBROWSER_PROBE_JS)
                try:
                    resp = await context.request.get(IPPURE_EXIT_API, timeout=10000)
                    if resp.status == 200:
                        raw_ipp = await resp.json()
                        ippure_parsed = parse_ippure_api(raw_ipp)
                except Exception:
                    ippure_parsed = None
            finally:
                try:
                    await page.close()
                except Exception:
                    pass
    except PlaywrightError as error:
        raise HTTPException(502, f"连接比特窗口 #{window_entry['window_no']} 执行防泄漏探测失败：{error}") from error
    finally:
        if not was_open:
            try:
                await bitbrowser_request("/browser/close", {"id": profile_id}, timeout=12.0, allow_missing_data=True)
            except HTTPException:
                pass

    return {
        "profile_id": profile_id,
        "profile_name": profile_name,
        "probe": probe_data or {},
        "ippure_parsed": ippure_parsed,
    }


def summarize_leak_check(exit_ip, exit_country, dns_servers, webrtc_public_ips, webrtc_private_ips,
                         webrtc_error="", ip_meta=None, expected_ip="", browser_env="", browser_timezone="",
                         browser_language="", dns_source="browser"):
    dns_report = evaluate_dns_leak(dns_servers, exit_country=exit_country)
    webrtc_report = evaluate_webrtc_leak(
        exit_ip=exit_ip,
        public_ips=webrtc_public_ips,
        private_ips=webrtc_private_ips,
        webrtc_error=webrtc_error,
        ip_meta=ip_meta,
    )
    clean_expected = ""
    if expected_ip:
        try:
            clean_expected = canonical_ip(expected_ip)
        except HTTPException:
            clean_expected = expected_ip.strip()
    exit_ip_match = None if not clean_expected or not exit_ip else (exit_ip == clean_expected)
    verdicts = {dns_report["verdict"], webrtc_report["verdict"]}
    if exit_ip_match is False:
        verdicts.add("reject")
    if "reject" in verdicts:
        overall_verdict, overall_label = "reject", "发现泄漏或出口不符（需处理）" if exit_ip_match is False else "发现泄漏风险（需处理）"
    elif "warn" in verdicts:
        overall_verdict, overall_label = "warn", "基本安全（有轻微提示）"
    elif verdicts == {"pass"}:
        overall_verdict, overall_label = "pass", "防泄漏体检全部通过"
    else:
        overall_verdict, overall_label = "incomplete", "部分项目未完成"
    return {
        "checked_at": now(),
        "browser_env": browser_env or "",
        "browser_timezone": browser_timezone or "",
        "browser_language": browser_language or "",
        "dns_source": dns_source,
        "exit_ip": exit_ip or "",
        "expected_ip": clean_expected,
        "exit_ip_match": exit_ip_match,
        "overall_verdict": overall_verdict,
        "overall_label": overall_label,
        "webrtc": webrtc_report,
        "dns": dns_report,
    }


def evaluate(node):
    sources = node["sources"]
    info, scam, ping, rdap = (sources[key] for key, _, _ in ROUNDS)
    target, actual = node["target_region"], info.get("country")
    grade = score_ip(node, REGIONS.get(target, target))
    notes = []
    if actual and target and target != actual:
        notes.append(f"IPinfo 定位为 {actual}，与预期地区 {target} 不符。")
    if not target:
        notes.append("未填写预期地区。")
    ping_country = location_region(ping.get("location"))
    if actual and ping_country and actual != ping_country:
        notes.append(f"IPinfo 与 Ping0 的定位不同（{actual} / {ping_country}）。")
    if actual and rdap.get("country") and actual != rdap["country"]:
        notes.append(f"RDAP 登记地区为 {rdap['country']}，IPinfo 定位为 {actual}。")
    if str(scam.get("server", "")).lower() == "yes":
        notes.append("Scamalytics 标记为服务器。")
    if info.get("hosting") is True:
        notes.append("IPinfo 标记为机房托管网络。")
    if ping.get("native_type") == "广播 IP":
        notes.append("Ping0 标记为广播 IP。")
    if grade["missing"]:
        notes.append("待补来源 · " + "、".join(grade["missing"]))
    for key, fields in grade["missing_details"].items():
        notes.append(f"{SOURCE_NAMES[key]} 缺项计 0 分 · " + "、".join(fields))
    if scam.get("status") in ("ok", "manual") and not region_code(scam.get("country")):
        notes.append("Scamalytics 地区字段未返回。")
    if grade.get("cap_reasons"):
        notes.extend(grade["cap_reasons"])
    grade["notes"] = notes
    return {"verdict": GRADE_VERDICTS[grade["verdict"]], "label": grade["verdict_text"],
            "issues": grade["veto_reasons"], "notes": notes, "missing": grade["missing"], "grading": grade}


def normalize_node(saved):
    if "sources" in saved:
        return {**saved, "evaluation": evaluate(saved)}
    ip = canonical_ip(saved["ip"])
    sources = {}
    for key, _, base in ROUNDS:
        old = saved.get(key, {})
        status = "ok" if old.get("raw_ok") else "error"
        fields = {field: value for field, value in old.items() if value not in ("未知", "", None)}
        if key == "scamalytics":
            fields["blacklisted"] = old.get("blacklisted") if str(old.get("blacklisted", "")).startswith("Yes") else None
        sources[key] = {**fields, **result(status, "旧版台账记录。"), "url": base + ip}
    if saved.get("ipinfo", {}).get("abuse_entity") not in (None, "", "未知"):
        sources["rdap"]["message"] = "旧记录包含未区分角色的注册局联系人，请重新查询。"
    node = {**saved, "ip": ip, "network": network_of(ip), "sources": sources}
    return {**node, "evaluation": evaluate(node)}


def subnet_groups(nodes):
    groups = {}
    for node in nodes:
        groups.setdefault(node["network"], []).append(node)
    return dict(sorted(groups.items(), key=lambda entry: (-len(entry[1]), entry[0])))


def is_test_window(entry):
    return bool(re.fullmatch(r"测试|作[废廢]\s*[（(]\s*测试\s*[）)]", entry.get("window_status", "").strip()))


def is_archived(entry):
    return (is_test_window(entry) or entry.get("ip_status", "").strip() == "IP污染"
            or any(re.match(r"^(?:已|被)?(?:作[废廢]|[弃棄]用)", entry.get(key, "").strip())
                   for key in ("window_status", "ip_status")))


def normalize_archived_window(entry):
    if entry.get("device_name"):
        entry["device_name"] = ""
    if entry.get("google") == "被弃用":
        entry["google"] = ""
    status = entry.get("ip_status")
    replacements = {"使用中": "停用", "被弃用（IP被污染）": "IP污染"}
    if status in replacements:
        entry["ip_status"] = replacements[status]
    if entry.get("instagram"):
        entry["instagram"] = entry["instagram"].replace("需要手机号", "手机短信验证").replace("真人检测", "检测真人")


def normalize_archived_windows(data):
    archived_ips, working_ips = set(), set()
    for entry in data.get("windows", {}).values():
        if is_archived(entry):
            normalize_archived_window(entry)
            archived_ips.add(entry.get("ip"))
        else:
            working_ips.add(entry.get("ip"))
    for ip in archived_ips - working_ips:
        node = data["nodes"].get(ip)
        if node and node.get("device_name"):
            node["device_name"] = ""


def region_names(codes):
    return "、".join(REGIONS.get(code) or COUNTRY_LABELS.get(code, code) for code in sorted(codes))


def locality_conclusion(geos, registrations, target, native):
    if not geos:
        return "待核实 · 暂无定位"
    if len(geos) > 1:
        return "来源不一致 · " + region_names(geos)
    country = next(iter(geos))
    named = region_names(geos)
    if target and country != target:
        return f"否 · 定位 {named}，预期 {region_names({target})}"
    if registrations == geos:
        if native == "广播 IP":
            return f"定位与登记均为 {named} · Ping0 广播标签待复核"
        return f"是，{named}本地 · 定位与登记一致"
    if registrations and country not in registrations:
        return f"定位 {named} · 登记于 {region_names(registrations)}，需复核"
    if len(registrations) > 1:
        return f"定位 {named} · 登记地区来源有分歧"
    if native == "原生 IP":
        return f"倾向{named}本地 · Ping0 标为原生"
    return f"倾向{named}本地 · 登记地待核实"


def broadcast_conclusion(geos, registrations, native, registry="", expected_registry=""):
    if native == "广播 IP":
        if len(geos) == 1 and registrations == geos:
            return "来源有分歧 · Ping0 标为广播，定位与登记一致"
        return "有跨区信号 · Ping0 标为广播 IP"
    if len(geos) != 1:
        return "待核实 · 定位证据不足或不一致"
    if registrations and geos.isdisjoint(registrations):
        rir = f"（{registry}）" if registry and expected_registry and registry != expected_registry else ""
        return f"明确跨区 · 定位 {region_names(geos)}，RDAP 登记于 {region_names(registrations)}{rir}"
    if registry and expected_registry and registry != expected_registry:
        return f"明确跨区 · 注册局为 {registry}，与目标区 {expected_registry} 不符"
    if len(registrations) > 1:
        return "待核实 · 登记地来源不一致（" + region_names(registrations) + "）"
    if registrations == geos:
        return "未见跨区迹象 · 定位与登记一致"
    if native == "原生 IP":
        return "未见跨区迹象 · Ping0 标为原生，登记地待补"
    return "待核实 · 暂无有效登记地或原生标签"


def icable_access(node, info, rdap):
    # AS9908 and the registrant are independently identified in the operator's PeeringDB record.
    hostname = str(info.get("hostname") or "").lower().rstrip(".")
    expected = "cm" + node["ip"].replace(".", "-") + ".hkcable.com.hk"
    return (info.get("asn") == "AS9908" and hostname == expected
            and str(rdap.get("holder", "")).lower() == "hong kong cable television limited")


def isp_conclusion(cable, info, ping):
    asn_ping = network_role(ping.get("asn_type"))
    asn_ipinfo = network_role(info.get("asn_type"))
    asn_type = asn_ping or asn_ipinfo
    company_type = network_role(ping.get("org_type"))
    if asn_ping and asn_ipinfo and asn_ping != asn_ipinfo:
        tags = "Ping0 双 ISP" if asn_ping == company_type == "ISP" else f"Ping0 ASN {asn_ping}"
        suffix = "（风控以 IPinfo 商用库为准）" if asn_ipinfo in ("HOSTING", "IDC") else ""
        return f"来源有分歧 · {tags}；IPinfo ASN {asn_ipinfo}{suffix}"
    if asn_type and company_type:
        description = f"ASN {asn_type}、IP 企业 {company_type}"
        if asn_type == company_type == "ISP":
            return "双 ISP · " + description + ("，同为 i-CABLE" if cable else "")
        if "ISP" in (asn_type, company_type):
            return "单 ISP · " + description
        return "无 ISP 标签 · " + description
    if cable:
        return "双 ISP 倾向 · 两栏均指向 i-CABLE，原站分类待补"
    if asn_type or company_type:
        a = asn_type or "待核实"
        b = company_type or "待核实"
        return f"单双 ISP 待核实 · ASN {a}、IP 企业 {b}"
    return "单双 ISP 待核实 · 缺少 ASN 与 IP 企业的类型标记"


def node_analysis(node):
    info, scam, ping, rdap = (node["sources"][key] for key, _, _ in ROUNDS)
    grade = node["evaluation"]["grading"]
    pitfalls = detect_pitfalls(node)
    positions = (region_code(info.get("country")), location_region(ping.get("location")))
    geos = set(positions) - {""}
    rdap_country = region_code(rdap.get("country"))
    rdap_regs = ({rdap_country} if rdap_country else set(pitfalls["address_regions"])) - {""}
    registrations = rdap_regs or ({location_region(ping.get("registered_country"))} - {""})
    cable = icable_access(node, info, rdap)
    native = ping.get("native_type")
    target = node["target_region"]
    local = locality_conclusion(geos, registrations, target, native)
    reference = region_code(scam.get("country"))
    if reference and reference not in geos:
        local += f"，Scamalytics 报{region_names({reference})}"
    residence = grade["status_label"]
    if str(scam.get("server") or "").casefold() == "yes":
        residence += " · Scamalytics 标记为服务器"
    lines = [
        "本地节点 · " + local,
        "线路类型 · " + residence,
        "跨区广播 · " + broadcast_conclusion(geos, registrations, native, pitfalls["registry"], pitfalls["expected_registry"]),
        "ISP 属性 · " + isp_conclusion(cable, info, ping),
    ]
    if pitfalls["non_residential_asn"]:
        lines.append(f"避坑名单 · {pitfalls['asn_code']}（{pitfalls['non_residential_asn']}，非台湾民用宽带）")
    elif pitfalls["academic_asn"]:
        lines.append(f"避坑名单 · {pitfalls['asn_code']}（{pitfalls['academic_asn']}）")
    if pitfalls["lease_hits"]:
        lines.append("租赁伪装警告 · " + "、".join(pitfalls["lease_hits"][:3]))
    drift = pitfalls.get("drift") or {}
    if drift.get("veto"):
        drift_parts = []
        if len(drift.get("recent_regions") or pitfalls["history_regions"]) >= 2 or len(pitfalls["history_regions"]) >= 2:
            shown = drift.get("recent_regions") or pitfalls["history_regions"]
            drift_parts.append(f"历史定位跨 {len(shown)} 个国家/地区（{region_names(shown)}）")
        if pitfalls["asn_history_count"] >= 3:
            drift_parts.append(f"变更过 {pitfalls['asn_history_count']} 个 ASN")
        lines.append("漂流轨迹警告 · " + "，".join(drift_parts) + "（典型租借漂流段）")
    elif drift.get("nearby_history"):
        lines.append("邻区记录 · 历史定位含 " + region_names(pitfalls["history_regions"]) + "，当前仍按目标市场验收")
    elif drift.get("asn_churn") or drift.get("stale_cross"):
        churn_parts = []
        if drift.get("stale_cross"):
            churn_parts.append("历史曾跨 " + region_names(pitfalls["history_regions"]) + "，已超过一年")
        if pitfalls["asn_history_count"] >= 3:
            churn_parts.append(f"变更过 {pitfalls['asn_history_count']} 个 ASN")
        lines.append("过户轨迹 · " + "，".join(churn_parts) + "（未见近一年跨区）")
    if pitfalls["hosting_rdns"] and info.get("hostname"):
        lines.append(f"反向解析提醒 · {info['hostname']} 含机房/主机关键词")
    evidence = [info.get("asn"), rdap.get("holder") or rdap.get("name"), native]
    if any(evidence):
        lines.append("归属证据 · " + " · ".join(str(value) for value in evidence if value))
    if rdap.get("network_description") and not rdap.get("holder"):
        lines.append("RDAP 网段描述 · " + rdap["network_description"])
    if rdap.get("allocation_history_date"):
        lines.append("APNIC WHOIS 分配历史 · " + rdap["allocation_history_date"])
    for key, label in (("holder_address", "RDAP 登记人地址"), ("contact_address", "RDAP 其他联系地址")):
        if rdap.get(key):
            lines.append(f"{label} · {rdap[key]}")
    fraud = scam.get("score")
    lines.append(f"欺诈分 · Scamalytics {fraud}/100" if type(fraud) is int else "欺诈分 · 暂未取得")
    purity = "纯净度 · Ping0 暂未取得"
    if type(ping.get("risk_pct")) is int:
        purity = f"纯净度 · Ping0 风控 {ping['risk_pct']}%"
        if ping.get("risk_label"):
            purity += f"（{ping['risk_label']}）"
        if ping["status"] == "manual":
            purity += " · 原站复核"
    lines.append(purity)
    history = []
    if ping.get("location_history"):
        history.append("历史定位 " + "、".join(ping["location_history"]))
    if ping.get("asn_history_count", 0) > 1:
        history.append(f"{ping['asn_history_count']} 个 ASN 历史记录")
    if history:
        lines.append("Ping0 " + " · ".join(history))
    ippure = normalize_ippure(node["sources"].get("ippure"))
    if ippure:
        origin = "官方接口同步" if ippure["status"] == "ok" else "原站补录"
        lines.append(f"IPPure 参考 · {ippure_summary_text(ippure)}（{origin}，不计入评分）")
    if node["evaluation"]["missing"]:
        lines.append("待补来源 · " + "、".join(node["evaluation"]["missing"]))
    reasons = [f"{SOURCE_NAMES[key]} · {part['summary']}" for key, part in grade["breakdown"].items()]
    if grade["measured_max"] and grade["scoring_max"] < 100:
        reasons.append(f"按已返回来源 {grade['subtotal']}/{grade['scoring_max']} 折算为 100 分制（原始折算分 {grade.get('raw_score')}/100）。")
    if grade.get("cap_reasons"):
        reasons.extend(grade["cap_reasons"])
    if grade["is_vetoed"]:
        reasons.extend(grade["veto_reasons"])
        if grade.get("raw_score") is not None and grade["total_score"] is not None and grade["raw_score"] > grade["total_score"]:
            reasons.append(f"四项原始分 {grade['raw_score']}/100，命中红线强制封顶至 {grade['total_score']}/100。")
        else:
            reasons.append("命中红线，综合分封顶 45 分。")
    elif grade.get("raw_score") is not None and grade["total_score"] is not None and grade["raw_score"] > grade["total_score"]:
        cap_tag = grade.get("cap_label") or "规则封顶"
        reasons.append(f"原始分 {grade['raw_score']}/100 → {cap_tag}至 {grade['total_score']}/100。")
    return {**grade, "summary": grade["status_label"], "score": grade["total_score"],
            "tier_label": GRADE_TIERS[grade["tier"]], "reasons": reasons, "lines": lines}


def grade_label(analysis):
    if analysis["score"] is None:
        return "封顶 45 分" if analysis["is_vetoed"] else "待评分"
    prefix = "暂评 " if analysis["provisional"] else "验收分 "
    raw = analysis.get("raw_score")
    if raw is not None and raw > analysis["score"]:
        cap_tag = analysis.get("cap_label") or "封顶"
        return f"{prefix}{analysis['score']}/100（原始 {raw} → {cap_tag}）"
    return f"{prefix}{analysis['score']}/100"


def ledger(view=None, ledger_id=None):
    with DB_LOCK:
        data = load_db(ledger_id)
    nodes = sorted((normalize_node(node) for node in data["nodes"].values()),
                   key=lambda node: node["checked_at"], reverse=True)
    window_items = sorted(
        ((win_key, entry) for win_key, entry in data.get("windows", {}).items() if isinstance(entry, dict)),
        key=lambda item: item[1]["window_no"],
    )
    total_windows = len(window_items)
    if view in ("working", "archive"):
        archive = [(k, entry) for k, entry in window_items if is_archived(entry)]
        working = [(k, entry) for k, entry in window_items if not is_archived(entry)]
        archived_ips = {entry["ip"] for _, entry in archive}
        if view == "archive":
            window_items = archive
            nodes = [node for node in nodes if node["ip"] in archived_ips]
        else:
            window_items = working
            archive_only = archived_ips - {entry["ip"] for _, entry in working}
            nodes = [node for node in nodes if node["ip"] not in archive_only]
    analysis_by_ip = {node["ip"]: node_analysis(node) for node in nodes}
    rows = []
    for win_key, entry in window_items:
        analysis = analysis_by_ip.get(entry["ip"])
        details = "待检测" if entry["ip"] else ""
        if analysis:
            details = "\n".join(analysis["lines"])
        rows.append({**{key: value for key, value in entry.items() if key not in ("observed_ip", "credentials")},
                     "id": win_key,
                     "window_status": "测试" if is_test_window(entry) else entry.get("window_status", ""),
                     "google_status": normalize_google_status(entry.get("google_status"), default="正常") if entry.get("google") else "",
                     "archived": is_archived(entry),
                     "target_region": window_region(entry["static_region"]),
                     "analysis": analysis, "actual_analysis": details})
    retired_google = sorted(
        ({**entry, "status": normalize_google_status(entry.get("status"), default="封号")}
         for entry in data.get("retired_google_accounts", {}).values() if isinstance(entry, dict)),
        key=lambda entry: entry.get("retired_at", ""),
        reverse=True,
    )
    return {"nodes": nodes, "groups": subnet_groups(nodes), "windows": rows, "total_windows": total_windows,
            "retired_google_accounts": retired_google,
            "window_fields": [{"key": key, "label": label} for key, label, _ in WINDOW_COLUMNS]}


def write_window_sheet(sheet, rows, nodes, view):
    sheet.title = "作废与弃用存档" if view == "archive" else "工作窗口"
    original_fields = WINDOW_COLUMNS
    audit_fields = (("verdict", "IP权威四项检测结论", 27), ("checked_at", "检测时间（本地）", 25),
                    ("ipinfo", "IPinfo · 地区 / ASN", 35), ("scamalytics", "Scamalytics · 欺诈分", 25),
                    ("ping0", "Ping0 · 风控值", 26), ("rdap", "RDAP · 注册网段", 38),
                    ("ippure", "IPPure · 参考分", 32))
    columns = original_fields + audit_fields
    sheet.append([label for _, label, _ in columns])
    for cell in sheet[1]:
        cell.fill = PatternFill("solid", fgColor="283453" if cell.column <= len(original_fields) else "4737A9")
        cell.font = Font(color="FFFFFF", bold=True)
        cell.alignment = Alignment(vertical="center", wrap_text=True)
    sheet.row_dimensions[1].height = 30
    for entry in rows:
        node = nodes.get(entry["ip"])
        analysis = entry.get("analysis")
        analysis_text = entry["actual_analysis"]
        if analysis:
            analysis_text = f"{analysis['summary']} · {grade_label(analysis)}\n{analysis_text}"
        values = [(analysis_text if key == "actual_analysis" else entry.get(key)) or None
                  for key, _, _ in original_fields]
        verdict = ("无历史检测" if view == "archive" else "待检测") if entry["ip"] else "未填 IP"
        details = [None] * (len(audit_fields) - 1)
        if node:
            verdict = node["evaluation"]["label"]
            if view != "archive" and entry["target_region"] != node["target_region"]:
                verdict = "地区已变更，待复测"
            try:
                checked_at = datetime.fromisoformat(node["checked_at"]).replace(tzinfo=None)
            except ValueError:
                checked_at = node["checked_at"]
            info, scam, ping, rdap = (node["sources"][key] for key, _, _ in ROUNDS)
            ippure = normalize_ippure(node["sources"].get("ippure"))
            details = [checked_at,
                       " / ".join(filter(None, (info.get("country"), info.get("asn")))) or STATUS[info["status"]],
                       str(scam["score"]) + " 分" if scam.get("score") is not None else STATUS[scam["status"]],
                       f"{ping['risk_pct']}%（{STATUS[ping['status']]}）" if ping.get("risk_pct") is not None else STATUS[ping["status"]],
                       rdap.get("name") or rdap.get("handle") or STATUS[rdap["status"]],
                       ippure_summary_text(ippure) if ippure else None]
        sheet.append([ILLEGAL_CHARACTERS_RE.sub("", value) if isinstance(value, str) else value
                      for value in values + [verdict] + details])
        row = sheet[sheet.max_row]
        analysis_lines = analysis_text.splitlines()
        wrapped_lines = sum(max(1, (len(line) + 30) // 31) for line in analysis_lines)
        sheet.row_dimensions[sheet.max_row].height = min(260, max(33, 16 * wrapped_lines + 7))
        for cell in row:
            if isinstance(cell.value, str):
                cell.data_type = "s"
            cell.alignment = Alignment(vertical="center", wrap_text=True)
            if isinstance(cell.value, datetime):
                cell.number_format = "yyyy-mm-dd hh:mm"
            col_key = columns[cell.column - 1][0]
            flagged = False
            if isinstance(cell.value, str):
                if col_key == "verdict":
                    flagged = cell.value.startswith("不通过")
                elif col_key != "actual_analysis":
                    flagged = ("风控" in cell.value or cell.value == "IP污染"
                               or cell.value.startswith(("作废", "被弃用")))
            if flagged:
                cell.fill = PatternFill("solid", fgColor="FCE5EA")
            elif sheet.max_row % 2 == 0:
                cell.fill = PatternFill("solid", fgColor="F3F6FC")
    for index, (_, _, width) in enumerate(columns, 1):
        sheet.column_dimensions[get_column_letter(index)].width = width
    sheet.freeze_panes = "B2"
    sheet.auto_filter.ref = sheet.dimensions


def write_retired_google_sheet(sheet, records):
    sheet.title = XLSX_RETIRED_GOOGLE_SHEET
    columns = (
        ("google", "Google 账号", 28),
        ("status", "账号标签", 16),
        ("reason", "原因 / 备注说明", 20),
        ("origin_window_no", "原窗口", 12),
        ("origin_ip", "原静态 IP", 22),
        ("static_region", "区域", 14),
        ("youtube", "YouTube", 16),
        ("tiktok", "TikTok", 22),
        ("instagram", "Instagram", 22),
        ("facebook", "Facebook", 20),
        ("x", "X", 14),
        ("notes", "备注", 30),
        ("retired_at", "记录时间", 24),
    )
    sheet.append([label for _, label, _ in columns])
    for cell in sheet[1]:
        cell.fill = PatternFill("solid", fgColor="8A2B3D")
        cell.font = Font(color="FFFFFF", bold=True)
        cell.alignment = Alignment(vertical="center", wrap_text=True)
    sheet.row_dimensions[1].height = 28
    for entry in records:
        row_values = []
        for key, _, _ in columns:
            val = entry.get(key)
            if isinstance(val, str):
                val = ILLEGAL_CHARACTERS_RE.sub("", val) or None
            row_values.append(val)
        sheet.append(row_values)
        row = sheet[sheet.max_row]
        sheet.row_dimensions[sheet.max_row].height = 24
        for cell in row:
            if isinstance(cell.value, str):
                cell.data_type = "s"
            cell.alignment = Alignment(vertical="center", wrap_text=True)
            col_key = columns[cell.column - 1][0]
            if col_key == "reason" and cell.value:
                cell.fill = PatternFill("solid", fgColor="FCE5EA")
            elif sheet.max_row % 2 == 0:
                cell.fill = PatternFill("solid", fgColor="F3F6FC")
    for index, (_, _, width) in enumerate(columns, 1):
        sheet.column_dimensions[get_column_letter(index)].width = width
    sheet.freeze_panes = "B2"
    sheet.auto_filter.ref = sheet.dimensions


def window_export(data, view=None):
    book = Workbook()
    nodes = {node["ip"]: node for node in data["nodes"]}
    rows = data["windows"]
    retired_google = data.get("retired_google_accounts") or []
    if view:
        write_window_sheet(book.active, rows, nodes, view)
        if view == "archive" and retired_google:
            write_retired_google_sheet(book.create_sheet(), retired_google)
    else:
        working, archive = [], []
        for row in rows:
            (archive if is_archived(row) else working).append(row)
        write_window_sheet(book.active, working, nodes, "working")
        write_window_sheet(book.create_sheet(), archive, nodes, "archive")
        if retired_google:
            write_retired_google_sheet(book.create_sheet(), retired_google)
    audit_sheet = book.create_sheet(XLSX_AUDIT_SHEET)
    audit_sheet.sheet_state = "hidden"
    audit_sheet.append(XLSX_AUDIT_HEADER)
    for ip in dict.fromkeys(entry["ip"] for entry in data["windows"]):
        node = nodes.get(ip)
        if node:
            snapshot = {key: node[key] for key in ("target_region", "checked_at", "sources")}
            encoded = json.dumps(snapshot, ensure_ascii=False, separators=(",", ":"))
            audit_sheet.append([ip, *(encoded[offset:offset + 8000] for offset in range(0, len(encoded), 8000))])
            for cell in audit_sheet[audit_sheet.max_row]:
                cell.data_type = "s"
    buffer = BytesIO()
    book.save(buffer)
    return buffer.getvalue()


def xlsx_windows(book):
    def header_key(value):
        return re.sub(r"[\s\ufeff]+", "", value).casefold() if isinstance(value, str) else ""

    labels = {header_key(label): key for key, label, _ in WINDOW_COLUMNS if key != "actual_analysis"}
    labels.update({"窗口": "window_no", "窗口编号": "window_no", "ip": "ip", "ip地址": "ip",
                   "静态ip地址": "ip", "google账号": "google", "google账户": "google"})
    windows = {}
    has_header = False
    for sheet in book.worksheets:
        if sheet.title in (XLSX_AUDIT_SHEET, XLSX_RETIRED_GOOGLE_SHEET) or sheet.sheet_state != "visible":
            continue
        columns = {}
        for number, row in enumerate(sheet.iter_rows(), 1):
            if not columns:
                if number > 20:
                    break
                matches = [(index, labels[header_key(cell.value)]) for index, cell in enumerate(row)
                           if header_key(cell.value) in labels]
                fields = [key for _, key in matches]
                if "window_no" in fields:
                    if len(fields) != len(set(fields)):
                        raise HTTPException(422, f"「{sheet.title}」第 {number} 行有重复的表头。")
                    columns = dict(matches)
                    has_header = True
                continue
            cells = {key: row[index] for index, key in columns.items() if index < len(row)}
            if not any(cell.value is not None and str(cell.value).strip() for cell in cells.values()):
                continue
            location = f"「{sheet.title}」第 {number} 行"
            values = {}
            for key, cell in cells.items():
                value = cell.value
                if cell.data_type in ("f", "e"):
                    raise HTTPException(422, f"{location} 含公式或错误值，请粘贴为值后再导入。")
                if type(value) is float and value.is_integer():
                    value = int(value)
                if value is not None and type(value) not in (str, int, float):
                    raise HTTPException(422, f"{location} 含日期、布尔值或其他无效数据。")
                values[key] = "" if value is None else str(value).strip()
            if values.get("ip") in ("-", "—", "–"):
                values["ip"] = ""
            number_text = values.get("window_no", "")
            if not re.fullmatch(r"[0-9]{1,12}", number_text) or not 1 <= (window_no := int(number_text)) <= 99999:
                raise HTTPException(422, f"{location} 的窗口编号须为 1–99999 的整数。")
            values["window_no"] = window_no
            try:
                entry = window_payload(WindowInput.model_validate(values))
            except HTTPException as error:
                raise HTTPException(422, f"{location}：{error.detail}") from error
            except ValueError as error:
                raise HTTPException(422, f"{location} 有超出长度限制的字段。") from error
            key = str(window_no)
            if key in windows:
                raise HTTPException(422, f"{location} 的窗口编号 {window_no} 在文件里重复。")
            windows[key] = {field: entry[field] for field in values}
    if not has_header:
        raise HTTPException(422, "找不到窗口表头。请保留「指纹浏览器窗口」或「窗口编号」列。")
    if not windows:
        raise HTTPException(422, "Excel 表里没有可导入的窗口。")
    return windows


def xlsx_audits(book, windows):
    nodes = {}
    if XLSX_AUDIT_SHEET not in book.sheetnames:
        return nodes
    rows = book[XLSX_AUDIT_SHEET].values
    if next(rows, ())[:2] != XLSX_AUDIT_HEADER:
        raise HTTPException(422, "Excel 内的检测数据版本无法识别。")
    bindings = {}
    for entry in windows.values():
        if entry.get("ip") and (entry["ip"] not in bindings or not is_archived(entry)):
            bindings[entry["ip"]] = entry
    for number, row in enumerate(rows, 2):
        if not row:
            continue
        ip, *parts = row
        if not isinstance(ip, str) or ip not in bindings:
            continue
        try:
            snapshot = json.loads("".join(part for part in parts if part is not None))
            if (ip in nodes or not isinstance(snapshot["target_region"], str)
                    or not isinstance(snapshot["checked_at"], str)):
                raise ValueError
            entry = bindings[ip]
            sources = {}
            for service, _, base in ROUNDS:
                source = snapshot["sources"][service]
                if source["status"] not in STATUS:
                    raise ValueError
                sources[service] = {**source, "url": base + ip}
            extra_ippure = normalize_ippure(snapshot["sources"].get("ippure"))
            if extra_ippure:
                sources["ippure"] = extra_ippure
            node = normalize_node({"ip": ip, "network": network_of(ip), "sources": sources,
                                   "target_region": snapshot["target_region"], "checked_at": snapshot["checked_at"],
                                   "device_name": entry.get("device_name", ""),
                                   "accounts": entry.get("google", "") if entry.get("google") != "被弃用" else ""})
            node_analysis(node)
            nodes[ip] = node
        except (KeyError, TypeError, ValueError, AttributeError) as error:
            raise HTTPException(422, f"Excel 内的检测数据第 {number} 行无法识别。") from error
    return nodes


def import_xlsx(payload, name):
    try:
        with ZipFile(BytesIO(payload)) as archive:
            if sum(entry.file_size for entry in archive.infolist()) > 100_000_000:
                raise HTTPException(413, "Excel 解压后的数据过大，请拆分工作簿后再导入。")
        book = load_workbook(BytesIO(payload), read_only=True, keep_links=False)
        try:
            imported = xlsx_windows(book)
            nodes = xlsx_audits(book, imported)
        finally:
            book.close()
    except (BadZipFile, InvalidFileException, OSError, ParseError, KeyError, ValueError, TypeError, RuntimeError) as error:
        raise HTTPException(422, "无法读取 Excel。请用电子表格软件另存为 .xlsx 后再试。") from error

    windows = {key: window_payload(WindowInput.model_validate(entry)) for key, entry in imported.items()}
    with DB_LOCK:
        created = create_ledger(name, {"windows": windows, "nodes": nodes})
    return {"ledger": created, "windows": len(windows), "nodes": len(nodes)}


def md(value):
    if value is None or value == "" or value == []:
        return "未提供"
    if isinstance(value, list):
        value = "、".join(map(str, value))
    return re.sub(r"([\\`*_{}\[\]<>#+|!~])", r"\\\1", " ".join(str(value).split()))


def line_values(**fields):
    return " · ".join(f"{name} {md(value)}" for name, value in fields.items())


def markdown(nodes, include_bindings, single):
    title = "单节点 IP 验收报告" if single else "IP 验收与网段聚集报告"
    groups = subnet_groups(nodes)
    lines = [f"# {title}", "", f"- 生成时间：{now()}",
             f"- 节点数：{len(nodes)} · 网段数：{len(groups)}", "",
             "评分标准 v1.2。RDAP 25 分，IPinfo 25 分，Scamalytics 25 分，Ping0 25 分。"
             "已返回来源的缺失细项计 0 分。整个来源未返回时按已返回来源的权重折算。"
             "近一年跨出目标市场的漂流命中红线最高 45 分。美加邻区互见不按跨区漂流处理。"
             "同一国家多次 ASN 过户最高 75 分。", ""]
    for node in nodes:
        info, scam, ping, rdap = (node["sources"][key] for key, _, _ in ROUNDS)
        ev = node["evaluation"]
        lines += [f"## {node['ip']} · {ev['label']}", "",
                  "- " + line_values(预期地区=node["target_region"], 网段=node["network"], 检测时间=node["checked_at"])]
        analysis = node_analysis(node)
        lines.append(f"- **IP 实际状态** · {md(analysis['summary'])} · {grade_label(analysis)} · {analysis['tier_label']}")
        lines.extend("  - " + md(line) for line in analysis["lines"])
        lines.extend("  - " + md(line) for line in analysis["reasons"])
        if include_bindings:
            lines.append("- " + line_values(绑定手机=node.get("device_name"), 账号=node.get("accounts"),
                                            链路=node.get("protocol_note"), 批次备注=node.get("batch_note")))
        blacklist = scam.get("blacklisted")
        blacklist = "未命中已检查的名单" if blacklist == [] else blacklist
        score = ping.get("risk_pct")
        details = [
            line_values(定位=info.get("country"), 城市=info.get("city"), ASN=info.get("asn"), 运营商=info.get("org"),
                        ASN类型=info.get("asn_type"), Hosting={True: "已检测到", False: "未检测到"}.get(info.get("hosting"))),
            line_values(欺诈分=scam.get("score"), 标签=scam.get("risk"), 地区=scam.get("country"),
                        住宅代理=scam.get("residential_proxy"), 服务器=scam.get("server"), VPN=scam.get("vpn"),
                        公共代理=scam.get("public_proxy"), 名单=blacklist),
            line_values(风控值=f"{score}%" if score is not None else None, 标签=ping.get("risk_label"),
                        原生与广播=ping.get("native_type"), IP类型=ping.get("ip_category"),
                        共享人数=ping.get("shared_users"), 定位=ping.get("location"), 企业=ping.get("company")),
            line_values(登记地区=rdap.get("country"), 注册网段=rdap.get("name"), 注册持有人=rdap.get("holder"),
                        起始地址=rdap.get("start"), 结束地址=rdap.get("end"),
                        Abuse联系人=rdap.get("abuse_name"), Abuse邮箱=rdap.get("abuse_email")),
        ]
        for index, ((key, name, base), detail) in enumerate(zip(ROUNDS, details), 1):
            source = node["sources"][key]
            label = f"第 {index} 项 [{name}]({base + node['ip']}) · {STATUS[source['status']]}"
            evidence = detail if source["status"] in ("ok", "manual") else md(source.get("message"))
            lines.append(f"- **{label}**：{evidence}")
            if source["status"] == "manual":
                lines.append(f"  - 补录时间：{md(source.get('reviewed_at'))}")
                if source.get("latest_check"):
                    lines.append(f"  - 最近自动查询：{md(source['latest_check'])}")
        ippure = normalize_ippure(node["sources"].get("ippure"))
        if ippure:
            ippure_detail = line_values(
                风险系数=f"{ippure['fraud_score']}%" if ippure.get("fraud_score") is not None else None,
                IP类型={True: "住宅 IP", False: "机房 IP"}.get(ippure.get("is_residential")),
                IP来源={True: "广播 IP", False: "原生 IP"}.get(ippure.get("is_broadcast")),
                ASN=ippure.get("asn"),
                运营商=ippure.get("as_organization"),
                定位=ippure.get("location") or ippure.get("country_code"),
                Cloudflare风险=f"{ippure['cf_score']}%" if ippure.get("cf_score") is not None else None,
                备注=ippure.get("note"),
            )
            lines.append(f"- **参考复核 [IPPure]({IPPURE_HOME}) · {STATUS[ippure['status']]}（不计入评分）**：{ippure_detail}")
            if ippure.get("reviewed_at"):
                lines.append(f"  - 复核时间：{md(ippure['reviewed_at'])}")
        for title, items in (("复核原因", ev["issues"]), ("提示", ev["notes"]), ("待补来源", ev["missing"])):
            if items:
                lines.append(f"- **{title}**：{md(items)}")
        lines.append("")
    if not single:
        lines += ["## 网段聚集", "", "IPv4 按 /24 分组，IPv6 按 /64 分组。", ""]
        for network, members in groups.items():
            tag = " · 同网段聚集" if len(members) > 1 else ""
            lines.append(f"- **{network}** · {len(members)} 条{tag}")
            for node in members:
                labels = [node.get("device_name"), node.get("accounts")]
                binding = f" · {md([label for label in labels if label])}" if include_bindings and any(labels) else ""
                lines.append(f"  - {node['ip']}{binding}")
    return "\n".join(lines) + "\n"


@app.middleware("http")
async def local_headers(request: Request, call_next):
    if request.url.path.startswith("/api/") and request.headers.get("X-IP-Auditor") != "1":
        return JSONResponse({"detail": "请通过本机 ipgo 打开该功能。"}, status_code=403)
    scope = REQUEST_LEDGER.set(request.headers.get("X-IPgo-Ledger", ""))
    try:
        response = await call_next(request)
    finally:
        REQUEST_LEDGER.reset(scope)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.exception_handler(RequestValidationError)
async def bad_input(request, exc):
    return JSONResponse({"detail": "输入格式有误，请核对地址、地区代码及字段长度。"}, status_code=422)


def resolve_ledger_id(ledger_id=None):
    with DB_LOCK:
        return ledger_id or current_ledger_id()


def persist_checked_node(ledger_id, ip, node, sources):
    with DB_LOCK:
        if ledger_id not in ledger_index()["names"]:
            raise HTTPException(410, "本轮检测所属台账已删除。")
        data = load_db(ledger_id)
        previous_sources = data["nodes"].get(ip, {}).get("sources", {})
        previous = previous_sources.get("ping0", {})
        if sources["ping0"]["status"] != "ok" and previous.get("status") == "manual":
            latest = sources["ping0"].get("message") or STATUS[sources["ping0"]["status"]]
            sources["ping0"] = {**previous, "latest_check": f"{node['checked_at']} · {latest}"}
        previous_scam = previous_sources.get("scamalytics", {})
        if sources["scamalytics"]["status"] != "ok" and previous_scam.get("status") == "manual":
            latest = sources["scamalytics"].get("message") or STATUS[sources["scamalytics"]["status"]]
            sources["scamalytics"] = {**previous_scam, "latest_check": f"{node['checked_at']} · {latest}"}
        old_rdap, new_rdap = previous_sources.get("rdap", {}), sources["rdap"]
        if new_rdap["status"] != "ok" and old_rdap.get("status") == "manual":
            latest = new_rdap.get("message") or STATUS[new_rdap["status"]]
            sources["rdap"] = {**old_rdap, "latest_check": f"{node['checked_at']} · {latest}"}
        elif (old_rdap.get("allocation_history_date") and new_rdap["status"] == "ok"
                and all(old_rdap.get(key) == new_rdap.get(key) for key in ("registry", "country", "start", "end"))):
            for key in ("allocation_history_date", "allocation_history_source"):
                new_rdap[key] = old_rdap.get(key)
        fresh_ippure = normalize_ippure(sources.get("ippure"))
        previous_ippure = normalize_ippure(previous_sources.get("ippure"))
        if fresh_ippure:
            sources["ippure"] = fresh_ippure
        elif previous_ippure:
            sources["ippure"] = previous_ippure
        node["evaluation"] = evaluate(node)
        data["nodes"][ip] = node
        save_db(data, ledger_id)
    return node


async def check_node(item, ping_browser=None, ledger_id=None, skip_ping0=None):
    ip = canonical_ip(item.ip)
    region = region_code(item.target_region)
    if item.target_region.strip() and not region:
        raise HTTPException(422, "请填写两个英文字母的地区代码，例如 SG。")
    ledger_id = await run_in_threadpool(resolve_ledger_id, ledger_id)
    should_skip_ping0 = item.skip_ping0 if skip_ping0 is None else bool(skip_ping0)
    async with AUDIT_SLOTS:
        sources = await audit_sources(ip, ping_browser, skip_ping0=should_skip_ping0)
        node = {key: value.strip() for key, value in item.model_dump(exclude={"skip_ping0"}).items()}
        node.update(ip=ip, network=network_of(ip), target_region=region, checked_at=now(), sources=sources)
        return await run_in_threadpool(persist_checked_node, ledger_id, ip, node, sources)


@app.post("/api/audit")
async def audit(item: NodeInput):
    global ACTIVE_AUDITS
    if BATCH["status"] == "running":
        raise HTTPException(409, "正在批量检测，请等待本轮完成。")
    ACTIVE_AUDITS += 1
    try:
        return await check_node(item)
    finally:
        ACTIVE_AUDITS -= 1


def batch_items(view, ledger_id=None):
    data = ledger(ledger_id=ledger_id)
    saved = {node["ip"]: node for node in data["nodes"]}
    working = {entry["ip"]: entry for entry in reversed(data["windows"]) if not is_archived(entry)}
    items = {}
    for entry in data["windows"]:
        ip = entry["ip"]
        if not ip or ip in items or is_archived(entry) != (view == "archive"):
            continue
        previous = saved.get(ip, {})
        # One IP has one result. Keep its active binding when an archived window shares it.
        binding = working.get(ip, entry)
        items[ip] = NodeInput(
            ip=ip, target_region=binding["target_region"], device_name=binding.get("device_name", ""),
            accounts=previous.get("accounts") or (binding["google"] if binding["google"] != "被弃用" else ""),
            protocol_note=previous.get("protocol_note", ""), batch_note=previous.get("batch_note", ""),
        )
    return tuple(items.values())


def fresh_batch_item(ledger_id, ip, view):
    with DB_LOCK:
        if ledger_id not in ledger_index()["names"]:
            return None
    for item in batch_items(view, ledger_id):
        if item.ip == ip:
            return item
    return None


async def run_batch(items, view, ledger_id, skip_ping0=False):
    try:
        async with Ping0Browser() as browser:
            for item in items:
                BATCH["current_ip"] = item.ip
                try:
                    latest = await run_in_threadpool(fresh_batch_item, ledger_id, item.ip, view)
                    if latest is not None:
                        node = await check_node(latest, None if skip_ping0 else browser, ledger_id, skip_ping0=skip_ping0)
                        BATCH["saved"] += 1
                        if node["evaluation"]["grading"]["provisional"]:
                            BATCH["incomplete"] += 1
                    else:
                        BATCH["skipped"] += 1
                except Exception as exc:
                    BATCH["failed"] += 1
                    print(f"batch audit: {type(exc).__name__}", file=sys.stderr)
                BATCH["finished"] += 1
    except asyncio.CancelledError:
        BATCH["status"] = "stopped"
        raise
    else:
        BATCH["status"] = "complete"
    finally:
        BATCH["current_ip"] = ""


@app.get("/api/audit/batch")
async def batch_status():
    same_ledger = BATCH.get("ledger_id") == await run_in_threadpool(resolve_ledger_id)
    if same_ledger or BATCH["status"] == "idle":
        return BATCH
    if BATCH["status"] == "running":
        return {**BATCH, "current_ip": "", "other_ledger": True}
    return {"status": "idle"}


@app.post("/api/audit/batch", status_code=202)
async def start_batch(view: WindowView = "working", skip_ping0: bool = False):
    global BATCH_TASK
    ledger_id = await run_in_threadpool(resolve_ledger_id)
    if BATCH["status"] == "running":
        if BATCH["view"] != view or BATCH.get("ledger_id") != ledger_id:
            raise HTTPException(409, "另一组窗口正在检测，请等待本轮完成。")
        return BATCH
    if ACTIVE_AUDITS > 0:
        raise HTTPException(409, "正在执行单节点检测，请等待完成后再批量检测。")
    items = await run_in_threadpool(batch_items, view, ledger_id)
    if not items:
        raise HTTPException(422, "当前列表里还没有可检测的 IP。")
    BATCH.update(status="running", view=view, ledger_id=ledger_id, total=len(items), finished=0, saved=0, failed=0, skipped=0, incomplete=0,
                 current_ip="")
    BATCH_TASK = asyncio.create_task(run_batch(items, view, ledger_id, skip_ping0=skip_ping0))
    return BATCH


@app.post("/api/audit/batch/stop")
async def stop_batch():
    ledger_id = await run_in_threadpool(resolve_ledger_id)
    if BATCH["status"] != "running" or not BATCH_TASK or BATCH_TASK.done():
        return BATCH
    if BATCH.get("ledger_id") != ledger_id:
        raise HTTPException(409, "另一份台账正在批量检测，请切换到该台账后再停止。")
    BATCH_TASK.cancel()
    await asyncio.gather(BATCH_TASK, return_exceptions=True)
    return BATCH


@app.patch("/api/nodes/{ip}/ping0")
def supplement(ip: str, item: ManualPing):
    ip = canonical_ip(ip)
    with DB_LOCK:
        data = load_db()
        if ip not in data["nodes"]:
            raise HTTPException(404, "台账里找不到这条记录。")
        node = normalize_node(data["nodes"][ip])
        previous = node["sources"]["ping0"]
        if previous["status"] == "ok":
            raise HTTPException(409, "这条记录已有 Ping0 自动查询结果。")
        fields = {key: previous[key] for key in ManualPing.model_fields if key in previous}
        fields.update(item.model_dump(exclude_unset=True))
        node["sources"]["ping0"] = result("manual", "已在原站核对后补录。",
                                         reviewed_at=now(), url=ROUNDS[2][2] + ip, **fields)
        node["evaluation"] = evaluate(node)
        data["nodes"][ip] = node
        save_db(data)
    return node


@app.patch("/api/nodes/{ip}/scamalytics")
def supplement_scamalytics(ip: str, item: ManualScamalytics):
    ip = canonical_ip(ip)
    with DB_LOCK:
        data = load_db()
        if ip not in data["nodes"]:
            raise HTTPException(404, "台账里找不到这条记录。")
        node = normalize_node(data["nodes"][ip])
        previous = node["sources"]["scamalytics"]
        if previous["status"] == "ok":
            raise HTTPException(409, "这条记录已有 Scamalytics 自动查询结果。")
        risk_label = item.risk.strip() or (
            "Low Risk" if item.score <= 25 else "Medium Risk" if item.score <= 50 else "High Risk"
        )
        checked = {name: bool(item.blacklisted) for name in BLACKLISTS}
        node["sources"]["scamalytics"] = result(
            "manual", "已在原站核对后补录。",
            reviewed_at=now(), url=ROUNDS[1][2] + ip,
            score=item.score,
            risk=risk_label,
            country=region_code(item.country),
            server=item.server,
            residential_proxy=item.residential_proxy,
            vpn=item.vpn,
            public_proxy=item.public_proxy,
            web_proxy=item.web_proxy,
            tor=item.tor,
            blacklist_checks=checked,
            blacklisted=["manual"] if item.blacklisted else [],
        )
        node["evaluation"] = evaluate(node)
        data["nodes"][ip] = node
        save_db(data)
    return node


@app.patch("/api/nodes/{ip}/rdap")
def supplement_rdap(ip: str, item: ManualRDAP):
    ip = canonical_ip(ip)
    raw_text = item.raw_json.strip()
    if raw_text:
        try:
            payload = json.loads(raw_text)
        except ValueError as error:
            raise HTTPException(422, "粘贴的不是有效的 RDAP JSON，请在原站全选复制完整 JSON。") from error
        if not isinstance(payload, dict):
            raise HTTPException(422, "RDAP JSON 根节点应为对象。")
        parsed = rdap_data(payload, ip)
        if parsed["status"] != "ok":
            raise HTTPException(422, parsed.get("message") or "无法从该 JSON 解析出匹配当前 IP 的 RDAP 信息。")
        record = {
            **parsed,
            "status": "manual",
            "message": "已粘贴 RDAP 原站数据补录。",
            "reviewed_at": now(),
            "url": ROUNDS[3][2] + ip,
        }
    else:
        country = region_code(item.country)
        registry = item.registry.strip().upper()
        name = item.name.strip()
        holder = item.holder.strip()
        holder_addr = item.holder_address.strip()
        abuse_email = item.abuse_email.strip()
        desc = item.network_description.strip()
        if not any((country, registry, name, holder)):
            raise HTTPException(422, "请粘贴 RDAP 原始 JSON，或至少填写登记地区、注册局、网段名称、持有人中的一项。")
        addr_regs = sorted(address_regions(holder_addr)) if holder_addr else []
        record = result(
            "manual", "已在 RDAP 原站核对后补录。",
            reviewed_at=now(), url=ROUNDS[3][2] + ip,
            country=country, registry=registry, name=name, holder=holder,
            holder_address=holder_addr, contact_address="",
            abuse_email=abuse_email, network_description=desc,
            address_regions=addr_regs, phone_codes=[], abuse_verified=bool(abuse_email),
        )
    with DB_LOCK:
        data = load_db()
        if ip not in data["nodes"]:
            raise HTTPException(404, "台账里找不到这条记录。")
        node = normalize_node(data["nodes"][ip])
        if node["sources"]["rdap"]["status"] == "ok":
            raise HTTPException(409, "这条记录已有 RDAP 自动查询结果。")
        node["sources"]["rdap"] = record
        node["evaluation"] = evaluate(node)
        data["nodes"][ip] = node
        save_db(data)
    return node


@app.patch("/api/nodes/{ip}/ippure")
def supplement_ippure(ip: str, item: ManualIPPure):
    ip = canonical_ip(ip)
    if (item.fraud_score is None and item.is_residential is None and item.is_broadcast is None
            and item.cf_score is None and not item.note.strip()):
        raise HTTPException(422, "请至少填写 IPPure 风险系数、IP 类型、原生/广播、Cloudflare 风险或备注中的一项。")
    with DB_LOCK:
        data = load_db()
        if ip not in data["nodes"]:
            raise HTTPException(404, "台账里找不到这条记录。")
        node = normalize_node(data["nodes"][ip])
        node["sources"]["ippure"] = result(
            "manual", "已在 IPPure 原站核对后补录。",
            url=IPPURE_HOME,
            reviewed_at=now(),
            fraud_score=item.fraud_score,
            is_residential=item.is_residential,
            is_broadcast=item.is_broadcast,
            human_pct=item.human_pct,
            bot_pct=item.bot_pct,
            asn=normalize_asn_text(item.asn),
            as_organization=item.as_organization.strip(),
            country_code=region_code(item.country_code),
            location=item.location.strip(),
            timezone="",
            cf_score=item.cf_score,
            note=item.note.strip(),
        )
        node["evaluation"] = evaluate(node)
        data["nodes"][ip] = node
        save_db(data)
    return node


@app.delete("/api/nodes/{ip}/ippure")
def clear_ippure(ip: str):
    ip = canonical_ip(ip)
    with DB_LOCK:
        data = load_db()
        if ip not in data["nodes"]:
            raise HTTPException(404, "台账里找不到这条记录。")
        node = normalize_node(data["nodes"][ip])
        if node["sources"].pop("ippure", None) is not None:
            node["evaluation"] = evaluate(node)
            data["nodes"][ip] = node
            save_db(data)
    return node


@app.post("/api/ippure/exit")
async def check_ippure_exit():
    ledger_id = await run_in_threadpool(resolve_ledger_id)
    ip, ippure = await fetch_ippure_exit()

    def sync_to_ledger():
        with DB_LOCK:
            if ledger_id not in ledger_index()["names"]:
                raise HTTPException(410, "当前台账已删除，请刷新后重试。")
            data = load_db(ledger_id)
            matched_entries = [
                entry for entry in data.get("windows", {}).values()
                if entry.get("ip") == ip
            ]
            matched_windows = sorted(entry["window_no"] for entry in matched_entries)
            suggested_region = next(
                (window_region(entry.get("static_region", "")) for entry in matched_entries
                 if window_region(entry.get("static_region", ""))),
                ippure.get("country_code", ""),
            )
            if ip in data["nodes"]:
                node = normalize_node(data["nodes"][ip])
                node["sources"]["ippure"] = ippure
                node["evaluation"] = evaluate(node)
                data["nodes"][ip] = node
                save_db(data, ledger_id)
                return {"ip": ip, "ippure": ippure, "synced": True, "in_nodes": True,
                        "matched_windows": matched_windows, "suggested_region": suggested_region, "node": node}
            return {"ip": ip, "ippure": ippure, "synced": False, "in_nodes": False,
                    "matched_windows": matched_windows, "suggested_region": suggested_region, "node": None}

    return await run_in_threadpool(sync_to_ledger)


async def lookup_leaked_ip_meta(ips):
    if not ips:
        return {}
    out = {}
    async with httpx.AsyncClient(timeout=6.0, follow_redirects=True, max_redirects=5) as client:
        results = await asyncio.gather(*(fetch_ipinfo(client, ip) for ip in ips[:3]), return_exceptions=True)
    for ip, res in zip(ips[:3], results):
        if isinstance(res, dict) and res.get("status") == "ok":
            out[ip] = res
    return out


@app.post("/api/leak/check")
async def run_leak_check(item: LeakCheckInput):
    exit_ip = ""
    if item.exit_ip:
        try:
            exit_ip = canonical_ip(item.exit_ip)
        except HTTPException:
            exit_ip = item.exit_ip.strip()
    exit_country = region_code(item.exit_country)
    leaked_candidates = []
    for raw in item.webrtc_public_ips[:8]:
        try:
            norm = canonical_ip(str(raw))
            if norm != exit_ip and norm not in leaked_candidates:
                leaked_candidates.append(norm)
        except HTTPException:
            continue

    browser_dns = []
    if item.dns_servers is not None:
        for raw in item.dns_servers:
            norm = normalize_dns_server_item(raw)
            if norm:
                browser_dns.append(norm)

    if browser_dns:
        dns_servers = browser_dns
        dns_source = "browser"
        ip_meta = await lookup_leaked_ip_meta(leaked_candidates)
    else:
        dns_servers, ip_meta = await asyncio.gather(fetch_dns_leak_servers(), lookup_leaked_ip_meta(leaked_candidates))
        dns_source = "system"

    if exit_ip and not exit_country:
        exit_meta = await lookup_leaked_ip_meta([exit_ip])
        exit_country = region_code((exit_meta.get(exit_ip) or {}).get("country"))

    return summarize_leak_check(
        exit_ip=exit_ip,
        exit_country=exit_country,
        dns_servers=dns_servers,
        webrtc_public_ips=item.webrtc_public_ips,
        webrtc_private_ips=item.webrtc_private_ips,
        webrtc_error=item.webrtc_error,
        ip_meta=ip_meta,
        expected_ip=item.expected_ip,
        browser_env=item.browser_env,
        browser_timezone=item.browser_timezone,
        browser_language=item.browser_language,
        dns_source=dns_source,
    )


class WindowBrowserLeakInput(BaseModel):
    exit_ip: str = Field(default="", max_length=80)
    exit_country: str = Field(default="", max_length=12)
    browser_env: str = Field(default="", max_length=120)
    browser_timezone: str = Field(default="", max_length=80)
    browser_language: str = Field(default="", max_length=40)
    dns_servers: list[dict] = Field(default_factory=list, max_length=60)
    webrtc_public_ips: list[str] = Field(default_factory=list, max_length=20)
    webrtc_private_ips: list[str] = Field(default_factory=list, max_length=20)
    webrtc_error: str = Field(default="", max_length=240)


@app.post("/api/windows/{window_ref}/leak-check/browser")
async def save_window_leak_from_browser(window_ref: str, item: WindowBrowserLeakInput):
    with DB_LOCK:
        ledger_id = current_ledger_id()
        windows = load_db(ledger_id).get("windows", {})
        key = resolve_window_key(windows, window_ref)
        win = windows.get(key) if key else None
        if win is None:
            raise HTTPException(404, "台账里找不到这个窗口。")
        win_copy = copy.deepcopy(win)
    number = win_copy["window_no"]

    exit_ip = ""
    if item.exit_ip:
        try:
            exit_ip = canonical_ip(item.exit_ip)
        except HTTPException:
            exit_ip = item.exit_ip.strip()
    exit_country = region_code(item.exit_country) or window_region(win_copy.get("static_region", ""))
    dns_servers = [s for raw in item.dns_servers if (s := normalize_dns_server_item(raw))]
    leaked_candidates = []
    for raw in item.webrtc_public_ips[:8]:
        try:
            norm = canonical_ip(str(raw))
            if norm != exit_ip and norm not in leaked_candidates:
                leaked_candidates.append(norm)
        except HTTPException:
            continue
    ip_meta = await lookup_leaked_ip_meta(leaked_candidates)
    if exit_ip and not exit_country:
        em = await lookup_leaked_ip_meta([exit_ip])
        exit_country = region_code((em.get(exit_ip) or {}).get("country"))

    report = summarize_leak_check(
        exit_ip=exit_ip,
        exit_country=exit_country,
        dns_servers=dns_servers,
        webrtc_public_ips=item.webrtc_public_ips,
        webrtc_private_ips=item.webrtc_private_ips,
        webrtc_error=item.webrtc_error,
        ip_meta=ip_meta,
        expected_ip=win_copy.get("ip", ""),
        browser_env=item.browser_env or f"指纹浏览器窗口 #{number}",
        browser_timezone=item.browser_timezone,
        browser_language=item.browser_language,
        dns_source="browser",
    )
    with DB_LOCK:
        if ledger_id not in ledger_index()["names"]:
            raise HTTPException(410, "该台账已删除，请刷新后切换台账。")
        data = load_db(ledger_id)
        target_win = data.get("windows", {}).get(key)
        if target_win is not None:
            target_win["leak_check"] = {
                "checked_at": report["checked_at"],
                "browser_env": report["browser_env"],
                "browser_timezone": report["browser_timezone"],
                "exit_ip": report["exit_ip"],
                "expected_ip": report["expected_ip"],
                "exit_ip_match": report["exit_ip_match"],
                "overall_verdict": report["overall_verdict"],
                "overall_label": report["overall_label"],
                "webrtc": report["webrtc"],
                "dns": report["dns"],
            }
            save_db(data, ledger_id)
    return {"window_no": number, **report}


@app.post("/api/windows/{window_ref}/leak-check")
async def check_window_leak_via_bitbrowser(window_ref: str):
    with DB_LOCK:
        ledger_id = current_ledger_id()
        windows = load_db(ledger_id).get("windows", {})
        key = resolve_window_key(windows, window_ref)
        win = windows.get(key) if key else None
        if win is None:
            raise HTTPException(404, "台账里找不到这个窗口。")
        win_copy = copy.deepcopy(win)
    number = win_copy["window_no"]

    probed = await probe_bitbrowser_window(win_copy)
    probe = probed["probe"]
    ipp_parsed = probed["ippure_parsed"]
    exit_ip = (ipp_parsed[0] if ipp_parsed else "") or str(probe.get("exit_ip") or "").strip()
    if exit_ip:
        try:
            exit_ip = canonical_ip(exit_ip)
        except HTTPException:
            pass
    exit_country = (ipp_parsed[1].get("country_code") if ipp_parsed else "") or window_region(win_copy.get("static_region", ""))
    dns_servers = [s for raw in (probe.get("dns_servers") or []) if (s := normalize_dns_server_item(raw))]
    webrtc_pub = probe.get("webrtc_public_ips") or []
    leaked_candidates = []
    for raw in webrtc_pub[:8]:
        try:
            norm = canonical_ip(str(raw))
            if norm != exit_ip and norm not in leaked_candidates:
                leaked_candidates.append(norm)
        except HTTPException:
            continue
    ip_meta = await lookup_leaked_ip_meta(leaked_candidates)
    report = summarize_leak_check(
        exit_ip=exit_ip,
        exit_country=exit_country,
        dns_servers=dns_servers,
        webrtc_public_ips=webrtc_pub,
        webrtc_private_ips=probe.get("webrtc_private_ips") or [],
        webrtc_error=str(probe.get("webrtc_error") or ""),
        ip_meta=ip_meta,
        expected_ip=win_copy.get("ip", ""),
        browser_env=f"比特浏览器窗口 #{number}（{probed['profile_name']}）",
        browser_timezone=str(probe.get("timezone") or ""),
        browser_language=str(probe.get("language") or ""),
        dns_source="bitbrowser",
    )
    if ipp_parsed:
        report["ippure"] = ipp_parsed[1]

    with DB_LOCK:
        if ledger_id not in ledger_index()["names"]:
            raise HTTPException(410, "该台账已删除，请刷新后切换台账。")
        data = load_db(ledger_id)
        target_win = data.get("windows", {}).get(key)
        if target_win is not None:
            target_win["leak_check"] = {
                "checked_at": report["checked_at"],
                "browser_env": report["browser_env"],
                "browser_timezone": report["browser_timezone"],
                "exit_ip": report["exit_ip"],
                "expected_ip": report["expected_ip"],
                "exit_ip_match": report["exit_ip_match"],
                "overall_verdict": report["overall_verdict"],
                "overall_label": report["overall_label"],
                "webrtc": report["webrtc"],
                "dns": report["dns"],
                **({"ippure": report["ippure"]} if ipp_parsed else {}),
            }
            if ipp_parsed and exit_ip in data.get("nodes", {}):
                node = normalize_node(data["nodes"][exit_ip])
                node["sources"]["ippure"] = ipp_parsed[1]
                node["evaluation"] = evaluate(node)
                data["nodes"][exit_ip] = node
            save_db(data, ledger_id)
    return {"window_no": number, **report}


@app.delete("/api/nodes/{ip}")
def delete_node(ip: str):
    ip = canonical_ip(ip)
    with DB_LOCK:
        data = load_db()
        if data["nodes"].pop(ip, None) is not None:
            save_db(data)
    return Response(status_code=204)


@app.get("/api/nodes")
def list_nodes(view: Optional[WindowView] = None):
    return ledger(view)


def store_window(item, editing, original_ref=None):
    entry = window_payload(item)
    with DB_LOCK:
        ledger_id = current_ledger_id()
        windows = load_db(ledger_id).get("windows", {})
        if not editing:
            if window_conflict(windows, entry):
                raise HTTPException(409, "这个窗口编号已存在，请编辑原来的记录（或填写不同的指纹浏览器名字以区分）。")
            old_key = None
            old_number = entry["window_no"]
            candidate_key = str(entry["window_no"])
            new_key = candidate_key if candidate_key not in windows else str(uuid4())
        else:
            old_key = resolve_window_key(windows, original_ref)
            if old_key is None or old_key not in windows:
                raise HTTPException(404, "台账里找不到这个窗口。")
            old_number = windows[old_key].get("window_no", entry["window_no"])
            if window_conflict(windows, entry, exclude_key=old_key):
                raise HTTPException(409, f"窗口编号 {entry['window_no']} 已存在，请换一个编号。")
            candidate_key = str(entry["window_no"])
            if re.fullmatch(r"[0-9]{1,5}", old_key) and entry["window_no"] != old_number and candidate_key not in windows:
                new_key = candidate_key
            else:
                new_key = old_key
    renaming_key = editing and old_key != new_key
    old_kc = window_keychain_arg(old_key) if editing else None
    new_kc = window_keychain_arg(new_key)
    previous_credentials = None
    old_credentials = None
    credentials_changed = False
    if renaming_key:
        old_credentials = keychain_credentials(old_kc, ledger_id=ledger_id)
        target_credentials = item.credentials if item.credentials is not None else old_credentials
        previous_credentials = keychain_credentials(new_kc, ledger_id=ledger_id)
        if target_credentials != previous_credentials:
            keychain_credentials(new_kc, target_credentials, ledger_id)
            credentials_changed = True
    elif item.credentials is not None:
        previous_credentials = keychain_credentials(new_kc, ledger_id=ledger_id)
        if item.credentials != previous_credentials:
            keychain_credentials(new_kc, item.credentials, ledger_id)
            credentials_changed = True
    try:
        with DB_LOCK:
            if ledger_id not in ledger_index()["names"]:
                raise HTTPException(410, "该台账已删除，请刷新后切换台账。")
            data = load_db(ledger_id)
            windows = data.setdefault("windows", {})
            if not editing and (new_key in windows or window_conflict(windows, entry)):
                raise HTTPException(409, "这个窗口编号已存在，请编辑原来的记录（或填写不同的指纹浏览器名字以区分）。")
            if editing and old_key not in windows:
                raise HTTPException(404, "台账里找不到这个窗口。")
            if editing and window_conflict(windows, entry, exclude_key=old_key):
                raise HTTPException(409, f"窗口编号 {entry['window_no']} 已存在，请换一个编号。")
            if renaming_key and new_key in windows:
                raise HTTPException(409, f"窗口编号 {entry['window_no']} 已存在，请换一个编号。")
            base_row = windows.pop(old_key) if renaming_key else windows.get(new_key, {})
            windows[new_key] = {**base_row, **entry}
            save_db(data, ledger_id)
    except HTTPException:
        if credentials_changed:
            try:
                keychain_credentials(new_kc, previous_credentials, ledger_id)
            except HTTPException:
                pass
        raise
    if renaming_key and old_credentials is not None and any(old_credentials.model_dump().values()):
        try:
            keychain_credentials(old_kc, GoogleCredentials(), ledger_id)
        except HTTPException:
            pass
    return {**entry, "id": new_key, "archived": is_archived(entry), "previous_window_no": old_number}


@app.post("/api/windows", status_code=201)
def create_window(item: WindowInput):
    return store_window(item, editing=False)


@app.put("/api/windows/{window_ref}")
def edit_window(window_ref: str, item: WindowInput):
    return store_window(item, editing=True, original_ref=window_ref)


@app.get("/api/windows/{window_ref}/credentials")
def read_window_credentials(window_ref: str):
    with DB_LOCK:
        ledger_id = current_ledger_id()
        windows = load_db(ledger_id).get("windows", {})
        key = resolve_window_key(windows, window_ref)
        if key is None:
            raise HTTPException(404, "台账里找不到这个窗口。")
    return keychain_credentials(window_keychain_arg(key), ledger_id=ledger_id)


@app.post("/api/windows/{window_ref}/retire-google", status_code=201)
def retire_window_google(window_ref: str, item: RetireWindowGoogleInput):
    with DB_LOCK:
        ledger_id = current_ledger_id()
        windows = load_db(ledger_id).get("windows", {})
        key = resolve_window_key(windows, window_ref)
        win = windows.get(key) if key else None
        if win is None:
            raise HTTPException(404, "台账里找不到这个窗口。")
        google_name = (item.google_override or win.get("google") or "").strip()
        if not google_name:
            raise HTTPException(422, "这个窗口还没有填写 Google 账号。")
    kc_arg = window_keychain_arg(key)
    old_creds = keychain_credentials(kc_arg, ledger_id=ledger_id)
    target_creds = item.credentials if item.credentials is not None else old_creds
    record_id = str(uuid4())
    retired_creds_written = False
    if any(target_creds.model_dump().values()):
        retired_google_credentials(record_id, target_creds, ledger_id)
        retired_creds_written = True
    try:
        with DB_LOCK:
            if ledger_id not in ledger_index()["names"]:
                raise HTTPException(410, "该台账已删除，请刷新后切换台账。")
            data = load_db(ledger_id)
            windows = data.setdefault("windows", {})
            win = windows.get(key)
            if win is None:
                raise HTTPException(404, "台账里找不到这个窗口。")
            number = win.get("window_no")
            google_name = (item.google_override or win.get("google") or "").strip()
            if not google_name:
                raise HTTPException(422, "这个窗口还没有填写 Google 账号。")
            status_val = normalize_google_status(item.status, default="封号")
            record = retired_google_payload(
                RetiredGoogleInput(
                    google=google_name,
                    status=status_val,
                    reason=(item.reason or "").strip() or status_val,
                    browser_name=win.get("browser_name", ""),
                    origin_window_no=number,
                    origin_ip=win.get("ip", ""),
                    static_region=win.get("static_region", ""),
                    youtube=win.get("youtube", ""),
                    tiktok=win.get("tiktok", ""),
                    instagram=win.get("instagram", ""),
                    facebook=win.get("facebook", ""),
                    x=win.get("x", ""),
                    notes=(item.notes or "").strip(),
                    retired_at=now(),
                ),
                record_id,
            )
            data.setdefault("retired_google_accounts", {})[record_id] = record
            win["google"] = ""
            win["google_status"] = ""
            if item.clear_social:
                for col in ("youtube", "tiktok", "instagram", "facebook", "x"):
                    win[col] = ""
                if isinstance(win.get("publisher_sync"), dict) and isinstance(win["publisher_sync"].get("platforms"), dict):
                    win["publisher_sync"]["platforms"] = {}
            save_db(data, ledger_id)
            updated_window = {**win, "id": key}
    except HTTPException:
        if retired_creds_written:
            try:
                retired_google_credentials(record_id, GoogleCredentials(), ledger_id)
            except HTTPException:
                pass
        raise
    if any(old_creds.model_dump().values()):
        try:
            keychain_credentials(kc_arg, GoogleCredentials(), ledger_id)
        except HTTPException:
            pass
    return {"retired": record, "window": updated_window}


def store_retired_google(item, record_id=None):
    editing = record_id is not None
    target_id = record_id.strip().lower() if editing else str(uuid4())
    if editing:
        retired_google_keychain_key(target_id)
    with DB_LOCK:
        ledger_id = current_ledger_id()
        existing = load_db(ledger_id).get("retired_google_accounts", {}).get(target_id)
        if editing and existing is None:
            raise HTTPException(404, "找不到该作废谷歌账号记录。")
    entry = retired_google_payload(item, target_id, existing=existing)
    previous_credentials = None
    credentials_changed = False
    if item.credentials is not None:
        previous_credentials = retired_google_credentials(target_id, ledger_id=ledger_id)
        if item.credentials != previous_credentials:
            retired_google_credentials(target_id, item.credentials, ledger_id)
            credentials_changed = True
    try:
        with DB_LOCK:
            if ledger_id not in ledger_index()["names"]:
                raise HTTPException(410, "该台账已删除，请刷新后切换台账。")
            data = load_db(ledger_id)
            bucket = data.setdefault("retired_google_accounts", {})
            if editing and target_id not in bucket:
                raise HTTPException(404, "找不到该作废谷歌账号记录。")
            bucket[target_id] = entry
            save_db(data, ledger_id)
    except HTTPException:
        if credentials_changed:
            try:
                retired_google_credentials(target_id, previous_credentials, ledger_id)
            except HTTPException:
                pass
        raise
    return entry


@app.get("/api/retired-google")
def list_retired_google():
    with DB_LOCK:
        data = load_db()
    items = sorted(
        (entry for entry in data.get("retired_google_accounts", {}).values() if isinstance(entry, dict)),
        key=lambda entry: entry.get("retired_at", ""),
        reverse=True,
    )
    return {"items": items}


@app.post("/api/retired-google", status_code=201)
def create_retired_google(item: RetiredGoogleInput):
    return store_retired_google(item)


@app.put("/api/retired-google/{record_id}")
def edit_retired_google(record_id: str, item: RetiredGoogleInput):
    return store_retired_google(item, record_id=record_id)


@app.delete("/api/retired-google/{record_id}", status_code=204)
def delete_retired_google(record_id: str):
    cleaned = record_id.strip().lower()
    retired_google_keychain_key(cleaned)
    with DB_LOCK:
        ledger_id = current_ledger_id()
        data = load_db(ledger_id)
        removed = data.get("retired_google_accounts", {}).pop(cleaned, None)
        if removed is None:
            raise HTTPException(404, "找不到该作废谷歌账号记录。")
        save_db(data, ledger_id)
    try:
        retired_google_credentials(cleaned, GoogleCredentials(), ledger_id)
    except HTTPException:
        pass
    return Response(status_code=204)


@app.patch("/api/windows/{window_ref}/google-status")
def patch_window_google_status(window_ref: str, item: GoogleStatusPatch):
    with DB_LOCK:
        ledger_id = current_ledger_id()
        data = load_db(ledger_id)
        windows = data.get("windows", {})
        key = resolve_window_key(windows, window_ref)
        win = windows.get(key) if key else None
        if win is None:
            raise HTTPException(404, "台账里找不到这个窗口。")
        if not str(win.get("google") or "").strip():
            raise HTTPException(422, "该窗口尚未绑定 Google 账号。")
        win["google_status"] = item.status
        save_db(data, ledger_id)
    return {"id": key, "window_no": win["window_no"], "google": win["google"], "google_status": item.status}


@app.patch("/api/retired-google/{record_id}/status")
def patch_retired_google_status(record_id: str, item: GoogleStatusPatch):
    cleaned = record_id.strip().lower()
    retired_google_keychain_key(cleaned)
    with DB_LOCK:
        ledger_id = current_ledger_id()
        data = load_db(ledger_id)
        rec = data.get("retired_google_accounts", {}).get(cleaned)
        if rec is None:
            raise HTTPException(404, "找不到该 Google 账号记录。")
        rec["status"] = item.status
        save_db(data, ledger_id)
    return rec


@app.get("/api/retired-google/{record_id}/credentials")
def read_retired_google_credentials(record_id: str):
    cleaned = record_id.strip().lower()
    retired_google_keychain_key(cleaned)
    with DB_LOCK:
        ledger_id = current_ledger_id()
        if cleaned not in load_db(ledger_id).get("retired_google_accounts", {}):
            raise HTTPException(404, "找不到该作废谷歌账号记录。")
    return retired_google_credentials(cleaned, ledger_id=ledger_id)


@app.post("/api/windows/{window_ref}/publisher-sync")
def sync_window_from_publisher(window_ref: str, item: PublisherSyncUpdate):
    allowed_platforms = ("youtube", "tiktok", "instagram", "facebook", "x")
    with DB_LOCK:
        ledger_id = current_ledger_id()
        data = load_db(ledger_id)
        windows = data.get("windows", {})
        key = resolve_window_key(windows, window_ref)
        entry = windows.get(key) if key else None
        if entry is None:
            raise HTTPException(404, "台账里找不到这个窗口。")
        number = entry["window_no"]
        current = entry.get("publisher_sync") if isinstance(entry.get("publisher_sync"), dict) else {}
        sync = {**current, "updated_at": now()}
        if item.bitbrowser_id is not None:
            sync["bitbrowser_id"] = item.bitbrowser_id.strip()
        if item.bitbrowser_name is not None:
            sync["bitbrowser_name"] = item.bitbrowser_name.strip()
        if item.bitbrowser_seq is not None:
            sync["bitbrowser_seq"] = item.bitbrowser_seq
        platforms = dict(sync.get("platforms") or {}) if isinstance(sync.get("platforms"), dict) else {}
        for platform, patch in item.platforms.items():
            if platform not in allowed_platforms:
                continue
            existing = dict(platforms.get(platform) or {}) if isinstance(platforms.get(platform), dict) else {}
            dumped = patch.model_dump(exclude_unset=True)
            for key, val in dumped.items():
                if isinstance(val, str):
                    val = val.strip()
                    if val or key == "last_error":
                        existing[key] = val
                elif val is not None:
                    existing[key] = val
            if dumped.get("status") == "ready" and "last_error" not in dumped:
                existing["last_error"] = ""
            existing["updated_at"] = now()
            platforms[platform] = existing
        sync["platforms"] = platforms
        entry["publisher_sync"] = sync
        save_db(data, ledger_id)
        return {"window_no": number, "publisher_sync": sync}


def parse_backup(payload):
    try:
        document = json.loads(payload)
        if document["version"] != 1:
            raise ValueError
        data = document["ledger"]
        if not isinstance(data["nodes"], dict) or not isinstance(data["windows"], dict):
            raise ValueError
        for key, row in data["windows"].items():
            checked = window_payload(WindowInput.model_validate(row))
            if key != str(checked["window_no"]) and not RETIRED_GOOGLE_ID_RE.fullmatch(str(key).strip().lower()):
                raise ValueError
            row.pop("credentials", None)
            row.update(checked)
        for key, node in list(data["nodes"].items()):
            if key != canonical_ip(node["ip"]) or not isinstance(node["checked_at"], str):
                raise ValueError
            if not isinstance(node["target_region"], str):
                raise ValueError
            checked = normalize_node(node)
            if checked["network"] != network_of(key):
                raise ValueError
            for service, _, _ in ROUNDS:
                if checked["sources"][service]["status"] not in STATUS:
                    raise ValueError
            if "ippure" in checked["sources"]:
                cleaned_ippure = normalize_ippure(checked["sources"]["ippure"])
                if not cleaned_ippure:
                    raise ValueError
                checked["sources"]["ippure"] = cleaned_ippure
            node_analysis(checked)
            data["nodes"][key] = checked
        private = {key: GoogleCredentials.model_validate(value) for key, value in document["credentials"].items()}
        if not private.keys() <= data["windows"].keys():
            raise ValueError
        retired_raw = data.get("retired_google_accounts", {})
        if not isinstance(retired_raw, dict):
            raise ValueError
        retired_clean = {}
        for key, row in retired_raw.items():
            cleaned_id = str(key).strip().lower()
            retired_google_keychain_key(cleaned_id)
            retired_clean[cleaned_id] = retired_google_payload(RetiredGoogleInput.model_validate(row), cleaned_id)
        if retired_clean:
            data["retired_google_accounts"] = retired_clean
        retired_creds_raw = document.get("retired_google_credentials", {})
        if not isinstance(retired_creds_raw, dict):
            raise ValueError
        retired_private = {
            str(key).strip().lower(): GoogleCredentials.model_validate(value)
            for key, value in retired_creds_raw.items()
        }
        if not retired_private.keys() <= set(retired_clean.keys()):
            raise ValueError
        if retired_private:
            data["_retired_google_credentials"] = retired_private
        return data, private
    except (KeyError, TypeError, ValueError, AttributeError, HTTPException):
        raise HTTPException(422, "备份中的台账格式无法识别。")


@app.post("/api/backup/export")
def export_backup(item: BackupPassphrase):
    with DB_LOCK:
        ledger_id = current_ledger_id()
        data = copy.deepcopy(load_db(ledger_id))
    data.setdefault("windows", {})
    private = {}
    for key in data["windows"]:
        if not re.fullmatch(r"[0-9]{1,5}", str(key)) and not RETIRED_GOOGLE_ID_RE.fullmatch(str(key).strip().lower()):
            continue
        fields = keychain_credentials(window_keychain_arg(key), ledger_id=ledger_id).model_dump()
        if any(fields.values()):
            private[key] = fields
    retired_private = {}
    for record_id in data.get("retired_google_accounts", {}):
        if not RETIRED_GOOGLE_ID_RE.fullmatch(str(record_id).strip().lower()):
            continue
        fields = retired_google_credentials(record_id, ledger_id=ledger_id).model_dump()
        if any(fields.values()):
            retired_private[record_id] = fields
    payload = {"version": 1, "ledger": data, "credentials": private}
    if retired_private:
        payload["retired_google_credentials"] = retired_private
    snapshot = json.dumps(payload, ensure_ascii=False).encode()
    encrypted = backup_crypto("seal", snapshot, item.passphrase)
    filename = f"ipgo-{datetime.now().strftime('%Y%m%d-%H%M%S')}.ipgo"
    return Response(encrypted, media_type="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.post("/api/backup/import")
def import_backup(item: BackupImport):
    with DB_LOCK:
        ledger_id = current_ledger_id()
    try:
        encrypted = base64.b64decode(item.backup, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(422, "备份文件格式无效。")
    imported, credentials = parse_backup(backup_crypto("open", encrypted, item.passphrase))
    retired_credentials = imported.pop("_retired_google_credentials", {})
    imported_retired = imported.get("retired_google_accounts", {})
    counts = {
        "windows": 0, "nodes": 0, "credentials": 0, "retired_google": 0,
        "skipped_windows": 0, "skipped_nodes": 0, "skipped_retired_google": 0,
    }
    with DB_LOCK:
        if ledger_id not in ledger_index()["names"]:
            raise HTTPException(410, "要恢复到的台账已删除。")
        existing_db = load_db(ledger_id)
        existing_windows = existing_db.get("windows", {})
        existing_retired = existing_db.get("retired_google_accounts", {})
        eligible = [
            key for key, row in imported["windows"].items()
            if key in credentials and (key not in existing_windows or existing_windows[key] == row)
        ]
        eligible_retired = [
            key for key, row in imported_retired.items()
            if key in retired_credentials and (key not in existing_retired or existing_retired[key] == row)
        ]
    written_credentials = []
    written_retired_credentials = []
    try:
        for key in eligible:
            kc = window_keychain_arg(key)
            previous = keychain_credentials(kc, ledger_id=ledger_id)
            if not any(previous.model_dump().values()):
                keychain_credentials(kc, credentials[key], ledger_id)
                written_credentials.append(kc)
                counts["credentials"] += 1
        for key in eligible_retired:
            previous = retired_google_credentials(key, ledger_id=ledger_id)
            if not any(previous.model_dump().values()):
                retired_google_credentials(key, retired_credentials[key], ledger_id)
                written_retired_credentials.append(key)
                counts["credentials"] += 1
        with DB_LOCK:
            if ledger_id not in ledger_index()["names"]:
                raise HTTPException(410, "要恢复到的台账已删除。")
            current = load_db(ledger_id)
            windows = current.setdefault("windows", {})
            for key, row in imported["windows"].items():
                if key in windows:
                    counts["skipped_windows"] += 1
                else:
                    windows[key] = row
                    counts["windows"] += 1
            for key, node in imported["nodes"].items():
                if key in current["nodes"]:
                    counts["skipped_nodes"] += 1
                else:
                    current["nodes"][key] = node
                    counts["nodes"] += 1
            if imported_retired:
                bucket = current.setdefault("retired_google_accounts", {})
                for key, row in imported_retired.items():
                    if key in bucket:
                        counts["skipped_retired_google"] += 1
                    else:
                        bucket[key] = row
                        counts["retired_google"] += 1
            save_db(current, ledger_id)
    except HTTPException:
        for number in reversed(written_credentials):
            try:
                keychain_credentials(number, GoogleCredentials(), ledger_id)
            except HTTPException:
                pass
        for key in reversed(written_retired_credentials):
            try:
                retired_google_credentials(key, GoogleCredentials(), ledger_id)
            except HTTPException:
                pass
        raise
    return counts


@app.get("/api/windows.xlsx")
def export_windows(view: Optional[WindowView] = None):
    filename = {"working": "ip-working-windows.xlsx", "archive": "ip-window-archive.xlsx"}.get(view, "ip-window-ledger.xlsx")
    return Response(window_export(ledger(view), view),
                    media_type=XLSX_TYPE,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.post("/api/windows.xlsx")
async def upload_windows(request: Request, name: str = "导入台账"):
    payload = bytearray()
    async for chunk in request.stream():
        if len(payload) + len(chunk) > XLSX_MAX_UPLOAD:
            raise HTTPException(413, "Excel 文件超过 20 MB，请拆分后再导入。")
        payload.extend(chunk)
    return await run_in_threadpool(import_xlsx, payload, name)


@app.get("/api/ledgers")
def list_ledgers():
    with DB_LOCK:
        index = ledger_index()
        return {"active": index["active"], "ledgers": [{"id": key, "name": name} for key, name in index["names"].items()]}


@app.post("/api/ledgers/{ledger_id}/select", status_code=204)
def select_ledger(ledger_id: str):
    with DB_LOCK:
        index = ledger_index()
        if ledger_id not in index["names"]:
            raise HTTPException(404, "找不到该台账。")
        index["active"] = ledger_id
        save_json(ledger_index_path(), index)


@app.patch("/api/ledgers/{ledger_id}")
def rename_ledger(ledger_id: str, item: LedgerName):
    name = item.name.strip()
    if not name or not name.isprintable():
        raise HTTPException(422, "请输入有效的台账名称。")
    with DB_LOCK:
        index = ledger_index()
        if ledger_id not in index["names"]:
            raise HTTPException(404, "找不到该台账。")
        if any(value == name for key, value in index["names"].items() if key != ledger_id):
            raise HTTPException(409, "台账名称已存在。")
        index["names"][ledger_id] = name
        save_json(ledger_index_path(), index)
    return {"id": ledger_id, "name": name}


@app.delete("/api/ledgers/{ledger_id}", status_code=204)
def remove_ledger(ledger_id: str):
    with DB_LOCK:
        index = ledger_index()
        if ledger_id not in index["names"]:
            raise HTTPException(404, "找不到该台账。")
        names = {key: name for key, name in index["names"].items() if key != ledger_id}
        if not names:
            names[str(uuid4())] = "我的台账"
        active = index["active"] if index["active"] in names else next(iter(names))
        save_json(ledger_index_path(), {"active": active, "names": names})
        try:
            ledger_file(ledger_id).unlink(missing_ok=True)
        except OSError as error:
            save_json(ledger_index_path(), index)
            raise HTTPException(500, "无法删除台账，请检查目录权限。") from error
    purge_ledger_credentials(ledger_id)


@app.get("/api/report", response_class=PlainTextResponse)
def report(ip: Optional[str] = None, bindings: bool = True):
    nodes = ledger("working")["nodes"]
    if ip:
        ip = canonical_ip(ip)
        nodes = [node for node in nodes if node["ip"] == ip]
    if not nodes:
        raise HTTPException(404, "台账里暂无可导出的记录。")
    return markdown(nodes, bindings, single=bool(ip))


@app.get("/health", response_class=PlainTextResponse)
def health():
    return "matrix-ip-auditor"


@app.get("/", response_class=HTMLResponse)
def index():
    return PAGE.replace("__VIEW__", "working").replace("__WINDOW_TITLE__", "工作窗口").replace("__VERSION__", APP_VERSION)


@app.get("/archive", response_class=HTMLResponse)
def archive():
    return PAGE.replace("__VIEW__", "archive").replace("__WINDOW_TITLE__", "作废 / 弃用存档").replace("__VERSION__", APP_VERSION)


@app.get("/google", response_class=HTMLResponse)
def google_accounts_page():
    return PAGE.replace("__VIEW__", "google").replace("__WINDOW_TITLE__", "Google 账号").replace("__VERSION__", APP_VERSION)


PROBE_PAGE = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>窗口防泄漏体检 · ipgo v__VERSION__</title>
<style>
  :root { color-scheme: light; font: 15px/1.55 -apple-system, BlinkMacSystemFont, "PingFang SC", "Microsoft YaHei", sans-serif; color: #1b2336; background: #f2f5fb; }
  * { box-sizing: border-box; }
  body { margin: 0; padding: 28px 18px; }
  .wrap { max-width: 720px; margin: 0 auto; background: #fff; border: 1px solid #dfe4ef; border-radius: 16px; padding: 22px 24px; box-shadow: 0 12px 36px rgba(24,35,59,.08); }
  h1 { margin: 0 0 6px; font-size: 1.35rem; }
  .sub { margin: 0 0 16px; color: #59657b; font-size: .88rem; }
  .banner { padding: 10px 13px; border-radius: 10px; background: #f4f6fc; border: 1px solid #dfe4ef; font-size: .86rem; margin-bottom: 14px; }
  .card { border: 1px solid #dfe4ef; border-radius: 12px; padding: 14px 16px; margin-bottom: 12px; background: #fbfcff; }
  .card.reject { border-color: #efb8c2; background: #fff6f8; }
  .card.warn { border-color: #f0d49c; background: #fffbf2; }
  .card.pass { border-color: #b7e6d0; background: #f4fcf8; }
  .head { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 6px; }
  .badge { padding: 2px 10px; border-radius: 99px; font-size: .78rem; font-weight: 700; }
  .badge.pass { background: #dcf6e9; color: #136f45; }
  .badge.warn { background: #fef1d6; color: #9c5907; }
  .badge.reject { background: #fce3e8; color: #9c2238; }
  .badge.incomplete { background: #eef1f7; color: #59657b; }
  p { margin: 4px 0; }
  .advice { font-size: .82rem; color: #59657b; }
  .pills { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
  .pill { padding: 2px 8px; border-radius: 99px; font-size: .76rem; font-weight: 600; background: #eef2fa; color: #364159; }
  .pill.cn { background: #fce5ea; color: #9c2238; }
  .mono { font-family: ui-monospace, Menlo, monospace; }
  .actions { display: flex; gap: 10px; margin-top: 14px; }
  button { padding: 8px 16px; border-radius: 9px; border: 0; background: #4737c4; color: #fff; font-weight: 650; cursor: pointer; }
  button:disabled { opacity: .55; cursor: default; }
  details { margin-top: 8px; font-size: .82rem; color: #59657b; }
  summary { cursor: pointer; color: #4737c4; font-weight: 600; }
</style>
</head>
<body>
<div class="wrap">
  <h1 id="title">窗口防泄漏自动体检</h1>
  <p class="sub" id="subtitle">正在当前指纹浏览器窗口的代理环境中检测出口 IP、WebRTC 与 DNS 泄漏…</p>
  <div class="banner" id="env-banner">正在识别当前浏览器环境…</div>
  <div id="results"></div>
  <div class="actions"><button type="button" id="rerun" disabled>重新检测</button></div>
</div>
<script>
'use strict';
const params = new URLSearchParams(location.search);
const windowRef = (params.get('window') || '').trim();
const windowNoHint = (params.get('no') || (/^\\d+$/.test(windowRef) ? windowRef : '')).trim();
const ledgerParam = params.get('ledger') || '';
const byId = id => document.getElementById(id);

function detectEnvLabel(winLabel = windowNoHint) {
  const ua = navigator.userAgent || '';
  const os = /Windows/i.test(ua) ? 'Windows' : /Macintosh|Mac OS/i.test(ua) ? 'macOS' : /Linux/i.test(ua) ? 'Linux' : '未知系统';
  const br = /Edg\\//i.test(ua) ? 'Edge' : /Firefox\\//i.test(ua) ? 'Firefox' : /Chrome\\//i.test(ua) ? 'Chrome' : /Safari\\//i.test(ua) ? 'Safari' : '浏览器';
  return os + ' · ' + br + (winLabel ? '（窗口 #' + winLabel + '）' : '');
}
function randomHex() {
  return Array.from(crypto.getRandomValues(new Uint8Array(8)), b => b.toString(16).padStart(2, '0')).join('');
}
function isPrivV4(ip) {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  return p[0] === 10 || p[0] === 127 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31)
    || (p[0] === 192 && p[1] === 168) || (p[0] === 169 && p[1] === 254)
    || (p[0] === 100 && p[1] >= 64 && p[1] <= 127);
}
function detectWebRtc(timeoutMs = 2800) {
  return new Promise(resolve => {
    const RTCPC = window.RTCPeerConnection || window.webkitRTCPeerConnection;
    if (!RTCPC) return resolve({ publicIps: [], privateIps: [], error: '当前浏览器已禁用或不支持 WebRTC。' });
    const pub = new Set(), priv = new Set();
    let done = false, pc = null;
    const finish = (err = '') => { if (done) return; done = true; try { pc && pc.close(); } catch {} resolve({ publicIps: [...pub], privateIps: [...priv], error: err }); };
    const timer = setTimeout(() => finish(), timeoutMs);
    try {
      pc = new RTCPC({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }, { urls: 'stun:stun.cloudflare.com:3478' }, { urls: 'stun:global.stun.twilio.com:3478' }] });
      pc.createDataChannel('ipgo-probe');
      pc.onicecandidate = ev => {
        if (!ev.candidate) { clearTimeout(timer); finish(); return; }
        const cand = ev.candidate.candidate || '';
        for (const ip of (cand.match(/(?:\\d{1,3}\\.){3}\\d{1,3}/g) || [])) {
          if (ip === '0.0.0.0') continue;
          if (isPrivV4(ip)) priv.add(ip); else pub.add(ip);
        }
        const m6 = /candidate:\\S+\\s+\\d+\\s+\\S+\\s+\\d+\\s+([0-9a-fA-F:]+)\\s+\\d+\\s+typ\\s+(\\S+)/.exec(cand);
        if (m6 && m6[1].includes(':')) {
          const v6 = m6[1].toLowerCase();
          if (v6.startsWith('fe80:') || v6.startsWith('fc') || v6.startsWith('fd') || v6 === '::1') priv.add(v6);
          else pub.add(v6);
        }
      };
      pc.createOffer().then(o => pc.setLocalDescription(o)).catch(() => { clearTimeout(timer); finish('WebRTC 已被该窗口限制或禁用。'); });
    } catch { clearTimeout(timer); finish('WebRTC 已被该窗口限制或禁用。'); }
  });
}
async function fetchJson(url, timeoutMs = 7000) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const r = await fetch(url, { signal: ctrl.signal, cache: 'no-store' });
    return r.ok ? await r.json() : null;
  } catch { return null; } finally { clearTimeout(t); }
}
function cardEl(title, badgeText, verdict, summary, advice, extraNodes = []) {
  const box = document.createElement('div');
  box.className = 'card ' + (verdict || '');
  const head = document.createElement('div');
  head.className = 'head';
  const strong = document.createElement('strong');
  strong.textContent = title;
  const b = document.createElement('span');
  b.className = 'badge ' + (verdict || 'incomplete');
  b.textContent = badgeText;
  head.append(strong, b);
  const p = document.createElement('p');
  p.textContent = summary;
  box.append(head, p);
  for (const n of extraNodes) box.append(n);
  if (advice) {
    const a = document.createElement('p');
    a.className = 'advice';
    a.textContent = advice;
    box.append(a);
  }
  return box;
}
async function runProbe() {
  const btn = byId('rerun');
  btn.disabled = true;
  const envLabel = detectEnvLabel();
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || '未知时区';
  byId('title').textContent = windowRef ? '窗口 ' + (windowNoHint ? '#' + windowNoHint : '') + ' 防泄漏体检' : '当前浏览器防泄漏体检';
  byId('env-banner').textContent = '检测环境：' + envLabel + ' · 时区 ' + tz + ' · 语言 ' + (navigator.language || '');
  byId('results').replaceChildren();
  byId('subtitle').textContent = '正在通过当前窗口代理检测出口 IP、WebRTC 与 DNS 泄漏（约 3 秒）…';
  try {
    const [ipify, dns1, dns2, wr] = await Promise.all([
      fetchJson('https://api64.ipify.org?format=json'),
      fetchJson('https://' + randomHex() + '.ipv4.surfsharkdns.com'),
      fetchJson('https://' + randomHex() + '.ipv4.surfsharkdns.com'),
      detectWebRtc(2800),
    ]);
    const dnsServers = [];
    for (const raw of [dns1, dns2]) {
      if (raw && typeof raw === 'object') for (const v of Object.values(raw)) if (v && typeof v === 'object') dnsServers.push(v);
    }
    const headers = { 'Content-Type': 'application/json', 'X-IP-Auditor': '1' };
    if (ledgerParam) headers['X-IPgo-Ledger'] = ledgerParam;
    const endpoint = windowRef ? '/api/windows/' + encodeURIComponent(windowRef) + '/leak-check/browser' : '/api/leak/check';
    const resp = await fetch(endpoint, {
      method: 'POST', headers,
      body: JSON.stringify({
        exit_ip: ipify?.ip || '',
        browser_env: envLabel,
        browser_timezone: tz,
        browser_language: navigator.language || '',
        dns_servers: dnsServers,
        webrtc_public_ips: wr.publicIps,
        webrtc_private_ips: wr.privateIps,
        webrtc_error: wr.error,
      }),
    });
    const report = await resp.json();
    if (!resp.ok) throw new Error(report.detail || '体检保存失败');
    const nodes = [];
    if (report.expected_ip) {
      const ok = report.exit_ip_match === true;
      nodes.push(cardEl(
        '出口 IP 核对',
        ok ? '与台账一致' : (report.exit_ip ? '出口不一致' : '未测得出口 IP'),
        ok ? 'pass' : 'reject',
        '当前窗口出口：' + (report.exit_ip || '未获取') + ' · 台账登记静态 IP：' + report.expected_ip,
        ok ? '代理出口核对一致。' : '当前窗口走出的 IP 与台账不一致，请检查该指纹窗口的 SOCKS5/HTTP 代理设置。'
      ));
    } else if (report.exit_ip) {
      nodes.push(cardEl('当前浏览器出口 IP', report.exit_ip, 'pass', '出口 IP：' + report.exit_ip + ' · 时区：' + tz, ''));
    }
    nodes.push(cardEl('WebRTC 泄漏检测', report.webrtc.label, report.webrtc.verdict, report.webrtc.summary, report.webrtc.advice));
    const dnsExtra = [];
    if (report.dns.country_counts?.length) {
      const pills = document.createElement('div');
      pills.className = 'pills';
      for (const c of report.dns.country_counts) {
        const s = document.createElement('span');
        s.className = 'pill' + (c.code === 'CN' ? ' cn' : '');
        s.textContent = c.name + ' (' + c.code + ') · ' + c.count;
        pills.append(s);
      }
      dnsExtra.push(pills);
    }
    if (report.dns.servers?.length) {
      const det = document.createElement('details');
      const sum = document.createElement('summary');
      sum.textContent = '展开查看全部 ' + report.dns.servers.length + ' 个 DNS 节点明细';
      const ul = document.createElement('ul');
      for (const s of report.dns.servers) {
        const li = document.createElement('li');
        li.textContent = s.ip + ' · ' + s.country + (s.country_code ? ' (' + s.country_code + ')' : '') + (s.isp ? ' · ' + s.isp : '');
        ul.append(li);
      }
      det.append(sum, ul);
      dnsExtra.push(det);
    }
    nodes.push(cardEl('DNS 泄漏检测', report.dns.label, report.dns.verdict, report.dns.summary, report.dns.advice, dnsExtra));
    byId('results').replaceChildren(...nodes);
    const resolvedNo = report.window_no || windowNoHint;
    if (resolvedNo) {
      byId('title').textContent = '窗口 #' + resolvedNo + ' 防泄漏体检';
      byId('env-banner').textContent = '检测环境：' + detectEnvLabel(resolvedNo) + ' · 时区 ' + tz + ' · 语言 ' + (navigator.language || '');
    }
    byId('subtitle').textContent = windowRef
      ? '检测完成：' + report.overall_label + ' · 已自动同步保存到 ipgo 窗口 #' + resolvedNo + '！'
      : '检测完成：' + report.overall_label;
  } catch (err) {
    byId('subtitle').textContent = '检测出错：' + err.message;
  } finally {
    btn.disabled = false;
  }
}
byId('rerun').addEventListener('click', runProbe);
runProbe();
</script>
</body>
</html>
"""


@app.get("/probe", response_class=HTMLResponse)
def window_probe_page():
    return PROBE_PAGE.replace("__VERSION__", APP_VERSION)


@app.get("/style.css")
def stylesheet():
    return Response(STYLE, media_type="text/css")


@app.get("/app.js")
def script():
    return Response(SCRIPT, media_type="application/javascript")


PAGE = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__WINDOW_TITLE__ · ipgo v__VERSION__</title>
<link rel="stylesheet" href="/style.css">
<script src="/app.js" defer></script>
</head>
<body data-view="__VIEW__">
<div class="shell">
  <aside class="rail">
    <a class="brand" href="/" aria-label="ipgo 首页">
      <span class="brand-icon" aria-hidden="true"><i></i><i></i><i></i><i></i></span>
      <span class="brand-meta"><strong>ipgo</strong><small class="brand-version">v__VERSION__</small></span>
    </a>
    <nav aria-label="工作区">
      <a href="/"><span class="nav-icon" aria-hidden="true">▦</span>工作窗口</a>
      <a href="/google"><span class="nav-icon" aria-hidden="true">◉</span>Google 账号</a>
      <a href="/archive"><span class="nav-icon" aria-hidden="true">▤</span>作废 / 弃用存档</a>
      <a href="/#audit"><span class="nav-icon" aria-hidden="true">◎</span>IP 检测</a>
      <a href="/#ledger"><span class="nav-icon" aria-hidden="true">≡</span>节点台账</a>
      <a href="/#networks"><span class="nav-icon" aria-hidden="true">⧉</span>网段分析</a>
      <button id="open-backup" type="button"><span class="nav-icon" aria-hidden="true">▣</span>加密备份</button>
    </nav>
    <div class="rail-status"><span class="online" aria-hidden="true"></span><div>本机工作区<small>v__VERSION__ · 本地台账</small></div></div>
  </aside>

  <main>
    <section class="panel" id="windows" aria-labelledby="windows-title">
      <header class="panel-head">
        <div><h1 id="windows-title">__WINDOW_TITLE__</h1><p id="window-count">正在读取窗口记录…</p></div>
        <div class="window-actions">
          <label class="search"><span class="sr-only">搜索窗口</span><input type="search" id="window-search" placeholder="搜索窗口、IP、账号或状态"></label>
          <div class="window-buttons">
            <button class="button secondary working-only" id="report-all" type="button" disabled>查看分析报告</button>
            <button class="button secondary" id="import-windows" type="button">导入 Excel</button>
            <button class="button secondary" id="export-windows" type="button" title="包含工作窗口、作废窗口和作废谷歌账号" disabled>导出 Excel</button>
            <button class="button secondary working-only" id="add-window" type="button" disabled>新增窗口</button>
            <button class="button primary google-only" id="add-google-account" type="button">新增 Google 账号</button>
            <button class="button primary archive-only" id="add-retired-google" type="button" hidden>新增作废谷歌账号</button>
            <button class="button primary" id="batch-run" type="button" disabled>一键检测全部</button>
          </div>
        </div>
      </header>
      <div class="ledger-toolbar">
        <label for="ledger-picker">当前台账</label><select id="ledger-picker" disabled></select>
        <button class="button secondary" id="manage-ledger" type="button" disabled>管理台账</button>
        <button class="button secondary ippure-exit-btn" id="check-ippure-exit" type="button">测当前出口 / 防泄漏</button>
      </div>
      <div class="archive-tabs archive-only" id="archive-tabs" role="tablist" aria-label="作废存档分类">
        <button type="button" class="archive-tab active" id="tab-archive-windows" role="tab" aria-selected="true" data-archive-tab="windows">作废窗口与 IP <span class="tab-count" id="archive-windows-count">0</span></button>
        <button type="button" class="archive-tab" id="tab-archive-google" role="tab" aria-selected="false" data-archive-tab="google">作废谷歌账号 <span class="tab-count" id="archive-google-count">0</span></button>
      </div>
      <div class="archive-tabs google-only" id="google-status-filters" role="tablist" aria-label="按 Google 账号标签筛选">
        <button type="button" class="archive-tab active" id="gfilter-all" data-google-filter="all">全部 <span class="tab-count" id="gcount-all">0</span></button>
        <button type="button" class="archive-tab gtab-ok" id="gfilter-normal" data-google-filter="正常">正常 <span class="tab-count" id="gcount-normal">0</span></button>
        <button type="button" class="archive-tab gtab-warn" id="gfilter-appeal" data-google-filter="停用（可申诉）">停用（可申诉） <span class="tab-count" id="gcount-appeal">0</span></button>
        <button type="button" class="archive-tab gtab-ban" id="gfilter-banned" data-google-filter="封号">封号 <span class="tab-count" id="gcount-banned">0</span></button>
      </div>
      <div class="batch-box" id="batch-panel" hidden>
        <p id="batch-status" aria-live="polite"></p>
        <progress id="batch-progress" aria-label="批量检测进度"></progress>
        <button class="button secondary" id="batch-stop" type="button" hidden>停止检测</button>
      </div>
      <p class="feedback ledger-status" id="windows-status" aria-live="polite" hidden></p>
      <div class="table-wrap windows-scroll" id="window-table-scroll" role="region" aria-label="窗口表，可横向滚动" tabindex="0">
        <table class="windows-table">
          <thead><tr id="window-head"></tr></thead>
          <tbody id="window-rows"></tbody>
        </table>
      </div>
      <div class="window-scrollbar" id="window-scrollbar" hidden>
        <input id="window-scroll-position" type="range" min="0" max="0" value="0" aria-label="横向滚动窗口表" aria-controls="window-table-scroll">
      </div>
      <p class="empty" id="no-windows" hidden></p>
      <div id="retired-google-panel" hidden>
        <div class="table-wrap" role="region" aria-label="作废谷歌账号列表">
          <table class="retired-google-table">
            <thead>
              <tr>
                <th scope="col">作废谷歌账号</th>
                <th scope="col">标签 / 原因</th>
                <th scope="col">原窗口</th>
                <th scope="col">原静态 IP / 区域</th>
                <th scope="col">关联社媒快照</th>
                <th scope="col">作废时间</th>
                <th scope="col">操作</th>
              </tr>
            </thead>
            <tbody id="retired-google-rows"></tbody>
          </table>
        </div>
        <p class="empty" id="no-retired-google" hidden></p>
      </div>
      <div id="google-accounts-panel" hidden>
        <div class="table-wrap" role="region" aria-label="Google 账号列表">
          <table class="retired-google-table">
            <thead>
              <tr>
                <th scope="col">Google 账号</th>
                <th scope="col">账号标签</th>
                <th scope="col">所属窗口</th>
                <th scope="col">静态 IP / 区域</th>
                <th scope="col">关联社媒</th>
                <th scope="col">备注 / 原因</th>
                <th scope="col">操作</th>
              </tr>
            </thead>
            <tbody id="google-accounts-rows"></tbody>
          </table>
        </div>
        <p class="empty" id="no-google-accounts" hidden></p>
      </div>
    </section>

    <div class="working-only">
    <div class="topbar" id="audit">
      <div class="crumb">工作台 <span aria-hidden="true">/</span> IP 检测</div>
    </div>
    <header class="intro">
      <h2 class="section-title">IP权威四项检测</h2>
      <p>核对 IPinfo、Scamalytics、Ping0 和 RDAP。</p>
    </header>
    <section class="metrics" aria-label="台账概况">
      <article><div class="metric-kicker"><span class="metric-icon violet" aria-hidden="true">▤</span>台账节点</div><strong id="metric-total">0</strong><small>记录在案的 IP</small></article>
      <article><div class="metric-kicker"><span class="metric-icon green" aria-hidden="true">✓</span>符合条件</div><strong id="metric-pass">0</strong><small>含有条件通过</small></article>
      <article><div class="metric-kicker"><span class="metric-icon amber" aria-hidden="true">!</span>待复核</div><strong id="metric-review">0</strong><small>资料不足或触发复核</small></article>
      <article><div class="metric-kicker"><span class="metric-icon blue" aria-hidden="true">⧉</span>聚集网段</div><strong id="metric-groups">0</strong><small>同网段有多个 IP</small></article>
    </section>

    <div class="workspace">
      <section class="panel form-panel" aria-labelledby="form-title">
        <header class="panel-head"><div><h2 id="form-title">检测新节点</h2><p>录入出口 IP 和本地绑定信息。</p></div></header>
        <form id="audit-form">
          <div class="fields">
            <label>出口 IP <span class="required">*</span><input name="ip" placeholder="例如 1.1.1.1" required maxlength="80" spellcheck="false" autocapitalize="off"></label>
            <label>预期地区 <span class="required">*</span><select id="region-choice" required>
              <option value="SG">新加坡 · SG</option><option value="TW">台湾 · TW</option>
              <option value="HK">香港 · HK</option><option value="US">美国 · US</option>
              <option value="JP">日本 · JP</option><option value="KR">韩国 · KR</option>
              <option value="TH">泰国 · TH</option><option value="VN">越南 · VN</option>
              <option value="GB">英国 · GB</option><option value="DE">德国 · DE</option>
              <option value="CA">加拿大 · CA</option><option value="AU">澳大利亚 · AU</option>
              <option value="CN">中国大陆 · CN</option><option value="other">其他地区</option>
            </select></label>
            <label class="full" id="custom-region" hidden>地区代码 <span class="required">*</span><input id="region-code" maxlength="2" pattern="[A-Za-z]{2}" placeholder="例如 FR" autocapitalize="characters" disabled></label>
            <label>绑定手机 / 环境<input name="device_name" placeholder="例如 iPhone #01" maxlength="120"></label>
            <label>绑定账号<input name="accounts" placeholder="例如 IG @品牌号" maxlength="600"></label>
            <label>协议 / 链路备注<input name="protocol_note" placeholder="例如 SOCKS5 + UDP" maxlength="300"></label>
            <label>服务商 / 批次备注<input name="batch_note" placeholder="例如 11 月第 1 批" maxlength="300"></label>
          </div>
          <label class="skip-toggle"><input type="checkbox" id="skip-ping0"> 跳过 Ping0（服务器异常时免等待）</label>
          <div class="form-actions">
            <button class="button primary" id="run" type="submit"><span class="spinner" hidden></span><span id="run-label">开始检测</span></button>
            <button class="button text" id="reset" type="reset">清空</button>
          </div>
          <p class="privacy"><span aria-hidden="true">◈</span> 第三方仅接收待查 IP，手机与账号保存在本机。</p>
          <p class="feedback" id="audit-status" aria-live="polite" hidden></p>
        </form>
      </section>

      <section class="panel result-panel" aria-labelledby="result-title">
        <header class="panel-head">
          <div><h2 id="result-title">IP权威四项检测结果</h2><p id="result-caption">完成检测后查看各来源结果。</p></div>
          <div id="result-verdict"></div>
        </header>
        <p id="result-score-note" class="score-cap-note" hidden></p>
        <div id="rounds"></div>
        <ul id="result-notes" class="result-notes" hidden></ul>
        <div id="result-actions" class="result-actions" hidden>
          <button type="button" class="button secondary" id="report-one">查看单节点报告</button>
        </div>
      </section>
    </div>

    <section class="panel lower" id="ledger" aria-labelledby="ledger-title">
      <header class="panel-head">
        <div><h2 id="ledger-title">节点台账</h2><p>按最近检测时间排序。复测会更新该 IP 的记录。</p></div>
        <label class="search"><span class="sr-only">搜索台账</span><input type="search" id="search" placeholder="搜索 IP、设备或账号"></label>
      </header>
      <div class="table-wrap">
        <table>
          <thead><tr><th scope="col">IP / 网段</th><th scope="col">绑定设备 / 账号</th><th scope="col">预期 / 定位</th><th scope="col">Scamalytics</th><th scope="col">Ping0</th><th scope="col">验收结论</th><th scope="col">操作</th></tr></thead>
          <tbody id="nodes"></tbody>
        </table>
      </div>
      <p class="empty" id="no-nodes">正在读取台账…</p>
      <p class="feedback ledger-status" id="ledger-status" aria-live="polite" hidden></p>
    </section>

    <section class="panel lower networks" id="networks" aria-labelledby="networks-title">
      <header class="panel-head"><div><h2 id="networks-title">网段聚集分析</h2><p>IPv4 按 /24 分组，IPv6 按 /64 分组。</p></div></header>
      <div id="network-groups" class="groups"><p class="empty">正在读取网段…</p></div>
    </section>
    </div>
  </main>
</div>

<dialog id="ledger-dialog" aria-labelledby="ledger-title-dialog">
  <div class="dialog-head"><div><h2 id="ledger-title-dialog">管理当前台账</h2></div><form method="dialog"><button class="button text" aria-label="关闭台账管理">关闭</button></form></div>
  <form id="ledger-name-form">
    <label>台账名称<input name="name" maxlength="64" required></label>
    <p class="feedback" id="ledger-name-status" aria-live="polite" hidden></p>
    <div class="dialog-actions">
      <button class="button secondary" type="button" id="delete-ledger">删除台账</button>
      <button class="button primary" type="submit">保存名称</button>
    </div>
  </form>
</dialog>

<dialog id="excel-dialog" aria-labelledby="excel-title">
  <div class="dialog-head"><div><h2 id="excel-title">导入 Excel</h2><p>每次导入新建一份台账，并切换到新台账。</p></div><form method="dialog"><button class="button text" aria-label="关闭 Excel 导入">关闭</button></form></div>
  <form id="excel-form">
    <label>选择 .xlsx 文件<input name="workbook" type="file" accept=".xlsx,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" required></label>
    <p class="feedback" id="excel-status" aria-live="polite" hidden></p>
    <div class="dialog-actions"><button class="button primary" type="submit">导入</button></div>
  </form>
</dialog>

<dialog id="backup-dialog" aria-labelledby="backup-title">
  <div class="dialog-head"><div><h2 id="backup-title">加密数据备份</h2><p>包含窗口、检测记录和 Google 凭据。导入时跳过本机已有记录。</p></div><form method="dialog"><button class="button text" aria-label="关闭数据备份">关闭</button></form></div>
  <form id="backup-form">
    <div class="fields">
      <label>备份口令<input name="passphrase" type="password" minlength="12" maxlength="256" required autocomplete="new-password" placeholder="至少 12 个字符"></label>
      <label>选择备份文件（仅导入）<input name="backup_file" type="file" accept=".ipgo"></label>
    </div>
    <p class="feedback" id="backup-status" aria-live="polite" hidden></p>
    <div class="dialog-actions">
      <button class="button primary" type="submit" value="export">导出加密备份</button>
      <button class="button secondary backup-import" type="submit" value="import">导入备份</button>
    </div>
  </form>
</dialog>

<dialog id="report-dialog" aria-labelledby="report-title">
  <div class="dialog-head"><div><h2 id="report-title">Markdown 报告</h2><p>可预览、复制或下载。</p></div><form method="dialog"><button class="button text" aria-label="关闭报告">关闭</button></form></div>
  <label class="checkbox"><input type="checkbox" id="bindings" checked>包含手机、账号和备注</label>
  <textarea id="report-text" readonly spellcheck="false" aria-label="Markdown 报告内容"></textarea>
  <div class="dialog-actions"><button class="button secondary" type="button" id="download-report">下载 .md</button><button class="button primary" type="button" id="copy-report">复制报告</button></div>
  <p class="feedback" id="report-status" aria-live="polite" hidden></p>
</dialog>

<dialog id="ping-dialog" aria-labelledby="ping-title">
  <div class="dialog-head"><div><h2 id="ping-title">补录 Ping0 结果</h2><p id="ping-caption"></p></div><form method="dialog"><button class="button text" aria-label="关闭补录">关闭</button></form></div>
  <form id="ping-form">
    <div class="fields">
      <label>风控值（0–100） <span class="required">*</span><input type="number" name="risk_pct" min="0" max="100" step="1" required></label>
      <label>风控标签<input name="risk_label" maxlength="24" placeholder="例如 中性"></label>
      <label>原生 / 广播<select name="native_type"><option value="">未提供</option><option>原生 IP</option><option>广播 IP</option></select></label>
      <label>IP 类型<select name="ip_category"><option value="">未提供</option><option>家庭宽带 IP</option><option>商业宽带 IP</option><option>非 IDC</option><option>IDC机房 IP</option></select></label>
      <label>共享人数<input name="shared_users" maxlength="40" placeholder="例如 1–10"></label>
      <label>原站定位<input name="location" maxlength="160" placeholder="例如 新加坡"></label>
      <label>原站登记地区<input name="registered_country" maxlength="12" placeholder="例如 香港 / HK"></label>
      <label>ASN 所有者标签<select name="asn_type"><option value="">未提供</option><option>ISP</option><option>IDC</option><option>Business</option><option>Hosting</option></select></label>
      <label>IP 企业标签<select name="org_type"><option value="">未提供</option><option>ISP</option><option>IDC</option><option>Business</option><option>Hosting</option></select></label>
    </div>
    <div class="dialog-actions"><button class="button primary" type="submit">保存复核结果</button></div>
    <p class="feedback" id="ping-status" aria-live="polite" hidden></p>
  </form>
</dialog>

<dialog id="scam-dialog" aria-labelledby="scam-title">
  <div class="dialog-head"><div><h2 id="scam-title">补录 Scamalytics 结果</h2><p id="scam-caption"></p></div><form method="dialog"><button class="button text" aria-label="关闭 Scamalytics 补录">关闭</button></form></div>
  <form id="scam-form">
    <div class="fields">
      <label>欺诈分 Fraud Score（0–100） <span class="required">*</span><input type="number" name="score" min="0" max="100" step="1" required></label>
      <label>风险标签<input name="risk" maxlength="32" placeholder="例如 Low Risk"></label>
      <label>国家代码<input name="country" maxlength="2" pattern="[A-Za-z]{2}" placeholder="例如 TW" autocapitalize="characters"></label>
      <label>Server（服务器属性）<select name="server"><option value="No">No</option><option value="Yes">Yes</option><option value="">未提供</option></select></label>
      <label>Residential Proxy（住宅代理）<select name="residential_proxy"><option value="No">No</option><option value="Yes">Yes</option><option value="">未提供</option></select></label>
      <label>Anonymizing VPN<select name="vpn"><option value="No">No</option><option value="Yes">Yes</option><option value="">未提供</option></select></label>
      <label>Public Proxy<select name="public_proxy"><option value="No">No</option><option value="Yes">Yes</option><option value="">未提供</option></select></label>
      <label>Web Proxy<select name="web_proxy"><option value="No">No</option><option value="Yes">Yes</option><option value="">未提供</option></select></label>
      <label>Tor Exit Node<select name="tor"><option value="No">No</option><option value="Yes">Yes</option><option value="">未提供</option></select></label>
      <label>外部黑名单命中<select name="blacklisted"><option value="false">否（全部 No）</option><option value="true">是（命中黑名单）</option></select></label>
    </div>
    <div class="dialog-actions"><button class="button primary" type="submit">保存复核结果</button></div>
    <p class="feedback" id="scam-status" aria-live="polite" hidden></p>
  </form>
</dialog>

<dialog id="rdap-dialog" aria-labelledby="rdap-title">
  <div class="dialog-head"><div><h2 id="rdap-title">补录 RDAP 结果</h2><p id="rdap-caption"></p></div><form method="dialog"><button class="button text" aria-label="关闭 RDAP 补录">关闭</button></form></div>
  <div class="ippure-shortcuts">
    <a class="button secondary" id="rdap-open-link" href="https://rdap.org/" target="_blank" rel="noopener noreferrer">打开 RDAP 原站</a>
  </div>
  <form id="rdap-form">
    <div class="fields">
      <label class="full">粘贴 RDAP 原始 JSON（推荐，自动解析全部字段）<textarea name="raw_json" rows="6" placeholder="点击上方「打开 RDAP 原站」，全选复制页面里的完整 JSON 粘贴到这里…"></textarea></label>
      <label>或手填登记地区<input name="country" maxlength="2" pattern="[A-Za-z]{2}" placeholder="例如 TH" autocapitalize="characters"></label>
      <label>注册局<select name="registry"><option value="">自动/未提供</option><option value="APNIC">APNIC（亚太）</option><option value="ARIN">ARIN（北美）</option><option value="RIPE">RIPE（欧洲）</option><option value="LACNIC">LACNIC（拉美）</option><option value="AFRINIC">AFRINIC（非洲）</option></select></label>
      <label>网段名称<input name="name" maxlength="120" placeholder="例如 WORLDINTH"></label>
      <label>注册持有人<input name="holder" maxlength="200" placeholder="例如 World Internetwork Corp."></label>
      <label class="full">Abuse 邮箱<input name="abuse_email" maxlength="160" placeholder="例如 admin@win.co.th"></label>
    </div>
    <div class="dialog-actions"><button class="button primary" type="submit">保存复核结果</button></div>
    <p class="feedback" id="rdap-status" aria-live="polite" hidden></p>
  </form>
</dialog>

<dialog id="analysis-dialog" aria-labelledby="analysis-title">
  <div class="dialog-head"><div><h2 id="analysis-title">实测分析</h2><p id="analysis-date"></p></div><form method="dialog"><button class="button text" aria-label="关闭实测分析">关闭</button></form></div>
  <p class="analysis-rating" id="analysis-rating"></p>
  <p class="provisional-banner" id="analysis-provisional" hidden></p>
  <ul class="analysis-lines" id="analysis-lines"></ul>
  <details class="grading-details" id="grading-details">
    <summary>评分依据</summary>
    <p>评分标准 v1.2。RDAP 25 分，IPinfo 25 分，Scamalytics 25 分，Ping0 25 分。缺失细项计 0 分。近一年跨出目标市场的漂流命中红线最高 45 分。美加邻区互见不按跨区漂流处理。同一国家多次 ASN 过户最高 75 分。</p>
    <ul id="grade-reasons"></ul>
  </details>
  <div class="dialog-actions" id="analysis-actions" hidden>
    <button type="button" class="button secondary" id="analysis-reaudit">重新检测</button>
    <a class="button secondary" id="analysis-source-link" target="_blank" rel="noopener noreferrer" hidden>打开原站</a>
    <button type="button" class="button secondary" id="analysis-ping" hidden>补录 Ping0</button>
    <button type="button" class="button secondary" id="analysis-scam" hidden>补录 Scamalytics</button>
    <button type="button" class="button secondary" id="analysis-rdap" hidden>补录 RDAP</button>
    <button type="button" class="button secondary" id="analysis-ippure">补录 IPPure</button>
    <button type="button" class="button secondary" id="analysis-rounds">查看四项结果</button>
  </div>
</dialog>

<dialog id="ippure-dialog" aria-labelledby="ippure-title">
  <div class="dialog-head"><div><h2 id="ippure-title">补录 IPPure 参考分</h2><p id="ippure-caption"></p></div><form method="dialog"><button class="button text" aria-label="关闭 IPPure 补录">关闭</button></form></div>
  <div class="ippure-shortcuts">
    <a class="button secondary" href="https://ippure.com/" target="_blank" rel="noopener noreferrer">打开 IPPure 原站</a>
    <button class="button secondary" type="button" id="ippure-copy-ip">复制当前 IP</button>
  </div>
  <form id="ippure-form">
    <div class="fields">
      <label>IPPure 风险系数（0–100）<input type="number" name="fraud_score" min="0" max="100" step="1" placeholder="例如 15（IPv6 可留空）"></label>
      <label>Cloudflare 风险系数（可选）<input type="number" name="cf_score" min="0" max="100" step="1" placeholder="0–100"></label>
      <label>IP 类型<select name="is_residential"><option value="">未提供</option><option value="true">住宅 IP</option><option value="false">机房 IP</option></select></label>
      <label>IP 来源<select name="is_broadcast"><option value="">未提供</option><option value="false">原生 IP</option><option value="true">广播 IP</option></select></label>
      <label>ASN（可选）<input name="asn" maxlength="32" placeholder="例如 AS22773" autocapitalize="characters" spellcheck="false"></label>
      <label>运营商 / 组织（可选）<input name="as_organization" maxlength="160" placeholder="例如 Cox Communications"></label>
      <label>定位地区（可选）<input name="location" maxlength="160" placeholder="例如 US · Los Angeles"></label>
      <label>国家代码（可选）<input name="country_code" maxlength="2" pattern="[A-Za-z]{2}" placeholder="例如 US" autocapitalize="characters"></label>
      <label class="full">备注（可选，如 WebRTC / DNS / 指纹检查结果）<input name="note" maxlength="300" placeholder="例如 WebRTC 与 DNS 无泄露，时区匹配"></label>
    </div>
    <div class="dialog-actions">
      <button class="button text ippure-clear" type="button" id="ippure-clear" hidden>清除记录</button>
      <button class="button primary" type="submit">保存参考结果</button>
    </div>
    <p class="feedback" id="ippure-status" aria-live="polite" hidden></p>
  </form>
</dialog>

<dialog id="ippure-exit-dialog" aria-labelledby="ippure-exit-title">
  <div class="dialog-head"><div><h2 id="ippure-exit-title">当前出口 &amp; 防泄漏体检</h2><p id="ippure-exit-subtitle">支持测试当前浏览器（Chrome / Edge / Firefox），或为任意指纹浏览器窗口单独检测出口 IP、WebRTC 与 DNS 泄漏。</p></div><form method="dialog"><button class="button text" aria-label="关闭当前出口检测">关闭</button></form></div>
  <div class="leak-env-banner" id="leak-env-banner" hidden></div>
  <div class="window-probe-box" id="window-probe-box" hidden>
    <p class="window-probe-title" id="window-probe-title">任意指纹浏览器（AdsPower / HubStudio / MoreLogin / 比特等，含 SOCKS5 节点）通用检测：</p>
    <div class="window-probe-row">
      <input id="window-probe-url" class="mono" type="text" readonly>
      <button class="button secondary" type="button" id="copy-window-probe">复制链接在窗口内打开</button>
      <button class="button primary" type="button" id="run-bitbrowser-probe">直连比特窗口测</button>
    </div>
    <p class="window-probe-tip" id="window-probe-tip">把上面的本机链接粘到对应指纹窗口打开，即自动在该窗口的 SOCKS5 代理内完成体检并同步回 ipgo 台账。</p>
  </div>
  <p class="feedback" id="ippure-exit-status" aria-live="polite" hidden></p>
  <div class="ippure-exit-card" id="ippure-exit-result" hidden>
    <div class="ippure-exit-head">
      <strong class="mono ippure-exit-ip" id="ippure-exit-ip"></strong>
      <span id="ippure-exit-badge"></span>
    </div>
    <dl class="ippure-exit-grid" id="ippure-exit-grid"></dl>
  </div>
  <div class="leak-section" id="leak-check-section" hidden>
    <div class="leak-card" id="leak-exit-match-card" hidden>
      <div class="leak-card-head">
        <strong>窗口静态 IP 核对</strong>
        <span id="leak-exit-match-badge"></span>
      </div>
      <p class="leak-summary" id="leak-exit-match-summary"></p>
    </div>
    <div class="leak-card" id="leak-webrtc-card">
      <div class="leak-card-head">
        <strong>WebRTC 泄漏自动检测</strong>
        <span id="leak-webrtc-badge"></span>
      </div>
      <p class="leak-summary" id="leak-webrtc-summary"></p>
      <p class="leak-advice" id="leak-webrtc-advice" hidden></p>
    </div>
    <div class="leak-card" id="leak-dns-card">
      <div class="leak-card-head">
        <strong>DNS 泄漏自动检测</strong>
        <span id="leak-dns-badge"></span>
      </div>
      <p class="leak-summary" id="leak-dns-summary"></p>
      <div class="leak-countries" id="leak-dns-countries" hidden></div>
      <p class="leak-advice" id="leak-dns-advice" hidden></p>
      <details class="leak-details" id="leak-dns-details" hidden>
        <summary id="leak-dns-toggle">展开查看 DNS 节点明细</summary>
        <ul class="leak-dns-list" id="leak-dns-list"></ul>
      </details>
    </div>
  </div>
  <div class="dialog-actions">
    <a class="button secondary" href="https://ippure.com/" target="_blank" rel="noopener noreferrer">打开 IPPure 原站</a>
    <button class="button secondary" type="button" id="ippure-exit-audit" hidden>对此 IP 发起四项检测</button>
    <button class="button primary" type="button" id="ippure-exit-refresh">重新检测</button>
  </div>
</dialog>

<dialog id="source-dialog" aria-labelledby="source-dialog-title">
  <div class="dialog-head"><div><h2 id="source-dialog-title">四项检测结果</h2><p id="source-dialog-date"></p></div><form method="dialog"><button class="button text" aria-label="关闭四项结果">关闭</button></form></div>
  <p id="source-dialog-score-note" class="score-cap-note" hidden></p>
  <div id="source-dialog-rounds"></div>
  <ul id="source-dialog-notes" class="result-notes" hidden></ul>
</dialog>

<datalist id="browser-name-presets">
  <option value="BitBrowser"></option>
  <option value="NexBrowser"></option>
  <option value="AdsPower"></option>
  <option value="HubStudio"></option>
  <option value="MoreLogin"></option>
  <option value="Dolphin"></option>
  <option value="VMLogin"></option>
</datalist>

<dialog id="window-dialog" aria-labelledby="window-dialog-title">
  <div class="dialog-head"><div><h2 id="window-dialog-title">编辑窗口</h2><p id="window-dialog-description"></p></div><form method="dialog"><button class="button text" aria-label="关闭窗口编辑">关闭</button></form></div>
  <form id="window-form">
    <fieldset class="google-fields">
      <legend>账号与密码资料</legend>
      <div class="fields">
        <label>Google 账号（完整）<input name="google" maxlength="240" autocomplete="off" autocapitalize="off" spellcheck="false"></label>
        <label>Google 账号标签<select name="google_status"><option value="正常">正常</option><option value="停用（可申诉）">停用（可申诉）</option><option value="封号">封号</option></select></label>
        <label>指纹浏览器名字（可选）<input name="browser_name" list="browser-name-presets" maxlength="80" autocomplete="off" placeholder="例如 BitBrowser / NexBrowser / AdsPower"></label>
        <label>所属窗口编号 <span class="required">*</span><input type="number" name="window_no" min="1" max="99999" required></label>
      </div>
      <fieldset id="credential-fields" class="credential-fields" disabled>
        <label for="credential-password">Google 账号密码（原始密码）</label>
        <div class="credential-input">
          <input id="credential-password" type="password" name="google_password" maxlength="512" autocomplete="new-password">
          <button class="button text" type="button" data-reveal="credential-password">显示</button>
          <button class="button text" type="button" data-copy="credential-password">复制</button>
        </div>
        <label for="credential-social-password">社交软件密码</label>
        <div class="credential-input">
          <input id="credential-social-password" type="password" name="social_password" maxlength="512" autocomplete="new-password" placeholder="用于 YouTube / TikTok / IG / FB / X 等">
          <button class="button secondary" type="button" id="generate-password">生成密码</button>
          <button class="button text" type="button" data-reveal="credential-social-password">显示</button>
          <button class="button text" type="button" data-copy="credential-social-password">复制</button>
        </div>
        <label for="credential-twofa-url">2FA 验证链接 / 密钥（可选）</label>
        <div class="credential-input">
          <input id="credential-twofa-url" type="password" name="twofa_url" maxlength="2048" autocomplete="off" spellcheck="false" placeholder="例如 https://2fa.org.cn/...、otpauth://... 或 Base32 密钥">
          <a class="button text" id="open-twofa-url" target="_blank" rel="noopener noreferrer" hidden>打开</a>
          <button class="button text" type="button" data-reveal="credential-twofa-url">显示</button>
          <button class="button text" type="button" data-copy="credential-twofa-url">复制</button>
        </div>
        <div class="totp-box" id="totp-box" hidden>
          <div class="totp-main">
            <span class="totp-label">本机实时 2FA 验证码</span>
            <strong class="totp-code" id="totp-code">--- ---</strong>
            <span class="totp-timer" id="totp-timer">30s</span>
          </div>
          <button class="button secondary" type="button" id="copy-totp">复制验证码</button>
        </div>
        <div class="backup-codes-head">
          <label for="credential-backup-codes">一次性备用码（支持整批 10 组 / 多组，可选）<span class="backup-codes-count" id="backup-codes-count" hidden></span></label>
          <div class="backup-codes-actions">
            <button class="button text" type="button" id="toggle-backup-codes" aria-pressed="false">显示</button>
            <button class="button text" type="button" data-copy="credential-backup-codes">复制全部</button>
          </div>
        </div>
        <textarea id="credential-backup-codes" class="secret-textarea" name="backup_codes" rows="5" maxlength="4096" autocomplete="off" spellcheck="false" placeholder="可直接整批粘贴 10 组 8 位备用码或其他格式备用码（支持多行、双列、空格或 1. 2. 编号格式）"></textarea>
        <div class="backup-code-chips" id="backup-codes-chips" hidden></div>
        <label>辅助邮箱（可选）<input type="email" name="recovery_email" maxlength="320" autocomplete="off" spellcheck="false"></label>
        <label for="credential-sms-phone">收码手机号（可选）</label>
        <div class="credential-input">
          <input id="credential-sms-phone" type="text" name="sms_phone" maxlength="64" autocomplete="off" spellcheck="false" placeholder="例如 +1 555-0100 或接码手机号">
          <button class="button text" type="button" data-copy="credential-sms-phone">复制</button>
        </div>
        <div class="fields">
          <label>账号资料 · 注册姓名（可选）<input type="text" name="register_name" maxlength="120" autocomplete="off" spellcheck="false" placeholder="例如 Zhang San / 注册填写姓名"></label>
          <label>账号资料 · 生日（可选）<input type="text" name="birthday" maxlength="32" autocomplete="off" spellcheck="false" placeholder="例如 1996-05-18"></label>
          <label>账号资料 · 性别（可选）<select name="gender"><option value="">未填写</option><option value="男">男</option><option value="女">女</option><option value="保密">保密</option></select></label>
        </div>
      </fieldset>
      <p class="feedback" id="credential-status" aria-live="polite" hidden></p>
      <div class="google-retire-bar" id="window-retire-bar" hidden>
        <span>窗口与静态 IP 仍保留使用，仅此谷歌账号作废？</span>
        <button class="button danger-soft" type="button" id="retire-window-google">作废此谷歌账号</button>
      </div>
    </fieldset>
    <div id="window-fields" class="fields"></div>
    <div class="dialog-actions"><button type="submit" class="button primary" id="save-window">保存窗口</button></div>
    <p class="feedback" id="window-form-status" aria-live="polite" hidden></p>
  </form>
</dialog>

<dialog id="retire-google-dialog" aria-labelledby="retire-google-title">
  <div class="dialog-head"><div><h2 id="retire-google-title">作废谷歌账号（保留窗口与 IP）</h2><p id="retire-google-caption"></p></div><form method="dialog"><button class="button text" aria-label="关闭作废确认">关闭</button></form></div>
  <form id="retire-google-form">
    <p class="retire-hint">仅将该谷歌账号及其密码、2FA、收码手机号等凭据移入「作废 / 弃用存档 → 作废谷歌账号」；当前窗口和静态 IP 会继续保留在工作窗口。</p>
    <div class="reason-chips" aria-label="快捷原因">
      <button type="button" class="reason-chip" data-retire-reason="谷歌封号">谷歌封号</button>
      <button type="button" class="reason-chip" data-retire-reason="手机验证失败">手机验证失败</button>
      <button type="button" class="reason-chip" data-retire-reason="2FA异常">2FA异常</button>
      <button type="button" class="reason-chip" data-retire-reason="弃用换新">弃用换新</button>
    </div>
    <div class="fields">
      <label>账号标签 <span class="required">*</span><select name="status"><option value="封号">封号</option><option value="停用（可申诉）">停用（可申诉）</option></select></label>
      <label>作废原因 <span class="required">*</span><input name="reason" maxlength="200" required value="封号"></label>
      <label class="full">备注（可选）<input name="notes" maxlength="500" placeholder="例如：已申诉失败 / 换绑新号前归档"></label>
    </div>
    <label class="checkbox"><input type="checkbox" name="clear_social" checked>同时清空该窗口的社媒状态列（YouTube / TikTok / IG / FB / X），方便换绑新号</label>
    <p class="feedback" id="retire-google-status" aria-live="polite" hidden></p>
    <div class="dialog-actions">
      <button type="button" class="button secondary" id="cancel-retire-google">取消</button>
      <button type="submit" class="button danger-solid" id="confirm-retire-google">确认移入作废谷歌账号</button>
    </div>
  </form>
</dialog>

<dialog id="retired-google-dialog" aria-labelledby="rg-dialog-title">
  <div class="dialog-head"><div><h2 id="rg-dialog-title">作废谷歌账号详情</h2><p id="rg-dialog-description"></p></div><form method="dialog"><button class="button text" aria-label="关闭作废谷歌账号编辑">关闭</button></form></div>
  <form id="rg-form">
    <fieldset class="google-fields">
      <legend>账号与密码资料（钥匙串加密存储）</legend>
      <div class="fields">
        <label>Google 账号（完整） <span class="required">*</span><input name="google" maxlength="240" required autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="example@gmail.com"></label>
        <label>账号标签 <span class="required">*</span><select name="status"><option value="正常">正常</option><option value="停用（可申诉）">停用（可申诉）</option><option value="封号">封号</option></select></label>
        <label>指纹浏览器名字（可选）<input name="browser_name" list="browser-name-presets" maxlength="80" autocomplete="off" placeholder="例如 BitBrowser / NexBrowser / AdsPower"></label>
        <label>所属 / 原窗口编号（可选）<input type="number" name="origin_window_no" min="1" max="99999" placeholder="例如 21"></label>
        <label class="full">原因 / 说明（可选）<input name="reason" maxlength="200" placeholder="例如 谷歌封号 / 手机验证停用已提交申诉 / 备用新号"></label>
      </div>
      <fieldset id="rg-credential-fields" class="credential-fields" disabled>
        <label for="rg-credential-password">Google 账号密码（原始密码）</label>
        <div class="credential-input">
          <input id="rg-credential-password" type="password" name="google_password" maxlength="512" autocomplete="new-password">
          <button class="button text" type="button" data-rg-reveal="rg-credential-password">显示</button>
          <button class="button text" type="button" data-rg-copy="rg-credential-password">复制</button>
        </div>
        <label for="rg-credential-social-password">社交软件密码</label>
        <div class="credential-input">
          <input id="rg-credential-social-password" type="password" name="social_password" maxlength="512" autocomplete="new-password">
          <button class="button text" type="button" data-rg-reveal="rg-credential-social-password">显示</button>
          <button class="button text" type="button" data-rg-copy="rg-credential-social-password">复制</button>
        </div>
        <label for="rg-credential-twofa-url">2FA 验证链接 / 密钥（可选）</label>
        <div class="credential-input">
          <input id="rg-credential-twofa-url" type="password" name="twofa_url" maxlength="2048" autocomplete="off" spellcheck="false">
          <a class="button text" id="rg-open-twofa-url" target="_blank" rel="noopener noreferrer" hidden>打开</a>
          <button class="button text" type="button" data-rg-reveal="rg-credential-twofa-url">显示</button>
          <button class="button text" type="button" data-rg-copy="rg-credential-twofa-url">复制</button>
        </div>
        <div class="totp-box" id="rg-totp-box" hidden>
          <div class="totp-main">
            <span class="totp-label">本机实时 2FA 验证码</span>
            <strong class="totp-code" id="rg-totp-code">--- ---</strong>
            <span class="totp-timer" id="rg-totp-timer">30s</span>
          </div>
          <button class="button secondary" type="button" id="rg-copy-totp">复制验证码</button>
        </div>
        <div class="backup-codes-head">
          <label for="rg-credential-backup-codes">一次性备用码（支持整批 10 组 / 多组，可选）<span class="backup-codes-count" id="rg-backup-codes-count" hidden></span></label>
          <div class="backup-codes-actions">
            <button class="button text" type="button" id="rg-toggle-backup-codes" aria-pressed="false">显示</button>
            <button class="button text" type="button" data-rg-copy="rg-credential-backup-codes">复制全部</button>
          </div>
        </div>
        <textarea id="rg-credential-backup-codes" class="secret-textarea" name="backup_codes" rows="5" maxlength="4096" autocomplete="off" spellcheck="false" placeholder="可直接整批粘贴 10 组 8 位备用码或其他格式备用码（支持多行、双列、空格或 1. 2. 编号格式）"></textarea>
        <div class="backup-code-chips" id="rg-backup-codes-chips" hidden></div>
        <label>辅助邮箱（可选）<input type="email" name="recovery_email" maxlength="320" autocomplete="off" spellcheck="false"></label>
        <label for="rg-credential-sms-phone">收码手机号（可选）</label>
        <div class="credential-input">
          <input id="rg-credential-sms-phone" type="text" name="sms_phone" maxlength="64" autocomplete="off" spellcheck="false">
          <button class="button text" type="button" data-rg-copy="rg-credential-sms-phone">复制</button>
        </div>
        <div class="fields">
          <label>账号资料 · 注册姓名（可选）<input type="text" name="register_name" maxlength="120" autocomplete="off" spellcheck="false" placeholder="例如 Zhang San / 注册填写姓名"></label>
          <label>账号资料 · 生日（可选）<input type="text" name="birthday" maxlength="32" autocomplete="off" spellcheck="false"></label>
          <label>账号资料 · 性别（可选）<select name="gender"><option value="">未填写</option><option value="男">男</option><option value="女">女</option><option value="保密">保密</option></select></label>
        </div>
      </fieldset>
      <p class="feedback" id="rg-credential-status" aria-live="polite" hidden></p>
    </fieldset>
    <div id="rg-meta-fields" class="fields">
      <label>原静态 IP（可选）<input name="origin_ip" maxlength="80" spellcheck="false" autocapitalize="off" placeholder="例如 1.1.1.1"></label>
      <label>区域（可选）<input name="static_region" maxlength="120" placeholder="例如 美国"></label>
      <label>YouTube 快照<input name="youtube" maxlength="120"></label>
      <label>TikTok 快照<input name="tiktok" maxlength="120"></label>
      <label>Instagram 快照<input name="instagram" maxlength="120"></label>
      <label>Facebook 快照<input name="facebook" maxlength="120"></label>
      <label>X 快照<input name="x" maxlength="120"></label>
      <label class="full">备注（可选）<input name="notes" maxlength="500"></label>
    </div>
    <div class="dialog-actions"><button type="submit" class="button primary" id="rg-save">保存作废账号</button></div>
    <p class="feedback" id="rg-form-status" aria-live="polite" hidden></p>
  </form>
</dialog>
</body>
</html>
"""


STYLE = """
:root {
  color-scheme: light;
  --ink: #1b2336; --muted: #59657b; --line: #dfe4ef; --surface: #fff; --bg: #f2f5fb;
  --rail: #18233b; --accent: #4737c4; --accent-dark: #3527a1;
  font: 16px/1.5 -apple-system, BlinkMacSystemFont, "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
  color: var(--ink); background: var(--bg);
}
* { box-sizing: border-box; }
body { margin: 0; }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
button, input, select, textarea { font: inherit; }
button { cursor: pointer; }
button:disabled { cursor: default; opacity: .55; }
:focus-visible { outline: 3px solid #7566ec; outline-offset: 2px; }
[hidden] { display: none !important; }
h1, h2, p { margin: 0; }
h1 { font-size: clamp(1.75rem, 3.5vw, 2.5rem); font-weight: 750; letter-spacing: -.045em; line-height: 1.2; }
h2 { font-size: 1.125rem; font-weight: 700; letter-spacing: -.02em; }
.section-title { font-size: clamp(1.55rem, 3.2vw, 2.1rem); }
[data-view="archive"] .working-only, [data-view="google"] .working-only { display: none !important; }
body:not([data-view="archive"]) .archive-only { display: none !important; }
body:not([data-view="google"]) .google-only { display: none !important; }
[data-view="google"] #batch-run { display: none !important; }
.archive-tabs {
  display: flex; align-items: center; gap: 8px; padding: 10px 22px; flex-wrap: wrap;
  border-bottom: 1px solid var(--line); background: #f8faff;
}
.archive-tab {
  display: inline-flex; align-items: center; gap: 8px;
  padding: 8px 14px; border-radius: 9px; border: 1px solid var(--line);
  background: #fff; color: var(--muted); font-size: .9rem; font-weight: 600;
  transition: background .15s, color .15s, border-color .15s;
}
.archive-tab:hover { color: var(--ink); border-color: #c7d1e6; }
.archive-tab.active { background: var(--accent); border-color: var(--accent); color: #fff; }
.archive-tab.gtab-ok.active { background: #16794d; border-color: #16794d; }
.archive-tab.gtab-warn.active { background: #b4690e; border-color: #b4690e; }
.archive-tab.gtab-ban.active { background: #b92b43; border-color: #b92b43; }
.tab-count {
  font: 700 .76rem/1 ui-monospace, Menlo, monospace; padding: 2px 7px; border-radius: 99px;
  background: #eef2fa; color: var(--ink);
}
.archive-tab.active .tab-count { background: rgba(255,255,255,.22); color: #fff; }
.gstatus-pill {
  display: inline-flex; align-items: center; padding: 2px 9px; border-radius: 99px;
  font-size: .78rem; font-weight: 650; white-space: nowrap;
}
.gstatus-pill.normal { background: #e3f7ee; color: #136f45; }
.gstatus-pill.appeal { background: #fef2db; color: #9c5907; }
.gstatus-pill.banned { background: #fce5ea; color: #9c2238; }
.gstatus-select {
  padding: 4px 10px; border-radius: 99px; font-size: .8rem; font-weight: 650;
  border: 1px solid transparent; cursor: pointer;
}
.gstatus-select.normal { background: #e3f7ee; color: #136f45; border-color: #b8e8d1; }
.gstatus-select.appeal { background: #fef2db; color: #9c5907; border-color: #f3d299; }
.gstatus-select.banned { background: #fce5ea; color: #9c2238; border-color: #f2bcc8; }
.win-google-tag {
  display: inline-block; margin-top: 3px; padding: 1px 6px; border-radius: 99px;
  font-size: .7rem; font-weight: 650;
}
.win-google-tag.appeal { background: #fef2db; color: #9c5907; }
.win-google-tag.banned { background: #fce5ea; color: #9c2238; }
.google-retire-bar {
  margin-top: 10px; padding: 10px 12px; border-radius: 9px;
  background: #fff6f7; border: 1px dashed #e7b5be;
  display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap;
  font-size: .84rem; color: #7a2c3b;
}
.button.danger-soft {
  background: #fff; border: 1px solid #d98290; color: #a3263c; padding: 6px 12px; font-size: .84rem;
}
.button.danger-soft:hover:not(:disabled) { background: #fce8ec; border-color: #c24b60; }
.button.danger-solid { background: #bf2e47; border: 1px solid #bf2e47; color: #fff; }
.button.danger-solid:hover:not(:disabled) { background: #9f2238; }
.retire-hint {
  margin: 0 0 12px; padding: 10px 12px; border-radius: 9px;
  background: #f6f8fd; border: 1px solid var(--line); font-size: .86rem; color: var(--muted);
}
.reason-chips { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
.reason-chip {
  padding: 4px 10px; border-radius: 99px; border: 1px solid #d5dceb;
  background: #fff; color: var(--ink); font-size: .8rem; font-weight: 550;
}
.reason-chip:hover { border-color: var(--accent); color: var(--accent); background: #f4f3ff; }
.retired-google-table { width: 100%; border-collapse: collapse; }
.retired-google-table th, .retired-google-table td { padding: 11px 14px; text-align: left; border-bottom: 1px solid var(--line); vertical-align: middle; font-size: .88rem; }
.retired-google-table th { background: #f8faff; color: var(--muted); font-size: .8rem; font-weight: 700; white-space: nowrap; }
.retired-google-table tbody tr:hover { background: #f8faff; }
.rg-reason-pill {
  display: inline-block; padding: 2px 9px; border-radius: 99px;
  background: #fce5ea; color: #9c2238; font-size: .78rem; font-weight: 650;
}
.social-chips { display: flex; flex-wrap: wrap; gap: 5px; }
.social-chip {
  display: inline-block; padding: 2px 7px; border-radius: 6px;
  background: #eef2fa; color: #364159; font-size: .75rem;
}
.social-chip.risk { background: #fce5ea; color: #9c2238; }
.leak-section { display: grid; gap: 10px; margin-top: 12px; }
.leak-card {
  border: 1px solid var(--line); border-radius: 11px; padding: 12px 14px; background: #fbfcff;
}
.leak-card.reject { border-color: #efb8c2; background: #fff6f8; }
.leak-card.warn { border-color: #f0d49c; background: #fffbf2; }
.leak-card.pass { border-color: #b7e6d0; background: #f4fcf8; }
.leak-card-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 6px; }
.leak-card-head strong { font-size: .92rem; color: var(--ink); }
.leak-summary { margin: 0; font-size: .86rem; color: var(--ink); line-height: 1.5; }
.leak-advice { margin: 6px 0 0; font-size: .8rem; color: var(--muted); line-height: 1.45; }
.leak-countries { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
.leak-country-pill {
  padding: 2px 8px; border-radius: 99px; font-size: .76rem; font-weight: 650;
  background: #eef2fa; color: #364159;
}
.leak-country-pill.cn { background: #fce5ea; color: #9c2238; }
.leak-details { margin-top: 8px; font-size: .8rem; color: var(--muted); }
.leak-details summary { cursor: pointer; font-weight: 600; color: var(--accent); }
.leak-dns-list { margin: 8px 0 0; padding-left: 18px; max-height: 180px; overflow-y: auto; display: grid; gap: 4px; }
.leak-dns-list li { font-size: .78rem; color: var(--ink); }
.leak-dns-list li.cn { color: #9c2238; font-weight: 600; }
.leak-env-banner {
  margin-bottom: 10px; padding: 8px 12px; border-radius: 9px;
  background: #f4f6fd; border: 1px solid var(--line); font-size: .82rem; color: var(--ink); font-weight: 560;
}
.window-probe-box {
  margin-bottom: 12px; padding: 11px 13px; border-radius: 10px;
  background: #f8faff; border: 1px solid #d5ddf3;
}
.window-probe-title { margin: 0 0 7px; font-size: .82rem; font-weight: 650; color: var(--ink); }
.window-probe-row { display: flex; gap: 7px; align-items: center; flex-wrap: wrap; }
.window-probe-row input { flex: 1; min-width: 220px; padding: 6px 9px; border: 1px solid var(--line); border-radius: 7px; background: #fff; font-size: .8rem; }
.window-probe-tip { margin: 6px 0 0; font-size: .76rem; color: var(--muted); }
.window-leak-pill {
  display: inline-block; margin-top: 3px; padding: 1px 7px; border-radius: 99px;
  border: 0; font-size: .72rem; font-weight: 650; cursor: pointer;
}
.window-leak-pill.pass { background: #dcf6e9; color: #136f45; }
.window-leak-pill.warn { background: #fef1d6; color: #9c5907; }
.window-leak-pill.reject { background: #fce3e8; color: #9c2238; }
small { font-size: .8125rem; }
.shell { display: grid; grid-template-columns: 210px minmax(0, 1fr); min-height: 100vh; }
.rail {
  position: sticky; top: 0; height: 100vh; display: flex; flex-direction: column; padding: 31px 16px 22px;
  background: var(--rail); color: #fff;
}
.brand { display: flex; gap: 12px; align-items: center; padding: 0 9px; margin-bottom: 46px; color: white; }
.brand:hover { text-decoration: none; }
.brand-meta { display: flex; flex-direction: column; gap: 2px; line-height: 1.15; }
.brand strong { font-size: 1.1rem; }
.brand-version { font: 600 .72rem/1 ui-monospace, Menlo, monospace; color: #9ec0ec; letter-spacing: .02em; }
.brand-icon {
  display: grid; flex: none; grid-template-columns: 1fr 1fr; gap: 4px; width: 38px; height: 38px;
  border-radius: 12px; background: #c3efdd; padding: 9px; transform: rotate(-6deg);
}
.brand-icon i { background: #273d64; border-radius: 2px; }
.brand-icon i:nth-child(2) { background: #7768df; }
.rail nav { display: grid; gap: 7px; }
.rail nav a, .rail nav button { display: flex; align-items: center; gap: 12px; padding: 10px 13px; border-radius: 9px; color: #bfcbe0; font-size: .9375rem; }
.rail nav button { border: 0; background: none; text-align: left; }
.rail nav a:hover, .rail nav button:hover, .rail nav .current { color: #fff; background: #2a3652; text-decoration: none; }
.nav-icon { width: 19px; text-align: center; font-size: 1.125rem; color: #c3efdd; }
.rail-status { margin-top: auto; padding: 12px; background: #222e48; border: 1px solid #334361; border-radius: 10px; display: flex; align-items: baseline; gap: 9px; font-size: .875rem; }
.rail-status small { display: block; font-size: .75rem; color: #bbc7dd; margin-top: 3px; }
.online { flex: none; width: 7px; height: 7px; border-radius: 50%; background: #97edc3; }
main { padding: 22px clamp(20px, 3.1vw, 48px) 42px; max-width: 1550px; width: 100%; margin: 0 auto; }
.topbar { display: flex; justify-content: space-between; align-items: center; padding-bottom: 18px; border-bottom: 1px solid var(--line); }
.crumb { font-size: .875rem; color: var(--muted); }
.crumb span { color: #8c98af; margin: 0 6px; }
.intro { margin: 28px 0 22px; }
.intro p { margin-top: 8px; color: var(--muted); }
.metrics { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 13px; margin-bottom: 18px; }
.metrics article, .panel { background: var(--surface); border: 1px solid var(--line); border-radius: 14px; box-shadow: 0 3px 8px #23365e06; }
.metrics article { padding: 14px 16px; }
.metric-kicker { display: flex; align-items: center; gap: 8px; font-size: .875rem; font-weight: 620; }
.metric-icon { display: inline-grid; place-items: center; width: 27px; height: 27px; border-radius: 8px; font-size: 1rem; }
.violet { background: #ece8fc; color: #4a36aa; }
.green { background: #dcf4e9; color: #176b49; }
.amber { background: #fff0d6; color: #82500f; }
.blue { background: #dfeefd; color: #275791; }
.metrics strong { font: 700 1.75rem/1.1 ui-monospace, Menlo, monospace; display: block; margin: 10px 0 4px; }
.metrics small { color: var(--muted); }
.workspace { display: grid; grid-template-columns: minmax(0, 1.12fr) minmax(0, 1fr); gap: 16px; align-items: start; }
.panel { min-width: 0; overflow: hidden; }
.form-panel, .result-panel { padding: 20px; }
.panel-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 12px; padding-bottom: 17px; }
.panel-head p, .dialog-head p { color: var(--muted); font-size: .875rem; margin-top: 3px; }
.fields { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px 13px; }
.full { grid-column: 1 / -1; }
label { display: block; min-width: 0; font-weight: 620; font-size: .875rem; }
.required { color: #654bd1; }
input:not([type=checkbox]), select, textarea {
  display: block; width: 100%; min-width: 0; border: 1px solid #d7dfee; border-radius: 8px;
  background: #f8faff; color: var(--ink); padding: 9px 10px; margin-top: 5px; font-size: .875rem; line-height: 1.5;
}
input::placeholder { color: #66738a; font-weight: 400; }
input:focus, select:focus, textarea:focus { border-color: #7566ec; }
select {
  appearance: none; padding-right: 30px;
  background-image: linear-gradient(45deg, transparent 50%, #58647c 50%), linear-gradient(135deg, #58647c 50%, transparent 50%);
  background-position: calc(100% - 16px) 50%, calc(100% - 11px) 50%;
  background-size: 5px 5px; background-repeat: no-repeat;
}
.button {
  display: inline-flex; align-items: center; justify-content: center; gap: 8px; border-radius: 8px;
  border: 1px solid transparent; padding: 8px 13px; font-size: .875rem; font-weight: 660; line-height: 1.5;
}
.primary { color: #fff; background: var(--accent); }
.primary:hover:enabled { background: var(--accent-dark); }
.secondary { background: white; color: #283453; border-color: #d7dfee; }
.secondary:hover:enabled, .text:hover:enabled { background: #edf0fc; }
.text { background: transparent; color: #46536e; }
.form-actions, .dialog-actions { display: flex; align-items: center; flex-wrap: wrap; gap: 7px; margin-top: 17px; }
.skip-toggle { display: inline-flex; align-items: center; gap: 6px; margin-top: 11px; font-size: .8125rem; color: var(--muted); cursor: pointer; user-select: none; }
.skip-toggle input { width: auto; height: auto; margin: 0; accent-color: var(--accent); }
#rdap-form textarea { width: 100%; min-height: 110px; font: 400 .78rem/1.4 ui-monospace, Menlo, monospace; padding: 8px 10px; border: 1px solid #d5ddf0; border-radius: 8px; resize: vertical; }
.privacy { margin-top: 12px; color: var(--muted); font-size: .8125rem; }
.privacy span { color: #654bd1; }
.feedback { margin-top: 11px; background: #eef1fc; color: #39476d; font-size: .875rem; padding: 8px 11px; border-radius: 7px; overflow-wrap: anywhere; }
.feedback.error { background: #fdebee; color: #8f2f3c; }
.spinner { width: 13px; height: 13px; border: 2px solid #fff7; border-top-color: white; border-radius: 50%; animation: spin .8s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }
.round { display: grid; grid-template-columns: 32px minmax(0, 1fr) auto; gap: 9px; align-items: start; padding: 10px 0; border-top: 1px solid #edf0f7; }
.round:first-child { border-top-color: var(--line); }
.round-index { display: grid; place-items: center; height: 29px; background: #eef1fb; border-radius: 8px; color: #4c5185; font: 650 .81rem ui-monospace, Menlo, monospace; }
.round-index.ref { background: #e8f5f0; color: #19684e; font: 700 .7rem/1 inherit; }
.round-body { min-width: 0; overflow-wrap: anywhere; }
.round-name { font-size: .9375rem; font-weight: 700; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.round-score { font: 700 .78rem/1 ui-monospace, Menlo, monospace; padding: 3px 7px; border-radius: 99px; background: #eef1fb; color: #3c3794; }
.round-ref-tag { font-size: .72rem; font-weight: 600; padding: 2px 7px; border-radius: 99px; background: #eef1f8; color: #535f77; }
.round-meta { font-size: .8125rem; color: var(--muted); margin-top: 2px; }
.round-breakdown { font-size: .75rem; color: #67748b; margin-top: 2px; }
#result-verdict { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.round-links { display: flex; flex-wrap: wrap; gap: 3px 10px; margin-top: 3px; }
.round-links a, .inline { font-size: .8125rem; font-weight: 620; }
.inline { border: 0; padding: 0; background: transparent; color: var(--accent); text-align: left; }
.inline:hover { text-decoration: underline; }
.inline.danger { color: #a6374b; }
.badge { display: inline-flex; width: max-content; max-width: 100%; white-space: nowrap; align-items: center; font-size: .75rem; line-height: 1.35; font-weight: 680; padding: 4px 8px; border-radius: 99px; background: #eef1f8; color: #535f77; }
button.badge { appearance: none; border: 0; margin: 0; transition: filter .15s ease, box-shadow .15s ease; }
button.badge:hover { filter: brightness(.95); box-shadow: inset 0 0 0 1px color-mix(in srgb, currentColor 32%, transparent); }
button.badge:active { filter: brightness(.9); }
.badge.pass, .badge.ok { background: #dcf4e9; color: #166645; }
.badge.warn, .badge.blocked, .badge.manual { background: #fff0d6; color: #784812; }
.badge.reject, .badge.error { background: #fde6ed; color: #942d43; }
.badge.incomplete { background: #e7eafb; color: #44368c; }
.pub-sync-tag { display: block; margin-top: 4px; font-size: .72rem; line-height: 1.35; color: #2f6c4f; font-weight: 560; overflow-wrap: anywhere; }
.pub-sync-tag.warn { color: #9a4728; }
.totp-box { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 10px 12px; border: 1px solid #d5ddf3; border-radius: 9px; background: #f3f6ff; }
.totp-main { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.totp-label { font-size: .78rem; color: var(--muted); font-weight: 600; }
.totp-code { font: 750 1.2rem/1 ui-monospace, Menlo, monospace; letter-spacing: .12em; color: #2a247a; }
.totp-timer { font: 650 .78rem/1 ui-monospace, Menlo, monospace; padding: 3px 7px; border-radius: 99px; background: #e3e8fb; color: #3d3596; }
.totp-timer.urgent { background: #fde6ed; color: #9a2941; }
.result-notes { margin: 0 0 8px; padding: 8px 12px 8px 27px; background: #f5f6fc; border-radius: 8px; color: #46536e; font-size: .8125rem; }
.score-cap-note { margin: 0 0 10px; padding: 8px 11px; border-radius: 8px; background: #fff4e5; border: 1px solid #f4d7ad; color: #7a4610; font-size: .8125rem; line-height: 1.5; overflow-wrap: anywhere; }
.score-cap-note.vetoed { background: #fdecef; border-color: #f4c3ce; color: #8c273c; }
.score-cap-note.scaled { background: #eef1fc; border-color: #d6def7; color: #39476d; }
.result-actions { border-top: 1px solid var(--line); padding-top: 11px; margin-top: 4px; }
.lower { margin-top: 17px; scroll-margin-top: 16px; }
.lower .panel-head { padding: 17px 20px 14px; align-items: center; }
.search { width: min(100%, 235px); }
.search input { margin-top: 0; }
.table-wrap { overflow-x: auto; }
.window-actions { display: flex; align-items: center; justify-content: flex-end; gap: 8px; flex-wrap: wrap; max-width: 100%; margin-left: auto; }
.window-actions .search { width: min(100%, 205px); }
.window-buttons { display: flex; align-items: center; justify-content: flex-end; flex-wrap: wrap; gap: 7px; }
.window-buttons .button { white-space: nowrap; }
.ledger-toolbar { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin: 0 20px 12px; }
.ledger-toolbar label { flex: none; }
.ledger-toolbar select { width: min(100%, 240px); margin: 0; }
.ippure-exit-btn { margin-left: auto; }
.ippure-shortcuts { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
.ippure-clear { margin-right: auto; color: #a6374b; }
.ippure-exit-card { margin-top: 12px; padding: 14px; border: 1px solid var(--line); border-radius: 10px; background: #f8faff; }
.ippure-exit-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; padding-bottom: 10px; border-bottom: 1px solid #e6ebf5; }
.ippure-exit-ip { font-size: 1.08rem; }
.ippure-exit-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px 14px; margin: 12px 0 0; }
.ippure-exit-grid div { min-width: 0; }
.ippure-exit-grid dt { font-size: .75rem; color: var(--muted); }
.ippure-exit-grid dd { margin: 2px 0 0; font-size: .875rem; font-weight: 620; overflow-wrap: anywhere; }
#windows .panel-head { padding: 19px 20px 16px; align-items: center; }
#windows h1 { font-size: clamp(1.5rem, 3vw, 2rem); }
#audit { margin-top: 28px; padding-bottom: 12px; }
.windows-scroll { max-height: min(66vh, 680px); }
.window-scrollbar { padding: 4px 12px; border-top: 1px solid var(--line); background: #f6f8fd; }
.window-scrollbar input[type="range"] {
  appearance: none; display: block; width: 100%; height: 20px; margin: 0; padding: 0;
  border: 0; background: transparent; cursor: ew-resize;
}
.window-scrollbar input:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.window-scrollbar input::-webkit-slider-runnable-track { height: 8px; border-radius: 6px; background: #e2e8f4; }
.window-scrollbar input::-webkit-slider-thumb {
  appearance: none; width: max(32px, var(--scroll-thumb-width, 40%)); height: 10px; margin-top: -1px;
  border: 0; border-radius: 6px; background: #707c99;
}
.window-scrollbar input::-moz-range-track { height: 8px; border-radius: 6px; background: #e2e8f4; }
.window-scrollbar input::-moz-range-thumb {
  width: max(32px, var(--scroll-thumb-width, 40%)); height: 10px; border: 0; border-radius: 6px; background: #707c99;
}
.windows-table { min-width: 1180px; }
.windows-table th:first-child, .windows-table td:first-child { position: sticky; left: 0; z-index: 1; }
[data-view="working"] .windows-table th:last-child, [data-view="working"] .windows-table td:last-child { position: sticky; right: 0; z-index: 1; box-shadow: -1px 0 #dfe4ef; }
.windows-table th { position: sticky; top: 0; z-index: 2; }
.windows-table th:first-child, [data-view="working"] .windows-table th:last-child { z-index: 3; }
.windows-table td:first-child, [data-view="working"] .windows-table td:last-child { background: #fff; }
.windows-table th { padding: 8px 8px; }
.windows-table td { padding: 4px 8px; line-height: 1.35; vertical-align: middle; }
.windows-table td:first-child, .windows-table th:first-child { padding-left: 14px; }
.windows-table td:last-child, .windows-table th:last-child { padding-right: 14px; }
.windows-table :is([data-column="window_no"], [data-column="window_status"], [data-column="static_region"],
  [data-column="ip_status"], [data-column="google"], [data-column="youtube"], [data-column="tiktok"],
  [data-column="instagram"], [data-column="facebook"], [data-column="x"]) { width: 1%; }
.window-value { display: -webkit-box; -webkit-box-orient: vertical; -webkit-line-clamp: 2; overflow: hidden; }
.window-value.account-value, .window-value.x-value { display: block; white-space: nowrap; }
.window-value.status-stack { display: flex; flex-direction: column; align-items: flex-start; gap: 1px; line-height: 1.15; overflow: visible; -webkit-line-clamp: unset; }
.status-stack .status-main { font-size: .8125rem; font-weight: 600; white-space: nowrap; max-width: 100%; overflow: hidden; text-overflow: ellipsis; }
.status-stack .status-sub { font-size: .72rem; opacity: .88; white-space: nowrap; max-width: 100%; overflow: hidden; text-overflow: ellipsis; }
.windows-table [data-column="ip"], [data-view="working"] .windows-table td:last-child { white-space: nowrap; }
.windows-table [data-column="ip"] .window-value { display: block; text-overflow: ellipsis; }
.windows-table .actual-analysis { min-width: 212px; width: 228px; max-width: 252px; }
.analysis-preview { display: grid; grid-template-columns: minmax(0, 1fr) max-content; align-items: center; gap: 6px; white-space: nowrap; }
.analysis-summary { overflow: hidden; text-overflow: ellipsis; font-weight: 650; }
.analysis-preview .badge { padding: 2px 7px; font-variant-numeric: tabular-nums; }
.analysis-ippure { font-size: .72rem; color: var(--muted); margin-top: 2px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.analysis-ippure.warn { color: #8c5310; }
.analysis-ippure.reject { color: #942d43; }
.analysis-hint { display: flex; flex-wrap: wrap; align-items: center; gap: 3px 7px; margin-top: 3px; font-size: .75rem; color: #784812; }
.analysis-hint .inline, .analysis-hint a { font-size: .75rem; font-weight: 620; }
.provisional-banner { margin: 0 0 12px; padding: 9px 12px; border-radius: 8px; background: #fff0d6; color: #784812; font-size: .875rem; line-height: 1.5; }
.backup-import { order: -1; }
#batch-stop { margin-left: auto; padding: 4px 10px; font-size: .8125rem; }
.analysis-rating { margin: 0 0 10px; color: var(--accent); font-weight: 650; }
.analysis-lines { margin: 0; padding: 4px 0 4px 22px; overflow-wrap: anywhere; }
.analysis-lines li + li { margin-top: 8px; }
.grading-details { margin-top: 14px; color: var(--muted); font-size: .875rem; }
.grading-details summary { width: max-content; color: var(--accent); cursor: pointer; }
.grading-details p { margin-top: 5px; }
.grading-details ul { margin: 4px 0; padding-left: 22px; }
[data-view="working"] .windows-table td:nth-last-child(2) { min-width: 158px; }
[data-view="archive"] .windows-table { min-width: 1160px; --archive-actions-width: 6rem; --archive-verdict-width: 9rem; }
[data-view="archive"] .windows-table [data-column] { padding-inline: 8px; }
[data-view="archive"] .windows-table .actual-analysis { min-width: 184px; width: 196px; max-width: 220px; }
[data-view="archive"] .windows-table .x-column {
  position: sticky; right: calc(var(--archive-actions-width) + var(--archive-verdict-width));
  width: 3.25rem; min-width: 3.25rem; max-width: 3.25rem; padding-inline: 8px;
  box-shadow: -1px 0 #dfe4ef;
}
[data-view="archive"] .windows-table .x-value { max-width: 4rem; text-overflow: ellipsis; }
[data-view="archive"] .windows-table .window-verdict {
  position: sticky; right: var(--archive-actions-width); width: var(--archive-verdict-width);
  min-width: var(--archive-verdict-width); max-width: var(--archive-verdict-width);
  padding-inline: 9px; box-shadow: -1px 0 #dfe4ef;
}
[data-view="archive"] .windows-table .window-actions-cell {
  position: sticky; right: 0; width: var(--archive-actions-width); min-width: var(--archive-actions-width);
  max-width: var(--archive-actions-width); padding-inline: 9px; box-shadow: -1px 0 #dfe4ef;
}
[data-view="archive"] .windows-table th:is(.x-column, .window-verdict, .window-actions-cell) { z-index: 3; }
[data-view="archive"] .windows-table td:is(.x-column, .window-verdict, .window-actions-cell) { z-index: 1; background: #fff; }
[data-view="archive"] .windows-table td.x-column.flag { background: #fde6ed; }
[data-view="archive"] .windows-table td.x-column.muted-status { background: #e7e8eb; }
[data-view="archive"] .windows-table .window-verdict .badge { width: auto; white-space: normal; overflow-wrap: anywhere; }
.windows-table .row-actions { flex-wrap: nowrap; }
[data-view="archive"] .windows-table .row-actions { flex-wrap: wrap; gap: 4px 7px; }
[data-view="archive"] .windows-table .row-actions .inline { white-space: nowrap; }
.windows-table .cell-muted { color: var(--muted); }
.windows-table .flag { color: #942d43; background: #fde6ed; }
.windows-table td.muted-status { color: #424952; background: #e7e8eb; }
.windows-table td.muted-status .window-value:not(.status-stack) { display: block; white-space: nowrap; }
.batch-box { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; background: #eef1fc; border-radius: 8px; margin: 0 20px 12px; padding: 8px 12px; font-size: .875rem; }
.batch-box progress { width: min(100%, 160px); height: 8px; accent-color: var(--accent); }
#window-dialog { width: min(760px, calc(100% - 24px)); }
#backup-dialog { width: min(620px, calc(100% - 24px)); }
#backup-form input[type="file"] { padding-inline: 6px; }
.google-fields { min-width: 0; margin: 0 0 14px; padding: 12px; border: 1px solid var(--line); border-radius: 9px; }
.google-fields legend { padding: 0 5px; font-weight: 600; }
.credential-fields { min-width: 0; margin: 10px 0 0; padding: 0; border: 0; }
.credential-input { display: flex; align-items: center; gap: 5px; margin: 5px 0 10px; }
.credential-input input { margin: 0; flex: 1; }
.credential-input button { padding-inline: 8px; white-space: nowrap; }
.backup-codes-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin: 10px 0 5px; }
.backup-codes-head label { margin: 0; display: inline-flex; align-items: center; gap: 6px; }
.backup-codes-actions { display: flex; align-items: center; gap: 4px; }
.backup-codes-actions button { padding-inline: 8px; white-space: nowrap; }
.backup-codes-count {
  font: 700 .74rem/1 ui-monospace, Menlo, monospace; padding: 2px 7px; border-radius: 99px;
  background: #eceaff; color: var(--accent-dark);
}
.secret-textarea {
  width: 100%; min-height: 112px; resize: vertical; margin: 0 0 8px; padding: 8px 10px;
  font-family: ui-monospace, Menlo, monospace; font-size: .84rem; line-height: 1.55;
  border: 1px solid var(--line); border-radius: 8px; background: #fff; color: var(--ink);
}
.secret-textarea.masked { filter: blur(5px); user-select: none; }
.backup-code-chips { display: grid; grid-template-columns: repeat(auto-fill, minmax(126px, 1fr)); gap: 6px; margin: 0 0 10px; }
.backup-code-chip {
  display: inline-flex; align-items: center; justify-content: space-between; gap: 6px;
  padding: 5px 9px; border-radius: 7px; border: 1px solid #d5dbf0;
  background: #f5f7fe; color: var(--ink); font: 600 .8rem/1.2 ui-monospace, Menlo, monospace;
}
.backup-code-chip .code-idx { font-size: .7rem; color: var(--muted); font-weight: 500; }
.backup-code-chip:hover { border-color: var(--accent); background: #eceaff; color: var(--accent-dark); }
#window-form .dialog-actions { position: sticky; bottom: -20px; z-index: 1; padding: 8px 0; background: #fff; }
#window-fields textarea { min-height: 68px; resize: vertical; }
table { width: 100%; text-align: left; border-collapse: collapse; min-width: 820px; font-size: .875rem; }
th { background: #f2f5fc; color: #46536c; font-weight: 650; font-size: .8125rem; white-space: nowrap; padding: 10px 12px; }
td { border-bottom: 1px solid #ebeff6; padding: 10px 12px; vertical-align: top; max-width: 250px; overflow-wrap: anywhere; }
td:first-child, th:first-child { padding-left: 20px; }
td:last-child, th:last-child { padding-right: 20px; }
td small { display: block; color: var(--muted); font-size: .75rem; }
.row-actions { display: flex; gap: 7px 9px; flex-wrap: wrap; }
.mono { font-family: ui-monospace, Menlo, monospace; }
.empty { padding: 20px; text-align: center; color: var(--muted); font-size: .875rem; }
.ledger-status { margin: 10px 20px; }
.groups { margin: 0 20px 16px; }
.groups .empty { background: #f6f8fd; border-radius: 8px; }
.group { border-top: 1px solid var(--line); padding: 10px 0; }
.group summary { cursor: pointer; font-size: .875rem; }
.group summary .badge { margin-left: 7px; }
.group ul { margin: 7px 0 0; padding-left: 22px; font-size: .875rem; overflow-wrap: anywhere; }
dialog { width: min(680px, calc(100% - 24px)); max-height: calc(100% - 24px); padding: 20px; color: var(--ink); border: 1px solid var(--line); border-radius: 14px; box-shadow: 0 20px 80px #20294350; }
dialog::backdrop { background: #121b3294; }
.dialog-head { display: flex; align-items: start; justify-content: space-between; gap: 10px; margin-bottom: 14px; }
.dialog-head form { flex: none; }
.dialog-head button { white-space: nowrap; }
#report-text { height: min(48vh, 470px); min-height: 145px; resize: vertical; font-family: ui-monospace, Menlo, monospace; padding: 12px; }
.checkbox { display: flex; align-items: center; gap: 6px; margin-bottom: 10px; }
.checkbox input { accent-color: var(--accent); }
.dialog-actions { justify-content: flex-end; }
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
@media (max-width: 1100px) { .shell { grid-template-columns: 175px minmax(0, 1fr); } .form-panel, .result-panel { padding: 16px; } }
@media (min-width: 1101px) {
  [data-view="archive"] .windows-table { --archive-actions-width: 10rem; --archive-verdict-width: 10rem; }
  [data-view="archive"] .windows-table .row-actions { flex-wrap: nowrap; gap: 7px 9px; }
}
@media (max-width: 930px) { .workspace { grid-template-columns: 1fr; } }
@media (max-width: 680px) {
  .shell { display: block; }
  .rail { position: static; height: auto; padding: 12px; gap: 9px; }
  .brand { margin-bottom: 0; padding: 0; }
  .brand-icon { width: 33px; height: 33px; }
  .rail nav { display: flex; flex-wrap: wrap; }
  .rail nav a, .rail nav button { padding: 6px 8px; font-size: .875rem; }
  .rail-status { display: none; }
  main { padding: 14px 12px 26px; }
  .topbar { padding-bottom: 12px; }
  .intro { margin: 20px 0 16px; }
  .metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
  .metrics article { padding: 10px; }
  .windows-table th:first-child, .windows-table td:first-child { left: auto; }
  .ippure-exit-btn { margin-left: 0; }
  .ippure-exit-grid { grid-template-columns: 1fr; }
}
@media (max-width: 550px) {
  .window-actions { width: 100%; }
  .window-actions .search { width: 100%; }
  .window-buttons { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); width: 100%; }
  .window-buttons .button { padding-inline: 8px; }
}
@media (prefers-reduced-motion: reduce) { .spinner { animation: none; } }
"""


SCRIPT = """
'use strict';

const byId = id => document.getElementById(id);
const windowTableScroll = byId('window-table-scroll');
const windowScrollPosition = byId('window-scroll-position');
const form = byId('audit-form');
const viewMode = document.body.dataset.view;
const archiveView = viewMode === 'archive';
const googleView = viewMode === 'google';
let googleStatusFilter = 'all';
const sources = [
  ['ipinfo', 'IPinfo', '地理定位与运营商', 'https://ipinfo.io/'],
  ['scamalytics', 'Scamalytics', '欺诈分与代理标签', 'https://scamalytics.com/ip/'],
  ['ping0', 'Ping0', '风控值与 IP 类型', 'https://ping0.cc/ip/'],
  ['rdap', 'RDAP', '注册网段与 Abuse 联系人', 'https://rdap.org/ip/'],
];
const IPPURE_HOME = 'https://ippure.com/';
const sourceStatus = {ok: '已获取', manual: '手动复核', blocked: '需人工验证', error: '查询失败'};
let nodes = [];
let windows = [];
let retiredGoogleAccounts = [];
let totalWindows = 0;
let ledgerId = '';
let windowFields = [];
let editingWindow = null;
let editingWindowNo = null;
let archiveTab = archiveView && location.hash === '#google' ? 'google' : 'windows';
let editingRetiredGoogleId = null;
let rgLoadedCredentials = null;
let rgCredentialRequest = 0;
let rgTotpTimer = null;
let rgCurrentTotpCode = '';
let selected = null;
let pending = false;
let pendingIp = '';
let batch = {status: 'idle'};
let batchTimer;
let reportIp = null;
let reportRequest = 0;
let pingIp = null;
let scamIp = null;
let rdapIp = null;
let ippureIp = null;
let lastIppureExit = null;
const skipPing0Box = byId('skip-ping0');
if (skipPing0Box) {
  try { skipPing0Box.checked = localStorage.getItem('ipgo_skip_ping0') === '1'; } catch {}
  skipPing0Box.addEventListener('change', () => {
    try { localStorage.setItem('ipgo_skip_ping0', skipPing0Box.checked ? '1' : '0'); } catch {}
  });
}
const isSkipPing0 = () => Boolean(skipPing0Box?.checked);

function element(tag, value, className) {
  const node = document.createElement(tag);
  if (value != null) node.textContent = value;
  if (className) node.className = className;
  return node;
}

function badge(value, status) {
  return element('span', value, 'badge ' + status);
}

function note(id, message, error = false) {
  const box = byId(id);
  box.classList.toggle('error', error);
  box.textContent = message;
  box.hidden = !message;
}

async function request(path, options = {}, type = 'json') {
  const headers = new Headers(options.headers);
  headers.set('X-IP-Auditor', '1');
  if (ledgerId) headers.set('X-IPgo-Ledger', ledgerId);
  if (options.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
  const response = await fetch(path, {...options, headers});
  if (!response.ok) {
    const error = await response.json().catch(() => ({}));
    throw new Error(error.detail || '本机服务请求失败，请重试。');
  }
  if (response.status === 204) return null;
  if (type === 'text') return response.text();
  if (type === 'blob') return response.blob();
  return response.json();
}

function setRegion(value) {
  const choice = byId('region-choice');
  const input = byId('region-code');
  if (typeof value === 'string') {
    const preset = [...choice.options].some(item => item.value === value && item.value !== 'other');
    choice.value = preset ? value : 'other';
    input.value = preset ? '' : value;
  }
  const custom = choice.value === 'other';
  byId('custom-region').hidden = !custom;
  input.disabled = !custom;
  input.required = custom;
}

function amount(score, suffix) {
  return Number.isInteger(score) ? String(score) + suffix : '—';
}

function summary(key, source) {
  if (!['ok', 'manual'].includes(source.status)) return source.message;
  if (key === 'ipinfo') return [source.country, source.city, source.org,
    source.hosting === true ? 'Hosting 已检测到' : '', source.asn_type && 'ASN 类型 ' + source.asn_type
  ].filter(Boolean).join(' · ');
  if (key === 'scamalytics') return [
    amount(source.score, ' 分'), source.risk, source.country,
    source.residential_proxy && '住宅代理 ' + source.residential_proxy,
    source.blacklisted?.length && '命中名单'
  ].filter(Boolean).join(' · ');
  if (key === 'ping0') return [
    amount(source.risk_pct, '%'), source.risk_label, source.native_type, source.ip_category
  ].filter(Boolean).join(' · ');
  return [source.country, source.name, source.holder || source.network_description, source.abuse_email].filter(Boolean).join(' · ')
    || [source.start, source.end].filter(Boolean).join(' – ');
}

function nodeGradeText(node, detailed = false) {
  const g = node?.evaluation?.grading;
  if (!g) return '';
  if (g.total_score == null) return g.is_vetoed ? '封顶 45 分' : '待评分';
  const base = (g.provisional ? '暂评 ' : '') + g.total_score + ' 分';
  if (g.raw_score != null && g.raw_score > g.total_score) {
    if (detailed) {
      const capTag = g.cap_label || '封顶';
      return `原始 ${g.raw_score} → ${capTag} ${g.total_score} 分`;
    }
    return `${base}（原始 ${g.raw_score}）`;
  }
  return base;
}

function scoreCapNoteInfo(g) {
  if (!g || g.total_score == null) return null;
  const parts = sources.map(([key]) => g.breakdown?.[key]?.score).filter(value => value != null);
  const sumExpr = parts.length ? parts.join(' + ') + ' = ' + g.subtotal : String(g.subtotal ?? '');
  const isScaled = g.measured_max && g.scoring_max < 100;
  const isCapped = g.raw_score != null && g.raw_score > g.total_score;
  if (isCapped) {
    const capTag = g.cap_label || '封顶';
    const reason = (g.is_vetoed ? g.veto_reasons?.[0] : g.cap_reasons?.[0]) || '';
    const rawDesc = isScaled
      ? `已返回来源实得 ${sumExpr}/${g.scoring_max}（折算原始分 ${g.raw_score} 分）`
      : `四项实得 ${sumExpr} 分`;
    return {
      tone: g.is_vetoed ? 'vetoed' : '',
      text: `计分说明：${rawDesc}，因${capTag}压至 ${g.total_score} 分${reason ? '（' + reason + '）' : '。'}`,
    };
  }
  if (isScaled) {
    return {
      tone: 'scaled',
      text: `计分说明：已返回来源实得 ${sumExpr}/${g.scoring_max}，按 100 分制折算为 ${g.total_score} 分。`,
    };
  }
  return null;
}

function applyScoreNote(el, g) {
  const info = scoreCapNoteInfo(g);
  if (!info) {
    el.hidden = true;
    el.textContent = '';
    el.className = 'score-cap-note';
    return;
  }
  el.textContent = info.text;
  el.className = 'score-cap-note' + (info.tone ? ' ' + info.tone : '');
  el.hidden = false;
}

function ippureRiskTone(score) {
  if (!Number.isInteger(score)) return 'idle';
  if (score <= 30) return 'pass';
  if (score < 70) return 'warn';
  return 'reject';
}

function ippureRiskLevel(score) {
  if (!Number.isInteger(score)) return '无风险系数';
  if (score <= 30) return '低风险';
  if (score < 70) return '中等风险';
  return '高风险';
}

function ippureSummary(source) {
  if (!source) return '';
  const parts = [];
  if (Number.isInteger(source.fraud_score)) parts.push('风险系数 ' + source.fraud_score + '%');
  if (typeof source.is_residential === 'boolean') parts.push(source.is_residential ? '住宅 IP' : '机房 IP');
  if (typeof source.is_broadcast === 'boolean') parts.push(source.is_broadcast ? '广播 IP' : '原生 IP');
  if (typeof source.human_pct === 'number' && typeof source.bot_pct === 'number') {
    parts.push(`human ${source.human_pct}% / bot ${source.bot_pct}%`);
  }
  if (Number.isInteger(source.cf_score)) parts.push('Cloudflare 风险 ' + source.cf_score + '%');
  const org = [source.asn, source.as_organization].filter(Boolean).join(' ');
  if (org) parts.push(org);
  const loc = source.location || source.country_code;
  if (loc) parts.push(loc);
  if (source.note) parts.push(source.note);
  return parts.join(' · ') || '已复核';
}

function ippureCompactTag(source) {
  if (!source) return '';
  const parts = ['IPPure 参考'];
  if (Number.isInteger(source.fraud_score)) parts.push(source.fraud_score + '%');
  if (typeof source.is_residential === 'boolean') parts.push(source.is_residential ? '住宅' : '机房');
  if (typeof source.is_broadcast === 'boolean') parts.push(source.is_broadcast ? '广播' : '原生');
  return parts.join(' · ');
}

async function copyPlainText(text, statusId, label) {
  try {
    await navigator.clipboard.writeText(text);
    note(statusId, '已复制' + label + '：' + text);
  } catch {
    note(statusId, label + '：' + text + '（当前环境不支持自动剪贴板，请手动复制）', true);
  }
}

function sourceCards(node, onManual = showManual, onManualIppure = showManualIppure, onManualScam = showManualScam, onManualRdap = showManualRdap) {
  const cards = sources.map(([key, label, description, url], index) => {
    const data = node?.sources[key];
    const part = node?.evaluation?.grading?.breakdown?.[key];
    const row = element('div', null, 'round');
    const body = element('div', null, 'round-body');
    const roundNumber = element('span', String(index + 1).padStart(2, '0'), 'round-index');
    roundNumber.setAttribute('aria-label', '第 ' + (index + 1) + ' 项');
    const nameEl = element('div', null, 'round-name');
    nameEl.append(element('span', label));
    if (part && part.score != null) {
      nameEl.append(element('span', part.score + '/' + part.max + ' 分', 'round-score'));
    }
    body.append(nameEl, element('p', data ? summary(key, data) : description, 'round-meta'));
    if (part && part.summary && part.score != null) {
      body.append(element('p', part.summary, 'round-breakdown'));
    }
    if (data?.latest_check) body.append(element('p', '最近自动查询 · ' + data.latest_check, 'round-meta'));
    if (data) {
      const links = element('div', null, 'round-links');
      const sourceLink = element('a', '打开原站');
      sourceLink.href = url + node.ip;
      sourceLink.target = '_blank';
      sourceLink.rel = 'noopener noreferrer';
      links.append(sourceLink);
      if (key === 'ping0' && data.status !== 'ok') {
        const manual = element('button', data.status === 'manual' ? '修改补录' : '补录风控值', 'inline');
        manual.type = 'button';
        manual.addEventListener('click', () => onManual(node));
        links.append(manual);
      }
      if (key === 'scamalytics' && data.status !== 'ok') {
        const manual = element('button', data.status === 'manual' ? '修改补录' : '补录欺诈分', 'inline');
        manual.type = 'button';
        manual.addEventListener('click', () => onManualScam(node));
        links.append(manual);
      }
      if (key === 'rdap' && data.status !== 'ok') {
        const manual = element('button', data.status === 'manual' ? '修改补录' : '补录 RDAP', 'inline');
        manual.type = 'button';
        manual.addEventListener('click', () => onManualRdap(node));
        links.append(manual);
      }
      body.append(links);
    }
    row.append(roundNumber, body, badge(data ? sourceStatus[data.status] : pending ? '查询中' : '待检测', data?.status || 'idle'));
    return row;
  });

  const ipp = node?.sources?.ippure;
  const hasIpp = ipp && ['ok', 'manual'].includes(ipp.status);
  const ippRow = element('div', null, 'round');
  const ippBody = element('div', null, 'round-body');
  const ippIndex = element('span', '参考', 'round-index ref');
  ippIndex.setAttribute('aria-label', '附加参考项');
  const ippName = element('div', null, 'round-name');
  ippName.append(element('span', 'IPPure'), element('span', '参考分 · 不计入总分', 'round-ref-tag'));
  ippBody.append(
    ippName,
    element('p', hasIpp ? ippureSummary(ipp) : '附加纯净度参考（风险系数、住宅/机房、原生/广播），测不测不影响四项评分。', 'round-meta')
  );
  if (hasIpp && ipp.reviewed_at) {
    ippBody.append(element('p', (ipp.status === 'ok' ? '官方接口同步 · ' : '原站补录 · ') + formatDate(ipp.reviewed_at), 'round-breakdown'));
  }
  if (node) {
    const links = element('div', null, 'round-links');
    const sourceLink = element('a', '打开原站');
    sourceLink.href = IPPURE_HOME;
    sourceLink.target = '_blank';
    sourceLink.rel = 'noopener noreferrer';
    links.append(sourceLink);
    const copyBtn = element('button', '复制 IP', 'inline');
    copyBtn.type = 'button';
    copyBtn.addEventListener('click', () => copyPlainText(node.ip, archiveView ? 'windows-status' : 'audit-status', 'IP'));
    links.append(copyBtn);
    const manual = element('button', hasIpp ? '修改参考分' : '补录参考分', 'inline');
    manual.type = 'button';
    manual.addEventListener('click', () => onManualIppure(node));
    links.append(manual);
    ippBody.append(links);
  }
  const ippBadgeText = hasIpp
    ? (Number.isInteger(ipp.fraud_score) ? '风险 ' + ipp.fraud_score + '%' : (ipp.status === 'ok' ? '已同步' : '已补录'))
    : '未测（可选）';
  const ippBadgeTone = hasIpp ? (Number.isInteger(ipp.fraud_score) ? ippureRiskTone(ipp.fraud_score) : 'ok') : 'idle';
  ippRow.append(ippIndex, ippBody, badge(ippBadgeText, ippBadgeTone));
  cards.push(ippRow);
  return cards;
}

function renderRounds(node) {
  byId('rounds').replaceChildren(...sourceCards(node));
  const statusLabel = node?.evaluation?.grading?.status_label || '';
  byId('result-caption').textContent = node
    ? [node.ip, statusLabel, formatDate(node.checked_at)].filter(Boolean).join(' · ')
    : pending ? '正在向四个来源查询同一 IP。' : '完成检测后查看各来源结果。';
  const verdict = byId('result-verdict');
  verdict.replaceChildren();
  if (node) {
    const scoreLabel = nodeGradeText(node, true);
    if (scoreLabel) verdict.append(badge(scoreLabel, node.evaluation.verdict));
    verdict.append(badge(node.evaluation.label, node.evaluation.verdict));
  }
  applyScoreNote(byId('result-score-note'), node?.evaluation?.grading);
  const notes = byId('result-notes');
  const messages = node ? [...node.evaluation.issues, ...node.evaluation.notes] : [];
  notes.replaceChildren(...messages.map(message => element('li', message)));
  notes.hidden = !messages.length;
  byId('result-actions').hidden = !node;
}

function formatDate(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString('zh-CN', {hour12: false});
}

function cell(row, value, sub, mono = false) {
  const slot = element('td');
  slot.append(element('span', value, mono ? 'mono' : ''));
  if (sub) slot.append(element('small', sub));
  row.append(slot);
}

function renderNodes() {
  const query = byId('search').value.trim().toLowerCase();
  const shown = nodes.filter(node => [node.ip, node.network, node.device_name, node.accounts]
    .some(value => String(value || '').toLowerCase().includes(query)));
  byId('nodes').replaceChildren(...shown.map(node => {
    const row = element('tr');
    const info = node.sources.ipinfo;
    const scam = node.sources.scamalytics;
    const ping = node.sources.ping0;
    cell(row, node.ip, node.network, true);
    cell(row, node.device_name || '—', node.accounts);
    cell(row, (node.target_region || '—') + ' / ' + (info.country || '—'), info.asn);
    cell(row, amount(scam.score, ' 分'), scam.risk || sourceStatus[scam.status]);
    cell(row, amount(ping.risk_pct, '%'), ping.status === 'manual' ? '手动复核' : ping.native_type || sourceStatus[ping.status]);
    const result = element('td');
    const gradeLabelText = nodeGradeText(node);
    const verdictText = gradeLabelText ? gradeLabelText + ' · ' + node.evaluation.label : node.evaluation.label;
    result.append(badge(verdictText, node.evaluation.verdict));
    if (node.evaluation.grading?.status_label) {
      result.append(element('small', node.evaluation.grading.status_label));
    }
    row.append(result);
    const actions = element('td');
    const bar = element('div', null, 'row-actions');
    for (const [label, callback] of [
      ['详情', () => selectNode(node)],
      ['复测', () => loadForm(node)],
      ['删除', () => removeNode(node)],
    ]) {
      const button = element('button', label, label === '删除' ? 'inline danger' : 'inline');
      button.type = 'button';
      button.disabled = pending;
      button.addEventListener('click', callback);
      bar.append(button);
    }
    actions.append(bar);
    row.append(actions);
    return row;
  }));
  const empty = byId('no-nodes');
  empty.hidden = shown.length > 0;
  empty.textContent = query ? '没有符合搜索条件的节点。' : '台账为空。检测后的节点会显示在这里。';
}

function gradeText(analysis) {
  if (analysis.score == null) return analysis.is_vetoed ? '封顶 45 分' : '待评分';
  const base = (analysis.provisional ? '暂评 ' : '') + analysis.score + ' 分';
  if (analysis.raw_score != null && analysis.raw_score > analysis.score) {
    const capTag = analysis.cap_label || '封顶';
    return `${base}（原始 ${analysis.raw_score} → ${capTag}）`;
  }
  return base;
}

function auditPayload(entry, node) {
  return {
    ip: entry.ip, device_name: entry.device_name || '', target_region: entry.target_region,
    accounts: node?.accounts || (entry.google === '被弃用' ? '' : entry.google),
    protocol_note: node?.protocol_note || '', batch_note: node?.batch_note || '',
    skip_ping0: isSkipPing0(),
  };
}

function missingSources(analysis) {
  return (analysis.missing || []).map(name => sources.find(([, label]) => label === name)).filter(Boolean);
}

function provisionalReason(analysis) {
  if (!analysis.provisional) return '';
  if (analysis.missing?.length) {
    const names = analysis.missing.join('、');
    const tip = analysis.missing.includes('Ping0')
      ? '可点击「重新检测」、打开 Ping0 原站或手动「补录 Ping0」。'
      : analysis.missing.includes('Scamalytics')
        ? '可点击「重新检测」、在 Chrome 打开 Scamalytics 原站或手动「补录 Scamalytics」。'
        : '可点击「重新检测」或打开原站核对。';
    return `暂评原因：${names} 未返回，当前分数按其余已返回来源折算。${tip}`;
  }
  if (!analysis.target_region) return '暂评原因：未填写「静态 IP 区域」，请点击「编辑」补充目标地区后再检测。';
  return '暂评：部分检测条件尚未齐全，可点击「重新检测」。';
}

function showAnalysis(entry, node) {
  const analysis = entry.analysis;
  byId('analysis-title').textContent = entry.ip + ' · 实测分析';
  byId('analysis-date').textContent = '检测时间 ' + formatDate(node.checked_at);
  byId('analysis-rating').textContent = analysis.summary + ' · ' + gradeText(analysis) + ' · ' + analysis.tier_label;
  const banner = byId('analysis-provisional');
  const reason = provisionalReason(analysis);
  banner.textContent = reason;
  banner.hidden = !reason;
  byId('analysis-lines').replaceChildren(...analysis.lines.map(line => element('li', line)));
  byId('grading-details').open = false;
  byId('grade-reasons').replaceChildren(...analysis.reasons.map(line => element('li', line)));
  const dialog = byId('analysis-dialog');
  const missingList = missingSources(analysis);
  const firstMissing = missingList.find(([key]) => key === 'ping0') || missingList[0];
  const sourceLink = byId('analysis-source-link');
  if (firstMissing) {
    sourceLink.href = firstMissing[3] + node.ip;
    sourceLink.textContent = '打开 ' + firstMissing[1] + ' 原站';
    sourceLink.hidden = false;
  } else {
    sourceLink.hidden = true;
  }
  const reaudit = byId('analysis-reaudit');
  reaudit.disabled = pending || batch.status === 'running';
  reaudit.onclick = () => {
    dialog.close();
    runAudit(auditPayload(entry, node), 'windows-status');
  };
  const canSupplement = node.sources.ping0.status !== 'ok';
  const canSupplementScam = node.sources.scamalytics.status !== 'ok';
  const canSupplementRdap = node.sources.rdap.status !== 'ok';
  byId('analysis-actions').hidden = false;
  byId('analysis-ping').hidden = !canSupplement;
  byId('analysis-ping').onclick = () => {
    dialog.close();
    showManual(node);
  };
  byId('analysis-scam').hidden = !canSupplementScam;
  byId('analysis-scam').onclick = () => {
    dialog.close();
    showManualScam(node);
  };
  byId('analysis-rdap').hidden = !canSupplementRdap;
  byId('analysis-rdap').onclick = () => {
    dialog.close();
    showManualRdap(node);
  };
  const ippBtn = byId('analysis-ippure');
  const hasIpp = node.sources?.ippure && ['ok', 'manual'].includes(node.sources.ippure.status);
  ippBtn.textContent = hasIpp ? '修改 IPPure' : '补录 IPPure';
  ippBtn.onclick = () => {
    dialog.close();
    showManualIppure(node);
  };
  byId('analysis-rounds').onclick = () => {
    dialog.close();
    selectNode(node);
  };
  dialog.showModal();
}

function syncWindowScrollbar() {
  const overflow = windowTableScroll.scrollWidth - windowTableScroll.clientWidth;
  byId('window-scrollbar').hidden = overflow <= 0;
  windowScrollPosition.max = Math.max(0, overflow);
  windowScrollPosition.value = Math.round(windowTableScroll.scrollLeft);
  if (overflow > 0) {
    const visiblePercent = 100 * windowTableScroll.clientWidth / windowTableScroll.scrollWidth;
    windowScrollPosition.style.setProperty('--scroll-thumb-width', visiblePercent + '%');
  }
}

windowScrollPosition.addEventListener('input', () => {
  windowTableScroll.scrollLeft = windowScrollPosition.valueAsNumber;
});
windowTableScroll.addEventListener('scroll', () => {
  windowScrollPosition.value = Math.round(windowTableScroll.scrollLeft);
}, {passive: true});
const windowScrollObserver = new ResizeObserver(syncWindowScrollbar);
windowScrollObserver.observe(windowTableScroll);
windowScrollObserver.observe(windowTableScroll.querySelector('table'));

const STATUS_COLUMNS = new Set(['window_status', 'ip_status', 'youtube', 'tiktok', 'instagram', 'facebook', 'x']);

function formatWindowStatusCell(key, rawValue) {
  const text = String(rawValue || '').trim();
  if (!text || !STATUS_COLUMNS.has(key)) return null;
  let match = /^([^（(\\s]+)\\s*[（(]\\s*([^）)]+?)\\s*[）)]$/.exec(text);
  if (!match) match = /^(风控)\\s+(.+)$/.exec(text);
  if (!match) return null;
  const main = match[1].trim();
  let sub = match[2].trim();
  if (/^(?:需要?绑?定?手机号|手机短信验证|需要?手机验证|手机号验证|短信验证|手机验证|手机收验证?码|手机收码)$/.test(sub)) {
    sub = '手机收码';
  } else if (sub === '真人检测') {
    sub = '检测真人';
  }
  return { main, sub };
}

function renderWindows() {
  const query = byId('window-search').value.trim().toLowerCase();
  const fields = archiveView ? windowFields : windowFields.filter(({key}) => key !== 'ip_status');
  const shown = windows.filter(entry => fields.some(({key}) => {
    const raw = String(entry[key] || '');
    if (raw.toLowerCase().includes(query)) return true;
    if (key === 'window_no' && String(entry.browser_name || '').toLowerCase().includes(query)) return true;
    const stacked = formatWindowStatusCell(key, raw);
    return stacked ? (stacked.main + ' ' + stacked.sub).toLowerCase().includes(query) : false;
  }));
  const audited = new Map(nodes.map(node => [node.ip, node]));
  const head = fields.map(({key, label}) => {
    const header = element('th', key === 'window_no' ? '窗口' : label, key === 'x' ? 'x-column' : '');
    header.dataset.column = key;
    if (key === 'window_no') header.title = label;
    if (key === 'x') header.title = 'X（原 Twitter）';
    return header;
  });
  if (head.length) {
    head.push(element('th', 'IP权威四项检测', 'window-verdict'));
    head.push(element('th', '操作', 'window-actions-cell'));
  }
  head.forEach(cell => cell.scope = 'col');
  byId('window-head').replaceChildren(...head);
  byId('window-rows').replaceChildren(...shown.map(entry => {
    const row = element('tr');
    const node = audited.get(entry.ip);
    for (const {key} of fields) {
      const value = entry[key];
      const slot = element('td', null, ['ip', 'window_no'].includes(key) ? 'mono' : '');
      slot.dataset.column = key;
      if (key === 'x') slot.classList.add('x-column');
      if (key === 'actual_analysis') {
        slot.classList.add('actual-analysis');
        if (node && entry.analysis) {
          const analysis = entry.analysis;
          const preview = element('div', null, 'analysis-preview');
          const summary = element('span', analysis.summary, 'analysis-summary');
          summary.title = analysis.summary;
          const type = node.evaluation.verdict;
          const scoreLabel = gradeText(analysis);
          const grade = element('button', scoreLabel, 'badge ' + type);
          grade.type = 'button';
          grade.title = analysis.provisional ? provisionalReason(analysis) + '\\n点击查看分析详情' : '点击查看分析详情';
          grade.setAttribute('aria-label', scoreLabel + '，查看 ' + entry.ip + ' 的分析详情');
          grade.addEventListener('click', () => showAnalysis(entry, node));
          preview.append(summary, grade);
          slot.append(preview);
          const ipp = node.sources?.ippure;
          if (ipp && ['ok', 'manual'].includes(ipp.status)) {
            const tone = ippureRiskTone(ipp.fraud_score);
            const refClass = tone === 'warn' || tone === 'reject' ? 'analysis-ippure ' + tone : 'analysis-ippure';
            const refLine = element('div', ippureCompactTag(ipp), refClass);
            refLine.title = 'IPPure 参考（不计入评分）：' + ippureSummary(ipp);
            slot.append(refLine);
          }
          if (entry.leak_check && entry.leak_check.overall_verdict) {
            const lk = entry.leak_check;
            const lkBtn = element('button', '防泄漏 · ' + (lk.overall_verdict === 'pass' ? '通过' : lk.overall_verdict === 'warn' ? '提示' : '有泄漏'), 'window-leak-pill ' + lk.overall_verdict);
            lkBtn.type = 'button';
            lkBtn.title = (lk.browser_env || '') + ' · ' + (lk.checked_at ? formatDate(lk.checked_at) : '') + ' · 点击查看防泄漏详情';
            lkBtn.addEventListener('click', () => openWindowLeakPanel(entry));
            slot.append(lkBtn);
          }
          if (analysis.provisional) {
            const hint = element('div', null, 'analysis-hint');
            const missingList = missingSources(analysis);
            if (missingList.length) {
              hint.append(element('span', '缺 ' + analysis.missing.join('、')));
              const retry = element('button', '重测', 'inline');
              retry.type = 'button';
              retry.disabled = pending || batch.status === 'running';
              retry.addEventListener('click', () => runAudit(auditPayload(entry, node), 'windows-status'));
              hint.append(retry);
              const targetSource = missingList.find(([k]) => k === 'ping0') || missingList[0];
              const ext = element('a', '开 ' + targetSource[1]);
              ext.href = targetSource[3] + node.ip;
              ext.target = '_blank';
              ext.rel = 'noopener noreferrer';
              hint.append(ext);
              if (node.sources.ping0.status !== 'ok') {
                const manual = element('button', '补录', 'inline');
                manual.type = 'button';
                manual.addEventListener('click', () => showManual(node));
                hint.append(manual);
              } else if (node.sources.scamalytics.status !== 'ok') {
                const manualScam = element('button', '补录', 'inline');
                manualScam.type = 'button';
                manualScam.addEventListener('click', () => showManualScam(node));
                hint.append(manualScam);
              }
            } else if (!analysis.target_region) {
              hint.append(element('span', '未填地区'));
              const fixRegion = element('button', '去编辑', 'inline');
              fixRegion.type = 'button';
              fixRegion.addEventListener('click', () => openWindowEditor(entry));
              hint.append(fixRegion);
            }
            slot.append(hint);
          }
          row.append(slot);
          continue;
        }
      }
      const stacked = formatWindowStatusCell(key, value);
      const shownValue = key === 'google' && value ? Array.from(value).slice(0, 4).join('') : value;
      const accountLink = key === 'google' && value;
      const emptyValue = archiveView && key === 'google' ? '' : '—';
      const content = element(
        accountLink ? 'button' : 'span',
        stacked ? null : (shownValue || emptyValue),
        accountLink ? 'inline window-value' : (stacked ? 'window-value status-stack' : 'window-value')
      );
      if (stacked) {
        content.append(
          element('span', stacked.main, 'status-main'),
          element('span', stacked.sub, 'status-sub')
        );
      }
      if (key === 'window_no' && entry.browser_name) {
        slot.append(content, element('small', entry.browser_name));
        row.append(slot);
        continue;
      }
      if (accountLink) {
        content.type = 'button';
        content.setAttribute('aria-label', '查看窗口 ' + entry.window_no + ' 的 Google 账号详情');
        content.addEventListener('click', () => openWindowEditor(entry, true));
      }
      if (key === 'google') content.classList.add('account-value');
      if (key === 'x') content.classList.add('x-value');
      if (value) content.title = value;
      slot.append(content);
      if (key === 'google' && value && entry.google_status && entry.google_status !== '正常') {
        const cls = entry.google_status === '封号' ? 'banned' : 'appeal';
        const gTag = element('span', entry.google_status, 'win-google-tag ' + cls);
        slot.append(document.createElement('br'), gTag);
      }
      const pubSync = entry.publisher_sync?.platforms?.[key];
      if (pubSync && ['youtube', 'tiktok', 'instagram', 'facebook', 'x'].includes(key)) {
        const parts = [];
        if (pubSync.remote_id) parts.push(key === 'youtube' ? (pubSync.channel_name || pubSync.remote_id) : '@' + pubSync.remote_id);
        if (typeof pubSync.followers === 'number') parts.push(pubSync.followers.toLocaleString('zh-CN') + ' 粉');
        if (pubSync.last_error) parts.push('异常');
        else if (pubSync.status === 'ready' && !parts.length) parts.push('分发就绪');
        if (parts.length) {
          const syncTag = element('small', parts.join(' · '), 'pub-sync-tag' + (pubSync.last_error ? ' warn' : ''));
          const tip = [pubSync.channel_name, pubSync.remote_id, pubSync.last_error ? '异常: ' + pubSync.last_error : '', pubSync.last_published_at ? '最近发布: ' + formatDate(pubSync.last_published_at) : ''].filter(Boolean).join('\\n');
          if (tip) syncTag.title = tip;
          slot.append(syncTag);
        }
      }
      if (!value) slot.classList.add('cell-muted');
      if (/风控|^作废|^被弃用|^IP污染$/.test(value || '')) slot.classList.add('flag');
      if (value === '地区禁用' || /^不在服务区/.test(value || '')) slot.classList.add('muted-status');
      row.append(slot);
    }
    const status = element('td', null, 'window-verdict');
    if (entry.ip && (entry.ip === pendingIp || entry.ip === batch.current_ip)) {
      status.append(badge('检测中', 'incomplete'));
    } else if (node) {
      const changed = !archiveView && entry.target_region !== node.target_region;
      status.append(changed ? badge('地区已变更，待复测', 'warn') : badge(node.evaluation.label, node.evaluation.verdict));
      status.title = '检测时间 ' + formatDate(node.checked_at);
    } else {
      status.append(badge(entry.ip ? '待检测' : '未填 IP', 'idle'));
    }
    row.append(status);
    const actions = element('td', null, 'window-actions-cell');
    const bar = element('div', null, 'row-actions');
    const edit = element('button', '编辑', 'inline');
    edit.type = 'button';
    edit.addEventListener('click', () => openWindowEditor(entry));
    bar.append(edit);
    if (entry.ip) {
      const audit = element('button', '检测IP', 'inline');
      audit.type = 'button';
      audit.disabled = pending || batch.status === 'running';
      audit.addEventListener('click', () => runAudit(auditPayload(entry, node), 'windows-status'));
      bar.append(audit);
    }
    if (!archiveView) {
      const leakBtn = element('button', '测防泄漏', 'inline');
      leakBtn.type = 'button';
      leakBtn.addEventListener('click', () => openWindowLeakPanel(entry));
      bar.append(leakBtn);
    }
    if (node) {
      const details = element('button', '四项结果', 'inline');
      details.type = 'button';
      details.disabled = pending;
      details.addEventListener('click', () => selectNode(node));
      bar.append(details);
    }
    actions.append(bar);
    row.append(actions);
    return row;
  }));
  if (!archiveView || archiveTab === 'windows') {
    byId('window-count').textContent = windows.length + ' 个窗口 · ' + windows.filter(entry => entry.ip).length + ' 个已填 IP · 横向滚动查看全部列';
    const empty = byId('no-windows');
    empty.hidden = shown.length > 0;
    empty.textContent = query ? '没有匹配的窗口。' : (archiveView ? '暂无作废窗口或 IP 存档。' : '暂无窗口。点击「新增窗口」录入。');
    syncWindowScrollbar();
  }
}

function googleStatusClass(status) {
  if (status === '封号') return 'banned';
  if (status === '停用（可申诉）') return 'appeal';
  return 'normal';
}

function buildGoogleStatusSelect(currentStatus, onChange) {
  const select = element('select', null, 'gstatus-select ' + googleStatusClass(currentStatus));
  select.setAttribute('aria-label', '切换 Google 账号标签');
  for (const opt of ['正常', '停用（可申诉）', '封号']) {
    const o = element('option', opt);
    o.value = opt;
    if (opt === currentStatus) o.selected = true;
    select.append(o);
  }
  select.addEventListener('change', async () => {
    const next = select.value;
    select.disabled = true;
    select.className = 'gstatus-select ' + googleStatusClass(next);
    try {
      await onChange(next);
    } catch (error) {
      select.value = currentStatus;
      select.className = 'gstatus-select ' + googleStatusClass(currentStatus);
      note('windows-status', error.message, true);
    } finally {
      select.disabled = false;
    }
  });
  return select;
}

function renderGoogleAccountsPage() {
  if (!googleView) return;
  const query = byId('window-search').value.trim().toLowerCase();
  const socialCols = [['youtube', 'YT'], ['tiktok', 'TT'], ['instagram', 'IG'], ['facebook', 'FB'], ['x', 'X']];
  const unified = [];
  for (const w of windows) {
    if (!String(w.google || '').trim()) continue;
    unified.push({
      kind: 'window',
      windowId: w.id || String(w.window_no),
      google: w.google,
      status: w.google_status || '正常',
      browserName: w.browser_name || '',
      windowNo: w.window_no,
      windowArchived: Boolean(w.archived),
      ip: w.ip || '',
      region: w.static_region || '',
      reason: w.archived ? '所在窗口已存档' : '',
      notes: '',
      social: w,
      raw: w,
    });
  }
  for (const r of retiredGoogleAccounts) {
    unified.push({
      kind: 'standalone',
      id: r.id,
      google: r.google,
      status: r.status || '封号',
      browserName: r.browser_name || '',
      windowNo: r.origin_window_no ?? null,
      windowArchived: false,
      ip: r.origin_ip || '',
      region: r.static_region || '',
      reason: r.reason || '',
      notes: r.notes || '',
      social: r,
      raw: r,
    });
  }
  const counts = { all: unified.length, '正常': 0, '停用（可申诉）': 0, '封号': 0 };
  for (const item of unified) counts[item.status] = (counts[item.status] || 0) + 1;
  byId('gcount-all').textContent = String(counts.all);
  byId('gcount-normal').textContent = String(counts['正常']);
  byId('gcount-appeal').textContent = String(counts['停用（可申诉）']);
  byId('gcount-banned').textContent = String(counts['封号']);
  for (const btn of document.querySelectorAll('[data-google-filter]')) {
    btn.classList.toggle('active', btn.dataset.googleFilter === googleStatusFilter);
  }
  const shown = unified.filter(item => {
    if (googleStatusFilter !== 'all' && item.status !== googleStatusFilter) return false;
    if (!query) return true;
    return [item.google, item.status, item.browserName, item.windowNo ? '#' + item.windowNo : '', item.ip, item.region, item.reason, item.notes]
      .some(v => String(v || '').toLowerCase().includes(query));
  });
  byId('google-accounts-rows').replaceChildren(...shown.map(item => {
    const row = element('tr');
    const accCell = element('td');
    const accBtn = element('button', item.google, 'inline window-value account-value');
    accBtn.type = 'button';
    accBtn.title = item.google;
    accBtn.addEventListener('click', () => {
      if (item.kind === 'window') openWindowEditor(item.raw, true);
      else openRetiredGoogleEditor(item.raw, true);
    });
    accCell.append(accBtn);
    row.append(accCell);

    const statusCell = element('td');
    statusCell.append(buildGoogleStatusSelect(item.status, async nextStatus => {
      if (item.kind === 'window') {
        await request('/api/windows/' + encodeURIComponent(item.windowId) + '/google-status', {
          method: 'PATCH', body: JSON.stringify({ status: nextStatus }),
        });
      } else {
        await request('/api/retired-google/' + encodeURIComponent(item.id) + '/status', {
          method: 'PATCH', body: JSON.stringify({ status: nextStatus }),
        });
      }
      await refresh();
      note('windows-status', item.google + ' 标签已更新为「' + nextStatus + '」。');
    }));
    row.append(statusCell);

    const winCell = element('td');
    const browserTag = item.browserName ? item.browserName + ' · ' : '';
    if (item.kind === 'window') {
      winCell.append(element('span', browserTag + '#' + item.windowNo, 'mono'));
      winCell.append(element('small', item.windowArchived ? '存档窗口绑定' : '工作窗口使用中'));
    } else if (item.windowNo || item.browserName) {
      winCell.append(element('span', [item.browserName, item.windowNo ? '原 #' + item.windowNo : ''].filter(Boolean).join(' · '), 'mono'));
      winCell.append(element('small', '已解绑（独立记录）'));
    } else {
      winCell.append(element('span', '独立账号', 'cell-muted'));
    }
    row.append(winCell);

    const ipCell = element('td');
    if (item.ip) {
      ipCell.append(element('span', item.ip, 'mono'));
      if (item.region) ipCell.append(element('small', item.region));
    } else {
      ipCell.append(element('span', item.region || '—', 'cell-muted'));
    }
    row.append(ipCell);

    const socialCell = element('td');
    const chips = socialCols.filter(([k]) => item.social[k]).map(([k, shortLabel]) => {
      const val = String(item.social[k]);
      const isRisk = /风控|作废|弃用|封/.test(val);
      return element('span', shortLabel + ' ' + val, 'social-chip' + (isRisk ? ' risk' : ''));
    });
    if (chips.length) {
      const box = element('div', null, 'social-chips');
      box.append(...chips);
      socialCell.append(box);
    } else {
      socialCell.append(element('span', '—', 'cell-muted'));
    }
    row.append(socialCell);

    const noteText = [item.reason && item.reason !== item.status ? item.reason : '', item.notes].filter(Boolean).join(' · ');
    const noteCell = element('td', noteText || '—');
    if (!noteText) noteCell.classList.add('cell-muted');
    row.append(noteCell);

    const actionsCell = element('td', null, 'window-actions-cell');
    const bar = element('div', null, 'row-actions');
    const credBtn = element('button', '密码/2FA/备用码', 'inline');
    credBtn.type = 'button';
    credBtn.addEventListener('click', () => {
      if (item.kind === 'window') openWindowEditor(item.raw, true);
      else openRetiredGoogleEditor(item.raw, true);
    });
    bar.append(credBtn);
    if (item.kind === 'window') {
      const editBtn = element('button', '编辑窗口', 'inline');
      editBtn.type = 'button';
      editBtn.addEventListener('click', () => openWindowEditor(item.raw, false));
      bar.append(editBtn);
    } else {
      const editBtn = element('button', '编辑', 'inline');
      editBtn.type = 'button';
      editBtn.addEventListener('click', () => openRetiredGoogleEditor(item.raw, false));
      const delBtn = element('button', '删除', 'inline');
      delBtn.type = 'button';
      delBtn.addEventListener('click', () => deleteRetiredGoogle(item.raw));
      bar.append(editBtn, delBtn);
    }
    actionsCell.append(bar);
    row.append(actionsCell);
    return row;
  }));

  byId('window-table-scroll').hidden = true;
  byId('window-scrollbar').hidden = true;
  byId('no-windows').hidden = true;
  byId('retired-google-panel').hidden = true;
  byId('google-accounts-panel').hidden = false;
  byId('window-search').placeholder = '搜索 Google 账号、标签、窗口号、IP 或备注';
  byId('window-count').textContent = `共 ${counts.all} 个 Google 账号 · 正常 ${counts['正常']} · 停用（可申诉） ${counts['停用（可申诉）']} · 封号 ${counts['封号']}`;
  const empty = byId('no-google-accounts');
  empty.hidden = shown.length > 0;
  empty.textContent = query || googleStatusFilter !== 'all'
    ? '当前筛选条件下没有匹配的 Google 账号。'
    : '暂无 Google 账号。点击右上角「新增 Google 账号」录入，或在工作窗口绑定 Google 账号后自动汇入。';
}

function renderRetiredGoogle() {
  if (!archiveView) return;
  const query = byId('window-search').value.trim().toLowerCase();
  const socialCols = [['youtube', 'YT'], ['tiktok', 'TT'], ['instagram', 'IG'], ['facebook', 'FB'], ['x', 'X']];
  const archivedAccounts = retiredGoogleAccounts.filter(item => (item.status || '封号') !== '正常');
  const shown = archivedAccounts.filter(item => {
    if (!query) return true;
    return [item.google, item.status, item.reason, item.origin_window_no ? '#' + item.origin_window_no : '', item.origin_ip,
      item.static_region, item.notes, item.youtube, item.tiktok, item.instagram, item.facebook, item.x]
      .some(val => String(val || '').toLowerCase().includes(query));
  });
  byId('retired-google-rows').replaceChildren(...shown.map(item => {
    const row = element('tr');
    const accCell = element('td');
    const accBtn = element('button', item.google || '—', 'inline window-value account-value');
    accBtn.type = 'button';
    accBtn.title = item.google || '';
    accBtn.addEventListener('click', () => openRetiredGoogleEditor(item, true));
    accCell.append(accBtn);
    if (item.notes) accCell.append(element('small', item.notes));
    row.append(accCell);

    const reasonCell = element('td');
    const st = item.status || '封号';
    reasonCell.append(element('span', st, 'gstatus-pill ' + googleStatusClass(st)));
    if (item.reason && item.reason !== st) reasonCell.append(element('small', item.reason));
    row.append(reasonCell);

    const winCell = element('td', item.origin_window_no ? '#' + item.origin_window_no : '—', 'mono');
    if (!item.origin_window_no) winCell.classList.add('cell-muted');
    row.append(winCell);

    const ipCell = element('td');
    if (item.origin_ip) {
      ipCell.append(element('span', item.origin_ip, 'mono'));
      if (item.static_region) ipCell.append(element('small', item.static_region));
    } else {
      ipCell.append(element('span', item.static_region || '—', 'cell-muted'));
    }
    row.append(ipCell);

    const socialCell = element('td');
    const chips = socialCols.filter(([k]) => item[k]).map(([k, shortLabel]) => {
      const val = String(item[k]);
      const isRisk = /风控|作废|弃用|封/.test(val);
      return element('span', shortLabel + ' ' + val, 'social-chip' + (isRisk ? ' risk' : ''));
    });
    if (chips.length) {
      const box = element('div', null, 'social-chips');
      box.append(...chips);
      socialCell.append(box);
    } else {
      socialCell.append(element('span', '—', 'cell-muted'));
    }
    row.append(socialCell);

    row.append(element('td', item.retired_at ? formatDate(item.retired_at) : '—'));

    const actionsCell = element('td', null, 'window-actions-cell');
    const bar = element('div', null, 'row-actions');
    const detailBtn = element('button', '密码/2FA/备用码', 'inline');
    detailBtn.type = 'button';
    detailBtn.addEventListener('click', () => openRetiredGoogleEditor(item, true));
    const editBtn = element('button', '编辑', 'inline');
    editBtn.type = 'button';
    editBtn.addEventListener('click', () => openRetiredGoogleEditor(item, false));
    const delBtn = element('button', '删除', 'inline');
    delBtn.type = 'button';
    delBtn.addEventListener('click', () => deleteRetiredGoogle(item));
    bar.append(detailBtn, editBtn, delBtn);
    actionsCell.append(bar);
    row.append(actionsCell);
    return row;
  }));
  if (archiveTab === 'google') {
    byId('window-count').textContent = archivedAccounts.length + ' 个作废 / 停用谷歌账号 · 窗口与静态 IP 保留在工作窗口的记录也归档在此';
  }
  const empty = byId('no-retired-google');
  empty.hidden = shown.length > 0;
  empty.textContent = query ? '没有匹配的作废谷歌账号。' : '暂无作废谷歌账号。可在工作窗口编辑账号时点击「作废此谷歌账号」，或点右上角「新增作废谷歌账号」录入。';
}

function syncArchiveView() {
  if (!archiveView) return;
  const archivedGoogleCount = retiredGoogleAccounts.filter(item => (item.status || '封号') !== '正常').length;
  byId('archive-windows-count').textContent = String(windows.length);
  byId('archive-google-count').textContent = String(archivedGoogleCount);
  const isGoogle = archiveTab === 'google';
  byId('tab-archive-windows').classList.toggle('active', !isGoogle);
  byId('tab-archive-windows').setAttribute('aria-selected', String(!isGoogle));
  byId('tab-archive-google').classList.toggle('active', isGoogle);
  byId('tab-archive-google').setAttribute('aria-selected', String(isGoogle));
  byId('window-table-scroll').hidden = isGoogle;
  if (isGoogle) byId('window-scrollbar').hidden = true;
  byId('no-windows').hidden = isGoogle || windows.length > 0;
  byId('retired-google-panel').hidden = !isGoogle;
  byId('add-retired-google').hidden = !isGoogle;
  byId('batch-run').hidden = isGoogle;
  byId('window-search').placeholder = isGoogle ? '搜索作废谷歌账号、标签、原因、原窗口或 IP' : '搜索窗口、IP、账号或状态';
  if (isGoogle) renderRetiredGoogle();
  else renderWindows();
}

function setArchiveTab(nextTab) {
  if (!archiveView) return;
  archiveTab = nextTab === 'google' ? 'google' : 'windows';
  const targetHash = archiveTab === 'google' ? '#google' : '';
  if (location.hash !== targetHash) history.replaceState(null, '', '/archive' + targetHash);
  syncArchiveView();
}

const credentialNames = ['google_password', 'social_password', 'twofa_url', 'backup_codes', 'recovery_email', 'sms_phone', 'register_name', 'birthday', 'gender'];
let credentialRequest = 0;
let loadedCredentials = null;
const windowForm = byId('window-form');

function parseBackupCodes(raw) {
  const text = String(raw || '').replace(/(?:^|[\\r\\n\\t ]+)\\d{1,2}[.)、]\\s*/g, ' ');
  const found = [];
  const eightDigit = /(?:^|[^0-9A-Za-z])([0-9]{4})[\\s-]?([0-9]{4})(?=$|[^0-9A-Za-z])/g;
  let match;
  while ((match = eightDigit.exec(text)) !== null) {
    found.push({ display: match[1] + ' ' + match[2], copy: match[1] + match[2] });
  }
  if (found.length) return found;
  const fallbackLines = String(raw || '').split(/[\\r\\n,;，；]+/).map(s => s.replace(/^\\s*\\d{1,2}[.)、]\\s*/, '').trim()).filter(Boolean);
  for (const line of fallbackLines) {
    if (/[0-9A-Za-z]{6,}/.test(line.replace(/[\\s-]+/g, ''))) {
      found.push({ display: line, copy: line.replace(/\\s+/g, '') });
    }
  }
  return found;
}

function bindBackupCodesControl({ textareaId, toggleId, countId, chipsId, statusId }) {
  const area = byId(textareaId);
  const toggle = byId(toggleId);
  const countEl = byId(countId);
  const chipsEl = byId(chipsId);
  let revealed = false;

  function render() {
    const codes = parseBackupCodes(area.value);
    const hasValue = Boolean(area.value.trim());
    area.classList.toggle('masked', hasValue && !revealed);
    toggle.textContent = revealed ? '隐藏' : '显示';
    toggle.setAttribute('aria-pressed', String(revealed));
    countEl.textContent = '共 ' + codes.length + ' 组';
    countEl.hidden = !codes.length;
    if (revealed && codes.length) {
      chipsEl.replaceChildren(...codes.map((item, idx) => {
        const chip = element('button', null, 'backup-code-chip');
        chip.type = 'button';
        chip.title = '点击复制第 ' + (idx + 1) + ' 组备用码：' + item.display;
        chip.append(element('span', String(idx + 1).padStart(2, '0'), 'code-idx'), element('span', item.display));
        chip.addEventListener('click', () => copyPlainText(item.copy, statusId, '第 ' + (idx + 1) + ' 组备用码'));
        return chip;
      }));
      chipsEl.hidden = false;
    } else {
      chipsEl.replaceChildren();
      chipsEl.hidden = true;
    }
  }

  toggle.addEventListener('click', () => { revealed = !revealed; render(); });
  area.addEventListener('focus', () => {
    if (!area.value.trim() && !revealed) { revealed = true; render(); }
  });
  area.addEventListener('input', render);
  return {
    reset(nextRevealed = false) { revealed = nextRevealed; render(); },
    render,
  };
}

const windowBackupCodes = bindBackupCodesControl({
  textareaId: 'credential-backup-codes',
  toggleId: 'toggle-backup-codes',
  countId: 'backup-codes-count',
  chipsId: 'backup-codes-chips',
  statusId: 'credential-status',
});

const rgBackupCodes = bindBackupCodesControl({
  textareaId: 'rg-credential-backup-codes',
  toggleId: 'rg-toggle-backup-codes',
  countId: 'rg-backup-codes-count',
  chipsId: 'rg-backup-codes-chips',
  statusId: 'rg-credential-status',
});

let totpTimer = null;
let currentTotpCode = '';

function base32Decode(raw) {
  const cleaned = String(raw || '').toUpperCase().replace(/[\\s-]+/g, '').replace(/=+$/g, '');
  if (cleaned.length < 16) return null;
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, value = 0;
  const out = [];
  for (let i = 0; i < cleaned.length; i++) {
    const idx = alphabet.indexOf(cleaned[i]);
    if (idx < 0) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return out.length >= 10 ? new Uint8Array(out) : null;
}

function sha1Bytes(input) {
  const msg = input instanceof Uint8Array ? input : new Uint8Array(input);
  const bitLen = msg.length * 8;
  const totalLen = ((msg.length + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(totalLen);
  buf.set(msg);
  buf[msg.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(totalLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(totalLen - 4, bitLen >>> 0, false);
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const w = new Uint32Array(80);
  const rotl = (v, n) => ((v << n) | (v >>> (32 - n))) >>> 0;
  for (let offset = 0; offset < totalLen; offset += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(offset + i * 4, false);
    for (let i = 16; i < 80; i++) w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      let f, k;
      if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5a827999; }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
      else { f = b ^ c ^ d; k = 0xca62c1d6; }
      const temp = (rotl(a, 5) + f + e + k + w[i]) >>> 0;
      e = d; d = c; c = rotl(b, 30); b = a; a = temp;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
  }
  const digest = new Uint8Array(20);
  const dv = new DataView(digest.buffer);
  dv.setUint32(0, h0, false); dv.setUint32(4, h1, false); dv.setUint32(8, h2, false);
  dv.setUint32(12, h3, false); dv.setUint32(16, h4, false);
  return digest;
}

function hmacSha1(keyBytes, msgBytes) {
  let key = keyBytes.length > 64 ? sha1Bytes(keyBytes) : keyBytes;
  const blockKey = new Uint8Array(64);
  blockKey.set(key);
  const ipad = new Uint8Array(64 + msgBytes.length);
  const opad = new Uint8Array(64 + 20);
  for (let i = 0; i < 64; i++) {
    ipad[i] = blockKey[i] ^ 0x36;
    opad[i] = blockKey[i] ^ 0x5c;
  }
  ipad.set(msgBytes, 64);
  opad.set(sha1Bytes(ipad), 64);
  return sha1Bytes(opad);
}

function extractTotpParams(raw) {
  const value = String(raw || '').trim();
  if (!value) return null;
  if (/^otpauth:\\/\\//i.test(value)) {
    try {
      const parsed = new URL(value);
      const secret = parsed.searchParams.get('secret') || '';
      const key = base32Decode(secret);
      if (!key) return null;
      const digits = Number(parsed.searchParams.get('digits')) === 8 ? 8 : 6;
      const period = Number(parsed.searchParams.get('period')) > 0 ? Math.min(120, Math.max(10, Number(parsed.searchParams.get('period')))) : 30;
      return { key, digits, period };
    } catch { return null; }
  }
  if (/^https?:\\/\\//i.test(value)) {
    try {
      const parsed = new URL(value);
      const fromQuery = parsed.searchParams.get('secret') || parsed.searchParams.get('code') || parsed.searchParams.get('key') || '';
      const qKey = fromQuery ? base32Decode(fromQuery) : null;
      if (qKey) return { key: qKey, digits: 6, period: 30 };
      const segments = parsed.pathname.split('/').filter(Boolean).reverse();
      for (const seg of segments) {
        const key = base32Decode(decodeURIComponent(seg));
        if (key) return { key, digits: 6, period: 30 };
      }
      return null;
    } catch { return null; }
  }
  const key = base32Decode(value);
  return key ? { key, digits: 6, period: 30 } : null;
}

function computeTotp(params, epochSeconds = Date.now() / 1000) {
  const period = params.period || 30;
  const digits = params.digits || 6;
  const counter = Math.floor(epochSeconds / period);
  const msg = new Uint8Array(8);
  const dv = new DataView(msg.buffer);
  dv.setUint32(0, Math.floor(counter / 0x100000000), false);
  dv.setUint32(4, counter >>> 0, false);
  const hash = hmacSha1(params.key, msg);
  const offset = hash[19] & 0x0f;
  const bin = (((hash[offset] & 0x7f) << 24) | (hash[offset + 1] << 16) | (hash[offset + 2] << 8) | hash[offset + 3]) >>> 0;
  const code = String(bin % Math.pow(10, digits)).padStart(digits, '0');
  const remaining = period - (Math.floor(epochSeconds) % period);
  return { code, remaining };
}

function stopTotpTimer() {
  if (totpTimer) { clearInterval(totpTimer); totpTimer = null; }
}

function refreshTotp() {
  const box = byId('totp-box');
  const params = extractTotpParams(byId('credential-twofa-url').value);
  if (!params) {
    currentTotpCode = '';
    box.hidden = true;
    stopTotpTimer();
    return;
  }
  const { code, remaining } = computeTotp(params);
  currentTotpCode = code;
  byId('totp-code').textContent = code.length === 6 ? code.slice(0, 3) + ' ' + code.slice(3) : code;
  const timer = byId('totp-timer');
  timer.textContent = remaining + 's';
  timer.classList.toggle('urgent', remaining <= 5);
  box.hidden = false;
  if (!totpTimer && byId('window-dialog').open) {
    totpTimer = setInterval(refreshTotp, 1000);
  }
}

function syncTwofaLink() {
  const link = byId('open-twofa-url');
  const raw = (byId('credential-twofa-url').value || '').trim();
  let hasUrl = false;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol === 'https:') {
      link.href = parsed.href;
      link.hidden = false;
      hasUrl = true;
    }
  } catch {}
  if (!hasUrl) {
    link.removeAttribute('href');
    link.hidden = true;
  }
  refreshTotp();
}

function fillCredentials(data) {
  const merged = { ...data, twofa_url: data.twofa_url || data.authenticator_address || '' };
  for (const name of credentialNames) windowForm.elements[name].value = merged[name] || '';
  syncTwofaLink();
  windowBackupCodes.reset(false);
}

byId('credential-twofa-url').addEventListener('input', syncTwofaLink);
byId('copy-totp').addEventListener('click', async () => {
  refreshTotp();
  if (!currentTotpCode) return;
  try {
    await navigator.clipboard.writeText(currentTotpCode);
    note('credential-status', '已复制 2FA 验证码：' + currentTotpCode);
  } catch {
    note('credential-status', '当前验证码：' + currentTotpCode + '（请手动复制）');
  }
});

function revealCredential(button, show) {
  byId(button.dataset.reveal).type = show ? 'text' : 'password';
  button.textContent = show ? '隐藏' : '显示';
  button.setAttribute('aria-pressed', String(show));
}

function randomSegment(characters, length) {
  const value = new Uint8Array(1);
  const limit = 256 - 256 % characters.length;
  let segment = '';
  while (segment.length < length) {
    crypto.getRandomValues(value);
    if (value[0] < limit) segment += characters[value[0] % characters.length];
  }
  return segment;
}

byId('generate-password').addEventListener('click', () => {
  const password = randomSegment('ABCDEFGHIJKLMNOPQRSTUVWXYZ', 4)
    + randomSegment('abcdefghijklmnopqrstuvwxyz', 4) + randomSegment('0123456789', 1);
  byId('credential-social-password').value = password;
  revealCredential(windowForm.querySelector('[data-reveal="credential-social-password"]'), true);
  note('credential-status', '已生成社交软件密码（不影响 Google 原始密码），点击保存后写入钥匙串。');
});

for (const button of windowForm.querySelectorAll('[data-reveal]')) {
  button.addEventListener('click', () => revealCredential(button, byId(button.dataset.reveal).type === 'password'));
}

const copyLabels = {
  'credential-password': 'Google 账号密码',
  'credential-social-password': '社交软件密码',
  'credential-twofa-url': '2FA 验证链接',
  'credential-backup-codes': '8 位一次性备用码',
  'credential-sms-phone': '收码手机号',
};
for (const button of windowForm.querySelectorAll('[data-copy]')) {
  button.addEventListener('click', async () => {
    const targetId = button.dataset.copy;
    const field = byId(targetId);
    const label = copyLabels[targetId] || '字段内容';
    if (!field.value) { note('credential-status', '请先填写' + label + '。', true); return; }
    try {
      await navigator.clipboard.writeText(field.value);
      note('credential-status', '已复制' + label + '。');
    } catch {
      const revealBtn = windowForm.querySelector('[data-reveal="' + targetId + '"]');
      if (revealBtn) revealCredential(revealBtn, true);
      field.select();
      note('credential-status', '已选中' + label + '。按 ⌘C 复制。');
    }
  });
}

function syncRetireBar() {
  const bar = byId('window-retire-bar');
  const hasGoogle = Boolean(windowForm.elements.google.value.trim());
  bar.hidden = editingWindow === null;
  byId('retire-window-google').disabled = !hasGoogle;
}
windowForm.elements.google.addEventListener('input', syncRetireBar);

async function openWindowEditor(entry, accountOnly = false) {
  editingWindow = entry ? (entry.id || String(entry.window_no)) : null;
  editingWindowNo = entry?.window_no ?? null;
  const requestId = ++credentialRequest;
  loadedCredentials = null;
  windowForm.elements.google.value = entry?.google || '';
  windowForm.elements.google_status.value = entry?.google_status || '正常';
  windowForm.elements.browser_name.value = entry?.browser_name || '';
  windowForm.elements.window_no.value = entry?.window_no ?? '';
  syncRetireBar();
  fillCredentials({});
  byId('credential-fields').disabled = true;
  for (const button of windowForm.querySelectorAll('[data-reveal]')) revealCredential(button, false);
  byId('window-dialog-title').textContent = accountOnly ? 'Google 账号详情' : editingWindowNo ? '编辑窗口 ' + editingWindowNo : '新增窗口';
  byId('window-dialog-description').textContent = accountOnly ? '窗口 ' + editingWindowNo + '（可修改指纹浏览器名字、窗口编号、注册姓名、生日与性别）' : '支持不同指纹浏览器各自从 #1 开始编号（且不与已作废窗口冲突）；窗口或静态 IP 标为作废将移入存档。';
  byId('window-fields').hidden = accountOnly;
  byId('save-window').textContent = accountOnly ? '保存账号' : '保存窗口';
  byId('window-fields').replaceChildren(...windowFields.filter(({key}) => !['actual_analysis', 'google', 'window_no'].includes(key)).map(({key, label}) => {
    const wrapper = element('label', label);
    const field = element('input');
    field.name = key;
    field.value = entry?.[key] ?? '';
    const limits = {ip: 80};
    field.maxLength = limits[key] ?? 120;
    if (key === 'ip') { field.spellcheck = false; field.autocapitalize = 'off'; }
    wrapper.append(field);
    return wrapper;
  }));
  note('window-form-status', '');
  note('credential-status', entry ? '正在读取本机加密凭据…' : '');
  byId('window-dialog').showModal();
  try {
    const credentials = entry ? await request('/api/windows/' + encodeURIComponent(editingWindow) + '/credentials') : {};
    if (requestId !== credentialRequest) return;
    loadedCredentials = credentials;
    fillCredentials(credentials);
    byId('credential-fields').disabled = false;
    note('credential-status', '');
  } catch (error) {
    if (requestId === credentialRequest) note('credential-status', error.message, true);
  }
}

byId('window-dialog').addEventListener('close', () => {
  stopTotpTimer();
  currentTotpCode = '';
  credentialRequest++;
  loadedCredentials = null;
  fillCredentials({});
});

byId('retire-window-google').addEventListener('click', () => {
  if (editingWindow === null) return;
  const googleVal = windowForm.elements.google.value.trim();
  if (!googleVal) {
    note('credential-status', '请先填写要作废的 Google 账号。', true);
    return;
  }
  const rForm = byId('retire-google-form');
  rForm.reset();
  rForm.elements.status.value = windowForm.elements.google_status.value === '停用（可申诉）' ? '停用（可申诉）' : '封号';
  rForm.elements.reason.value = rForm.elements.status.value;
  rForm.elements.clear_social.checked = true;
  byId('retire-google-caption').textContent = '窗口 #' + editingWindowNo + ' · ' + googleVal;
  note('retire-google-status', '');
  byId('retire-google-dialog').showModal();
});

for (const chip of document.querySelectorAll('[data-retire-reason]')) {
  chip.addEventListener('click', () => {
    const rForm = byId('retire-google-form');
    rForm.elements.reason.value = chip.dataset.retireReason;
    if (chip.dataset.retireReason.includes('验证') || chip.dataset.retireReason.includes('2FA')) {
      rForm.elements.status.value = '停用（可申诉）';
    } else if (chip.dataset.retireReason.includes('封号')) {
      rForm.elements.status.value = '封号';
    }
  });
}

byId('cancel-retire-google').addEventListener('click', () => byId('retire-google-dialog').close());

byId('retire-google-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (editingWindow === null) return;
  const button = byId('confirm-retire-google');
  button.disabled = true;
  const rForm = event.currentTarget;
  const googleVal = windowForm.elements.google.value.trim();
  const payload = {
    status: rForm.elements.status.value || '封号',
    reason: rForm.elements.reason.value.trim() || rForm.elements.status.value || '封号',
    notes: rForm.elements.notes.value.trim(),
    clear_social: rForm.elements.clear_social.checked,
    google_override: googleVal,
  };
  if (loadedCredentials) {
    const editedCreds = {};
    for (const name of credentialNames) editedCreds[name] = windowForm.elements[name].value || '';
    if (credentialNames.some(name => editedCreds[name] !== (loadedCredentials[name] || ''))) {
      payload.credentials = editedCreds;
    }
  }
  try {
    const res = await request('/api/windows/' + encodeURIComponent(editingWindow) + '/retire-google', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    const winNo = editingWindowNo;
    byId('retire-google-dialog').close();
    byId('window-dialog').close();
    await refresh();
    note('windows-status', '谷歌账号 ' + res.retired.google + ' 已移入「作废 / 弃用存档 → 作废谷歌账号」，窗口 #' + winNo + ' 与静态 IP 已保留。');
  } catch (error) {
    note('retire-google-status', error.message, true);
  } finally {
    button.disabled = false;
  }
});

const rgForm = byId('rg-form');
function stopRgTotpTimer() {
  if (rgTotpTimer) { clearInterval(rgTotpTimer); rgTotpTimer = null; }
}
function refreshRgTotp() {
  const box = byId('rg-totp-box');
  const params = extractTotpParams(byId('rg-credential-twofa-url').value);
  if (!params) {
    rgCurrentTotpCode = '';
    box.hidden = true;
    stopRgTotpTimer();
    return;
  }
  const { code, remaining } = computeTotp(params);
  rgCurrentTotpCode = code;
  byId('rg-totp-code').textContent = code.length === 6 ? code.slice(0, 3) + ' ' + code.slice(3) : code;
  const timer = byId('rg-totp-timer');
  timer.textContent = remaining + 's';
  timer.classList.toggle('urgent', remaining <= 5);
  box.hidden = false;
  if (!rgTotpTimer && byId('retired-google-dialog').open) {
    rgTotpTimer = setInterval(refreshRgTotp, 1000);
  }
}
function syncRgTwofaLink() {
  const link = byId('rg-open-twofa-url');
  const raw = (byId('rg-credential-twofa-url').value || '').trim();
  let hasUrl = false;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol === 'https:') {
      link.href = parsed.href;
      link.hidden = false;
      hasUrl = true;
    }
  } catch {}
  if (!hasUrl) {
    link.removeAttribute('href');
    link.hidden = true;
  }
  refreshRgTotp();
}
function fillRgCredentials(data) {
  const merged = { ...data, twofa_url: data.twofa_url || data.authenticator_address || '' };
  for (const name of credentialNames) rgForm.elements[name].value = merged[name] || '';
  syncRgTwofaLink();
  rgBackupCodes.reset(false);
}
byId('rg-credential-twofa-url').addEventListener('input', syncRgTwofaLink);
byId('rg-copy-totp').addEventListener('click', async () => {
  refreshRgTotp();
  if (!rgCurrentTotpCode) return;
  copyPlainText(rgCurrentTotpCode, 'rg-credential-status', '2FA 验证码');
});
for (const button of rgForm.querySelectorAll('[data-rg-reveal]')) {
  button.addEventListener('click', () => {
    const target = byId(button.dataset.rgReveal);
    const show = target.type === 'password';
    target.type = show ? 'text' : 'password';
    button.textContent = show ? '隐藏' : '显示';
  });
}
const rgCopyLabels = {
  'rg-credential-password': 'Google 账号密码',
  'rg-credential-social-password': '社交软件密码',
  'rg-credential-twofa-url': '2FA 验证链接',
  'rg-credential-backup-codes': '8 位一次性备用码',
  'rg-credential-sms-phone': '收码手机号',
};
for (const button of rgForm.querySelectorAll('[data-rg-copy]')) {
  button.addEventListener('click', () => {
    const field = byId(button.dataset.rgCopy);
    const label = rgCopyLabels[button.dataset.rgCopy] || '字段内容';
    if (!field.value) { note('rg-credential-status', '请先填写' + label + '。', true); return; }
    copyPlainText(field.value, 'rg-credential-status', label);
  });
}

async function openRetiredGoogleEditor(item = null, credentialsOnly = false, defaultStatus = '封号') {
  editingRetiredGoogleId = item?.id ?? null;
  const reqId = ++rgCredentialRequest;
  rgLoadedCredentials = null;
  rgForm.elements.google.value = item?.google || '';
  rgForm.elements.status.value = item?.status || defaultStatus;
  rgForm.elements.browser_name.value = item?.browser_name || '';
  rgForm.elements.reason.value = item?.reason || '';
  rgForm.elements.origin_window_no.value = item?.origin_window_no ?? '';
  rgForm.elements.origin_ip.value = item?.origin_ip || '';
  rgForm.elements.static_region.value = item?.static_region || '';
  rgForm.elements.youtube.value = item?.youtube || '';
  rgForm.elements.tiktok.value = item?.tiktok || '';
  rgForm.elements.instagram.value = item?.instagram || '';
  rgForm.elements.facebook.value = item?.facebook || '';
  rgForm.elements.x.value = item?.x || '';
  rgForm.elements.notes.value = item?.notes || '';
  fillRgCredentials({});
  byId('rg-credential-fields').disabled = true;
  for (const button of rgForm.querySelectorAll('[data-rg-reveal]')) {
    byId(button.dataset.rgReveal).type = 'password';
    button.textContent = '显示';
  }
  byId('rg-dialog-title').textContent = !item ? (defaultStatus === '正常' ? '新增 Google 账号' : '新增作废谷歌账号') : credentialsOnly ? 'Google 账号 · 密码 / 2FA / 备用码' : '编辑 Google 账号';
  byId('rg-dialog-description').textContent = item
    ? [item.status || '封号', item.origin_window_no ? '原窗口 #' + item.origin_window_no : '', item.origin_ip || '', item.retired_at ? '记录于 ' + formatDate(item.retired_at) : ''].filter(Boolean).join(' · ')
    : '录入 Google 账号、状态标签及密码 / 2FA / 8 位一次性备用码（存入本机钥匙串）。';
  byId('rg-meta-fields').hidden = credentialsOnly;
  byId('rg-save').textContent = item ? '保存修改' : '保存账号';
  note('rg-form-status', '');
  note('rg-credential-status', item ? '正在读取本机钥匙串…' : '');
  byId('retired-google-dialog').showModal();
  try {
    const creds = item ? await request('/api/retired-google/' + encodeURIComponent(item.id) + '/credentials') : {};
    if (reqId !== rgCredentialRequest) return;
    rgLoadedCredentials = creds;
    fillRgCredentials(creds);
    byId('rg-credential-fields').disabled = false;
    note('rg-credential-status', '');
  } catch (error) {
    if (reqId === rgCredentialRequest) note('rg-credential-status', error.message, true);
  }
}

byId('retired-google-dialog').addEventListener('close', () => {
  stopRgTotpTimer();
  rgCurrentTotpCode = '';
  rgCredentialRequest++;
  rgLoadedCredentials = null;
  fillRgCredentials({});
});

rgForm.addEventListener('submit', async event => {
  event.preventDefault();
  const button = byId('rg-save');
  button.disabled = true;
  const raw = Object.fromEntries(new FormData(event.currentTarget));
  const credentials = {};
  for (const name of credentialNames) {
    credentials[name] = raw[name] || '';
    delete raw[name];
  }
  const payload = {
    google: (raw.google || '').trim(),
    status: raw.status || '封号',
    browser_name: (raw.browser_name || '').trim(),
    reason: (raw.reason || '').trim(),
    origin_window_no: raw.origin_window_no ? Number(raw.origin_window_no) : null,
    origin_ip: (raw.origin_ip || '').trim(),
    static_region: (raw.static_region || '').trim(),
    youtube: (raw.youtube || '').trim(),
    tiktok: (raw.tiktok || '').trim(),
    instagram: (raw.instagram || '').trim(),
    facebook: (raw.facebook || '').trim(),
    x: (raw.x || '').trim(),
    notes: (raw.notes || '').trim(),
  };
  if (rgLoadedCredentials && credentialNames.some(name => credentials[name] !== (rgLoadedCredentials[name] || ''))) {
    payload.credentials = credentials;
  }
  try {
    const path = editingRetiredGoogleId ? '/api/retired-google/' + encodeURIComponent(editingRetiredGoogleId) : '/api/retired-google';
    await request(path, { method: editingRetiredGoogleId ? 'PUT' : 'POST', body: JSON.stringify(payload) });
    byId('retired-google-dialog').close();
    await refresh();
    note('windows-status', 'Google 账号 ' + payload.google + '（' + payload.status + '）已保存。');
  } catch (error) {
    note('rg-form-status', error.message, true);
  } finally {
    button.disabled = false;
  }
});

async function deleteRetiredGoogle(item) {
  if (!window.confirm('永久删除 Google 账号「' + item.google + '」及其本机钥匙串凭据？')) return;
  try {
    await request('/api/retired-google/' + encodeURIComponent(item.id), { method: 'DELETE' });
    await refresh();
    note('windows-status', '已删除 Google 账号 ' + item.google + '。');
  } catch (error) {
    note('windows-status', error.message, true);
  }
}

byId('tab-archive-windows').addEventListener('click', () => setArchiveTab('windows'));
byId('tab-archive-google').addEventListener('click', () => setArchiveTab('google'));
byId('add-retired-google').addEventListener('click', () => openRetiredGoogleEditor(null, false, '封号'));
byId('add-google-account').addEventListener('click', () => openRetiredGoogleEditor(null, false, '正常'));
for (const btn of document.querySelectorAll('[data-google-filter]')) {
  btn.addEventListener('click', () => {
    googleStatusFilter = btn.dataset.googleFilter;
    renderGoogleAccountsPage();
  });
}

byId('window-search').addEventListener('input', () => {
  if (googleView) renderGoogleAccountsPage();
  else if (archiveView && archiveTab === 'google') renderRetiredGoogle();
  else renderWindows();
});
byId('add-window').addEventListener('click', () => openWindowEditor());
byId('window-form').addEventListener('submit', async event => {
  event.preventDefault();
  const button = event.submitter;
  button.disabled = true;
  const values = Object.fromEntries(new FormData(event.currentTarget));
  values.window_no = Number(values.window_no);
  const credentials = {};
  for (const name of credentialNames) {
    credentials[name] = values[name] || '';
    delete values[name];
  }
  if (loadedCredentials && credentialNames.some(name => credentials[name] !== (loadedCredentials[name] || ''))) {
    values.credentials = credentials;
  }
  try {
    const prevId = editingWindow;
    const prevNo = editingWindowNo;
    const path = prevId ? '/api/windows/' + encodeURIComponent(prevId) : '/api/windows';
    const entry = await request(path, {method: prevId ? 'PUT' : 'POST', body: JSON.stringify(values)});
    byId('window-dialog').close();
    await refresh();
    const saved = entry.archived === archiveView ? ' 已保存。'
      : entry.archived ? ' 已移入作废 / 弃用存档。' : ' 已移入工作窗口。';
    const prefix = prevNo && prevNo !== values.window_no ? '窗口 ' + prevNo + ' 已改号为 ' + values.window_no : '窗口 ' + values.window_no;
    note('windows-status', prefix + saved);
  } catch (error) {
    note(byId('window-dialog').open ? 'window-form-status' : 'windows-status', error.message, true);
  } finally {
    button.disabled = false;
  }
});

const ledgerPicker = byId('ledger-picker');
const ledgerDialog = byId('ledger-dialog');
const ledgerNameForm = byId('ledger-name-form');

async function loadLedgerPicker(preferred = ledgerId) {
  const data = await request('/api/ledgers');
  ledgerPicker.replaceChildren(...data.ledgers.map(item => {
    const option = element('option', item.name);
    option.value = item.id;
    return option;
  }));
  ledgerId = data.ledgers.some(item => item.id === preferred) ? preferred : data.active;
  ledgerPicker.value = ledgerId;
  ledgerPicker.disabled = false;
  byId('manage-ledger').disabled = false;
}

async function refreshAfterLedgerChange() {
  clearTimeout(batchTimer);
  batch = {status: 'idle'};
  selected = null;
  await refresh();
  await syncBatch();
}

ledgerPicker.addEventListener('change', async () => {
  const next = ledgerPicker.value;
  ledgerPicker.disabled = true;
  try {
    await request('/api/ledgers/' + next + '/select', {method: 'POST'});
    ledgerId = next;
    note('windows-status', '');
    await refreshAfterLedgerChange();
  } catch (error) {
    ledgerPicker.value = ledgerId;
    note('windows-status', error.message, true);
  } finally {
    ledgerPicker.disabled = false;
  }
});

byId('manage-ledger').addEventListener('click', () => {
  ledgerNameForm.elements.name.value = ledgerPicker.selectedOptions[0].textContent;
  note('ledger-name-status', '');
  ledgerDialog.showModal();
});

ledgerNameForm.addEventListener('submit', async event => {
  event.preventDefault();
  const button = event.submitter;
  button.disabled = true;
  try {
    await request('/api/ledgers/' + ledgerId, {
      method: 'PATCH', body: JSON.stringify({name: ledgerNameForm.elements.name.value.trim()})
    });
    await loadLedgerPicker();
    ledgerDialog.close();
    note('windows-status', '台账名称已更新。');
  } catch (error) {
    note('ledger-name-status', error.message, true);
  } finally {
    button.disabled = false;
  }
});

byId('delete-ledger').addEventListener('click', async event => {
  const button = event.currentTarget;
  const name = ledgerPicker.selectedOptions[0].textContent;
  if (!window.confirm('删除「' + name + '」及其窗口和检测记录？')) return;
  button.disabled = true;
  try {
    await request('/api/ledgers/' + ledgerId, {method: 'DELETE'});
    await loadLedgerPicker();
    ledgerDialog.close();
    note('windows-status', '已删除「' + name + '」。');
    await refreshAfterLedgerChange();
  } catch (error) {
    note(ledgerDialog.open ? 'ledger-name-status' : 'windows-status', error.message, true);
  } finally {
    button.disabled = false;
  }
});

const excelDialog = byId('excel-dialog');
const excelForm = byId('excel-form');
byId('import-windows').addEventListener('click', () => {
  note('excel-status', '');
  excelDialog.showModal();
});
excelDialog.addEventListener('close', () => excelForm.reset());
excelForm.addEventListener('submit', async event => {
  event.preventDefault();
  const button = event.submitter;
  const file = excelForm.elements.workbook.files[0];
  button.disabled = true;
  note('excel-status', '正在读取 Excel…');
  try {
    if (!file || !file.name.toLowerCase().endsWith('.xlsx')) throw new Error('请选择 .xlsx 文件。');
    if (file.size > 20000000) throw new Error('Excel 文件超过 20 MB，请拆分后再导入。');
    const imported = await request('/api/windows.xlsx?name=' + encodeURIComponent(file.name.slice(0, -5)), {
      method: 'POST', body: file,
      headers: {'Content-Type': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'}
    });
    await loadLedgerPicker(imported.ledger.id);
    excelDialog.close();
    note('windows-status', `已新建「${imported.ledger.name}」，导入 ${imported.windows} 个窗口和 ${imported.nodes} 条检测。`);
    await refreshAfterLedgerChange();
  } catch (error) {
    note(excelDialog.open ? 'excel-status' : 'windows-status', error.message, true);
  } finally {
    button.disabled = false;
  }
});

byId('export-windows').addEventListener('click', async event => {
  const button = event.currentTarget;
  button.disabled = true;
  try {
    const workbook = await request('/api/windows.xlsx', {}, 'blob');
    downloadBlob(workbook, 'ip-window-ledger.xlsx');
  } catch (error) {
    note('windows-status', error.message, true);
  } finally {
    button.disabled = !(totalWindows || retiredGoogleAccounts.length);
  }
});

function renderGroups(groups) {
  const list = Object.entries(groups);
  const content = list.map(([network, members]) => {
    const item = element('details', null, 'group');
    const head = element('summary');
    const clustered = members.length > 1;
    head.append(element('strong', network, 'mono'), badge(members.length + ' 条' + (clustered ? ' · 聚集' : ''), clustered ? 'warn' : 'idle'));
    const ips = element('ul');
    for (const node of members) {
      const row = element('li');
      row.append(element('span', node.ip, 'mono'));
      const binding = [node.device_name, node.accounts].filter(Boolean).join(' / ');
      if (binding) row.append(document.createTextNode(' · ' + binding));
      ips.append(row);
    }
    item.open = clustered;
    item.append(head, ips);
    return item;
  });
  byId('network-groups').replaceChildren(...(content.length ? content : [element('p', '检测后会显示所属网段。', 'empty')]));
  return list.filter(([, members]) => members.length > 1).length;
}

async function refresh() {
  const requestedLedger = ledgerId;
  const data = await request('/api/nodes?view=' + viewMode);
  if (requestedLedger !== ledgerId) return;
  nodes = data.nodes;
  windows = data.windows;
  retiredGoogleAccounts = data.retired_google_accounts || [];
  totalWindows = data.total_windows;
  windowFields = data.window_fields;
  byId('add-window').disabled = false;
  byId('export-windows').disabled = !(totalWindows || retiredGoogleAccounts.length);
  if (googleView) renderGoogleAccountsPage();
  else if (archiveView) syncArchiveView();
  else renderWindows();
  renderBatch();
  if (archiveView || googleView) return;
  const passed = nodes.filter(node => ['pass', 'warn'].includes(node.evaluation.verdict)).length;
  byId('metric-total').textContent = nodes.length;
  byId('metric-pass').textContent = passed;
  byId('metric-review').textContent = nodes.length - passed;
  byId('metric-groups').textContent = renderGroups(data.groups);
  byId('report-all').disabled = !nodes.length;
  note('ledger-status', '');
  renderNodes();
  if (!pending) {
    selected = nodes.some(node => node.ip === selected) ? selected : nodes[0]?.ip ?? null;
    renderRounds(nodes.find(node => node.ip === selected));
  }
}

function selectNode(node) {
  if (archiveView) {
    const dialog = byId('source-dialog');
    byId('source-dialog-title').textContent = node.ip + ' · 四项检测结果';
    byId('source-dialog-date').textContent = '检测时间 ' + formatDate(node.checked_at);
    applyScoreNote(byId('source-dialog-score-note'), node?.evaluation?.grading);
    byId('source-dialog-rounds').replaceChildren(...sourceCards(
      node,
      record => {
        dialog.close();
        showManual(record);
      },
      record => {
        dialog.close();
        showManualIppure(record);
      },
      record => {
        dialog.close();
        showManualScam(record);
      },
      record => {
        dialog.close();
        showManualRdap(record);
      }
    ));
    const notes = byId('source-dialog-notes');
    const messages = [...node.evaluation.issues, ...node.evaluation.notes];
    notes.replaceChildren(...messages.map(message => element('li', message)));
    notes.hidden = !messages.length;
    dialog.showModal();
    return;
  }
  selected = node.ip;
  renderRounds(node);
  byId('result-title').scrollIntoView({block: 'center'});
}

function loadForm(node) {
  for (const name of ['ip', 'device_name', 'accounts', 'protocol_note', 'batch_note']) {
    form.elements[name].value = node[name] || '';
  }
  setRegion(node.target_region);
  form.elements.ip.focus();
  note('audit-status', '已载入绑定信息。点击开始检测即可更新记录。');
}

function setPending(value) {
  pending = value;
  ledgerPicker.disabled = value || !ledgerId;
  byId('manage-ledger').disabled = value || !ledgerId;
  byId('import-windows').disabled = value || !ledgerId;
  byId('run').disabled = value || batch.status === 'running';
  byId('reset').disabled = value;
  byId('run').querySelector('.spinner').hidden = !value;
  byId('run-label').textContent = value ? '正在检测…' : '开始检测';
  renderNodes();
  renderWindows();
  renderBatch();
}

function renderBatch() {
  const running = batch.status === 'running';
  byId('batch-run').disabled = running || pending || !windows.some(entry => entry.ip);
  byId('run').disabled = running || pending;
  const panel = byId('batch-panel');
  panel.hidden = batch.status === 'idle' || (!running && batch.view !== viewMode);
  if (panel.hidden) return;
  const progress = byId('batch-progress');
  progress.max = batch.total;
  progress.value = batch.finished;
  const parts = ['已处理 ' + batch.finished + ' / ' + batch.total, '保存 ' + batch.saved + ' 条'];
  if (batch.other_ledger) parts.unshift('其他台账检测中');
  else if (batch.view !== viewMode) parts.unshift(batch.view === 'archive' ? '存档窗口检测中' : '工作窗口检测中');
  if (batch.incomplete) parts.push('本轮有 ' + batch.incomplete + ' 条来源缺项');
  if (batch.failed) parts.push(batch.failed + ' 条保存失败');
  if (batch.skipped) parts.push(batch.skipped + ' 条已跳过');
  if (running && batch.current_ip) parts.push('当前 ' + batch.current_ip);
  if (batch.status === 'stopped') parts.push('检测中断');
  const stopBtn = byId('batch-stop');
  stopBtn.hidden = !running || Boolean(batch.other_ledger);
  stopBtn.disabled = false;
  byId('batch-status').textContent = parts.join(' · ');
}

byId('batch-stop').addEventListener('click', async event => {
  const button = event.currentTarget;
  button.disabled = true;
  clearTimeout(batchTimer);
  try {
    batch = await request('/api/audit/batch/stop', {method: 'POST'});
    await refresh();
  } catch (error) {
    note('windows-status', error.message, true);
    await syncBatch();
  }
});

async function syncBatch() {
  const requestedLedger = ledgerId;
  try {
    const next = await request('/api/audit/batch');
    if (requestedLedger !== ledgerId) return;
    const updateLedger = next.finished !== batch.finished || next.status !== batch.status;
    batch = next;
    if (updateLedger) await refresh();
    else { renderWindows(); renderBatch(); }
  } catch (error) {
    note('windows-status', error.message, true);
  } finally {
    if (requestedLedger === ledgerId && batch.status === 'running') batchTimer = setTimeout(syncBatch, 1200);
  }
}

byId('batch-run').addEventListener('click', async () => {
  byId('batch-run').disabled = true;
  clearTimeout(batchTimer);
  try {
    batch = await request('/api/audit/batch?view=' + viewMode + '&skip_ping0=' + (isSkipPing0() ? 'true' : 'false'), {method: 'POST'});
    note('windows-status', '');
    renderWindows();
    renderBatch();
    batchTimer = setTimeout(syncBatch, 600);
  } catch (error) {
    note('windows-status', error.message, true);
    await syncBatch();
  }
});

async function removeNode(node) {
  if (!window.confirm('删除 ' + node.ip + ' 的本地记录？')) return;
  try {
    await request('/api/nodes/' + encodeURIComponent(node.ip), {method: 'DELETE'});
    await refresh();
  } catch (error) {
    note('ledger-status', error.message, true);
  }
}

async function runAudit(payload, feedback) {
  if (pending || batch.status === 'running') return;
  pendingIp = payload.ip.trim();
  setPending(true);
  renderRounds();
  note(feedback, '正在查询 ' + pendingIp + '…');
  let record;
  try {
    record = await request('/api/audit', {method: 'POST', body: JSON.stringify(payload)});
    selected = record.ip;
    const scoreHint = nodeGradeText(record);
    note(feedback, [record.ip, scoreHint, record.evaluation.label, '已保存'].filter(Boolean).join(' · '));
    await refresh().catch(error => note('ledger-status', error.message, true));
  } catch (error) {
    note(feedback, error.message, true);
  } finally {
    pendingIp = '';
    setPending(false);
    renderRounds(record || nodes.find(node => node.ip === selected));
  }
  return record;
}

form.addEventListener('submit', event => {
  event.preventDefault();
  const payload = Object.fromEntries(new FormData(form));
  payload.target_region = byId('region-choice').value === 'other'
    ? byId('region-code').value.trim().toUpperCase() : byId('region-choice').value;
  payload.skip_ping0 = isSkipPing0();
  runAudit(payload, 'audit-status');
});

byId('region-choice').addEventListener('change', () => setRegion());
form.addEventListener('reset', () => {
  byId('region-code').value = '';
  window.setTimeout(setRegion, 0);
  note('audit-status', '');
});
byId('search').addEventListener('input', renderNodes);
function updateNav() {
  const anchor = (location.hash === '#windows' || (archiveView && location.hash === '#google')) ? '' : location.hash;
  for (const link of document.querySelectorAll('nav a')) {
    const current = link.pathname === location.pathname && link.hash === anchor;
    link.classList.toggle('current', current);
    if (current) link.setAttribute('aria-current', 'location');
    else link.removeAttribute('aria-current');
  }
  if (archiveView) {
    const wantTab = location.hash === '#google' ? 'google' : 'windows';
    if (wantTab !== archiveTab) { archiveTab = wantTab; syncArchiveView(); }
  }
}
window.addEventListener('hashchange', updateNav);
updateNav();

async function fillReport() {
  const id = ++reportRequest;
  const output = byId('report-text');
  const actions = [byId('download-report'), byId('copy-report')];
  output.value = '';
  actions.forEach(button => button.disabled = true);
  note('report-status', '正在生成报告…');
  const query = new URLSearchParams({bindings: String(byId('bindings').checked)});
  if (reportIp) query.set('ip', reportIp);
  try {
    const text = await request('/api/report?' + query, {}, 'text');
    if (id !== reportRequest) return;
    output.value = text;
    actions.forEach(button => button.disabled = false);
    note('report-status', '');
  } catch (error) {
    if (id === reportRequest) note('report-status', error.message, true);
  }
}

function showReport(ip) {
  reportIp = ip;
  byId('report-title').textContent = ip ? ip + ' · 单节点报告' : 'Markdown 分析报告';
  byId('report-dialog').showModal();
  fillReport();
}
byId('report-all').addEventListener('click', () => showReport(null));
byId('report-one').addEventListener('click', () => showReport(selected));
byId('bindings').addEventListener('change', fillReport);
byId('copy-report').addEventListener('click', async () => {
  const output = byId('report-text');
  try {
    await navigator.clipboard.writeText(output.value);
    note('report-status', '已复制 Markdown 报告。');
  } catch {
    output.focus();
    output.select();
    note('report-status', '已选中报告。按 ⌘C 复制。');
  }
});
byId('download-report').addEventListener('click', () => {
  const blob = new Blob([byId('report-text').value], {type: 'text/markdown;charset=utf-8'});
  downloadBlob(blob, (reportIp ? 'ip-audit-' + reportIp.split(':').join('_') : 'ip-audit-matrix') + '.md');
});

function downloadBlob(blob, name) {
  const url = URL.createObjectURL(blob);
  const link = element('a');
  link.href = url;
  link.download = name;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

function localStamp() {
  const d = new Date();
  const pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
}

const backupForm = byId('backup-form');
byId('open-backup').addEventListener('click', () => {
  note('backup-status', '');
  byId('backup-dialog').showModal();
});
byId('backup-dialog').addEventListener('close', () => backupForm.reset());

function backupFileData(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result.split(',', 2)[1]);
    reader.onerror = () => reject(new Error('无法读取备份文件。'));
    reader.readAsDataURL(file);
  });
}

backupForm.addEventListener('submit', async event => {
  event.preventDefault();
  const buttons = [...backupForm.querySelectorAll('button[type="submit"]')];
  const passphrase = backupForm.elements.passphrase.value;
  const submitter = event.submitter || backupForm.querySelector('button[type="submit"]');
  const importing = submitter?.value === 'import';
  buttons.forEach(button => button.disabled = true);
  note('backup-status', importing ? '正在解密和导入…' : '正在读取台账与钥匙串并加密…');
  try {
    if (importing) {
      const file = backupForm.elements.backup_file.files[0];
      if (!file) throw new Error('请先选择 .ipgo 备份文件。');
      if (file.size > 24_000_000) throw new Error('备份文件超过 24 MB。');
      const backup = await backupFileData(file);
      const result = await request('/api/backup/import', {method: 'POST', body: JSON.stringify({passphrase, backup})});
      const retiredNote = result.retired_google ? `、${result.retired_google} 个作废谷歌账号` : '';
      note('backup-status', `已导入 ${result.windows} 个窗口、${result.nodes} 条检测${retiredNote}和 ${result.credentials} 组凭据。`
        + (result.skipped_windows || result.skipped_nodes || result.skipped_retired_google ? ` 已跳过 ${result.skipped_windows} 个已有窗口和 ${result.skipped_nodes} 条已有检测。` : ''));
      await refresh();
    } else {
      const file = await request('/api/backup/export', {method: 'POST', body: JSON.stringify({passphrase})}, 'blob');
      downloadBlob(file, 'ipgo-' + localStamp() + '.ipgo');
      note('backup-status', '加密备份已生成。请保管好口令。');
    }
    backupForm.reset();
  } catch (error) {
    note('backup-status', error.message, true);
  } finally {
    buttons.forEach(button => button.disabled = false);
  }
});

function showManual(node) {
  pingIp = node.ip;
  byId('ping-caption').textContent = '填写在 Ping0 原站看到的 ' + node.ip + ' 查询结果。';
  const source = node.sources.ping0;
  const pingForm = byId('ping-form');
  for (const name of ['risk_pct', 'risk_label', 'native_type', 'ip_category', 'shared_users', 'location', 'registered_country', 'asn_type', 'org_type']) {
    pingForm.elements[name].value = source[name] ?? '';
  }
  note('ping-status', '');
  byId('ping-dialog').showModal();
}

byId('ping-form').addEventListener('submit', async event => {
  event.preventDefault();
  const button = event.submitter;
  button.disabled = true;
  const values = Object.fromEntries(new FormData(event.currentTarget));
  values.risk_pct = Number(values.risk_pct);
  try {
    const record = await request('/api/nodes/' + encodeURIComponent(pingIp) + '/ping0', {
      method: 'PATCH', body: JSON.stringify(values)
    });
    byId('ping-dialog').close();
    selected = record.ip;
    renderRounds(record);
    await refresh();
    note(archiveView ? 'windows-status' : 'audit-status', record.ip + ' · Ping0 复核已保存');
  } catch (error) {
    const feedback = byId('ping-dialog').open ? 'ping-status' : (archiveView ? 'windows-status' : 'audit-status');
    note(feedback, error.message, true);
  } finally {
    button.disabled = false;
  }
});

function showManualScam(node) {
  scamIp = node.ip;
  byId('scam-caption').textContent = '填写在 Scamalytics 原站看到的 ' + node.ip + ' 查询结果。';
  const source = node.sources.scamalytics || {};
  const scamForm = byId('scam-form');
  scamForm.elements.score.value = Number.isInteger(source.score) ? String(source.score) : '';
  scamForm.elements.risk.value = source.risk ?? '';
  scamForm.elements.country.value = source.country || node.target_region || '';
  for (const name of ['server', 'residential_proxy', 'vpn', 'public_proxy', 'web_proxy', 'tor']) {
    scamForm.elements[name].value = source[name] || 'No';
  }
  const hasHit = Array.isArray(source.blacklisted) ? source.blacklisted.length > 0 : false;
  scamForm.elements.blacklisted.value = hasHit ? 'true' : 'false';
  note('scam-status', '');
  byId('scam-dialog').showModal();
}

byId('scam-form').addEventListener('submit', async event => {
  event.preventDefault();
  const button = event.submitter;
  button.disabled = true;
  const raw = Object.fromEntries(new FormData(event.currentTarget));
  const payload = {
    score: Number(raw.score),
    risk: (raw.risk || '').trim(),
    country: (raw.country || '').trim().toUpperCase(),
    server: raw.server || '',
    residential_proxy: raw.residential_proxy || '',
    vpn: raw.vpn || '',
    public_proxy: raw.public_proxy || '',
    web_proxy: raw.web_proxy || '',
    tor: raw.tor || '',
    blacklisted: raw.blacklisted === 'true',
  };
  try {
    const record = await request('/api/nodes/' + encodeURIComponent(scamIp) + '/scamalytics', {
      method: 'PATCH', body: JSON.stringify(payload)
    });
    byId('scam-dialog').close();
    selected = record.ip;
    renderRounds(record);
    await refresh();
    note(archiveView ? 'windows-status' : 'audit-status', record.ip + ' · Scamalytics 复核已保存');
  } catch (error) {
    const feedback = byId('scam-dialog').open ? 'scam-status' : (archiveView ? 'windows-status' : 'audit-status');
    note(feedback, error.message, true);
  } finally {
    button.disabled = false;
  }
});

function showManualRdap(node) {
  rdapIp = node.ip;
  byId('rdap-caption').textContent = '粘贴在 RDAP 原站看到的 ' + node.ip + ' JSON 内容，或手填关键字段。';
  byId('rdap-open-link').href = 'https://rdap.org/ip/' + node.ip;
  const source = node.sources.rdap || {};
  const rdapForm = byId('rdap-form');
  rdapForm.elements.raw_json.value = '';
  rdapForm.elements.country.value = source.country || '';
  rdapForm.elements.registry.value = source.registry || '';
  rdapForm.elements.name.value = source.name || '';
  rdapForm.elements.holder.value = source.holder || '';
  rdapForm.elements.abuse_email.value = source.abuse_email || '';
  note('rdap-status', '');
  byId('rdap-dialog').showModal();
}

byId('rdap-form').addEventListener('submit', async event => {
  event.preventDefault();
  const button = event.submitter;
  button.disabled = true;
  const raw = Object.fromEntries(new FormData(event.currentTarget));
  const payload = {
    raw_json: (raw.raw_json || '').trim(),
    country: (raw.country || '').trim().toUpperCase(),
    registry: (raw.registry || '').trim().toUpperCase(),
    name: (raw.name || '').trim(),
    holder: (raw.holder || '').trim(),
    abuse_email: (raw.abuse_email || '').trim(),
  };
  try {
    const record = await request('/api/nodes/' + encodeURIComponent(rdapIp) + '/rdap', {
      method: 'PATCH', body: JSON.stringify(payload)
    });
    byId('rdap-dialog').close();
    selected = record.ip;
    renderRounds(record);
    await refresh();
    note(archiveView ? 'windows-status' : 'audit-status', record.ip + ' · RDAP 复核已保存');
  } catch (error) {
    const feedback = byId('rdap-dialog').open ? 'rdap-status' : (archiveView ? 'windows-status' : 'audit-status');
    note(feedback, error.message, true);
  } finally {
    button.disabled = false;
  }
});

function showManualIppure(node) {
  ippureIp = node.ip;
  byId('ippure-caption').textContent = '记录在 IPPure 原站看到的 ' + node.ip + ' 参考结果（仅作参考，不影响四项评分）。';
  const source = node.sources?.ippure && ['ok', 'manual'].includes(node.sources.ippure.status) ? node.sources.ippure : null;
  const ippForm = byId('ippure-form');
  ippForm.elements.fraud_score.value = Number.isInteger(source?.fraud_score) ? String(source.fraud_score) : '';
  ippForm.elements.cf_score.value = Number.isInteger(source?.cf_score) ? String(source.cf_score) : '';
  ippForm.elements.is_residential.value = typeof source?.is_residential === 'boolean' ? String(source.is_residential) : '';
  ippForm.elements.is_broadcast.value = typeof source?.is_broadcast === 'boolean' ? String(source.is_broadcast) : '';
  ippForm.elements.asn.value = source?.asn ?? '';
  ippForm.elements.as_organization.value = source?.as_organization ?? '';
  ippForm.elements.location.value = source?.location ?? '';
  ippForm.elements.country_code.value = source?.country_code ?? '';
  ippForm.elements.note.value = source?.note ?? '';
  byId('ippure-clear').hidden = !source;
  note('ippure-status', '');
  byId('ippure-dialog').showModal();
}

byId('ippure-copy-ip').addEventListener('click', () => {
  if (ippureIp) copyPlainText(ippureIp, 'ippure-status', 'IP');
});

byId('ippure-clear').addEventListener('click', async event => {
  if (!ippureIp || !window.confirm('清除 ' + ippureIp + ' 的 IPPure 参考记录？')) return;
  const button = event.currentTarget;
  button.disabled = true;
  try {
    const record = await request('/api/nodes/' + encodeURIComponent(ippureIp) + '/ippure', {method: 'DELETE'});
    byId('ippure-dialog').close();
    selected = record.ip;
    renderRounds(record);
    await refresh();
    note(archiveView ? 'windows-status' : 'audit-status', record.ip + ' · 已清除 IPPure 参考记录');
  } catch (error) {
    note(byId('ippure-dialog').open ? 'ippure-status' : 'windows-status', error.message, true);
  } finally {
    button.disabled = false;
  }
});

byId('ippure-form').addEventListener('submit', async event => {
  event.preventDefault();
  const button = event.submitter;
  button.disabled = true;
  const raw = Object.fromEntries(new FormData(event.currentTarget));
  const payload = {
    fraud_score: raw.fraud_score === '' ? null : Number(raw.fraud_score),
    cf_score: raw.cf_score === '' ? null : Number(raw.cf_score),
    is_residential: raw.is_residential === '' ? null : raw.is_residential === 'true',
    is_broadcast: raw.is_broadcast === '' ? null : raw.is_broadcast === 'true',
    asn: raw.asn.trim(),
    as_organization: raw.as_organization.trim(),
    location: raw.location.trim(),
    country_code: raw.country_code.trim().toUpperCase(),
    note: raw.note.trim(),
  };
  try {
    const record = await request('/api/nodes/' + encodeURIComponent(ippureIp) + '/ippure', {
      method: 'PATCH', body: JSON.stringify(payload)
    });
    byId('ippure-dialog').close();
    selected = record.ip;
    renderRounds(record);
    await refresh();
    note(archiveView ? 'windows-status' : 'audit-status', record.ip + ' · IPPure 参考分已保存（不计入四项评分）');
  } catch (error) {
    const feedback = byId('ippure-dialog').open ? 'ippure-status' : (archiveView ? 'windows-status' : 'audit-status');
    note(feedback, error.message, true);
  } finally {
    button.disabled = false;
  }
});

function renderIppureExitResult(data) {
  const ipp = data.ippure;
  byId('ippure-exit-ip').textContent = data.ip;
  const badgeWrap = byId('ippure-exit-badge');
  const scoreText = Number.isInteger(ipp.fraud_score)
    ? '风险系数 ' + ipp.fraud_score + '% · ' + ippureRiskLevel(ipp.fraud_score)
    : '无风险系数（IPv6 或未提供）';
  badgeWrap.replaceChildren(badge(scoreText, ippureRiskTone(ipp.fraud_score)));
  const items = [
    ['IP 类型', typeof ipp.is_residential === 'boolean' ? (ipp.is_residential ? '住宅 IP' : '机房 IP') : '未提供'],
    ['IP 来源', typeof ipp.is_broadcast === 'boolean' ? (ipp.is_broadcast ? '广播 IP' : '原生 IP') : '未提供'],
    ['ASN / 运营商', [ipp.asn, ipp.as_organization].filter(Boolean).join(' · ') || '未提供'],
    ['定位 / 时区', [ipp.location || ipp.country_code, ipp.timezone].filter(Boolean).join(' · ') || '未提供'],
  ];
  byId('ippure-exit-grid').replaceChildren(...items.map(([k, v]) => {
    const wrap = element('div');
    wrap.append(element('dt', k), element('dd', v));
    return wrap;
  }));
  byId('ippure-exit-result').hidden = false;
  const auditBtn = byId('ippure-exit-audit');
  auditBtn.hidden = data.in_nodes || archiveView;
  auditBtn.disabled = pending || batch.status === 'running';
  const winTag = data.matched_windows?.length
    ? '（关联窗口：' + data.matched_windows.map(w => '#' + w).join('、') + '）'
    : '';
  if (data.synced) {
    note('ippure-exit-status', '已自动同步到台账节点 ' + data.ip + winTag + '，作为参考分展示。');
  } else if (data.matched_windows?.length) {
    note('ippure-exit-status', '当前出口 ' + data.ip + ' 匹配窗口 ' + data.matched_windows.map(w => '#' + w).join('、') + '，尚未完成四项检测；可点击下方按钮立即检测并关联参考分。');
  } else {
    note('ippure-exit-status', '当前出口 ' + data.ip + ' 暂不在当前台账中，仅作实时参考。');
  }
}

function isPrivateIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  return parts[0] === 10 || parts[0] === 127 || (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31)
    || (parts[0] === 192 && parts[1] === 168) || (parts[0] === 169 && parts[1] === 254)
    || (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127);
}

function detectWebRtcIps(timeoutMs = 2600) {
  return new Promise(resolve => {
    const RTCPC = window.RTCPeerConnection || window.webkitRTCPeerConnection;
    if (!RTCPC) {
      resolve({ publicIps: [], privateIps: [], error: '当前浏览器环境不支持 WebRTC 接口。' });
      return;
    }
    const publicSet = new Set();
    const privateSet = new Set();
    let settled = false;
    let pc = null;
    const finish = (errMsg = '') => {
      if (settled) return;
      settled = true;
      try { pc?.close(); } catch {}
      resolve({ publicIps: [...publicSet], privateIps: [...privateSet], error: errMsg });
    };
    const timer = setTimeout(() => finish(), timeoutMs);
    try {
      pc = new RTCPC({
        iceServers: [
          { urls: 'stun:stun.l.google.com:19302' },
          { urls: 'stun:stun.cloudflare.com:3478' },
          { urls: 'stun:global.stun.twilio.com:3478' },
        ],
      });
      pc.createDataChannel('ipgo-leak-check');
      pc.onicecandidate = event => {
        if (!event.candidate) {
          clearTimeout(timer);
          finish();
          return;
        }
        const cand = event.candidate.candidate || '';
        const v4Matches = cand.match(/(?:\\d{1,3}\\.){3}\\d{1,3}/g) || [];
        for (const ip of v4Matches) {
          if (ip === '0.0.0.0') continue;
          if (isPrivateIpv4(ip)) privateSet.add(ip);
          else publicSet.add(ip);
        }
        const v6Match = /candidate:\\S+\\s+\\d+\\s+\\S+\\s+\\d+\\s+([0-9a-fA-F:]+)\\s+\\d+\\s+typ\\s+(\\S+)/.exec(cand);
        if (v6Match && v6Match[1].includes(':')) {
          const v6 = v6Match[1].toLowerCase();
          if (v6.startsWith('fe80:') || v6.startsWith('fc') || v6.startsWith('fd') || v6 === '::1') privateSet.add(v6);
          else publicSet.add(v6);
        }
      };
      pc.createOffer()
        .then(offer => pc.setLocalDescription(offer))
        .catch(() => { clearTimeout(timer); finish('WebRTC 探测被浏览器限制或已禁用。'); });
    } catch {
      clearTimeout(timer);
      finish('WebRTC 探测被浏览器限制或已禁用。');
    }
  });
}

let activeLeakWindow = null;

function detectBrowserEnv() {
  const ua = navigator.userAgent || '';
  const os = /Windows/i.test(ua) ? 'Windows' : /Macintosh|Mac OS/i.test(ua) ? 'macOS' : /Linux/i.test(ua) ? 'Linux' : '当前设备';
  const isEdge = /Edg\\//i.test(ua);
  const isFirefox = /Firefox\\//i.test(ua);
  const isChrome = /Chrome\\//i.test(ua) && !isEdge;
  const isSafari = /Safari\\//i.test(ua) && !isChrome && !isEdge;
  const browser = isEdge ? 'Edge' : isFirefox ? 'Firefox' : isChrome ? 'Chrome' : isSafari ? 'Safari / ipgo 桌面版' : '浏览器';
  let timezone = '';
  try { timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch {}
  return { label: os + ' · ' + browser, timezone, language: navigator.language || '' };
}

function randomProbeHex() {
  return Array.from(crypto.getRandomValues(new Uint8Array(8)), b => b.toString(16).padStart(2, '0')).join('');
}

async function fetchBrowserJson(url, timeoutMs = 6500) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const resp = await fetch(url, { signal: ctrl.signal, cache: 'no-store' });
    return resp.ok ? await resp.json() : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function detectBrowserDnsAndExit() {
  const [ipify, dns1, dns2] = await Promise.all([
    fetchBrowserJson('https://api64.ipify.org?format=json', 6500),
    fetchBrowserJson('https://' + randomProbeHex() + '.ipv4.surfsharkdns.com', 6500),
    fetchBrowserJson('https://' + randomProbeHex() + '.ipv4.surfsharkdns.com', 6500),
  ]);
  const dnsServers = [];
  for (const raw of [dns1, dns2]) {
    if (raw && typeof raw === 'object') {
      for (const v of Object.values(raw)) {
        if (v && typeof v === 'object') dnsServers.push(v);
      }
    }
  }
  return { exitIp: ipify?.ip ? String(ipify.ip).trim() : '', dnsServers };
}

function renderLeakReport(report) {
  byId('leak-check-section').hidden = false;
  const banner = byId('leak-env-banner');
  const envParts = [
    report.browser_env ? '检测环境：' + report.browser_env : '',
    report.browser_timezone ? '时区 ' + report.browser_timezone : '',
    report.dns_source === 'bitbrowser' ? '代理链路：比特窗口实测' : report.dns_source === 'browser' ? '代理链路：当前浏览器直测' : '代理链路：系统网络',
    report.checked_at ? formatDate(report.checked_at) : '',
  ].filter(Boolean);
  banner.textContent = envParts.join(' · ');
  banner.hidden = !envParts.length;

  const matchCard = byId('leak-exit-match-card');
  if (report.expected_ip) {
    const ok = report.exit_ip_match === true;
    matchCard.className = 'leak-card ' + (ok ? 'pass' : 'reject');
    byId('leak-exit-match-badge').replaceChildren(badge(ok ? '与台账静态 IP 一致' : (report.exit_ip ? '出口 IP 不一致' : '未获取出口 IP'), ok ? 'pass' : 'reject'));
    byId('leak-exit-match-summary').textContent = '窗口实际出口：' + (report.exit_ip || '未获取') + ' · 台账静态 IP：' + report.expected_ip;
    matchCard.hidden = false;
  } else {
    matchCard.hidden = true;
  }

  const wr = report.webrtc;
  const wrCard = byId('leak-webrtc-card');
  wrCard.className = 'leak-card ' + (wr.verdict || '');
  byId('leak-webrtc-badge').replaceChildren(badge(wr.label, wr.verdict));
  byId('leak-webrtc-summary').textContent = wr.summary || '';
  const wrAdvice = byId('leak-webrtc-advice');
  wrAdvice.textContent = wr.advice || '';
  wrAdvice.hidden = !wr.advice;

  const dns = report.dns;
  const dnsCard = byId('leak-dns-card');
  dnsCard.className = 'leak-card ' + (dns.verdict || '');
  byId('leak-dns-badge').replaceChildren(badge(dns.label, dns.verdict));
  byId('leak-dns-summary').textContent = dns.summary || '';
  const ccBox = byId('leak-dns-countries');
  if (dns.country_counts?.length) {
    ccBox.replaceChildren(...dns.country_counts.map(c =>
      element('span', `${c.name} (${c.code}) · ${c.count}`, 'leak-country-pill' + (c.code === 'CN' ? ' cn' : ''))
    ));
    ccBox.hidden = false;
  } else {
    ccBox.replaceChildren();
    ccBox.hidden = true;
  }
  const dnsAdvice = byId('leak-dns-advice');
  dnsAdvice.textContent = dns.advice || '';
  dnsAdvice.hidden = !dns.advice;

  const details = byId('leak-dns-details');
  details.open = false;
  if (dns.servers?.length) {
    byId('leak-dns-toggle').textContent = '展开查看全部 ' + dns.servers.length + ' 个 DNS 节点明细';
    byId('leak-dns-list').replaceChildren(...dns.servers.map(s => {
      const li = element('li', `${s.ip} · ${s.country}${s.country_code ? ' (' + s.country_code + ')' : ''}${s.isp ? ' · ' + s.isp : ''}`, s.country_code === 'CN' ? 'cn' : '');
      return li;
    }));
    details.hidden = false;
  } else {
    byId('leak-dns-list').replaceChildren();
    details.hidden = true;
  }
}

function openWindowLeakPanel(entry) {
  activeLeakWindow = entry;
  const dialog = byId('ippure-exit-dialog');
  byId('ippure-exit-title').textContent = '窗口 #' + entry.window_no + ' 独立防泄漏体检';
  byId('ippure-exit-subtitle').textContent = '台账静态 IP：' + (entry.ip || '未填') + (entry.static_region ? ' · ' + entry.static_region : '') + '（支持任意指纹浏览器或直连比特浏览器）';
  const winRef = entry.id || entry.window_no;
  const probeUrl = location.origin + '/probe?window=' + encodeURIComponent(winRef)
    + (String(winRef) !== String(entry.window_no) ? '&no=' + encodeURIComponent(entry.window_no) : '')
    + (ledgerId && ledgerId !== 'default' ? '&ledger=' + encodeURIComponent(ledgerId) : '');
  byId('window-probe-url').value = probeUrl;
  byId('window-probe-title').textContent = '方式 1（通用 · 任意指纹浏览器 / SOCKS5 节点）：复制链接到窗口 #' + entry.window_no + ' 打开即可自动检测并回写台账';
  byId('copy-window-probe').textContent = '复制链接在窗口内打开';
  byId('run-bitbrowser-probe').hidden = false;
  byId('window-probe-tip').textContent = '把上面的本机链接粘到对应指纹窗口打开，即自动在该窗口的 SOCKS5 代理内完成体检并同步回 ipgo 台账。';
  byId('window-probe-box').hidden = false;
  byId('ippure-exit-audit').hidden = true;
  byId('ippure-exit-refresh').hidden = true;
  byId('ippure-exit-result').hidden = true;
  if (entry.leak_check) {
    note('ippure-exit-status', '以下为窗口 #' + entry.window_no + ' 最近一次防泄漏体检存档（' + formatDate(entry.leak_check.checked_at) + '）。');
    renderLeakReport(entry.leak_check);
  } else {
    byId('leak-env-banner').hidden = true;
    byId('leak-check-section').hidden = true;
    note('ippure-exit-status', '窗口 #' + entry.window_no + ' 尚未执行防泄漏体检。复制上方链接到对应指纹窗口打开，或点击「直连比特窗口测」。');
  }
  if (!dialog.open) dialog.showModal();
}

byId('copy-window-probe').addEventListener('click', () => {
  const url = byId('window-probe-url').value;
  if (url) copyPlainText(url, 'ippure-exit-status', '窗口检测链接');
});

byId('run-bitbrowser-probe').addEventListener('click', async () => {
  if (!activeLeakWindow) return;
  const btn = byId('run-bitbrowser-probe');
  btn.disabled = true;
  note('ippure-exit-status', '正在联动比特浏览器打开窗口 #' + activeLeakWindow.window_no + ' 并检测出口 IP、WebRTC 与 DNS…');
  try {
    const report = await request('/api/windows/' + encodeURIComponent(activeLeakWindow.id || activeLeakWindow.window_no) + '/leak-check', { method: 'POST' });
    renderLeakReport(report);
    await refresh();
    activeLeakWindow = windows.find(w => w.window_no === activeLeakWindow.window_no) || activeLeakWindow;
    note('ippure-exit-status', '窗口 #' + activeLeakWindow.window_no + ' 体检完成：' + report.overall_label + '（已保存至台账）。', report.overall_verdict === 'reject');
  } catch (error) {
    note('ippure-exit-status', error.message, true);
  } finally {
    btn.disabled = false;
  }
});

async function runIppureExitCheck() {
  activeLeakWindow = null;
  const dialog = byId('ippure-exit-dialog');
  byId('ippure-exit-title').textContent = '当前出口 & 防泄漏体检';
  byId('ippure-exit-subtitle').textContent = '下方为当前窗口实测结果；如需检测本机 Chrome / Edge / Firefox，复制下方本机链接粘到对应浏览器地址栏打开即可。';
  byId('window-probe-url').value = location.origin + '/probe';
  byId('window-probe-title').textContent = '测本机 Chrome / Edge / Firefox（保持 ipgo 开着，复制链接粘到对应浏览器地址栏打开）：';
  byId('copy-window-probe').textContent = '复制链接去浏览器测';
  byId('run-bitbrowser-probe').hidden = true;
  byId('window-probe-tip').textContent = 'ipgo 运行时本机服务在 ' + location.origin + ' 监听；在 Chrome、Edge 或 Firefox 打开上面链接即可直接测那个浏览器的真实出口 IP、WebRTC 与 DNS 泄漏。';
  byId('window-probe-box').hidden = false;
  byId('ippure-exit-refresh').hidden = false;
  if (!dialog.open) dialog.showModal();
  const refreshBtn = byId('ippure-exit-refresh');
  const auditBtn = byId('ippure-exit-audit');
  refreshBtn.disabled = true;
  auditBtn.hidden = true;
  byId('ippure-exit-result').hidden = true;
  byId('leak-check-section').hidden = true;
  const envInfo = detectBrowserEnv();
  const envBanner = byId('leak-env-banner');
  envBanner.textContent = '当前检测环境：' + envInfo.label + (envInfo.timezone ? ' · 时区 ' + envInfo.timezone : '');
  envBanner.hidden = false;
  lastIppureExit = null;
  note('ippure-exit-status', '正在当前浏览器内检测出口 IP、IPPure、WebRTC 与 DNS 泄漏（约 2–3 秒）…');
  try {
    const [ippRes, browserNet, webrtcRaw] = await Promise.all([
      request('/api/ippure/exit', {method: 'POST'}).catch(() => null),
      detectBrowserDnsAndExit(),
      detectWebRtcIps(2600),
    ]);
    if (ippRes) {
      lastIppureExit = ippRes;
      renderIppureExitResult(ippRes);
      if (ippRes.synced) await refresh();
    }
    const effectiveExitIp = browserNet.exitIp || ippRes?.ip || '';
    const effectiveCountry = (browserNet.exitIp && ippRes?.ip && browserNet.exitIp !== ippRes.ip) ? '' : (ippRes?.ippure?.country_code || '');
    const leakReport = await request('/api/leak/check', {
      method: 'POST',
      body: JSON.stringify({
        exit_ip: effectiveExitIp,
        exit_country: effectiveCountry,
        browser_env: envInfo.label,
        browser_timezone: envInfo.timezone,
        browser_language: envInfo.language,
        dns_servers: browserNet.dnsServers.length ? browserNet.dnsServers : null,
        webrtc_public_ips: webrtcRaw.publicIps,
        webrtc_private_ips: webrtcRaw.privateIps,
        webrtc_error: webrtcRaw.error || '',
      }),
    });
    renderLeakReport(leakReport);
    if (browserNet.exitIp && ippRes?.ip && browserNet.exitIp !== ippRes.ip) {
      note('ippure-exit-status', '当前浏览器出口（' + browserNet.exitIp + '）与本机系统出口（' + ippRes.ip + '）不同，已按当前浏览器出口完成 WebRTC 与 DNS 判定。');
    } else if (!ippRes) {
      note('ippure-exit-status', '当前浏览器出口 ' + (effectiveExitIp || '未知') + ' · ' + leakReport.overall_label);
    }
  } catch (error) {
    note('ippure-exit-status', error.message, true);
  } finally {
    refreshBtn.disabled = false;
  }
}

byId('check-ippure-exit').addEventListener('click', runIppureExitCheck);
byId('ippure-exit-refresh').addEventListener('click', runIppureExitCheck);
byId('ippure-exit-audit').addEventListener('click', async () => {
  if (!lastIppureExit || pending || batch.status === 'running') return;
  const target = lastIppureExit;
  byId('ippure-exit-dialog').close();
  const matchedEntry = windows.find(entry => entry.ip === target.ip);
  const payload = matchedEntry
    ? auditPayload(matchedEntry, null)
    : {ip: target.ip, target_region: target.suggested_region || 'SG', device_name: '', accounts: '', protocol_note: '', batch_note: ''};
  const record = await runAudit(payload, 'windows-status');
  if (record && record.ip === target.ip) {
    try {
      const synced = await request('/api/ippure/exit', {method: 'POST'});
      if (synced?.synced) await refresh();
    } catch {}
  }
});

renderRounds();
loadLedgerPicker().then(refresh).then(syncBatch).catch(error => {
  byId('no-nodes').textContent = '台账暂时无法加载。';
  byId('network-groups').replaceChildren(element('p', '网段暂时无法加载。', 'empty'));
  note('ledger-status', error.message, true);
  note('windows-status', error.message, true);
});
"""


def running(url):
    try:
        with build_opener(ProxyHandler({})).open(url + "/health", timeout=0.25) as response:
            return response.read(64) == b"matrix-ip-auditor"
    except OSError:
        return False


def open_when_ready(url):
    for _ in range(60):
        if running(url):
            webbrowser.open(url)
            return
        time.sleep(0.15)


def watch_parent_pipe(server):
    if sys.stdin is None or sys.stdin.isatty():
        return
    try:
        while sys.stdin.buffer.read(1):
            pass
    except OSError:
        pass
    server.should_exit = True


async def serve_desktop(listener, ready_file):
    url = f"http://{HOST}:{listener.getsockname()[1]}"
    server = uvicorn.Server(uvicorn.Config(app, host=HOST, access_log=False))
    threading.Thread(target=watch_parent_pipe, args=(server,), daemon=True).start()
    task = asyncio.create_task(server.serve(sockets=[listener]))
    while not server.started and not task.done():
        await asyncio.sleep(0.05)
    if server.started:
        pending_file = ready_file.with_suffix(".tmp")
        pending_file.write_text(url, encoding="ascii")
        pending_file.replace(ready_file)
    await task


def main():
    parser = argparse.ArgumentParser(description="在本机启动 ipgo")
    parser.add_argument("--open", action="store_true", help="服务就绪后打开默认浏览器")
    parser.add_argument("--port", type=int, default=8899)
    parser.add_argument("--ready-file", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.ready_file:
        try:
            listener = socket.create_server((HOST, args.port), backlog=128)
        except OSError as error:
            if error.errno != errno.EADDRINUSE:
                raise
            listener = socket.create_server((HOST, 0), backlog=128)
        with listener:
            asyncio.run(serve_desktop(listener, args.ready_file))
        return
    url = f"http://{HOST}:{args.port}"
    if running(url):
        print(f"ipgo 已运行 {url}")
        if args.open:
            webbrowser.open(url)
        return
    if args.open:
        threading.Thread(target=open_when_ready, args=(url,), daemon=True).start()
    print(f"ipgo {url}", flush=True)
    uvicorn.run(app, host=HOST, port=args.port, access_log=False)


if __name__ == "__main__":
    main()
