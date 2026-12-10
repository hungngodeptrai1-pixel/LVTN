"""
soar_app.py - Dashboard giam sat bang thong SNMP + phat hien bat thuong + tu dong shutdown port.

Phat hien:  CHI bang mo hinh Isolation Forest hoc khong giam sat (detector.py), moi cong mot mo hinh + nguong tu hoc,
            + cua so truot 40 giay. Khong con nguong bang thong co dinh.
            Chua co detector.py -> he thong chi giam sat va thu du lieu, KHONG tu dong chan port.
Thu du lieu huan luyen: ghi dataset.csv (cot Label luon = 0; mo hinh hoc khong giam sat tu luu luong binh thuong).

Che do AI (bien moi truong AI_MODE, chi co tac dung khi co file detector.py):
    off      khong dung AI (tu dong khi chua co detector.py): chi giam sat va thu du lieu
    shadow   AI chi cham diem va ghi su kien "ai_shadow", KHONG tac dong den viec chan port
    enforce  (mac dinh khi co detector.py) diem AI >= nguong cua cong (detector.threshold_for) la 1 dinh bat thuong;
             du CONSECUTIVE dinh trong cua so 40 giay thi phan ung (chan port neu la Switch)

Hop dong cua detector.py (file ban tu viet, dat cung thu muc):
    WINDOW = 30                       # so mau lien tiep mo hinh can
    THRESHOLD = 0.6                   # nguong mac dinh (trung vi cac nguong tu hoc cua tung cong)
    def has_model(key) -> bool        # key = "Thiet_bi/Interface"
    def threshold_for(key) -> float   # nguong TU HOC cua cong do (train_iforest.py tinh tu du lieu binh thuong)
    def score(window, key) -> float   # window: list WINDOW dong [in_kbps, out_kbps, in_pps, out_pps]
                                      # tra ve 0..1, cang cao cang bat thuong.

Su co (incident), lich su, mo lai cong:
    Moi lan he thong phan ung (tat port / canh bao / cho xac nhan) tao 1 su co co ID, trang thai, dong thoi gian va cac
    do tre: tu moc "bat dau tan cong" (nut tren dashboard) -> AI phat hien dau tien -> quyet dinh -> cong da tat.
    Truoc khi tat port, he thong doc bang MAC cua cong de biet MAC/VLAN may tan cong, sau do tra IP tu ARP/DHCP cua core switch.
    Lich su (bang thong, pps, diem AI, nguong) luu trong soar.db (HISTORY_HOURS gio). Su co xuat CSV tai /api/incidents.csv.
    Nut "Mo lai" tren dashboard (hoac AUTO_REOPEN_SEC > 0) de bat lai cong da bi SOAR tat.
"""
import json
import logging
import os
import shutil
import subprocess
import sys
import threading
import uuid
import time
import csv
import io
import queue
import re
import sqlite3
from collections import deque
from datetime import datetime
import hmac
import secrets
from urllib.parse import quote
from flask import Flask, jsonify, render_template_string, request, Response, session, redirect
from werkzeug.security import generate_password_hash, check_password_hash

import auto_block

try:
    import detector
    DETECTOR_ERROR = None
except ModuleNotFoundError as e:
    if e.name == "detector":   # khong co file detector.py trong thu muc cua soar_app.py
        detector, DETECTOR_ERROR = None, None
    else:                      # co detector.py nhung no import thieu thu vien (numpy, tensorflow...)
        detector, DETECTOR_ERROR = None, "thieu thu vien '%s' (cai bang pip cho dung python dang chay)" % e.name
except Exception as e:         # co file nhung loi (thieu file model, sai phien ban Keras...)
    detector, DETECTOR_ERROR = None, "%s: %s" % (type(e).__name__, e)


app = Flask(__name__)


def fmt_rate(k):
    if k is None:
        return ""
    k = float(k)
    if k >= 1000000:
        return "%.2f Gbps" % (k / 1000000)
    if k >= 1000:
        return "%.2f Mbps" % (k / 1000)
    return "%.1f Kbps" % k


app.add_template_filter(fmt_rate, "rate")
log = logging.getLogger("soar_app")

SNMP_COMMUNITY = os.getenv("SNMP_COMMUNITY", "public")
POLL_INTERVAL = 1        
# Counter SNMP cua nhieu thiet bi (server Linux, Port-channel cua switch Cisco ao) chi cap nhat moi vai giay roi moi nhay 1 lan,
# nen tinh toc do theo tung giay se ra rang cua (0, gap doi, 0...). Chuong trinh chi tinh toc do khi counter THAT SU DOI,
# lay khoang cach giua cac lan doi (it nhat RATE_SPAN giay), roi giu nguyen gia tri do cho den lan doi ke tiep.
RATE_SPAN = max(1, int(os.getenv("RATE_SPAN", "4")))
HISTORY_LEN = 120        # số điểm lưu cho biểu đồ (120 x 1s = 2 phút)
CONSECUTIVE = int(os.getenv("CONSECUTIVE", "3"))             # so lan bi danh dau bat thuong trong SPAN giay thi moi phan ung (dat 1 de phan ung ngay lan dau)
ANOMALY_SPAN_SEC = float(os.getenv("ANOMALY_SPAN_SEC", "40"))   # do rong cua so dem (giay)

# --- Lich su, su co, mo lai cong ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE_DIR, "soar.db")
HISTORY_HOURS = float(os.getenv("HISTORY_HOURS", "12"))     # giu lich su moi giay bao nhieu gio (24 cong ~ 100 MB / 12 gio)
AUTO_REOPEN_SEC = int(os.getenv("AUTO_REOPEN_SEC", "0"))    # > 0: tu mo lai cong bi SOAR tat sau so giay nay (0 = tat)
INC_REUSE_SEC = 300      # canh bao lap lai tren cung cong trong khoang nay duoc gop vao 1 su co
INC_CLOSE_SEC = 120      # su co chi canh bao tu dong dong sau chung nay giay khong con bat thuong
MARK_WINDOW_SEC = 900    # moc "bat dau tan cong" chi tinh cho su co xay ra trong vong nay sau moc

# --- Thu du lieu huan luyen va AI (Isolation Forest) ---
COLLECT_DATA = os.getenv("COLLECT_DATA", "1") == "1"            # ghi dataset.csv
AI_MODE = os.getenv("AI_MODE", "enforce").lower() if detector is not None else "off"
if AI_MODE not in ("shadow", "enforce"):
    AI_MODE = "off"
# Nguong DIEM AI (0..1, khong phai bang thong): mac dinh lay detector.THRESHOLD (train_iforest.py tu hoc nguong rieng tung cong),
# ghi de bang bien moi truong AI_THRESHOLD
AI_THRESHOLD = float(os.getenv("AI_THRESHOLD", getattr(detector, "THRESHOLD", 0.8) if detector is not None else 0.8))
# Isolation Forest: moi cong co nguong tu hoc rieng (detector.threshold_for), khong can hieu chuan thu cong luc chay.
PER_PORT = detector is not None and bool(getattr(detector, "PER_PORT", False))

START_TIME = time.time()
AI_WINDOW = int(getattr(detector, "WINDOW", 30)) if detector is not None else 30
DATA_COLUMNS = ["Timestamp", "Device", "Interface", "Inbound_Kbps", "Outbound_Kbps",
                "Inbound_Pps", "Outbound_Pps", "Label"]

DEVICES = {
    # Router MikroTik: ether1 là cổng ra Net; ether2 + ether3 gom thành bonding1, nối xuống SW1 (Po9) và SW2 (Po8).
    "MIK1": {"ip": "192.168.180.132", "type": "Router", "interfaces": [{"name": "ether1", "if_index": "1"}, {"name": "bonding1"}]},
    "MIK2": {"ip": "192.168.180.131", "type": "Router", "interfaces": [{"name": "ether1", "if_index": "1"}, {"name": "bonding1"}]},

    # Các Port-channel theo nhãn Po trên sơ đồ. Đường tấn công: SW3 -> Po2/Po4 -> SW1/SW2 -> Po6/Po7 -> SW5 -> Target.
    "SW1": {"ip": "192.168.99.11", "type": "Switch", "interfaces": [
        {"name": "Port-channel1"},   # Po1 -> SW2 (lien ket giua hai switch loi)
        {"name": "Port-channel2"},   # Po2 -> SW3
        {"name": "Port-channel5"},   # Po5 -> SW4
        {"name": "Port-channel7"},   # Po7 -> SW5
        {"name": "Port-channel9"},   # Po9 -> MIK1 (cổng nối router)
    ]},
    "SW2": {"ip": "192.168.99.22", "type": "Switch", "interfaces": [
        {"name": "Port-channel1"},   # Po1 -> SW1
        {"name": "Port-channel3"},   # Po3 -> SW4
        {"name": "Port-channel4"},   # Po4 -> SW3
        {"name": "Port-channel6"},   # Po6 -> SW5
        {"name": "Port-channel8"},   # Po8 -> MIK2 (cổng nối router)
    ]},
    "SW3": {"ip": "192.168.99.33", "type": "Switch", "interfaces": [
        {"name": "Ethernet1/2", "if_index": "7"},   # access: Kali (VLAN20)
        {"name": "Ethernet1/3", "if_index": "8"},   # access: VLAN30
        {"name": "Port-channel2"},   # Po2 -> SW1
        {"name": "Port-channel4"},   # Po4 -> SW2
    ]},
    "SW4": {"ip": "192.168.99.44", "type": "Switch", "interfaces": [
        {"name": "Ethernet1/2", "if_index": "7"},   # access: VLAN30
        {"name": "Ethernet1/3", "if_index": "8"},   # access: VLAN40
        {"name": "Port-channel3"},   # Po3 -> SW2
        {"name": "Port-channel5"},   # Po5 -> SW1
    ]},
    "SW5": {"ip": "192.168.99.55", "type": "Switch", "interfaces": [
        {"name": "Ethernet0/2", "if_index": "3"},   # access: Target server
        {"name": "Port-channel6"},   # Po6 -> SW2
        {"name": "Port-channel7"},   # Po7 -> SW1
    ]},

    # Target Server: card mạng vật lý (ifIndex 2)
    "Target_Server": {"ip": "172.16.10.6", "type": "Server",
                      "interfaces": [{"name": "Red Hat, Inc. Device 0001", "if_index": "2"}]},
}

OID_IFDESCR = "1.3.6.1.2.1.2.2.1.2"
OID_HC_IN = "1.3.6.1.2.1.31.1.1.1.6"      
OID_HC_OUT = "1.3.6.1.2.1.31.1.1.1.10"    
OID_IN32 = "1.3.6.1.2.1.2.2.1.10"         
OID_OUT32 = "1.3.6.1.2.1.2.2.1.16"       
OID_HC_INPKT = "1.3.6.1.2.1.31.1.1.1.7"     # ifHCInUcastPkts
OID_HC_OUTPKT = "1.3.6.1.2.1.31.1.1.1.11"   # ifHCOutUcastPkts
OID_INPKT32 = "1.3.6.1.2.1.2.2.1.11"        # ifInUcastPkts  (32-bit, du phong)
OID_OUTPKT32 = "1.3.6.1.2.1.2.2.1.17"       # ifOutUcastPkts (32-bit, du phong)
OIDS_HC = (OID_HC_IN, OID_HC_OUT, OID_HC_INPKT, OID_HC_OUTPKT)
OIDS_32 = (OID_IN32, OID_OUT32, OID_INPKT32, OID_OUTPKT32)
OID_UPTIME = "1.3.6.1.2.1.1.3.0"                 # sysUpTime (moi thiet bi)
OID_HR_CPU = "1.3.6.1.2.1.25.3.3.1.2"            # hrProcessorLoad (MikroTik, Linux net-snmp)
OID_CISCO_CPU = ["1.3.6.1.4.1.9.9.109.1.1.1.1.7",   # cpmCPUTotal1minRev
                 "1.3.6.1.4.1.9.9.109.1.1.1.1.6",   # cpmCPUTotal5secRev
                 "1.3.6.1.4.1.9.9.109.1.1.1.1.4"]   # cpmCPUTotal1min (IOS cu)
SYS_INTERVAL = float(os.getenv("SYS_INTERVAL", "5"))   # chu ky do ping/CPU/uptime (giay)
SYS_STATE = {}                                         # ten thiet bi -> {latency, cpu, uptime, ts}
OID_ADMIN = "1.3.6.1.2.1.2.2.1.7"          # ifAdminStatus: 1 = up, 2 = down (tat tay hoac boi SOAR)

ACTION_DELAY = {
    auto_block.BLOCKED: auto_block.COOLDOWN_SEC,
    auto_block.ALREADY_DOWN: auto_block.COOLDOWN_SEC,
    auto_block.FAILED: 30,
    auto_block.REFUSED: 60,
    auto_block.COOLDOWN: 60,
    "alert": 60,
}

SNMP_INSTALLED = shutil.which("snmpget") is not None

# Quyền tự động của từng cổng (ngoài danh sách của auto_block):
#   auto    : tự tắt khi phát hiện (cổng access SW3/SW4 nằm trong ALLOWED_BLOCK_PORTS)
#   approve : tạo yêu cầu, quản trị viên bấm "Chặn" trên dashboard mới tắt (SW5)
#   manual  : tạo yêu cầu để quản trị viên xử lý tay (router MikroTik, không tự tắt)
#   alert   : chỉ cảnh báo (SW1, SW2 uplink; Target_Server)
PORT_POLICY = {
    ("SW3", "Ethernet1/2"): "auto",     # access: Kali (VLAN20), tự tắt
    ("SW3", "Ethernet1/3"): "auto",     # access: VLAN30, tự tắt
    ("SW4", "Ethernet1/2"): "auto",     # access: VLAN30, tự tắt
    ("SW4", "Ethernet1/3"): "auto",     # access: VLAN40, tự tắt
    ("SW5", "Ethernet0/2"): "approve",  # access: Target server, cần bấm Chặn
    ("MIK1", "ether1"): "manual",
    ("MIK1", "bonding1"): "manual",
    ("MIK2", "ether1"): "manual",
    ("MIK2", "bonding1"): "manual",
}
# Mọi cổng còn lại (Port-channel trên đường tấn công, cổng nối router, Target) mặc định "alert": chỉ cảnh báo.
# Quyền thao tác (Chặn/Bỏ qua/Mở lại/Đánh dấu mốc) dựa trên tài khoản đăng nhập: root được thao tác, admin chỉ xem.
SNOOZE_SEC = 300                                 # bỏ qua xong thì 5 phút sau mới hỏi lại
PENDING = {}                                     # id -> yêu cầu đang chờ xác nhận
PENDING_LOCK = threading.Lock()
ALERT_SENT = {}                                    # (thiết bị, interface) -> lần cuối gửi cảnh báo
ALERT_NOTIFY_SEC = int(os.getenv("ALERT_NOTIFY_SEC", "60"))   # mỗi cổng gửi tối đa 1 thông báo cảnh báo / 60 giây
SNOOZE = {}                                      # (thiết bị, interface) -> thời điểm hết bỏ qua

STATE = {}               
STATE_LOCK = threading.Lock()
CSV_LOCK = threading.Lock()
DATASET_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dataset.csv")
IFTABLE = {}            


_header_checked = False


MAX_DATASET_MB = float(os.getenv("MAX_DATASET_MB", "800"))     # dataset.csv dat dung luong nay thi ngung ghi (24 cong ~ 5 MB/gio)
_csv_writes = 0
_csv_full = False


def log_traffic_to_csv(device, interface, in_kbps, out_kbps, in_pps, out_pps, label):
    """Ghi 1 dong du lieu huan luyen. Co khoa vi nhieu thread (moi thiet bi 1 thread) cung ghi mot file."""
    global _header_checked, _csv_writes, _csv_full
    if _csv_full:
        return
    with CSV_LOCK:
        _csv_writes += 1
        if _csv_writes % 2000 == 0 and os.path.exists(DATASET_FILE) and os.path.getsize(DATASET_FILE) >= MAX_DATASET_MB * 1e6:
            _csv_full = True
            log.warning("dataset.csv dat %.0f MB (MAX_DATASET_MB): NGUNG ghi du lieu huan luyen. Huan luyen/xoa bot roi khoi dong lai.",
                        MAX_DATASET_MB)
            return
        if not _header_checked:
            _header_checked = True
            if os.path.exists(DATASET_FILE):
                with open(DATASET_FILE, encoding="utf-8") as f:
                    first = f.readline().strip()
                if first != ",".join(DATA_COLUMNS):     # file cu khac cot -> khong tron chung
                    old = DATASET_FILE.replace(".csv", "_old_%s.csv" % time.strftime("%Y%m%d_%H%M%S"))
                    os.replace(DATASET_FILE, old)
                    log.warning("dataset.csv cu co cot khac, da doi ten thanh %s", os.path.basename(old))
        is_new = not os.path.exists(DATASET_FILE)
        fmt = lambda v: "" if v is None else round(v, 2)
        with open(DATASET_FILE, "a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            if is_new:
                writer.writerow(DATA_COLUMNS)
            writer.writerow([datetime.now().strftime("%Y-%m-%d %H:%M:%S"), device, interface,
                             fmt(in_kbps), fmt(out_kbps), fmt(in_pps), fmt(out_pps), label])


def _run(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None
    return r.stdout if r.returncode == 0 else None


def snmp_get_many(dev, oids):
    """1 lenh snmpget cho nhieu OID. Tra ve list (None o OID khong doc duoc), hoac None neu thiet bi khong phan hoi."""
    community = dev.get("community", SNMP_COMMUNITY)
    out = _run(["snmpget", "-v2c", "-c", community, "-Oqv", "-t", "1", "-r", "1", dev["ip"], *oids])
    if not out:
        return None
    vals = []
    for line in out.splitlines():
        try:
            vals.append(int(line.strip()))
        except ValueError:
            vals.append(None)
    vals += [None] * (len(oids) - len(vals))
    return vals[:len(oids)]


def snmp_walk_ifdescr(dev):
    community = dev.get("community", SNMP_COMMUNITY)
    out = _run(["snmpwalk", "-v2c", "-c", community, "-Oqn", "-t", "2", "-r", "1", dev["ip"], OID_IFDESCR])
    table = {}
    for line in (out or "").splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            table[parts[1].strip().strip('"').lower()] = parts[0].rsplit(".", 1)[1]
    return table


def resolve_ifindex(dev_name, dev, iface):
    table = IFTABLE.get(dev_name)
    if not table:
        table = snmp_walk_ifdescr(dev)
        if table:
            IFTABLE[dev_name] = table
    idx = table.get(iface["name"].lower()) if table else None
    return idx or iface.get("if_index")


def read_counters(dev, st):
    """Doc counter byte (bat buoc) va so goi (tuy chon). Tra ve dict hoac None neu khong do duoc byte."""
    idx = st["idx"]
    modes = [True] if st["hc"] is True else [False] if st["hc"] is False else [True, False]
    for hc in modes:
        o_in, o_out, o_pin, o_pout = OIDS_HC if hc else OIDS_32
        v = snmp_get_many(dev, [f"{o_in}.{idx}", f"{o_out}.{idx}"])
        if v and v[0] is not None and v[1] is not None:
            st["hc"] = hc
            p = snmp_get_many(dev, [f"{o_pin}.{idx}", f"{o_pout}.{idx}", f"{OID_ADMIN}.{idx}"]) or [None, None, None]
            return {"in": v[0], "out": v[1], "pin": p[0], "pout": p[1], "admin": p[2]}
    return None


def counter_delta(cur, prev, wrap):
    return cur - prev if cur >= prev else cur + wrap - prev


def update_rate(st, name, cur, now, wrap):
    """Toc do (don vi/giay) cua mot counter, chiu duoc viec agent chi cap nhat counter moi vai giay.
    Chi tinh lai khi counter doi; khi chua doi thi giu gia tri cu, tru khi im lau qua lau (coi la het luu luong)."""
    if cur is None:
        return None
    h = st["hold"].get(name)
    if h is None:
        st["hold"][name] = {"ev": deque([(cur, now)], maxlen=12), "rate": None, "ivl": None}
        return None
    ev = h["ev"]
    if cur != ev[-1][0]:
        ev.append((cur, now))
        newest_v, newest_t = ev[-1]
        base = ev[0]
        for e in reversed(list(ev)[:-1]):          # lan doi gan nhat nhung cach it nhat RATE_SPAN giay
            if newest_t - e[1] >= RATE_SPAN:
                base = e
                break
        dt = newest_t - base[1]
        if dt > 0:
            h["rate"] = counter_delta(newest_v, base[0], wrap) / dt
        h["ivl"] = newest_t - ev[-2][1]
        return h["rate"]
    silent = now - ev[-1][1]
    limit = max(3.0, 1.5 * h["ivl"]) if h["ivl"] else 3.0
    if h["rate"] is None:
        return 0.0 if silent >= 3.0 else None
    return h["rate"] if silent <= limit else 0.0


def new_state(dev, iface, model_key=None):
    learned = PER_PORT and model_key is not None and detector.has_model(model_key)
    return {
        "idx": None, "hc": None, "prev": None,
        "hold": {},                              # ten counter -> cac lan counter doi gan nhat (xem update_rate)
        "history": deque(maxlen=HISTORY_LEN),
        "rate": None, "anomaly_timestamps": [],
        "admin_down": False, "soar_blocked": False,
        "label": 0,                              # nhan du lieu huan luyen, dat tren giao dien (0 = binh thuong)
        "incident": None, "flag_peak": None,   # su co dang mo cua cong, dinh diem AI/bang thong luc bat thuong
        "pps": (None, None),
        "ai_score": None, "ai_err": False, "ai_last_log": 0,
        "ai_thr": detector.threshold_for(model_key) if learned else AI_THRESHOLD,
        "feat": deque(maxlen=AI_WINDOW),         # cua so dac trung dua vao mo hinh
        "next_action": 0, "blocked_until": 0,
        "note": "Dang cho mau do dau tien...",
    }


def set_note(dev_name, iface, st, text):
    if text != st["note"]:
        if text:
            log.warning("%s/%s: %s", dev_name, iface["name"], text)
        else:
            log.info("%s/%s: Do SNMP binh thuong", dev_name, iface["name"])
        st["note"] = text


BLOCKED_FILE = os.path.join(BASE_DIR, "blocked_ports.json")
_BLOCKED_LOCK = threading.Lock()


def _blocked_load():
    try:
        with open(BLOCKED_FILE, encoding="utf-8") as f:
            return set(json.load(f))
    except (OSError, ValueError):
        return set()


def blocked_mark(dev_name, ifname, on=True):
    """Ghi nho cong do SOAR tat (luu ra file) de nhan BLOCKED van dung sau khi khoi dong lai phan mem."""
    key = "%s/%s" % (dev_name, ifname)
    with _BLOCKED_LOCK:
        cur = _blocked_load()
        if (key in cur) == on:
            return
        cur.add(key) if on else cur.discard(key)
        try:
            with open(BLOCKED_FILE, "w", encoding="utf-8") as f:
                json.dump(sorted(cur), f)
        except OSError as e:
            log.error("Khong luu duoc %s: %s", BLOCKED_FILE, e)


def blocked_known(dev_name, ifname):
    with _BLOCKED_LOCK:
        return "%s/%s" % (dev_name, ifname) in _blocked_load()


def current_status(st):
    if st.get("admin_down"):
        return "BLOCKED" if st.get("soar_blocked") else "DOWN"
    if time.time() < st["blocked_until"]:
        return "BLOCKED"
    if len(st["anomaly_timestamps"]) >= CONSECUTIVE:
        return "ANOMALY"
    if len(st["anomaly_timestamps"]) > 0:
        return "WARN"
    if st["rate"] is None:
        return "NO DATA"
    return "OK"

def record(st, in_mbps, out_mbps):
    point = {
        "t": time.strftime("%H:%M:%S"),
        "in": None if in_mbps is None else round(in_mbps, 2),
        "out": None if out_mbps is None else round(out_mbps, 2),
    }
    with STATE_LOCK:
        st["history"].append(point)
        if in_mbps is None:
            st["rate"] = None

# ---------------------------------------------------------------------
# SQLite: lich su (bieu do), su co (incident), moc thoi gian do thuc nghiem
# ---------------------------------------------------------------------
DB_LOCK = threading.Lock()
_DB = None
HIST_Q = queue.Queue(maxsize=100000)
INCIDENTS = {}                 # id -> su co
INC_LOCK = threading.RLock()
MARKS = []                     # [(epoch, ghi chu)], tang dan
STATUS_VI = {"open": "Đang xử lý", "alert": "Chỉ cảnh báo", "pending": "Chờ xác nhận", "blocked": "Đã chặn",
             "failed": "Chặn lỗi", "refused": "Bị từ chối", "dismissed": "Đã bỏ qua", "acked": "Đã xác nhận",
             "closed": "Đã đóng"}


def db():
    """Ket noi SQLite dung chung. Chi goi khi dang giu DB_LOCK (hoac luc khoi dong)."""
    global _DB
    if _DB is None:
        _DB = sqlite3.connect(DB_FILE, check_same_thread=False)
        try:
            _DB.execute("PRAGMA journal_mode=WAL")
        except sqlite3.DatabaseError:
            pass
        _DB.execute("PRAGMA synchronous=NORMAL")
        _DB.executescript(
            "CREATE TABLE IF NOT EXISTS history(ts INTEGER, dev TEXT, iface TEXT, in_kbps REAL, out_kbps REAL,"
            " in_pps REAL, out_pps REAL, ai REAL, thr REAL);"
            "CREATE INDEX IF NOT EXISTS ix_hist ON history(dev, iface, ts);"
            "CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, created REAL, data TEXT);"
            "CREATE TABLE IF NOT EXISTS marks(ts REAL, note TEXT);")
        _DB.commit()
    return _DB


def history_writer():
    """Thread ghi lich su theo lo (moi ~2 giay) de cac thread do khong phai cho SQLite."""
    last_clean = 0.0
    while True:
        rows = []
        try:
            rows.append(HIST_Q.get(timeout=2))
            while len(rows) < 5000:
                rows.append(HIST_Q.get_nowait())
        except queue.Empty:
            pass
        try:
            with DB_LOCK:
                c = db()
                if rows:
                    c.executemany("INSERT INTO history VALUES (?,?,?,?,?,?,?,?,?)", rows)
                if time.time() - last_clean > 3600:
                    last_clean = time.time()
                    c.execute("DELETE FROM history WHERE ts < ?", (int(time.time() - HISTORY_HOURS * 3600),))
                c.commit()
        except Exception as e:  # noqa: BLE001
            log.error("Loi ghi lich su: %s", e)


def init_storage():
    """Mo CSDL, nap lai su co va moc cu, chay thread ghi lich su."""
    with DB_LOCK:
        c = db()
        rows = c.execute("SELECT data FROM incidents ORDER BY created DESC LIMIT 300").fetchall()
        mk = c.execute("SELECT ts, note FROM marks ORDER BY ts DESC LIMIT 100").fetchall()
    with INC_LOCK:
        for (data,) in rows:
            try:
                inc = json.loads(data)
                INCIDENTS[inc["id"]] = inc
            except (ValueError, KeyError, TypeError):
                continue
    MARKS.extend(sorted((float(t), n or "") for t, n in mk))
    threading.Thread(target=history_writer, daemon=True).start()
    log.info("Lich su va su co luu trong %s (giu lich su %.0f gio, da nap %d su co cu)", os.path.basename(DB_FILE),
             HISTORY_HOURS, len(INCIDENTS))


def push_history(dev, ifname, now, in_k, out_k, in_p, out_p, ai, thr):
    try:
        HIST_Q.put_nowait((int(now), dev, ifname, in_k, out_k, in_p, out_p, ai, thr if ai is not None else None))
    except queue.Full:
        pass


def query_history(dev, ifname, rng):
    """Lich su cua 1 cong trong rng giay gan nhat, gop thanh toi da ~600 diem (trung binh toc do, lay max diem AI)."""
    rng = max(30, min(int(rng), int(HISTORY_HOURS * 3600)))
    t1 = time.time()
    t0 = t1 - rng
    bucket = max(1, rng // 600)
    with DB_LOCK:
        rows = db().execute(
            "SELECT CAST(ts / ? AS INTEGER) * ? AS b, AVG(in_kbps), AVG(out_kbps), AVG(in_pps), AVG(out_pps), MAX(ai), MAX(thr) "
            "FROM history WHERE dev = ? AND iface = ? AND ts >= ? GROUP BY b ORDER BY b",
            (bucket, bucket, dev, ifname, int(t0))).fetchall()

    def r(v, n=2):
        return None if v is None else round(v, n)

    out = {"range": rng, "bucket": bucket, "t0": t0, "t1": t1,
           "t": [x[0] for x in rows], "in": [r(x[1]) for x in rows], "out": [r(x[2]) for x in rows],
           "in_pps": [r(x[3], 1) for x in rows], "out_pps": [r(x[4], 1) for x in rows],
           "ai": [r(x[5], 3) for x in rows], "thr": [r(x[6], 3) for x in rows]}
    with INC_LOCK:
        out["incidents"] = [{"id": i["id"], "t_first_flag": i.get("t_first_flag"), "t_down": i.get("t_down"), "status": i["status"]}
                            for i in INCIDENTS.values()
                            if i["device"] == dev and i["iface"] == ifname and (i.get("t_down") or i["t_decision"]) >= t0]
    return out


# --- su co ---
def inc_save(inc):
    try:
        with INC_LOCK:
            data = json.dumps(inc, ensure_ascii=False)
        with DB_LOCK:
            c = db()
            c.execute("INSERT OR REPLACE INTO incidents(id, created, data) VALUES (?,?,?)",
                      (inc["id"], inc.get("t_first_flag") or inc["t_decision"], data))
            c.commit()
    except Exception as e:  # noqa: BLE001
        log.error("Khong luu duoc su co %s: %s", inc.get("id"), e)


def inc_add(inc, text, t=None):
    inc["timeline"].append({"t": t or time.time(), "ev": text})


def inc_next_id():
    n = 0
    for k in INCIDENTS:
        try:
            n = max(n, int(k.split("-")[1]))
        except (IndexError, ValueError):
            continue
    return "INC-%04d" % (n + 1)


def latest_mark(t):
    for ts, _ in reversed(MARKS):
        if ts <= t:
            return ts if t - ts <= MARK_WINDOW_SEC else None
    return None


def add_mark(note=""):
    ts = time.time()
    MARKS.append((ts, note))
    with DB_LOCK:
        c = db()
        c.execute("INSERT INTO marks(ts, note) VALUES (?,?)", (ts, note))
        c.commit()
    log.warning("MOC THUC NGHIEM: bat dau tan cong luc %s %s", time.strftime("%H:%M:%S", time.localtime(ts)), note)
    return ts


def inc_metrics(inc):
    """Cac do tre (giay): moc->AI, AI->quyet dinh, quyet dinh (hoac luc xac nhan)->cong da tat, tong."""
    f, d, dn, mk, ap = (inc.get(k) for k in ("t_first_flag", "t_decision", "t_down", "t_mark", "t_approved"))

    def diff(a, b):
        return None if a is None or b is None else round(a - b, 1)

    return {"mark_to_flag_s": diff(f, mk), "detect_s": diff(d, f), "react_s": diff(dn, ap or d),
            "total_s": diff(dn, f), "mark_to_down_s": diff(dn, mk)}


def can_reopen(switch_ip, port):
    return auto_block.is_allowed(switch_ip, port) or auto_block.is_approval(switch_ip, port)


def inc_public(inc, timeline=False):
    d = {k: v for k, v in inc.items() if timeline or k != "timeline"}
    d.update(inc_metrics(inc))
    d["status_vi"] = STATUS_VI.get(inc["status"], inc["status"])
    d["can_reopen"] = can_reopen(inc["switch_ip"], inc["iface"])
    return d


def open_incident(dev_name, dev, iface, st, policy, first_flag, now):
    """Su co dang mo cua cong (gop canh bao lap lai) hoac su co moi. Tra ve (inc, is_new). Su co moi CHUA dang ky:
    goi commit_incident() khi da biet ket qua phan ung."""
    fp = st.get("flag_peak") or {}
    with INC_LOCK:
        inc = INCIDENTS.get(st.get("incident"))
        if inc and inc["status"] in ("alert", "pending") and now - inc["last_seen"] < INC_REUSE_SEC:
            inc["last_seen"] = now
            for k_inc, k_fp in (("peak_score", "score"), ("peak_kbps", "kbps"), ("peak_pps", "pps")):
                v = fp.get(k_fp)
                if v is not None and (inc.get(k_inc) is None or v > inc[k_inc]):
                    inc[k_inc] = v
            if not inc["timeline"] or now - inc["timeline"][-1]["t"] > 30:
                inc_add(inc, "Bất thường tiếp diễn", now)
            return inc, False
        f = first_flag or now
        inc = {"id": inc_next_id(), "device": dev_name, "iface": iface["name"], "switch_ip": dev["ip"], "policy": policy,
               "status": "open", "t_mark": latest_mark(f), "t_first_flag": f, "t_decision": now, "t_approved": None,
               "t_cmd": None, "t_down": None, "t_reopen": None, "last_seen": now,
               "peak_score": fp.get("score"), "thr": st["ai_thr"], "peak_kbps": fp.get("kbps"), "peak_pps": fp.get("pps"),
               "src": None, "reason": "", "timeline": []}
        if inc["t_mark"]:
            inc_add(inc, "Mốc bắt đầu tấn công (người dùng đánh dấu)", inc["t_mark"])
        inc_add(inc, "AI phát hiện bất thường lần đầu (điểm %.2f, ngưỡng %.2f)" % (fp.get("score") or 0, st["ai_thr"]), f)
        inc_add(inc, "Đủ %d lần bất thường trong %d giây, quyết định phản ứng (chính sách %s)" % (CONSECUTIVE, ANOMALY_SPAN_SEC, policy), now)
        return inc, True


def commit_incident(inc, st):
    with INC_LOCK:
        INCIDENTS[inc["id"]] = inc
        st["incident"] = inc["id"]
    inc_save(inc)


def finish_block(inc, status, info, dev_name, dev, iface):
    """Ghi ket qua cua lan tat port vao su co (MAC nguon, cac moc thoi gian, trang thai)."""
    t = info or {}
    with INC_LOCK:
        if t.get("t_connected"):
            inc_add(inc, "Đã kết nối switch %s" % dev["ip"], t["t_connected"])
        if t.get("macs"):
            inc["src"] = {"macs": t["macs"], "vlan": t.get("vlan"), "ip": None}
            inc_add(inc, "Truy vết nguồn từ bảng MAC của cổng: %s (VLAN %s)" % (", ".join(t["macs"][:3]), t.get("vlan") or "?"),
                    t.get("t_trace"))
        elif t.get("t_trace"):
            inc_add(inc, "Không đọc được MAC nguồn trên cổng", t["t_trace"])
        if t.get("t_cmd"):
            inc["t_cmd"] = t["t_cmd"]
            inc_add(inc, "Đã gửi lệnh shutdown", t["t_cmd"])
        if t.get("t_down"):
            inc["t_down"] = t["t_down"]
            inc_add(inc, "Xác minh cổng đã tắt (administratively down)", t["t_down"])
        if status == auto_block.ALREADY_DOWN:
            inc_add(inc, "Cổng đã tắt từ trước")
        inc["status"] = {auto_block.BLOCKED: "blocked", auto_block.ALREADY_DOWN: "blocked",
                         auto_block.FAILED: "failed", auto_block.REFUSED: "refused"}.get(status, inc["status"])
        inc["last_seen"] = time.time()
    inc_save(inc)
    if status == auto_block.BLOCKED and inc.get("src") and inc["src"].get("macs"):
        threading.Thread(target=enrich_ip, args=(inc,), daemon=True).start()
    if status == auto_block.BLOCKED and AUTO_REOPEN_SEC > 0:
        timer = threading.Timer(AUTO_REOPEN_SEC, reopen_port,
                                args=(dev_name, iface["name"], "tự động mở lại sau %d giây" % AUTO_REOPEN_SEC, "tự động"))
        timer.daemon = True
        timer.start()
        with INC_LOCK:
            inc_add(inc, "Hẹn tự mở lại cổng sau %d giây" % AUTO_REOPEN_SEC)


def enrich_ip(inc):
    """Doi MAC nguon ra IP (ARP / DHCP binding tren core switch). Chay thread rieng sau khi da chan."""
    macs = (inc.get("src") or {}).get("macs") or []
    res = auto_block.lookup_ip(macs)
    with INC_LOCK:
        if res:
            inc["src"].update({"ip": res["ip"], "via": res["via"], "mac": res["mac"]})
            inc_add(inc, "Tra ra IP nguồn %s (qua %s trên %s)" % (res["ip"], res["via"], res["switch"]))
        else:
            inc_add(inc, "Không tra được IP nguồn từ ARP/DHCP binding của core switch")
    inc_save(inc)
    if res:
        vlan = inc["src"].get("vlan") or "?"
        auto_block.write_event({"device": inc["switch_ip"], "port": inc["iface"], "attacker": res["ip"],
                                "reason": "MAC %s, VLAN %s, tra qua %s" % (res["mac"], vlan, res["via"]), "action": "src_resolved"})
        auto_block.notify("[SOAR] Nguồn tấn công: IP %s, MAC %s, VLAN %s (cổng %s/%s)" % (res["ip"], res["mac"], vlan, inc["device"], inc["iface"]))


def close_incidents(dev_name, ifname, now, why):
    """Dong cac su co 'da chan' cua cong khi cong duoc bat lai."""
    changed = []
    with INC_LOCK:
        for inc in INCIDENTS.values():
            if inc["device"] == dev_name and inc["iface"] == ifname and inc["status"] == "blocked" and not inc.get("t_reopen"):
                inc["t_reopen"] = now
                inc["status"] = "closed"
                inc_add(inc, why, now)
                changed.append(inc)
    for inc in changed:
        inc_save(inc)


def close_alert_incident(inc, now):
    with INC_LOCK:
        if inc["status"] != "alert":
            return
        inc["status"] = "closed"
        inc_add(inc, "Hết bất thường, tự động đóng sự cố", now)
    inc_save(inc)


def reopen_port(dev_name, ifname, reason="mở lại theo yêu cầu", by="quản trị viên"):
    """Bat lai cong da bi SOAR tat. Tra ve trang thai cua auto_block.unblock_port."""
    dev = DEVICES[dev_name]
    status = auto_block.unblock_port(dev["ip"], ifname, reason)
    if status in (auto_block.REOPENED, auto_block.ALREADY_UP):
        now = time.time()
        blocked_mark(dev_name, ifname, False)
        st = STATE.get((dev_name, ifname))
        if st is not None:
            st["soar_blocked"] = False
            st["blocked_until"] = 0
            st["next_action"] = now + 45            # cho cua so AI day lai truoc khi co the chan lai
            st["anomaly_timestamps"].clear()
            st["flag_peak"] = None
        close_incidents(dev_name, ifname, now, "Cổng được mở lại (%s)" % by)
    return status


def policy_for(dev_name, dev, iface_name):
    if (dev_name, iface_name) in PORT_POLICY:
        return PORT_POLICY[(dev_name, iface_name)]
    return "alert"


def create_pending(dev_name, dev, iface, policy, msg, reason, inc=None):
    key = (dev_name, iface["name"])
    if time.time() < SNOOZE.get(key, 0):
        return "snoozed"
    with PENDING_LOCK:
        if any((p["device"], p["iface"]) == key for p in PENDING.values()):
            return "pending"
        pid = uuid.uuid4().hex[:8]
        note = " (Port-channel là bó uplink, tắt có thể cắt mạng)" if iface["name"].lower().startswith("port-channel") else ""
        PENDING[pid] = {"id": pid, "device": dev_name, "ip": dev["ip"], "iface": iface["name"],
                        "policy": policy, "reason": reason, "msg": msg + note,
                        "time": time.strftime("%H:%M:%S"), "incident": inc["id"] if inc else None}
    auto_block.write_event({"device": dev["ip"], "port": iface["name"], "attacker": "-",
                            "reason": reason, "action": "pending"})
    auto_block.notify("[SOAR] Cần xác nhận (%s): %s/%s. %s" % (policy, dev_name, iface["name"], msg))
    log.warning("CHO XAC NHAN: %s/%s (%s)", dev_name, iface["name"], policy)
    return "pending"


def react(dev_name, dev, iface, rate, ai_score, thr, st=None, first_flag=None):
    now = time.time()
    ai_txt = "AI=%.2f" % ai_score if ai_score is not None else "AI=n/a"
    msg = f"{dev_name}/{iface['name']}: {ai_txt} (nguong AI {thr:.2f}), {fmt_rate(rate)}"
    log.warning("BAT THUONG: %s", msg)
    reason = "SNMP: " + msg
    policy = policy_for(dev_name, dev, iface["name"])
    inc, is_new = (None, False)
    if st is not None:
        inc, is_new = open_incident(dev_name, dev, iface, st, policy, first_flag, now)
        inc["reason"] = reason

    if policy == "alert":
        auto_block.write_event({"device": dev["ip"], "port": iface["name"], "attacker": "-",
                                "reason": reason, "action": "alert_only"})
        key = (dev_name, iface["name"])
        if time.time() - ALERT_SENT.get(key, 0) >= ALERT_NOTIFY_SEC:
            ALERT_SENT[key] = time.time()
            auto_block.notify("[SOAR] Bất thường, chỉ cảnh báo (không tự tắt): %s" % msg)
        if inc is not None:
            inc["status"] = "alert"
            commit_incident(inc, st)
        return "alert"

    if policy == "auto":
        result = auto_block.block_attacker(switch_ip=dev["ip"], attacker_ip="SNMP-anomaly",
                                           block_interface=iface["name"], reason=reason)
        try:
            info = auto_block.pop_info(dev["ip"], iface["name"])
        except Exception as e:  # noqa: BLE001  - thieu pop_info (auto_block.py cu) khong duoc lam mat su co / trang thai BLOCKED
            log.error("%s/%s: khong lay duoc thong tin truy vet (%s). Kiem tra auto_block.py co def pop_info khong", dev_name, iface["name"], e)
            info = {}
        if result in (auto_block.BLOCKED, auto_block.ALREADY_DOWN) and st is not None:
            st["soar_blocked"] = True          # dat ngay, truoc cac buoc ghi su co, de nhan BLOCKED luon dung
            st["blocked_until"] = time.time() + auto_block.COOLDOWN_SEC
            blocked_mark(dev_name, iface["name"], True)
        if inc is not None and not (result == auto_block.COOLDOWN and is_new):
            commit_incident(inc, st)
            try:
                finish_block(inc, result, info, dev_name, dev, iface)
            except Exception as e:  # noqa: BLE001
                log.error("%s/%s: loi khi ghi ket qua vao su co %s: %s", dev_name, iface["name"], inc["id"], e)
        return result

    result = create_pending(dev_name, dev, iface, policy, msg, reason, inc)
    if inc is not None and result == "pending":
        inc["status"] = "pending"
        commit_incident(inc, st)
    return result


def evaluate(dev_name, dev, iface, st, in_mbps, out_mbps, ai_score=None):
    rate = max(in_mbps, out_mbps)
    now = time.time()

    st["rate"] = rate
    # chua hieu chuan xong thi chua danh dau gi (tranh chan nham trong luc do nen)
    ai_flag = ai_score is not None and ai_score >= st["ai_thr"]

    # dinh bat thuong: chi do mo hinh AI quyet dinh (che do enforce), khong co san bang thong hay he so co dinh.
    if AI_MODE == "enforce" and ai_flag:
        st["anomaly_timestamps"].append(now)
        fp = st.get("flag_peak") or {"score": 0.0, "kbps": 0.0, "pps": 0.0}
        pps = max([v for v in st["pps"] if v is not None] or [0.0])
        fp["score"] = max(fp["score"], ai_score)
        fp["kbps"] = max(fp["kbps"], rate)
        fp["pps"] = max(fp["pps"], pps)
        st["flag_peak"] = fp

    # che do shadow: chi ghi nhan de theo doi, KHONG tac dong den viec chan port
    if AI_MODE == "shadow" and ai_flag and now - st["ai_last_log"] >= 30:
        st["ai_last_log"] = now
        reason = f"AI shadow: diem={ai_score:.2f} (nguong {st['ai_thr']:.2f}), {fmt_rate(rate)}"
        log.warning("%s/%s %s", dev_name, iface["name"], reason)
        auto_block.write_event({"device": dev["ip"], "port": iface["name"], "attacker": "-",
                                "reason": reason, "action": "ai_shadow"})

    st["anomaly_timestamps"] = [t for t in st["anomaly_timestamps"] if (now - t) <= ANOMALY_SPAN_SEC]
    if not st["anomaly_timestamps"]:
        st["flag_peak"] = None

    # su co chi canh bao: tu dong dong khi het bat thuong mot luc
    inc = INCIDENTS.get(st.get("incident"))
    if inc is not None and inc["status"] == "alert" and now - inc["last_seen"] > INC_CLOSE_SEC:
        close_alert_incident(inc, now)

    if len(st["anomaly_timestamps"]) >= CONSECUTIVE and now >= st["next_action"]:
        first_flag = min(st["anomaly_timestamps"])
        try:
            result = react(dev_name, dev, iface, rate, ai_score, st["ai_thr"], st=st, first_flag=first_flag)
        except Exception as e:  # noqa: BLE001  - loi trong luc phan ung khong duoc lam mat trang thai, cung khong duoc lap lai moi giay
            log.exception("%s/%s: loi trong luc phan ung: %s", dev_name, iface["name"], e)
            result = "error"
            st["next_action"] = now + 60
            st["anomaly_timestamps"].clear()
            st["flag_peak"] = None
            return
        st["next_action"] = now + ACTION_DELAY.get(result, 60)
        if result in (auto_block.BLOCKED, auto_block.ALREADY_DOWN):
            st["blocked_until"] = now + auto_block.COOLDOWN_SEC
            st["soar_blocked"] = True
        st["anomaly_timestamps"].clear()
        st["flag_peak"] = None


def sample(dev_name, dev, iface):
    st = STATE[(dev_name, iface["name"])]

    if st["idx"] is None:
        st["idx"] = resolve_ifindex(dev_name, dev, iface)
        if st["idx"] is None:
            set_note(dev_name, iface, st,
                     "Khong tra duoc ifIndex: SNMP khong phan hoi"
                     "(test: snmpwalk -v2c -c %s %s %s)" % (SNMP_COMMUNITY, dev["ip"], OID_IFDESCR))
            record(st, None, None)
            return
        log.info("%s/%s: ifIndex = %s", dev_name, iface["name"], st["idx"])

    c = read_counters(dev, st)
    now = time.time()
    if c is None:
        st["prev"] = None
        st["hold"].clear()
        st["feat"].clear()                 # mat du lieu -> cua so AI bi dut, phai tich lai tu dau
        st["ai_score"] = None
        if not SNMP_INSTALLED:
            why = "Chua cai net-snmp (sudo apt install snmp)"
        else:
            why = ("SNMP khong phan hoi %s (kiem tra IP, community '%s', ifIndex %s, duong mang)"
                   % (dev["ip"], SNMP_COMMUNITY, st["idx"]))
        set_note(dev_name, iface, st, why)
        record(st, None, None)
        return

    if c.get("admin") == 2:
        st["admin_down"] = True
        if not st.get("soar_blocked") and blocked_known(dev_name, iface["name"]):
            st["soar_blocked"] = True          # cong do SOAR tat tu truoc (ke ca truoc khi khoi dong lai)
        st["prev"] = None
        st["hold"].clear()
        st["feat"].clear()
        st["ai_score"] = None
        st["anomaly_timestamps"].clear()
        set_note(dev_name, iface, st, "Cong dang bi tat (administratively down)")
        record(st, None, None)
        return
    if st.get("admin_down"):
        st["admin_down"] = False
        st["soar_blocked"] = False
        blocked_mark(dev_name, iface["name"], False)
        st["blocked_until"] = 0            # cong da len lai: xoa cooldown cu, khong con hien BLOCKED
        log.info("%s/%s: cong da duoc bat lai", dev_name, iface["name"])
        close_incidents(dev_name, iface["name"], now, "Cổng đã bật lại (phát hiện qua SNMP)")

    set_note(dev_name, iface, st, "")
    wrap = 2 ** 64 if st["hc"] else 2 ** 32
    r_in = update_rate(st, "in", c["in"], now, wrap)
    r_out = update_rate(st, "out", c["out"], now, wrap)
    if r_in is None or r_out is None:
        return                             # chua du mau de tinh toc do
    in_kbps = r_in * 8 / 1000
    out_kbps = r_out * 8 / 1000

    in_pps = out_pps = None                # so goi/giay (None neu thiet bi khong ho tro)
    if c["pin"] is not None and c["pout"] is not None:
        in_pps = update_rate(st, "pin", c["pin"], now, wrap)
        out_pps = update_rate(st, "pout", c["pout"], now, wrap)
    st["pps"] = (in_pps, out_pps)
    st["last_ok"] = now

    # --- AI: gom cua so dac trung roi cham diem ---
    ai_score = None
    if in_pps is None:
        st["feat"].clear()
    else:
        st["feat"].append([in_kbps, out_kbps, in_pps, out_pps])
        model_key = "%s/%s" % (dev_name, iface["name"])
        if AI_MODE != "off" and len(st["feat"]) == AI_WINDOW and detector.has_model(model_key):
            try:
                ai_score = float(detector.score([list(r) for r in st["feat"]], model_key))
            except Exception as e:  # noqa: BLE001  - loi mo hinh khong duoc lam hong luong do
                if not st["ai_err"]:
                    st["ai_err"] = True
                    log.error("%s/%s: detector.score loi: %s", dev_name, iface["name"], e)
    st["ai_score"] = ai_score

    if COLLECT_DATA:
        log_traffic_to_csv(dev_name, iface["name"], in_kbps, out_kbps, in_pps, out_pps, st["label"])

    push_history(dev_name, iface["name"], now, in_kbps, out_kbps, in_pps, out_pps, ai_score, st["ai_thr"])
    record(st, in_kbps, out_kbps)
    evaluate(dev_name, dev, iface, st, in_kbps, out_kbps, ai_score)


def poll_loop(dev_name, dev):
    while True:
        for iface in dev["interfaces"]:
            try:
                sample(dev_name, dev, iface)
            except Exception as e:  # noqa: BLE001  - lỗi một interface không làm chết thread
                log.error("Loi khi do %s/%s: %s", dev_name, iface["name"], e)
        time.sleep(POLL_INTERVAL)


def ping_device(ip):
    """Ping 1 goi, tra ve do tre (ms) hoac -1 neu khong thong."""
    try:
        r = subprocess.run(["ping", "-c", "1", "-W", "1", ip], capture_output=True, text=True, timeout=4)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return -1.0
    if r.returncode == 0:
        m = re.search(r"time[=<]([\d.]+)\s*ms", r.stdout)
        if m:
            return float(m.group(1))
    return -1.0


def snmp_uptime(dev):
    """sysUpTime (giay) hoac None. -Ot de lay so tick tho (1/100 giay)."""
    community = dev.get("community", SNMP_COMMUNITY)
    out = _run(["snmpget", "-v2c", "-c", community, "-Oqvt", "-t", "1", "-r", "1", dev["ip"], OID_UPTIME])
    try:
        return int(out.strip().split()[0]) / 100.0
    except (ValueError, IndexError, AttributeError):
        return None


def snmp_cpu(dev, oids):
    """Trung binh cac gia tri nguyen tra ve boi snmpwalk tren danh sach OID; (cpu, oid_dung_duoc) hoac (None, None)."""
    community = dev.get("community", SNMP_COMMUNITY)
    for oid in oids:
        out = _run(["snmpwalk", "-v2c", "-c", community, "-Oqv", "-t", "1", "-r", "1", dev["ip"], oid])
        vals = []
        for line in (out or "").splitlines():
            try:
                vals.append(int(line.strip()))
            except ValueError:
                pass
        if vals:
            return sum(vals) / len(vals), oid
    return None, None


def poll_system(dev_name, dev):
    """Ping + uptime + CPU moi SYS_INTERVAL giay. CPU khong doc duoc (vd Cisco IOL khong ho tro MIB) -> None, hien '--'."""
    if dev["type"] == "Switch":
        cpu_oids = OID_CISCO_CPU + [OID_HR_CPU]
    else:
        cpu_oids = [OID_HR_CPU]
    cpu_fail_until = 0.0
    while True:
        try:
            latency = ping_device(dev["ip"])
            uptime = snmp_uptime(dev)
            cpu = SYS_STATE.get(dev_name, {}).get("cpu")
            if time.time() >= cpu_fail_until:
                cpu, ok = snmp_cpu(dev, cpu_oids)
                if ok:
                    cpu_oids = [ok]
                    cpu_fail_until = 0.0
                else:
                    cpu_fail_until = time.time() + 60     # khong ho tro thi 60 s moi thu lai
            SYS_STATE[dev_name] = {"latency": latency, "uptime": uptime,
                                   "cpu": None if cpu is None else round(cpu, 1), "ts": time.time()}
        except Exception as e:  # noqa: BLE001
            log.error("Loi do he thong %s: %s", dev_name, e)
        time.sleep(SYS_INTERVAL)


def start_pollers():
    global START_TIME
    START_TIME = time.time()
    init_storage()
    for dev_name, dev in DEVICES.items():
        for iface in dev["interfaces"]:
            STATE[(dev_name, iface["name"])] = new_state(dev, iface, "%s/%s" % (dev_name, iface["name"]))
    if AI_MODE != "off":
        have = sum(1 for (d, i) in STATE if detector.has_model("%s/%s" % (d, i)))
        log.info("AI Isolation Forest: %d/%d cong co mo hinh + nguong tu hoc rieng; cong khong co mo hinh chi duoc giam sat",
                 have, len(STATE))
    for dev_name, dev in DEVICES.items():
        threading.Thread(target=poll_loop, args=(dev_name, dev), daemon=True).start()
        threading.Thread(target=poll_system, args=(dev_name, dev), daemon=True).start()


INDEX_HTML = r"""
<!DOCTYPE html>
<html>
<head>
    <title>SOC Dashboard - Network Traffic</title>
    <meta charset="utf-8">
    <style>
        body { font-family: Arial; background-color: #f4f4f9; padding: 20px; }
        h1 { color: #333; text-align: center; }
        h2.section { max-width: 1600px; margin: 30px auto 10px; color: #333; }
        .grid { display: flex; flex-wrap: wrap; gap: 20px; justify-content: center; max-width: 1600px; margin: 0 auto; }
        .card { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 4px 8px rgba(0,0,0,0.1); width: 270px; text-align: center; cursor: pointer; text-decoration: none; color: black; border: 2px solid transparent; transition: 0.2s; }
        .card:hover { border: 2px solid #007bff; transform: translateY(-5px); }
        .type { font-size: 13px; color: gray; font-weight: bold; }
        .badge { display: inline-block; padding: 3px 10px; border-radius: 12px; color: white; font-size: 12px; font-weight: bold; white-space: nowrap; }
        .ifs { margin-top: 12px; border-top: 1px solid #eee; padding-top: 8px; text-align: left; }
        .ifrow { display: flex; justify-content: space-between; align-items: center; font-size: 13px; padding: 3px 0; }
        .ifrow .ifname { font-weight: bold; }
        .ifrow .rate { color: #555; margin: 0 8px; flex: 1; text-align: right; }
        .OK { background: #2e9e44; } .WARN { background: #e6a700; } .ANOMALY { background: #d90000; }
        .BLOCKED { background: #6a0dad; } .DOWN { background: #444; } .NODATA { background: #888; }
        .ST-open { background: #d90000; } .ST-alert { background: #e6a700; } .ST-pending { background: #e6a700; }
        .ST-blocked { background: #6a0dad; } .ST-failed { background: #d90000; } .ST-refused { background: #888; }
        .ST-dismissed { background: #888; } .ST-acked { background: #2e9e44; } .ST-closed { background: #444; }
        .toolbar { max-width: 1600px; margin: 20px auto; text-align: center; background: white; padding: 12px; border-radius: 8px; box-shadow: 0 4px 8px rgba(0,0,0,0.1); }
        .tablewrap { max-width: 1600px; margin: 0 auto; overflow-x: auto; }
        table { max-width: 1600px; margin: 0 auto; width: 100%; border-collapse: collapse; background: white; box-shadow: 0 4px 8px rgba(0,0,0,0.1); }
        table.inc { min-width: 1100px; }
        th, td { padding: 8px 10px; border-bottom: 1px solid #eee; text-align: left; font-size: 13px; }
        th { background: #333; color: white; }
        a.dl { margin-left: 12px; font-size: 13px; }
        .sys-stats { display: flex; justify-content: space-between; gap: 6px; font-size: 12px; color: #555; background: #f0f0f4; padding: 5px 8px; border-radius: 4px; margin-top: 10px; }
        .sys-stats b { color: #222; }
        .bad { color: #d90000 !important; }
        .topo { max-width: 1600px; margin: 0 auto; background: white; border-radius: 8px; box-shadow: 0 4px 8px rgba(0,0,0,0.1); padding: 8px; }
        .topo svg { width: 100%; height: auto; display: block; }
        .topo .lnk { stroke-width: 5; stroke-linecap: round; transition: stroke 0.3s; }
        .topo .nd { cursor: pointer; }
        .topo .nd rect { stroke-width: 3; transition: fill 0.3s, stroke 0.3s; }
        .topo text { font-family: Arial; font-size: 18px; text-anchor: middle; pointer-events: none; }
        .topo .rt { font-size: 17px; fill: #333; paint-order: stroke; stroke: #fff; stroke-width: 4px; }
        .legend { text-align: center; font-size: 12px; color: #555; margin: 6px 0 2px; }
        /* Bo cuc 2 cot: trai 70% = so do mang | phai 30% = the thiet bi (2 cot) */
        .split { display: flex; gap: 24px; max-width: 1600px; margin: 0 auto; align-items: stretch; }
        .split-left { flex: 1 1 0; max-width: none; min-width: 0; display: flex; flex-direction: column; position: sticky; top: 8px; align-self: flex-start; }
        .split-right { flex: 0 0 450px; min-width: 0; }
        .split h2.section { max-width: none; margin: 24px 0 10px; }
        .split .topo { max-width: none; width: 100%; margin: 0; box-sizing: border-box; flex: none; display: flex; flex-direction: column; justify-content: flex-start; padding: 14px; }
        .split .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; max-width: none; }
        .split .card { width: auto; padding: 12px 14px; }
        .split .card h2 { font-size: 20px; }
        @media (max-width: 1250px) { .split .grid { grid-template-columns: repeat(2, 1fr); } }
        @media (max-width: 1000px) { .split { flex-direction: column; } .split-left { flex: none; max-width: none; width: 100%; } .split-right { width: 100%; } }
        .legend i { display: inline-block; width: 22px; height: 4px; vertical-align: middle; margin: 0 4px 0 12px; border-radius: 2px; }
    </style>
</head>
<body>
    <div class="authbar" style="position:fixed;top:6px;right:12px;font-size:13px;background:#fff;padding:4px 10px;border-radius:6px;box-shadow:0 1px 3px rgba(0,0,0,.25);z-index:99">
        {{ auth_user }} ({{ 'root: được thao tác' if auth_role == 'root' else 'admin: chỉ giám sát' }}) &middot; <a href="/logout" style="display:inline">Đăng xuất</a>
    </div>
    <script>
        const ROLE = {{ auth_role|tojson }};
        (function () { const f = window.fetch; window.fetch = async function () { const r = await f.apply(this, arguments); if (r.status === 401) { location.href = '/login'; } return r; }; })();
    </script>
    <h1>BẢNG ĐIỀU KHIỂN GIÁM SÁT BĂNG THÔNG (SNMP)</h1>

    <div id="aibar" class="toolbar" style="font-size:13px;text-align:left;margin-top:10px">Đang đọc trạng thái AI...</div>

    <div class="split">
    <div class="split-left">
    <h2 class="section">Sơ đồ mạng (trực tiếp)</h2>
    <div class="topo">
        <svg id="topo" viewBox="0 0 1000 700" role="img" aria-label="Sơ đồ mạng"></svg>
        <div class="legend">
            <i style="background:#2e9e44"></i>Bình thường<i style="background:#e6a700"></i>Cảnh báo<i style="background:#d90000"></i>Bất thường (AI)
            <i style="background:#6a0dad"></i>Đã chặn<i style="background:#444"></i>Cổng tắt<i style="background:#bbb"></i>Chưa có dữ liệu
            &nbsp;|&nbsp; viền đỏ nét đứt quanh thiết bị = không ping được
        </div>
    </div>

    </div>
    <div class="split-right">
    <h2 class="section">Trạng thái thiết bị</h2>
    <div class="grid">
        {% for name, info in devices.items() %}
            <a href="/device/{{ name }}" class="card">
                <h2 style="margin-bottom: 5px;">{{ name }}</h2>
                <p style="margin: 5px 0;">IP: {{ info.ip }}</p>
                <p class="type">{{ info.type }}</p>
                <div class="sys-stats" id="sys-{{ name }}">
                    <div>CPU <b class="cpu">--</b></div><div>Ping <b class="ping">--</b></div><div>Up <b class="up">--</b></div>
                </div>
                <div class="ifs">
                    {% for i in info.interfaces %}
                        <div class="ifrow" data-dev="{{ name }}" data-iface="{{ i.name }}">
                            <span class="ifname">{{ i.name }}</span>
                            <span class="rate">...</span>
                            <span class="badge NODATA">NO DATA</span>
                        </div>
                    {% endfor %}
                </div>
            </a>
        {% endfor %}
    </div>
    </div>
    </div>

    <div class="toolbar">
        <button id="markbtn" type="button" style="padding:8px 16px;font-size:15px;cursor:pointer">Đánh dấu thời điểm BẮT ĐẦU tấn công</button>
        <span id="markstate" style="margin-left:12px;font-size:14px"></span>
        <div style="font-size:12px;color:#666;margin-top:6px">Bấm ngay trước khi chạy tấn công thử nghiệm để hệ thống tính độ trễ từ lúc bắt đầu đến lúc phát hiện và tắt cổng.</div>
    </div>

    <h2 class="section">Sự cố <a class="dl" href="/api/incidents.csv">Tải CSV</a></h2>
    <div class="tablewrap">
    <table class="inc">
        <thead><tr><th>Mã</th><th>Thời điểm</th><th>Thiết bị</th><th>Cổng</th><th>Chính sách</th><th>Trạng thái</th><th>Nguồn tấn công</th><th>Điểm AI</th>
            <th title="Từ mốc bắt đầu tấn công đến lần AI phát hiện đầu tiên">Mốc→AI (s)</th>
            <th title="Từ lần AI phát hiện đầu tiên đến lúc quyết định phản ứng">AI→QĐ (s)</th>
            <th title="Từ lúc quyết định (hoặc xác nhận) đến lúc xác minh cổng đã tắt">QĐ→Tắt (s)</th>
            <th title="Từ mốc đến lúc cổng tắt; nếu chưa đánh dấu mốc thì tính từ lần AI phát hiện đầu tiên">Tổng (s)</th><th>Thao tác</th></tr></thead>
        <tbody id="incidents"><tr><td colspan="13">Chưa có sự cố.</td></tr></tbody>
    </table>
    </div>

    <h2 class="section">Chờ xác nhận</h2>
    <table>
        <thead><tr><th>Thời gian</th><th>Thiết bị</th><th>Port</th><th>Chi tiết</th><th>Thao tác</th></tr></thead>
        <tbody id="pending"><tr><td colspan="5">Không có yêu cầu nào.</td></tr></tbody>
    </table>

    <h2 class="section">Sự kiện phản ứng gần đây</h2>
    <table>
        <thead><tr><th>Thời gian</th><th>Thiết bị</th><th>Port</th><th>Nguồn</th><th>Hành động</th><th>Chi tiết</th></tr></thead>
        <tbody id="events"><tr><td colspan="6">Chưa có sự kiện.</td></tr></tbody>
    </table>

    <script>
        function fmtRate(k) {
            if (k === null || k === undefined) return '';
            if (k >= 1000000) return (k / 1000000).toFixed(2) + ' Gbps';
            if (k >= 1000) return (k / 1000).toFixed(2) + ' Mbps';
            return k.toFixed(1) + ' Kbps';
        }
        const rows = {};
        document.querySelectorAll('.ifrow').forEach(function (el) {
            rows[el.dataset.dev + '|' + el.dataset.iface] = el;
        });

        function fmtUp(sec) {
            if (sec === null || sec === undefined) return '--';
            const d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60);
            return d > 0 ? d + 'd ' + h + 'h' : (h > 0 ? h + 'h ' + m + 'm' : m + 'm');
        }

        // ---- Sơ đồ mạng: bố cục cố định theo mô hình EVE-NG, màu dây = trạng thái xấu nhất của 2 đầu ----
        const SVGNS = 'http://www.w3.org/2000/svg';
        const NODES = {
            MIK1: {x: 300, y: 60, l: 'MIK1', t: 'Router'}, MIK2: {x: 700, y: 60, l: 'MIK2', t: 'Router'},
            SW1: {x: 300, y: 230, l: 'SW1', t: 'Switch'}, SW2: {x: 700, y: 230, l: 'SW2', t: 'Switch'},
            SW5: {x: 110, y: 400, l: 'SW5', t: 'Switch'}, SW3: {x: 400, y: 470, l: 'SW3', t: 'Switch'},
            SW4: {x: 800, y: 470, l: 'SW4', t: 'Switch'},
            Target_Server: {x: 110, y: 625, l: 'Target', t: 'Server'},
            Kali20: {x: 400, y: 625, l: 'Kali20', t: 'VLAN 20', ext: true}, Kali40: {x: 800, y: 625, l: 'Kali40', t: 'VLAN 40', ext: true}
        };
        // [id, thiết bị A, cổng A, thiết bị B, cổng B, t]  (cổng null = không đo; t = vị trí nhãn dọc dây, 0 = đầu A, 1 = đầu B)
        // t được chọn riêng cho từng dây để các nhãn của những dây cắt nhau không chồng lên nhau.
        const LINKS = [
            ['m1', 'MIK1', 'bonding1', 'SW1', 'Port-channel9', 0.5], ['m2', 'MIK2', 'bonding1', 'SW2', 'Port-channel8', 0.5],
            ['p1', 'SW1', 'Port-channel1', 'SW2', 'Port-channel1', 0.5],
            ['l1', 'SW1', 'Port-channel2', 'SW3', 'Port-channel2', 0.62], ['l2', 'SW1', 'Port-channel5', 'SW4', 'Port-channel5', 0.78],
            ['l3', 'SW1', 'Port-channel7', 'SW5', 'Port-channel7', 0.4], ['l4', 'SW2', 'Port-channel4', 'SW3', 'Port-channel4', 0.78],
            ['l5', 'SW2', 'Port-channel3', 'SW4', 'Port-channel3', 0.5], ['l6', 'SW2', 'Port-channel6', 'SW5', 'Port-channel6', 0.8],
            ['k1', 'Kali20', null, 'SW3', 'Ethernet1/2', 0.5], ['k2', 'Kali40', null, 'SW4', 'Ethernet1/3', 0.5],
            ['t1', 'SW5', 'Ethernet0/2', 'Target_Server', 'Red Hat, Inc. Device 0001', 0.5]
        ];
        const SEV = {NODATA: 0, OK: 1, DOWN: 2, WARN: 3, ANOMALY: 4, BLOCKED: 5};
        const COL = {NODATA: '#bbb', OK: '#2e9e44', DOWN: '#444', WARN: '#e6a700', ANOMALY: '#d90000', BLOCKED: '#6a0dad'};
        const topo = document.getElementById('topo');
        const lnkEl = {}, ndEl = {}, rtEl = {};
        LINKS.forEach(function (L) {
            const a = NODES[L[1]], b = NODES[L[3]];
            const ln = document.createElementNS(SVGNS, 'line');
            const lt = document.createElementNS(SVGNS, 'title');
            lt.textContent = L[1] + (L[2] ? ' ' + L[2] : '') + '  ↔  ' + L[3] + (L[4] ? ' ' + L[4] : '');
            ln.appendChild(lt);
            ln.setAttribute('x1', a.x); ln.setAttribute('y1', a.y); ln.setAttribute('x2', b.x); ln.setAttribute('y2', b.y);
            ln.setAttribute('class', 'lnk'); ln.setAttribute('stroke', COL.NODATA);
            topo.appendChild(ln); lnkEl[L[0]] = ln;
        });
        LINKS.forEach(function (L) {
            const a = NODES[L[1]], b = NODES[L[3]];
            const tx = document.createElementNS(SVGNS, 'text');
            const t = L[5] === undefined ? 0.5 : L[5];
            tx.setAttribute('x', a.x + (b.x - a.x) * t); tx.setAttribute('y', a.y + (b.y - a.y) * t + 4); tx.setAttribute('class', 'rt');
            topo.appendChild(tx); rtEl[L[0]] = tx;
        });
        Object.keys(NODES).forEach(function (k) {
            const n = NODES[k];
            const g = document.createElementNS(SVGNS, 'g');
            g.setAttribute('class', 'nd');
            if (!n.ext) g.addEventListener('click', function () { location.href = '/device/' + k; });
            const r = document.createElementNS(SVGNS, 'rect');
            r.setAttribute('x', n.x - 80); r.setAttribute('y', n.y - 34); r.setAttribute('width', 160); r.setAttribute('height', 68);
            r.setAttribute('rx', 8); r.setAttribute('fill', n.ext ? '#f3e5e5' : '#eef5ff'); r.setAttribute('stroke', '#888');
            const t1 = document.createElementNS(SVGNS, 'text');
            t1.setAttribute('x', n.x); t1.setAttribute('y', n.y - 4); t1.setAttribute('style', 'font-weight:bold;font-size:22px');
            t1.textContent = n.l;
            const t2 = document.createElementNS(SVGNS, 'text');
            t2.setAttribute('x', n.x); t2.setAttribute('y', n.y + 21); t2.setAttribute('style', 'font-size:16px;fill:#555');
            t2.textContent = n.t;
            g.appendChild(r); g.appendChild(t1); g.appendChild(t2);
            const tt = document.createElementNS(SVGNS, 'title'); tt.textContent = k; g.appendChild(tt);
            topo.appendChild(g); ndEl[k] = {rect: r, tip: tt};
        });

        function drawTopo(d) {
            const stat = {}, rate = {};
            for (const dev in d) d[dev].forEach(function (i) {
                stat[dev + '|' + i.interface] = i.status; rate[dev + '|' + i.interface] = i.rate;
            });
            LINKS.forEach(function (L) {
                let worst = 'NODATA', best = null;
                [[L[1], L[2]], [L[3], L[4]]].forEach(function (e) {
                    if (e[1] === null) return;
                    const k = e[0] + '|' + e[1], s = stat[k];
                    if (s && SEV[s] > SEV[worst]) worst = s;
                    if (rate[k] !== null && rate[k] !== undefined && (best === null || rate[k] > best)) best = rate[k];
                });
                lnkEl[L[0]].setAttribute('stroke', COL[worst] || COL.NODATA);
                rtEl[L[0]].textContent = best === null ? '' : fmtRate(best);
            });
            for (const k in ndEl) {
                const e = d[k], s = e && e[0] && e[0].sys;
                const down = s && s.latency < 0;
                ndEl[k].rect.setAttribute('stroke', down ? '#d90000' : '#888');
                ndEl[k].rect.setAttribute('stroke-dasharray', down ? '6 4' : '');
                if (s) ndEl[k].tip.textContent = k + ' | CPU ' + (s.cpu === null ? '--' : s.cpu + '%') + ' | Ping ' + (down ? 'mất kết nối' : s.latency + ' ms');
            }
        }

        async function loadAI() {
            try {
                const a = await (await fetch('/api/ai')).json();
                const bar = document.getElementById('aibar');
                let h = '<b>AI:</b> ' + a.mode;
                if (a.mode === 'off') {
                    h += ' (chỉ giám sát và thu dữ liệu, không chặn)';
                } else {
                    h += ' | <b>' + a.with_model + '/' + a.total + '</b> cổng có mô hình';
                    if (a.model && a.model.created) h += ' | huấn luyện lúc ' + a.model.created;
                    h += ' | cần '
                        + a.consecutive + ' lần trong ' + a.span_s + ' s';
                    if (a.no_model.length) h += '<br><span style="color:#b36b00">Cổng chưa có mô hình (chỉ giám sát, không tự chặn): '
                        + a.no_model.join(', ') + '. Thu thêm dữ liệu rồi huấn luyện lại.</span>';
                }
                bar.innerHTML = h;
            } catch (e) { console.error(e); }
        }

        async function loadOverview() {
            try {
                const d = await (await fetch('/api/overview')).json();
                drawTopo(d);
                for (const dev in d) {
                    const s0 = d[dev][0] && d[dev][0].sys, sd = document.getElementById('sys-' + dev);
                    if (s0 && sd) {
                        const c = sd.querySelector('.cpu'), p = sd.querySelector('.ping');
                        c.textContent = s0.cpu === null ? '--' : s0.cpu + '%';
                        c.classList.toggle('bad', s0.cpu !== null && s0.cpu >= 80);
                        p.textContent = s0.latency < 0 ? 'ERR' : s0.latency.toFixed(1) + ' ms';
                        p.classList.toggle('bad', s0.latency < 0 || s0.latency > 50);
                        sd.querySelector('.up').textContent = fmtUp(s0.uptime);
                    }
                    d[dev].forEach(function (i) {
                        const el = rows[dev + '|' + i.interface];
                        if (!el) return;
                        el.querySelector('.rate').textContent = fmtRate(i.rate);
                        const b = el.querySelector('.badge');
                        b.textContent = i.status;
                        b.className = 'badge ' + i.status.replace(' ', '');
                        el.title = i.note || '';
                    });
                }
            } catch (e) { console.error(e); }
        }

        async function loadEvents() {
            try {
                const list = await (await fetch('/api/events')).json();
                const tbody = document.getElementById('events');
                if (!list.length) return;
                tbody.textContent = '';
                list.forEach(function (ev) {
                    const tr = document.createElement('tr');
                    [ev.time, ev.device, ev.port, ev.attacker, ev.action, ev.reason].forEach(function (v) {
                        const td = document.createElement('td');
                        td.textContent = (v === undefined || v === null) ? '' : v;   // textContent: log không thể chèn HTML
                        tr.appendChild(td);
                    });
                    tbody.appendChild(tr);
                });
            } catch (e) { console.error(e); }
        }

        async function callApi(url, body) {
            return fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });
        }
        function addCell(tr, text) {
            const td = document.createElement('td');
            td.textContent = text;
            tr.appendChild(td);
            return td;
        }
        function num(v) { return (v === null || v === undefined) ? '' : v.toFixed(1); }
        function fmtDT(ts) {
            if (!ts) return '';
            const d = new Date(ts * 1000);
            const p = function (n) { return String(n).padStart(2, '0'); };
            return p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds()) + ' ' + p(d.getDate()) + '/' + p(d.getMonth() + 1);
        }

        async function loadIncidents() {
            try {
                const list = await (await fetch('/api/incidents')).json();
                const tbody = document.getElementById('incidents');
                tbody.textContent = '';
                if (!list.length) {
                    const tr = document.createElement('tr');
                    addCell(tr, 'Chưa có sự cố.').colSpan = 13;
                    tbody.appendChild(tr);
                    return;
                }
                list.forEach(function (inc) {
                    const tr = document.createElement('tr');
                    const idc = addCell(tr, '');
                    const a = document.createElement('a');
                    a.href = '/incident/' + encodeURIComponent(inc.id);
                    a.textContent = inc.id;
                    idc.appendChild(a);
                    addCell(tr, fmtDT(inc.t_first_flag));
                    addCell(tr, inc.device);
                    addCell(tr, inc.iface);
                    addCell(tr, inc.policy);
                    const sc = addCell(tr, '');
                    const sb = document.createElement('span');
                    sb.className = 'badge ST-' + inc.status;
                    sb.textContent = inc.status_vi;
                    sc.appendChild(sb);
                    const s = inc.src;
                    addCell(tr, s ? [s.ip, (s.macs || [])[0], s.vlan ? 'VLAN ' + s.vlan : ''].filter(Boolean).join(' / ') : '');
                    addCell(tr, inc.peak_score === null || inc.peak_score === undefined ? '' : inc.peak_score.toFixed(2));
                    addCell(tr, num(inc.mark_to_flag_s));
                    addCell(tr, num(inc.detect_s));
                    addCell(tr, num(inc.react_s));
                    const total = (inc.mark_to_down_s !== null && inc.mark_to_down_s !== undefined) ? inc.mark_to_down_s : inc.total_s;
                    addCell(tr, num(total));
                    const act = addCell(tr, '');
                    if (inc.status === 'blocked' && inc.can_reopen && ROLE === 'root') {
                        const b = document.createElement('button');
                        b.textContent = 'Mở lại';
                        b.onclick = async function () {
                            if (!confirm('Mở lại cổng ' + inc.device + '/' + inc.iface + '?')) return;
                            b.disabled = true; b.textContent = 'Đang mở...';
                            const r = await callApi('/api/reopen', { device: inc.device, interface: inc.iface });
                            const j = await r.json();
                            if (!r.ok) alert(j.error);
                            loadIncidents();
                        };
                        act.appendChild(b);
                    }
                    tbody.appendChild(tr);
                });
            } catch (e) { console.error(e); }
        }

        async function loadPending() {
            try {
                const list = await (await fetch('/api/pending')).json();
                const tbody = document.getElementById('pending');
                tbody.textContent = '';
                if (!list.length) {
                    const tr = document.createElement('tr');
                    addCell(tr, 'Không có yêu cầu nào.').colSpan = 5;
                    tbody.appendChild(tr);
                    return;
                }
                list.forEach(function (p) {
                    const tr = document.createElement('tr');
                    addCell(tr, p.time); addCell(tr, p.device); addCell(tr, p.iface); addCell(tr, p.msg);
                    const act = addCell(tr, '');
                    const manual = p.policy === 'manual';
                    const okBtn = document.createElement('button');
                    okBtn.textContent = manual ? 'Đã xử lý' : 'Chặn';
                    okBtn.onclick = async function () {
                        const q = manual ? 'Xác nhận đã xử lý thủ công ' + p.device + '/' + p.iface + '?'
                                         : 'Tắt cổng ' + p.device + '/' + p.iface + ' ngay?';
                        if (!confirm(q)) return;
                        const r = await callApi('/api/approve/' + encodeURIComponent(p.id));
                        if (!r.ok) alert((await r.json()).error);
                        loadPending();
                    };
                    const noBtn = document.createElement('button');
                    noBtn.textContent = 'Bỏ qua';
                    noBtn.onclick = async function () {
                        const r = await callApi('/api/reject/' + encodeURIComponent(p.id));
                        if (!r.ok) alert((await r.json()).error);
                        loadPending();
                    };
                    if (ROLE !== 'root') { act.textContent = 'chỉ root được duyệt'; tbody.appendChild(tr); return; }
                    act.appendChild(okBtn);
                    act.appendChild(document.createTextNode(' '));
                    act.appendChild(noBtn);
                    tbody.appendChild(tr);
                });
            } catch (e) { console.error(e); }
        }

        async function loadMarks() {
            try {
                const l = await (await fetch('/api/marks')).json();
                document.getElementById('markstate').textContent = l.length ? 'Mốc gần nhất: ' + l[0].time : 'Chưa có mốc nào';
            } catch (e) { console.error(e); }
        }
        if (ROLE !== 'root') { document.getElementById('markbtn').style.display = 'none'; }
        document.getElementById('markbtn').onclick = async function () {
            await fetch('/api/mark', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ note: '' }) });
            loadMarks();
        };

        async function tick() {
            await loadOverview();
            setTimeout(tick, 2000);
        }
        tick();
        loadAI();
        setInterval(loadAI, 30000);
        loadEvents();
        setInterval(loadEvents, 5000);
        loadPending();
        setInterval(loadPending, 2000);
        loadIncidents();
        setInterval(loadIncidents, 3000);
        loadMarks();
    </script>
</body>
</html>
"""

DEVICE_HTML = r"""
<!DOCTYPE html>
<html>
<head>
    <title>Traffic: {{ name }}</title>
    <meta charset="utf-8">
    <style>
        body { font-family: Arial; background-color: #f4f4f9; padding: 20px; text-align: center; }
        .chart-container { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 4px 8px rgba(0,0,0,0.1); max-width: 1000px; margin: 0 auto 20px; border: 1px solid #ddd; }
        h2 { color: #d90000; }
        h3 { color: #333; margin: 20px 0 6px; }
        a { display: inline-block; margin-bottom: 20px; text-decoration: none; color: #007bff; font-weight: bold; font-size: 16px; }
        a:hover { text-decoration: underline; }
        canvas { width: 100%; display: block; }
        .badge { display: inline-block; padding: 3px 12px; border-radius: 12px; color: white; font-size: 13px; font-weight: bold; margin-left: 10px; }
        .OK { background: #2e9e44; } .WARN { background: #e6a700; } .ANOMALY { background: #d90000; }
        .BLOCKED { background: #6a0dad; } .DOWN { background: #444; } .NODATA { background: #888; }
        .legend span { margin: 0 12px; font-size: 13px; }
        .legend i { display: inline-block; width: 22px; height: 0; border-top: 3px solid; vertical-align: middle; margin-right: 5px; }
        #note { color: #b00020; font-size: 14px; min-height: 20px; }
        #reopenbtn { padding: 6px 14px; border-radius: 6px; border: 1px solid #6a0dad; background: #6a0dad; color: white; cursor: pointer; font-size: 13px; margin-left: 12px; }
    </style>
</head>
<body>
    <div class="authbar" style="position:fixed;top:6px;right:12px;font-size:13px;background:#fff;padding:4px 10px;border-radius:6px;box-shadow:0 1px 3px rgba(0,0,0,.25);z-index:99">
        {{ auth_user }} ({{ 'root: được thao tác' if auth_role == 'root' else 'admin: chỉ giám sát' }}) &middot; <a href="/logout" style="display:inline">Đăng xuất</a>
    </div>
    <script>
        const ROLE = {{ auth_role|tojson }};
        (function () { const f = window.fetch; window.fetch = async function () { const r = await f.apply(this, arguments); if (r.status === 401) { location.href = '/login'; } return r; }; })();
    </script>
    <a href="/">⬅ Quay lại Danh sách Thiết bị</a>
    <div class="chart-container">
        <h2>{{ name }} - Băng thông theo thời gian thực </h2>
        <p>Interface:
            <select id="ifsel">
                {% for n in ifaces %}<option value="{{ n }}" {% if n == current %}selected{% endif %}>{{ n }}</option>{% endfor %}
            </select>
            Khoảng thời gian:
            <select id="rangesel">
                <option value="30">30 giây</option>
                <option value="60" selected>1 phút</option>
                <option value="900">15 phút</option>
                <option value="3600">1 giờ</option>
                <option value="21600">6 giờ</option>
                <option value="43200">12 giờ</option>
            </select>
            <span class="badge NODATA" id="status">NO DATA</span>
            <button id="reopenbtn" type="button" style="display:none">Mở lại cổng</button>
        </p>
        <p id="now" style="font-size: 14px; color: #333;"></p>
        <canvas id="trafficChart"></canvas>
        <div class="legend">
            <span><i style="border-color:#00aa00"></i>Inbound</span>
            <span><i style="border-color:#0000ff"></i>Outbound</span>
        </div>
        <h3>Điểm bất thường của AI (Isolation Forest)</h3>
        <canvas id="aiChart"></canvas>
        <div class="legend">
            <span><i style="border-color:#7b3fbf"></i>Điểm AI</span>
            <span><i style="border-color:#d90000;border-top-style:dashed"></i>Ngưỡng tự học</span>
            <span><i style="border-color:#e6700a;border-top-style:dotted"></i>AI phát hiện (sự cố)</span>
            <span><i style="border-color:#6a0dad;border-top-style:dotted"></i>Cổng bị tắt</span>
        </div>
        <p id="note"></p>
    </div>

    <script>
        function fmtRate(k) {
            if (k === null || k === undefined) return '';
            if (k >= 1000000) return (k / 1000000).toFixed(2) + ' Gbps';
            if (k >= 1000) return (k / 1000).toFixed(2) + ' Mbps';
            return k.toFixed(1) + ' Kbps';
        }
        const DEV = {{ name|tojson }};
        let current = document.getElementById('ifsel').value;
        let last = null;
        let hist = null;
        let apiToken = "";

        function niceMax(v) {
            if (v < 1) return 1;
            const mag = Math.pow(10, Math.floor(Math.log10(v)));
            const n = v / mag;
            const steps = [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10];
            for (let k = 0; k < steps.length; k++) { if (n <= steps[k]) return steps[k] * mag; }
            return 10 * mag;
        }

        function clock(t, withSeconds) {
            const d = new Date(t * 1000);
            const p = function (n) { return String(n).padStart(2, '0'); };
            return p(d.getHours()) + ':' + p(d.getMinutes()) + (withSeconds ? ':' + p(d.getSeconds()) : '');
        }

        // Ve nhieu duong theo truc thoi gian that. series: [{vals, color, fill, dash}]. Cho trong (null) hoac cach qua o.gap giay thi dut net.
        function plot(id, ts, series, o) {
            const canvas = document.getElementById(id);
            const dpr = window.devicePixelRatio || 1;
            const W = Math.max(300, canvas.clientWidth), H = o.height || 300;
            canvas.width = Math.round(W * dpr);
            canvas.height = Math.round(H * dpr);
            canvas.style.height = H + 'px';
            const g = canvas.getContext('2d');
            g.setTransform(dpr, 0, 0, dpr, 0, 0);
            g.clearRect(0, 0, W, H);
            g.font = '12px Arial';

            const L = 58, R = 15, T = 15, B = 42;
            const pw = W - L - R, ph = H - T - B;
            const t0 = o.t0, t1 = o.t1;
            let lo = (o.ymin === null || o.ymin === undefined) ? 0 : o.ymin;
            let hi = o.ymax;
            if (hi === null || hi === undefined) {
                hi = 0;
                series.forEach(function (s) { s.vals.forEach(function (v) { if (v !== null && v > hi) hi = v; }); });
                hi = niceMax(hi * 1.1);
            }
            let div = 1, unitLabel = o.ylabel || '';
            if (o.rate) {
                div = hi >= 1000000 ? 1000000 : (hi >= 1000 ? 1000 : 1);
                unitLabel = div === 1000000 ? 'Gbps' : (div === 1000 ? 'Mbps' : 'Kbps');
            }
            const X = function (t) { return L + pw * (t - t0) / Math.max(1, t1 - t0); };
            const Y = function (v) { return T + ph - ph * (Math.min(Math.max(v, lo), hi) - lo) / (hi - lo); };

            g.strokeStyle = '#e5e5e5'; g.fillStyle = '#555'; g.lineWidth = 1;
            g.textAlign = 'right'; g.textBaseline = 'middle';
            for (let i = 0; i <= 5; i++) {
                const v = lo + (hi - lo) * i / 5, y = Y(v);
                g.beginPath(); g.moveTo(L, y); g.lineTo(L + pw, y); g.stroke();
                const sv = v / div, sh = hi / div;
                g.fillText(sv.toFixed(o.dec !== undefined ? o.dec : (o.rate ? (sh >= 100 ? 0 : (sh >= 10 ? 1 : 2)) : (hi >= 10 ? 0 : 1))), L - 6, y);
            }
            g.textAlign = 'center'; g.textBaseline = 'top';
            for (let i = 0; i <= 5; i++) {
                const t = t0 + (t1 - t0) * i / 5;
                g.fillText(clock(t, (t1 - t0) <= 7200), X(t), T + ph + 8);
            }
            g.strokeStyle = '#999'; g.strokeRect(L, T, pw, ph);
            g.save(); g.translate(12, T + ph / 2); g.rotate(-Math.PI / 2);
            g.textAlign = 'center'; g.textBaseline = 'top'; g.fillStyle = '#333'; g.fillText(unitLabel, 0, 0);
            g.restore();

            let any = false;
            series.forEach(function (s) {
                g.save();
                g.strokeStyle = s.color; g.lineWidth = 2; g.setLineDash(s.dash || []);
                let seg = [];
                function flush() {
                    if (seg.length === 1) {
                        g.fillStyle = s.color; g.fillRect(seg[0][0] - 2, seg[0][1] - 2, 4, 4);
                    } else if (seg.length > 1) {
                        g.beginPath();
                        seg.forEach(function (p, k) { if (k) g.lineTo(p[0], p[1]); else g.moveTo(p[0], p[1]); });
                        g.stroke();
                        if (s.fill) {
                            g.lineTo(seg[seg.length - 1][0], Y(lo));
                            g.lineTo(seg[0][0], Y(lo));
                            g.closePath();
                            g.fillStyle = s.fill; g.fill();
                        }
                    }
                    seg = [];
                }
                let prevT = null;
                ts.forEach(function (t, i) {
                    const v = s.vals[i];
                    if (v === null || v === undefined || (prevT !== null && t - prevT > o.gap)) flush();
                    if (v !== null && v !== undefined) { seg.push([X(t), Y(v)]); any = true; }
                    prevT = t;
                });
                flush();
                g.restore();
            });

            (o.marks || []).forEach(function (m) {
                if (m.t < t0 || m.t > t1) return;
                g.save();
                g.strokeStyle = m.color; g.fillStyle = m.color; g.lineWidth = 1.5; g.setLineDash([2, 3]);
                g.beginPath(); g.moveTo(X(m.t), T); g.lineTo(X(m.t), T + ph); g.stroke();
                g.setLineDash([]); g.font = '11px Arial'; g.textAlign = 'left'; g.textBaseline = 'top';
                g.fillText(m.label, Math.min(X(m.t) + 3, L + pw - 70), T + 2 + (m.row || 0) * 13);
                g.restore();
            });

            if (!any) {
                g.fillStyle = '#888'; g.textAlign = 'center'; g.textBaseline = 'middle'; g.font = '15px Arial';
                g.fillText(o.empty || 'Chưa có dữ liệu', L + pw / 2, T + ph / 2);
            }
        }

        function drawAll() {
            const rng = parseInt(document.getElementById('rangesel').value, 10);
            const now = Date.now() / 1000;
            const h = hist || { t: [], 'in': [], out: [], ai: [], thr: [], t0: now - rng, t1: now, bucket: 1, incidents: [] };
            const marks = [];
            (h.incidents || []).forEach(function (i, k) {
                if (i.t_first_flag) marks.push({ t: i.t_first_flag, color: '#e6700a', label: 'AI ' + i.id, row: 0 });
                if (i.t_down) marks.push({ t: i.t_down, color: '#6a0dad', label: 'Tắt ' + i.id, row: 1 });
            });
            const gap = Math.max(5, 3 * h.bucket);
            plot('trafficChart', h.t,
                 [{ vals: h['in'], color: '#00aa00', fill: 'rgba(0,200,0,0.2)' }, { vals: h.out, color: '#0000ff' }],
                 { t0: h.t0, t1: h.t1, ymin: 0, ymax: null, gap: gap, marks: marks, height: 320, ylabel: 'Kbps', rate: true, empty: 'Chưa có dữ liệu' });

            const vals = h.ai.filter(function (v) { return v !== null; }).concat(h.thr.filter(function (v) { return v !== null; }));
            let ymin = 0.3, ymax = 1.0;
            if (vals.length) {
                const lo = Math.min.apply(null, vals), hi = Math.max.apply(null, vals);
                ymin = Math.max(0, Math.floor((lo - 0.05) * 10) / 10);
                ymax = Math.min(1, Math.ceil((hi + 0.05) * 10) / 10);
                if (ymax - ymin < 0.2) ymax = Math.min(1, ymin + 0.2);
                if (ymax - ymin < 0.2) ymin = Math.max(0, ymax - 0.2);
            }
            plot('aiChart', h.t,
                 [{ vals: h.ai, color: '#7b3fbf' }, { vals: h.thr, color: '#d90000', dash: [6, 4] }],
                 { t0: h.t0, t1: h.t1, ymin: ymin, ymax: ymax, dec: 2, gap: gap, marks: marks, height: 240, ylabel: 'Điểm (0 đến 1)',
                   empty: 'Chưa có điểm AI (cổng chưa có mô hình hoặc đang tích lũy đủ cửa sổ dữ liệu)' });
        }

        async function loadHistory() {
            try {
                const rng = document.getElementById('rangesel').value;
                const url = '/api/history/' + encodeURIComponent(DEV) + '?if=' + encodeURIComponent(current) + '&range=' + rng;
                hist = await (await fetch(url)).json();
            } catch (e) { console.error('Lỗi lấy lịch sử:', e); }
            drawAll();
        }

        async function load() {
            try {
                const url = '/api/stats/' + encodeURIComponent(DEV) + '?if=' + encodeURIComponent(current);
                last = await (await fetch(url)).json();

                const b = document.getElementById('status');
                b.textContent = last.status;
                b.className = 'badge ' + last.status.replace(' ', '');
                document.getElementById('note').textContent = last.note || '';

                let txt = '';
                for (let i = last.history.length - 1; i >= 0; i--) {
                    const h = last.history[i];
                    if (h.in !== null) {
                        txt = 'Hiện tại: Inbound ' + fmtRate(h.in) + ' | Outbound ' + fmtRate(h.out);
                        break;
                    }
                }
                if (last.pps && last.pps.in !== null) {
                    txt += ' | ' + Math.round(last.pps.in) + ' / ' + Math.round(last.pps.out) + ' pps (vào/ra)';
                }
                if (last.ai_mode === 'off') {
                    txt += ' | AI: tắt (chỉ giám sát, không tự chặn)';
                } else if (last.ai_score !== null && last.ai_score !== undefined) {
                    txt += ' | AI (' + last.ai_mode + '): ' + last.ai_score.toFixed(2) + ' / ngưỡng ' + last.ai_threshold.toFixed(2);
                } else if (last.status === 'BLOCKED') {
                    txt += ' | AI (' + last.ai_mode + '): cổng đã bị SOAR chặn (ngưỡng ' + last.ai_threshold.toFixed(2) + ')';
                } else if (last.status === 'DOWN') {
                    txt += ' | AI (' + last.ai_mode + '): cổng đang tắt, không có số liệu (ngưỡng ' + last.ai_threshold.toFixed(2) + ')';
                } else {
                    txt += ' | AI (' + last.ai_mode + '): đang tích lũy dữ liệu (ngưỡng ' + last.ai_threshold.toFixed(2) + ')';
                }
                document.getElementById('now').textContent = txt;

                const rb = document.getElementById('reopenbtn');
                rb.style.display = (ROLE === 'root' && last.can_reopen && (last.status === 'BLOCKED' || last.status === 'DOWN')) ? '' : 'none';
            } catch (e) {
                console.error('Lỗi lấy dữ liệu:', e);
                document.getElementById('note').textContent = 'Không lấy được dữ liệu từ server: ' + e;
            }
        }

        document.getElementById('ifsel').onchange = function () { current = this.value; hist = null; load(); loadHistory(); };
        document.getElementById('rangesel').onchange = function () { hist = null; loadHistory(); };
        document.getElementById('reopenbtn').onclick = async function () {
            if (!confirm('Mở lại cổng ' + DEV + '/' + current + '?')) return;
            const body = JSON.stringify({ device: DEV, interface: current });
            const send = function () {
                return fetch('/api/reopen', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Token': apiToken }, body: body });
            };
            this.disabled = true; this.textContent = 'Đang mở...';
            let r = await send();
                        const j = await r.json();
            alert(r.ok ? 'Đã mở lại cổng (' + j.status + ')' : j.error);
            this.disabled = false; this.textContent = 'Mở lại cổng';
            load();
        };
        window.addEventListener('resize', drawAll);

        let n = 0;
        async function tick() {
            await load();
            const rng = parseInt(document.getElementById('rangesel').value, 10);
            if (n % (rng > 600 ? 5 : 1) === 0) await loadHistory();      // khoang dai thi cap nhat thua hon
            n++;
            setTimeout(tick, 2000);
        }
        tick();
    </script>
</body>
</html>
"""

INCIDENT_HTML = r"""
<!DOCTYPE html>
<html>
<head>
    <title>Sự cố {{ inc.id }}</title>
    <meta charset="utf-8">
    <style>
        body { font-family: Arial; background-color: #f4f4f9; padding: 20px; }
        .box { background: white; max-width: 900px; margin: 0 auto 20px; padding: 20px; border-radius: 8px; box-shadow: 0 4px 8px rgba(0,0,0,0.1); }
        h2 { color: #333; margin-top: 0; }
        a.back { display: block; max-width: 900px; margin: 0 auto 16px; text-decoration: none; color: #007bff; font-weight: bold; }
        table { width: 100%; border-collapse: collapse; }
        th, td { padding: 8px 10px; border-bottom: 1px solid #eee; text-align: left; font-size: 14px; }
        th { background: #333; color: white; }
        table.kv td:first-child { width: 300px; font-weight: bold; color: #444; }
        .badge { display: inline-block; padding: 3px 12px; border-radius: 12px; color: white; font-size: 13px; font-weight: bold; margin-left: 8px; }
        .ST-open { background: #d90000; } .ST-alert { background: #e6a700; } .ST-pending { background: #e6a700; }
        .ST-blocked { background: #6a0dad; } .ST-failed { background: #d90000; } .ST-refused { background: #888; }
        .ST-dismissed { background: #888; } .ST-acked { background: #2e9e44; } .ST-closed { background: #444; }
    </style>
</head>
<body>
    <div class="authbar" style="position:fixed;top:6px;right:12px;font-size:13px;background:#fff;padding:4px 10px;border-radius:6px;box-shadow:0 1px 3px rgba(0,0,0,.25);z-index:99">
        {{ auth_user }} ({{ 'root: được thao tác' if auth_role == 'root' else 'admin: chỉ giám sát' }}) &middot; <a href="/logout" style="display:inline">Đăng xuất</a>
    </div>
    <script>
        const ROLE = {{ auth_role|tojson }};
        (function () { const f = window.fetch; window.fetch = async function () { const r = await f.apply(this, arguments); if (r.status === 401) { location.href = '/login'; } return r; }; })();
    </script>
    <a class="back" href="/">⬅ Quay lại Dashboard</a>
    <div class="box">
        <h2>{{ inc.id }}: {{ inc.device }} / {{ inc.iface }} <span class="badge ST-{{ inc.status }}">{{ inc.status_vi }}</span></h2>
        <table class="kv">
            <tr><td>Chính sách của cổng</td><td>{{ inc.policy }}</td></tr>
            <tr><td>Điểm AI cao nhất / ngưỡng</td><td>{% if inc.peak_score is not none %}{{ '%.2f' % inc.peak_score }}{% endif %} / {{ '%.2f' % inc.thr }}</td></tr>
            <tr><td>Băng thông cao nhất</td><td>{% if inc.peak_kbps is not none %}{{ inc.peak_kbps|rate }}{% endif %}</td></tr>
            <tr><td>Gói tin/giây cao nhất</td><td>{% if inc.peak_pps is not none %}{{ '%.0f' % inc.peak_pps }} pps{% endif %}</td></tr>
            <tr><td>IP nguồn</td><td>{% if inc.src %}{{ inc.src.ip or 'chưa tra được' }}{% if inc.src.via %} (qua {{ inc.src.via }}){% endif %}{% else %}không xác định{% endif %}</td></tr>
            <tr><td>MAC nguồn / VLAN</td><td>{% if inc.src %}{{ inc.src.macs | join(', ') }} / VLAN {{ inc.src.vlan or '?' }}{% else %}không xác định{% endif %}</td></tr>
            <tr><td>Mốc bắt đầu tấn công → AI phát hiện</td><td>{{ inc.mark_to_flag_s if inc.mark_to_flag_s is not none else '(chưa đánh dấu mốc)' }} {% if inc.mark_to_flag_s is not none %}giây{% endif %}</td></tr>
            <tr><td>AI phát hiện đầu tiên → quyết định phản ứng</td><td>{{ inc.detect_s if inc.detect_s is not none else '' }} {% if inc.detect_s is not none %}giây{% endif %}</td></tr>
            <tr><td>Quyết định → cổng đã tắt (xác minh)</td><td>{{ inc.react_s if inc.react_s is not none else '' }} {% if inc.react_s is not none %}giây{% endif %}</td></tr>
            <tr><td>Tổng: AI phát hiện → cổng đã tắt</td><td>{{ inc.total_s if inc.total_s is not none else '' }} {% if inc.total_s is not none %}giây{% endif %}</td></tr>
            <tr><td>Tổng: mốc bắt đầu → cổng đã tắt</td><td>{{ inc.mark_to_down_s if inc.mark_to_down_s is not none else '' }} {% if inc.mark_to_down_s is not none %}giây{% endif %}</td></tr>
            <tr><td>Chi tiết</td><td>{{ inc.reason }}</td></tr>
        </table>
        <p>
            <a href="/device/{{ inc.device|urlencode }}?if={{ inc.iface|urlencode }}" style="display:inline">Xem biểu đồ của cổng này</a>
            {% if inc.status == 'blocked' and inc.can_reopen and auth_role == 'root' %}
                <button id="reopen" type="button" style="margin-left:16px;padding:6px 14px">Mở lại cổng</button>
            {% endif %}
        </p>
    </div>
    <div class="box">
        <h2>Dòng thời gian</h2>
        <table>
            <thead><tr><th style="width:110px">Thời gian</th><th style="width:110px">Sau (giây)</th><th>Sự kiện</th></tr></thead>
            <tbody>
                {% for r in rows %}<tr><td>{{ r.time }}</td><td>{{ r.delta }}</td><td>{{ r.ev }}</td></tr>{% endfor %}
            </tbody>
        </table>
    </div>
    {% if inc.status == 'blocked' and inc.can_reopen and auth_role == 'root' %}
    <script>
        document.getElementById('reopen').onclick = async function () {
            if (!confirm('Mở lại cổng này?')) return;
            let token = '';
            const body = JSON.stringify({ device: {{ inc.device|tojson }}, interface: {{ inc.iface|tojson }} });
            const send = function () {
                return fetch('/api/reopen', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Token': token }, body: body });
            };
            let r = await send();
                        const j = await r.json();
            alert(r.ok ? 'Đã mở lại cổng (' + j.status + ')' : j.error);
            location.reload();
        };
    </script>
    {% endif %}
</body>
</html>
"""


# ============================ ĐĂNG NHẬP & PHÂN QUYỀN ============================
# root : xem + thao tác (Chặn, Bỏ qua, Mở lại cổng, Đánh dấu mốc)
# admin: chỉ xem (giám sát)
USERS_FILE = os.getenv("USERS_FILE", os.path.join(BASE_DIR, "users.json"))
SECRET_FILE = os.path.join(BASE_DIR, "secret.key")
SESSION_HOURS = int(os.getenv("SESSION_HOURS", "8"))
LOGIN_MAX_FAIL, LOGIN_LOCK_SEC = 5, 60
LOGIN_FAILS = {}                                  # ip -> [số lần sai, thời điểm hết khóa]


def load_users():
    """Đọc users.json. Chưa có thì tạo từ biến môi trường ROOT_PASSWORD / ADMIN_PASSWORD
    (không đặt thì dùng mật khẩu mặc định: root/root, admin/admin)."""
    if os.path.exists(USERS_FILE):
        with open(USERS_FILE, encoding="utf-8") as f:
            return json.load(f)
    users = {}
    for name, role in (("root", "root"), ("admin", "admin")):
        pw = os.getenv(name.upper() + "_PASSWORD", "") or name      # mac dinh: root/root, admin/admin
        users[name] = {"role": role, "hash": generate_password_hash(pw)}
    with open(USERS_FILE, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=2)
    try:
        os.chmod(USERS_FILE, 0o600)
    except OSError:
        pass
    return users


def load_secret():
    key = os.getenv("DASH_SECRET", "")
    if key:
        return key
    if os.path.exists(SECRET_FILE):
        with open(SECRET_FILE, encoding="utf-8") as f:
            return f.read().strip()
    key = secrets.token_hex(32)
    with open(SECRET_FILE, "w", encoding="utf-8") as f:
        f.write(key)
    try:
        os.chmod(SECRET_FILE, 0o600)
    except OSError:
        pass
    return key


USERS = load_users()
app.secret_key = load_secret()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  PERMANENT_SESSION_LIFETIME=SESSION_HOURS * 3600)

LOGIN_HTML = r"""
<!DOCTYPE html>
<html lang="vi"><head><meta charset="utf-8"><title>Đăng nhập - SOC Dashboard</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
 body { font-family: Arial, sans-serif; background: #f4f4f9; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }
 form { background: white; padding: 28px 32px; border-radius: 10px; box-shadow: 0 4px 12px rgba(0,0,0,.15); width: 300px; }
 h2 { margin: 0 0 18px; text-align: center; }
 label { font-size: 13px; color: #555; }
 input { width: 100%; box-sizing: border-box; padding: 9px; margin: 4px 0 14px; border: 1px solid #bbb; border-radius: 6px; font-size: 15px; }
 button { width: 100%; padding: 10px; background: #1f6feb; color: white; border: 0; border-radius: 6px; font-size: 15px; cursor: pointer; }
 .err { color: #d90000; font-size: 13px; margin-bottom: 10px; text-align: center; }
 .hint { font-size: 12px; color: #777; text-align: center; margin-top: 12px; }
</style></head><body>
<form method="post" action="/login">
 <h2>Đăng nhập hệ thống giám sát</h2>
 {% if error %}<div class="err">{{ error }}</div>{% endif %}
 <input type="hidden" name="next" value="{{ next }}">
 <label>Tài khoản</label><input name="username" autofocus autocomplete="username">
 <label>Mật khẩu</label><input name="password" type="password" autocomplete="current-password">
 <button type="submit">Đăng nhập</button>
 <div class="hint">root: được thao tác · admin: chỉ giám sát</div>
</form></body></html>
"""


def _safe_next(url):
    return url if url and url.startswith("/") and not url.startswith("//") else "/"


@app.before_request
def _require_login():
    if request.path in ("/login", "/healthz") or request.path.startswith("/static/"):
        return None
    if session.get("user") in USERS:
        return None
    if request.path.startswith("/api/"):
        return jsonify({"error": "Chua dang nhap"}), 401
    return redirect("/login?next=" + quote(request.full_path.rstrip("?")))


@app.context_processor
def _auth_ctx():
    return {"auth_user": session.get("user", ""), "auth_role": session.get("role", "admin")}


@app.route("/login", methods=["GET", "POST"])
def login():
    nxt = _safe_next(request.values.get("next", "/"))
    if request.method == "GET":
        return render_template_string(LOGIN_HTML, error="", next=nxt)
    ip = request.remote_addr or "?"
    fails = LOGIN_FAILS.get(ip, [0, 0])
    if fails[1] > time.time():
        return render_template_string(LOGIN_HTML, error="Sai quá nhiều lần, thử lại sau %d giây." % (fails[1] - time.time()), next=nxt), 429
    user = (request.form.get("username") or "").strip()
    pw = request.form.get("password") or ""
    rec = USERS.get(user)
    ok = rec is not None and check_password_hash(rec["hash"], pw)
    if not ok:
        fails = [fails[0] + 1, 0]
        if fails[0] >= LOGIN_MAX_FAIL:
            fails = [0, time.time() + LOGIN_LOCK_SEC]
        LOGIN_FAILS[ip] = fails
        log.warning("Dang nhap that bai: tai khoan '%s' tu %s", user[:30], ip)
        return render_template_string(LOGIN_HTML, error="Sai tài khoản hoặc mật khẩu.", next=nxt), 401
    LOGIN_FAILS.pop(ip, None)
    session.clear()
    session.permanent = True
    session["user"], session["role"] = user, rec["role"]
    log.info("Dang nhap: %s (%s) tu %s", user, rec["role"], ip)
    return redirect(nxt)


@app.route("/logout")
def logout():
    log.info("Dang xuat: %s", session.get("user"))
    session.clear()
    return redirect("/login")


def _is_root():
    return session.get("role") == "root"


@app.route("/")
def index():
    return render_template_string(INDEX_HTML, devices=DEVICES)


@app.route("/device/<name>")
def device_graph(name):
    if name not in DEVICES:
        return "Thiet bi khong ton tai", 404
    ifaces = [i["name"] for i in DEVICES[name]["interfaces"]]
    current = request.args.get("if")
    if current not in ifaces:
        current = ifaces[0]
    return render_template_string(DEVICE_HTML, name=name, ifaces=ifaces, current=current)


@app.route("/api/stats/<name>")
def api_stats(name):
    if name not in DEVICES:
        return jsonify({"error": "Khong tim thay thiet bi"}), 404
    ifname = request.args.get("if") or DEVICES[name]["interfaces"][0]["name"]
    st = STATE.get((name, ifname))
    if st is None:
        return jsonify({"error": "Khong tim thay interface"}), 404
    with STATE_LOCK:
        history = list(st["history"])
    return jsonify({
        "status": current_status(st),
        "note": st["note"],
        "label": st["label"],
        "can_reopen": can_reopen(DEVICES[name]["ip"], ifname),
        "incident": st.get("incident"),
        "ai_mode": AI_MODE,
        "ai_score": st["ai_score"], "ai_threshold": st["ai_thr"],
        "rate_kbps": st["rate"],
        "pps": {"in": st["pps"][0], "out": st["pps"][1]},
        "history": history,
    })


@app.route("/healthz")
def healthz():
    """Kiem tra song cho systemd/giam sat: bao so cong dang co du lieu moi."""
    now = time.time()
    fresh = sum(1 for st in STATE.values() if st.get("last_ok") and now - st["last_ok"] < 15)
    return jsonify({"ok": True, "uptime_s": int(now - START_TIME), "interfaces": len(STATE), "fresh": fresh,
                    "ai_mode": AI_MODE})


@app.route("/api/ai")
def api_ai():
    """Trang thai he thong AI: che do, mo hinh, cong nao CHUA co mo hinh, cac tham so quyet dinh."""
    out = {"mode": AI_MODE, "consecutive": CONSECUTIVE,
           "span_s": ANOMALY_SPAN_SEC, "model": None, "no_model": [], "with_model": 0, "total": len(STATE)}
    if detector is not None and AI_MODE != "off":
        out["model"] = {k: v for k, v in detector.info().items() if k != "ports"}
        for (d, i) in STATE:
            if detector.has_model("%s/%s" % (d, i)):
                out["with_model"] += 1
            else:
                out["no_model"].append("%s/%s" % (d, i))
    return jsonify(out)


@app.route("/api/overview")
def api_overview():
    result = {}
    for (dev_name, ifname), st in STATE.items():
        result.setdefault(dev_name, []).append({
            "interface": ifname,
            "status": current_status(st),
            "rate": None if st["rate"] is None else round(st["rate"], 2),
            "note": st["note"],
            "sys": SYS_STATE.get(dev_name),
        })
    return jsonify(result)


def _token_ok():
    """Giữ tên cũ: chỉ tài khoản root mới được thao tác."""
    return _is_root()


def _run_approved(p):
    """Thực hiện yêu cầu đã được xác nhận (chạy trên thread riêng vì Telnet mất vài giây)."""
    dev = DEVICES[p["device"]]
    now = time.time()
    inc = INCIDENTS.get(p.get("incident"))
    if inc is not None:
        with INC_LOCK:
            inc["t_approved"] = now
            inc_add(inc, "Quản trị viên xác nhận", now)
    if p["policy"] == "manual":
        auto_block.write_event({"device": p["ip"], "port": p["iface"], "attacker": "-",
                                "reason": p["reason"], "action": "manual_ack"})
        auto_block.notify("[SOAR] Quản trị viên đã xác nhận, cần xử lý thủ công: %s/%s" % (p["device"], p["iface"]))
        if inc is not None:
            inc["status"] = "acked"
            inc_save(inc)
        return
    status = auto_block.block_attacker(switch_ip=dev["ip"], attacker_ip="SNMP-anomaly-approved",
                                       block_interface=p["iface"], reason=p["reason"] + " [da xac nhan]",
                                       approved=True)
    try:
        info = auto_block.pop_info(dev["ip"], p["iface"])
    except Exception as e:  # noqa: BLE001
        log.error("%s/%s: khong lay duoc thong tin truy vet (%s)", p["device"], p["iface"], e)
        info = {}
    st = STATE.get((p["device"], p["iface"]))
    if status in (auto_block.BLOCKED, auto_block.ALREADY_DOWN):
        blocked_mark(p["device"], p["iface"], True)
        if st is not None:
            st["soar_blocked"] = True
            st["blocked_until"] = time.time() + auto_block.COOLDOWN_SEC
    if inc is not None:
        try:
            finish_block(inc, status, info, p["device"], dev, {"name": p["iface"]})
        except Exception as e:  # noqa: BLE001
            log.error("%s/%s: loi khi ghi ket qua vao su co: %s", p["device"], p["iface"], e)
    log.warning("Xac nhan %s/%s -> %s", p["device"], p["iface"], status)


@app.route("/api/pending")
def api_pending():
    with PENDING_LOCK:
        return jsonify(list(PENDING.values()))


@app.route("/api/approve/<pid>", methods=["POST"])
def api_approve(pid):
    if not _token_ok():
        return jsonify({"error": "Chi tai khoan root moi duoc thuc hien thao tac nay"}), 403
    with PENDING_LOCK:
        p = PENDING.pop(pid, None)
    if p is None:
        return jsonify({"error": "Khong tim thay yeu cau (co the da duoc xu ly)"}), 404
    if p["policy"] == "manual":                     # MikroTik: không tự tắt, tránh hỏi lại liên tục
        SNOOZE[(p["device"], p["iface"])] = time.time() + SNOOZE_SEC
    threading.Thread(target=_run_approved, args=(p,), daemon=True).start()
    return jsonify({"status": "dang xu ly"}), 202


@app.route("/api/reject/<pid>", methods=["POST"])
def api_reject(pid):
    if not _token_ok():
        return jsonify({"error": "Chi tai khoan root moi duoc thuc hien thao tac nay"}), 403
    with PENDING_LOCK:
        p = PENDING.pop(pid, None)
    if p is None:
        return jsonify({"error": "Khong tim thay yeu cau"}), 404
    SNOOZE[(p["device"], p["iface"])] = time.time() + SNOOZE_SEC
    auto_block.write_event({"device": p["ip"], "port": p["iface"], "attacker": "-",
                            "reason": p["reason"], "action": "rejected"})
    inc = INCIDENTS.get(p.get("incident"))
    if inc is not None:
        with INC_LOCK:
            inc["status"] = "dismissed"
            inc_add(inc, "Quản trị viên bỏ qua")
        inc_save(inc)
    return jsonify({"status": "da bo qua"})


@app.route("/api/events")
def api_events():
    return jsonify(auto_block.read_events(15))


@app.route("/api/history/<name>")
def api_history(name):
    if name not in DEVICES:
        return jsonify({"error": "Khong tim thay thiet bi"}), 404
    ifname = request.args.get("if") or DEVICES[name]["interfaces"][0]["name"]
    if (name, ifname) not in STATE:
        return jsonify({"error": "Khong tim thay interface"}), 404
    try:
        rng = int(request.args.get("range", "300"))
    except ValueError:
        rng = 300
    return jsonify(query_history(name, ifname, rng))


@app.route("/api/incidents")
def api_incidents():
    with INC_LOCK:
        items = sorted(INCIDENTS.values(), key=lambda i: i["t_decision"], reverse=True)[:50]
        return jsonify([inc_public(i) for i in items])


@app.route("/api/incidents.csv")
def api_incidents_csv():
    with INC_LOCK:
        items = [(i, inc_metrics(i)) for i in sorted(INCIDENTS.values(), key=lambda i: i["t_decision"])]
    ts = lambda t: "" if not t else datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S")
    num = lambda v: "" if v is None else v
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["ID", "Moc bat dau tan cong", "AI phat hien dau tien", "Quyet dinh", "Cong da tat", "Mo lai",
                "Thiet bi", "Cong", "Chinh sach", "Trang thai", "Diem AI cao nhat", "Nguong", "Kbps cao nhat", "pps cao nhat",
                "MAC", "VLAN", "IP", "Moc->AI (s)", "AI->Quyet dinh (s)", "Quyet dinh->Tat (s)", "Tong AI->Tat (s)", "Tong Moc->Tat (s)"])
    for i, m in items:
        src = i.get("src") or {}
        w.writerow([i["id"], ts(i.get("t_mark")), ts(i.get("t_first_flag")), ts(i.get("t_decision")), ts(i.get("t_down")),
                    ts(i.get("t_reopen")), i["device"], i["iface"], i["policy"], i["status"], num(i.get("peak_score")),
                    num(i.get("thr")), num(i.get("peak_kbps")), num(i.get("peak_pps")), ", ".join(src.get("macs") or []),
                    src.get("vlan") or "", src.get("ip") or "", num(m["mark_to_flag_s"]), num(m["detect_s"]), num(m["react_s"]),
                    num(m["total_s"]), num(m["mark_to_down_s"])])
    return Response("﻿" + buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=incidents.csv"})


@app.route("/incident/<iid>")
def incident_page(iid):
    with INC_LOCK:
        inc = INCIDENTS.get(iid)
        if inc is None:
            return "Khong tim thay su co", 404
        pub = inc_public(inc, timeline=True)
    events = sorted(pub["timeline"], key=lambda e: e["t"])
    t0 = events[0]["t"] if events else 0
    rows = [{"time": datetime.fromtimestamp(e["t"]).strftime("%H:%M:%S"), "delta": "+%.1f" % (e["t"] - t0), "ev": e["ev"]}
            for e in events]
    return render_template_string(INCIDENT_HTML, inc=pub, rows=rows)


@app.route("/api/mark", methods=["POST"])
def api_mark():
    if not _token_ok():
        return jsonify({"error": "Chi tai khoan root moi duoc thuc hien thao tac nay"}), 403
    data = request.get_json(silent=True) or {}
    ts = add_mark(str(data.get("note", ""))[:80])
    return jsonify({"ts": ts, "time": time.strftime("%H:%M:%S", time.localtime(ts))})


@app.route("/api/marks")
def api_marks():
    return jsonify([{"ts": t, "time": time.strftime("%H:%M:%S", time.localtime(t)), "note": n} for t, n in MARKS[-5:]][::-1])


@app.route("/api/reopen", methods=["POST"])
def api_reopen():
    if not _token_ok():
        return jsonify({"error": "Chi tai khoan root moi duoc thuc hien thao tac nay"}), 403
    data = request.get_json(silent=True) or {}
    dev_name, ifname = data.get("device"), data.get("interface")
    if dev_name not in DEVICES or (dev_name, ifname) not in STATE:
        return jsonify({"error": "Khong tim thay interface"}), 404
    if not can_reopen(DEVICES[dev_name]["ip"], ifname):
        return jsonify({"error": "Cong nay khong nam trong danh sach cho phep SOAR dieu khien"}), 403
    status = reopen_port(dev_name, ifname)
    if status in (auto_block.REOPENED, auto_block.ALREADY_UP):
        return jsonify({"status": status})
    return jsonify({"error": "Khong mo lai duoc cong (%s). Xem soar_app.log" % status}), 500


def check_ifindex():
    """In ifIndex thật của từng interface trong DEVICES (lấy qua SNMP theo tên), để kiểm tra cấu hình trước khi chạy."""
    all_ok = True
    for dev_name, dev in DEVICES.items():
        table = snmp_walk_ifdescr(dev)
        print("%s (%s): đọc được %d tên interface qua SNMP" % (dev_name, dev["ip"], len(table)))
        if not table:
            all_ok = False
            print("   KHÔNG đọc được SNMP: kiểm tra IP, community '%s', và ACL SNMP trên thiết bị" % dev.get("community", SNMP_COMMUNITY))
            continue
        rev = {idx: name for name, idx in table.items()}
        for iface in dev["interfaces"]:
            idx = table.get(iface["name"].lower())
            if idx is None:
                all_ok = False
                want = iface.get("if_index")
                real = rev.get(str(want)) if want is not None else None
                if real:
                    print("   KHÔNG TÌM THẤY  %-20s  -> ifIndex %s trên thiết bị có tên '%s': sửa tên trong DEVICES thành '%s'"
                          % (iface["name"], want, real, real))
                else:
                    print("   KHÔNG TÌM THẤY  %-20s  -> tên sai. Thiết bị báo các tên: %s"
                          % (iface["name"], ", ".join(sorted(table)[:15])))
                continue
            note = ""
            if iface.get("if_index") is not None and str(iface["if_index"]) != idx:
                note = "   (if_index ghi trong cấu hình là %s, nhưng chương trình sẽ dùng %s từ thiết bị)" % (iface["if_index"], idx)
            print("   OK              %-20s  ifIndex = %s%s" % (iface["name"], idx, note))
    return all_ok


if __name__ == "__main__":
    if "--check-ifindex" in sys.argv:
        sys.exit(0 if check_ifindex() else 1)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[logging.StreamHandler(), logging.FileHandler("soar_app.log", encoding="utf-8")],
    )
    logging.getLogger("werkzeug").setLevel(logging.WARNING)   # bớt log request mỗi 2 giây

    log.info("KHOI DONG HE THONG GIAM SAT BANG THONG...")
    log.info("Thu du lieu: %s | AI: %s%s", "BAT" if COLLECT_DATA else "TAT", AI_MODE,
             " (window=%d, nguong=%.2f)" % (AI_WINDOW, AI_THRESHOLD) if AI_MODE != "off" else "")
    if DETECTOR_ERROR:
        log.error("Co detector.py nhung khong nap duoc: %s -> AI bi tat", DETECTOR_ERROR)
    if AI_MODE == "off":
        if DETECTOR_ERROR is None:
            log.warning("KHONG thay detector.py trong thu muc %s (Python chi tim trong thu muc chua soar_app.py)",
                        os.path.dirname(os.path.abspath(__file__)))
        log.warning("KHONG co mo hinh AI: he thong CHI GIAM SAT va THU DU LIEU, se KHONG tu dong chan port")
    elif AI_MODE == "shadow":
        log.warning("AI o che do SHADOW: chi cham diem, KHONG chan port")
    log.info("Dang nhap bat buoc. Tai khoan: %s (file %s)", ", ".join("%s=%s" % (k, v["role"]) for k, v in USERS.items()), USERS_FILE)
    if auto_block.TG_TOKEN and auto_block.TG_CHAT:
        log.info("Thong bao leo thang: Telegram da bat")
    else:
        log.info("Thong bao leo thang: chua cau hinh TELEGRAM_TOKEN / TELEGRAM_CHAT_ID")
    if AUTO_REOPEN_SEC > 0:
        log.warning("AUTO_REOPEN_SEC=%d: cong bi SOAR tat se tu mo lai sau thoi gian nay (neu tan cong con thi bi chan lai)", AUTO_REOPEN_SEC)
    start_pollers()
    log.info("truy cap: http://172.16.10.7")
    app.run(host="0.0.0.0", port=int(os.getenv("DASH_PORT", "80")), threaded=True)
