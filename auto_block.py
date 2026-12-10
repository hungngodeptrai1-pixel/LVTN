import json
import logging
import os
import re
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime

from netmiko import ConnectHandler

log = logging.getLogger("auto_block")

ALLOWED_BLOCK_PORTS = {
    "192.168.99.33": {"Ethernet1/2", "Ethernet1/3"},   # SW3
    "192.168.99.44": {"Ethernet1/2", "Ethernet1/3"},   # SW4
}

APPROVAL_PORTS = {
    "192.168.99.55": {"Ethernet0/2"},    
}

CORE_SWITCHES = [s.strip() for s in os.getenv("CORE_SWITCHES", "192.168.99.11,192.168.99.22").split(",") if s.strip()]

COOLDOWN_SEC = 300      
RETRY_SEC = 30          
REFUSE_SEC = 60        

# --- Thong bao Telegram (tuy chon): khong dat bien moi truong thi notify() khong lam gi ---
TG_TOKEN = os.getenv("TELEGRAM_TOKEN", "").strip()
TG_CHAT = os.getenv("TELEGRAM_CHAT_ID", "").strip()


def _send_telegram(text):
    try:
        url = "https://api.telegram.org/bot%s/sendMessage" % TG_TOKEN
        data = urllib.parse.urlencode({"chat_id": TG_CHAT, "text": text}).encode("utf-8")
        urllib.request.urlopen(urllib.request.Request(url, data=data), timeout=10).read()
    except Exception as e:  # noqa: BLE001  - loi gui tin khong duoc anh huong den viec chan cong
        log.warning("Gui Telegram loi: %s", e)


def notify(text):
    """Gui thong bao Telegram o mot luong rieng de khong lam cham viec chan cong."""
    if not (TG_TOKEN and TG_CHAT):
        return
    threading.Thread(target=_send_telegram, args=(text,), daemon=True).start()


EVENT_LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "soar_events.jsonl")

BLOCKED = "blocked"            
ALREADY_DOWN = "already_down"  
COOLDOWN = "cooldown"          
REFUSED = "refused"            
FAILED = "failed"              
REOPENED = "reopened"          
ALREADY_UP = "already_up"      

_block_lock = threading.Lock()
_event_lock = threading.Lock()
_next_try = {}
LAST_INFO = {}                 # (switch_ip, cong) -> thong tin vua chan: MAC/VLAN va cac moc thoi gian (xem pop_info)


def normalize_port(port):
    port = port.strip()
    m = re.fullmatch(r"(?i)(?:ethernet|eth|et|e)\s*(\d+(?:/\d+)*)", port)
    return f"Ethernet{m.group(1)}" if m else port


def is_allowed(switch_ip, port):
    allowed = {p.lower() for p in ALLOWED_BLOCK_PORTS.get(switch_ip, set())}
    return normalize_port(port).lower() in allowed


def is_approval(switch_ip, port):
    allowed = {p.lower() for p in APPROVAL_PORTS.get(switch_ip, set())}
    return normalize_port(port).lower() in allowed


def write_event(event):
    event = {"time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), **event}
    with _event_lock, open(EVENT_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")


def read_events(limit=15):
    try:
        with open(EVENT_LOG, encoding="utf-8") as f:
            lines = f.readlines()[-limit:]
    except FileNotFoundError:
        return []
    events = []
    for line in reversed(lines):
        try:
            events.append(json.loads(line))
        except ValueError:
            continue
    return events


def _device(switch_ip):
    return {
        "device_type": "cisco_ios_telnet",
        "host": switch_ip,
        "port": 23,
        "username": os.getenv("TELNET_USER", "admin"),   
        "password": os.getenv("TELNET_PASS", "cisco"),
        "secret": os.getenv("TELNET_SECRET", "cisco"),   
        "timeout": 20,
    }


def _is_admin_down(conn, port):
    out = conn.send_command(f"show interfaces {port} | include line protocol")
    return "administratively down" in out.lower()


def _disconnect(conn):
    if conn:
        try:
            conn.disconnect()
        except Exception:  # noqa: BLE001
            pass


MAC_RE = r"[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}"

def _hex(s):
    return re.sub(r"[^0-9a-f]", "", str(s).lower())


def _dotted(mac12):
    return "%s.%s.%s" % (mac12[0:4], mac12[4:8], mac12[8:12])


def parse_mac_table(out):
    rows = []
    for line in out.splitlines():
        m = re.match(r"^\s*(?:\*\s+)?(\d+)\s+(%s)\s+(\S+)" % MAC_RE, line)
        if m:
            rows.append((m.group(1), _hex(m.group(2)), m.group(3)))
    return rows


def parse_arp(out):
    res = {}
    for line in out.splitlines():
        m = re.match(r"^\s*Internet\s+(\d+\.\d+\.\d+\.\d+)\s+\S+\s+(%s)\s+\S+\s*(\S*)" % MAC_RE, line)
        if m:
            res[_hex(m.group(2))] = (m.group(1), m.group(3))
    return res


def parse_dhcp_bindings(out):
    res = []
    for line in out.splitlines():
        m = re.match(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F.]{12,})\s", line)
        if m:
            res.append((m.group(1), _hex(m.group(2))))
    return res


def trace_mac(conn, port):
    out = ""
    for cmd in (f"show mac address-table interface {port}", f"show mac-address-table interface {port}"):
        try:
            out = conn.send_command(cmd)
        except Exception as e:  # noqa: BLE001
            log.warning("Lenh '%s' loi: %s", cmd, e)
            continue
        if "invalid" not in out.lower() and "incomplete" not in out.lower():
            break
    macs, vlans = [], []
    for vlan, mac, _ in parse_mac_table(out):
        d = _dotted(mac)
        if d not in macs:
            macs.append(d)
        if vlan not in vlans:
            vlans.append(vlan)
    return {"macs": macs[:5], "vlan": ",".join(vlans[:3]) or None}


def lookup_ip(macs):
    wanted = [_hex(m) for m in macs if m]
    if not wanted:
        return {}
    for sw in CORE_SWITCHES:
        conn = None
        try:
            conn = ConnectHandler(**_device(sw))
            conn.enable()
            arp = parse_arp(conn.send_command("show ip arp"))
            for mac in wanted:
                if mac in arp:
                    return {"mac": _dotted(mac), "ip": arp[mac][0], "via": "ARP", "switch": sw, "svi": arp[mac][1]}
            try:
                dhcp = parse_dhcp_bindings(conn.send_command("show ip dhcp binding"))
            except Exception as e:  # noqa: BLE001
                log.warning("Khong doc duoc DHCP binding tren %s: %s", sw, e)
                dhcp = []
            for ip, hid in dhcp:
                for mac in wanted:
                    if hid.endswith(mac):
                        return {"mac": _dotted(mac), "ip": ip, "via": "DHCP", "switch": sw}
        except Exception as e:  # noqa: BLE001
            log.warning("Tra IP tren core switch %s loi: %s", sw, e)
        finally:
            _disconnect(conn)
    return {}


def _do_shutdown(switch_ip, port, attacker_ip):
    conn = None
    info = {"t_start": time.time()}
    try:
        log.info("Dang ket noi switch %s ...", switch_ip)
        conn = ConnectHandler(**_device(switch_ip))
        conn.enable()
        info["t_connected"] = time.time()

        if _is_admin_down(conn, port):
            log.info("Port %s tren %s da o trang thai down tu truoc", port, switch_ip)
            return ALREADY_DOWN, info

        try:
            info.update(trace_mac(conn, port))      # truoc khi tat: sau do bang MAC cua cong se bi xoa
        except Exception as e:  # noqa: BLE001  - truy vet loi khong duoc chan viec tat cong
            log.warning("Truy vet MAC tren %s %s loi: %s", switch_ip, port, e)
        info["t_trace"] = time.time()
        if info.get("macs"):
            log.warning("Nguon tan cong tren %s %s: MAC %s, VLAN %s", switch_ip, port, ",".join(info["macs"]), info.get("vlan"))

        src = (info.get("macs") or [None])[0] or attacker_ip
        label = re.sub(r"[^\w.:-]", "", str(src))[:40]
        stamp = datetime.now().strftime("%Y-%m-%d_%H:%M")
        conn.send_config_set([
            f"interface {port}",
            f"description DISABLED-BY-SOAR {stamp} src={label}",
            "shutdown",
        ])
        info["t_cmd"] = time.time()

        if not _is_admin_down(conn, port):
            log.error("Da gui lenh nhung port %s van chua down (switch %s)", port, switch_ip)
            return FAILED, info
        info["t_down"] = time.time()

        try:
            conn.save_config()
        except Exception as e:  # noqa: BLE001  - lưu cấu hình lỗi không làm hỏng việc chặn
            log.warning("Khong luu duoc cau hinh tren %s: %s", switch_ip, e)
        log.info("DONE: Da ngat %s tren %s", port, switch_ip)
        return BLOCKED, info

    except Exception as e:  # noqa: BLE001
        log.error("LOI KET NOI SWITCH %s: %s", switch_ip, e)
        return FAILED, info
    finally:
        _disconnect(conn)


def pop_info(switch_ip, port):
    return LAST_INFO.pop((switch_ip, normalize_port(port).lower()), {})


def _src_text(info):
    if not info.get("macs"):
        return ""
    txt = "MAC " + ", ".join(info["macs"][:3])
    if info.get("vlan"):
        txt += ", VLAN " + info["vlan"]
    return txt


def block_attacker(switch_ip, attacker_ip="unknown", block_interface="", reason="", approved=False):
    port = normalize_port(block_interface)
    key = (switch_ip, port.lower())
    base = {"device": switch_ip, "port": port, "attacker": str(attacker_ip), "reason": reason}

    with _block_lock:   #tránh 2 luồng cùng Telnet vào một switch
        now = time.time()
        if now < _next_try.get(key, 0):
            return COOLDOWN

        if not (is_allowed(switch_ip, port) or (approved and is_approval(switch_ip, port))):
            _next_try[key] = now + REFUSE_SEC
            log.warning("TU CHOI shutdown %s tren %s: khong nam trong ALLOWED_BLOCK_PORTS", port, switch_ip)
            write_event({**base, "action": REFUSED})
            return REFUSED

        log.warning("Ngat ket noi %s: shutdown port %s tren switch %s", attacker_ip, port, switch_ip)
        status, info = _do_shutdown(switch_ip, port, attacker_ip)
        wait = COOLDOWN_SEC if status in (BLOCKED, ALREADY_DOWN) else RETRY_SEC
        _next_try[key] = time.time() + wait
        LAST_INFO[key] = info

    src = _src_text(info)
    if info.get("macs"):
        base["attacker"] = ", ".join(info["macs"][:3])
    write_event({**base, "action": status, "vlan": info.get("vlan")})
    if status == BLOCKED:
        notify("[SOAR] Đã chặn %s trên switch %s (nguồn: %s). %s" % (port, switch_ip, src or attacker_ip, reason))
    elif status == FAILED:
        notify("[SOAR] KHÔNG chặn được %s trên %s: lỗi kết nối hoặc không xác minh được" % (port, switch_ip))
    return status


def unblock_port(switch_ip, port, reason=""):
    port = normalize_port(port)
    key = (switch_ip, port.lower())
    base = {"device": switch_ip, "port": port, "attacker": "-", "reason": reason}
    if not (is_allowed(switch_ip, port) or is_approval(switch_ip, port)):
        log.warning("TU CHOI mo cong %s tren %s: khong nam trong danh sach cho phep", port, switch_ip)
        write_event({**base, "action": REFUSED})
        return REFUSED

    with _block_lock:
        conn = None
        try:
            conn = ConnectHandler(**_device(switch_ip))
            conn.enable()
            if not _is_admin_down(conn, port):
                return ALREADY_UP
            stamp = datetime.now().strftime("%Y-%m-%d_%H:%M")
            conn.send_config_set([
                f"interface {port}",
                f"description REOPENED-BY-SOAR {stamp}",
                "no shutdown",
            ])
            ok = False
            for _ in range(3):
                if not _is_admin_down(conn, port):
                    ok = True
                    break
                time.sleep(1)
            if not ok:
                log.error("Da gui no shutdown nhung port %s van down (switch %s)", port, switch_ip)
                status = FAILED
            else:
                try:
                    conn.save_config()
                except Exception as e:  # noqa: BLE001
                    log.warning("Khong luu duoc cau hinh tren %s: %s", switch_ip, e)
                _next_try[key] = 0          # cho phep chan lai ngay neu tan cong van tiep dien
                log.info("DONE: Da mo lai %s tren %s", port, switch_ip)
                status = REOPENED
        except Exception as e:  # noqa: BLE001
            log.error("LOI KET NOI SWITCH %s khi mo cong: %s", switch_ip, e)
            status = FAILED
        finally:
            _disconnect(conn)

    write_event({**base, "action": status})
    if status == REOPENED:
        notify("[SOAR] Da mo lai %s tren switch %s. %s" % (port, switch_ip, reason))
    return status
