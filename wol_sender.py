# -*- coding: utf-8 -*-
"""
WOL 开机唤醒发送器 + 联动关机
- GUI 配置：开机自启、延时发送、目标 MAC、广播地址、端口
- "开启" 按钮：立即发送一次 WOL
- 三大模块：
  ① 开机自启：用户登录项(HKCU Run，--tray) 登录后隐藏到系统托盘常驻
  ② 开机发送 WOL：SYSTEM 开机任务(WOLSender_AutoStart，--silent) 开机后静默发 WOL，可独立开关
  ③ 开机/关机联动：A 开机回到本机后由托盘/服务唤醒 B；A 关机时 B 跟着关机
- 托盘：关闭主窗口=最小化到托盘；托盘菜单可显示主界面/立即唤醒/退出程序
- 联动关机(A→B)：A 端 = 用户会话托盘进程监听 WM_QUERYENDSESSION(兼容快速启动) + SYSTEM 服务兜底(完整关机)；
  B 端 = 服务监听 UDP 并执行 shutdown /s /t 60
- 配置与日志均放在 exe/脚本所在目录
"""
import os
import sys
import json
import time
import re
import hmac
import uuid
import hashlib
import socket
import base64
import ctypes
import threading
import subprocess
from ctypes import wintypes
from datetime import datetime, timezone

APP_NAME = "WOLSender"
TASK_NAME = "WOLSender_AutoStart"   # SYSTEM 开机任务：--silent，延时发 WOL 后退出
RUN_VALUE_NAME = "WOLSender_Tray"   # 当前用户 Run 键：--tray，登录后隐藏到托盘
RUN_KEY_PS = r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"

# ---------- 路径 ----------
def is_frozen():
    return getattr(sys, "frozen", False)

def base_dir():
    if is_frozen():
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))

CONFIG_PATH = os.path.join(base_dir(), "wol_config.json")
LOG_PATH = os.path.join(base_dir(), "wol.log")
SILENT_STAMP_PATH = os.path.join(base_dir(), "wol_last_silent.txt")  # 最近一次开机静默发送的时间戳
SILENT_DEDUP_SECONDS = 600  # 双触发器(系统启动时 + 用户登录时)去重窗口：同一轮开机内只发一次 WOL

DEFAULT_CONFIG = {
    "autostart": False,   # 开机自启: 登录后自动启动到托盘 (HKCU Run --tray)
    "boot_wol": False,    # 开机发送 WOL: 系统开机时静默发送 (SYSTEM 任务 --silent)
    "delay_enabled": True,
    "delay_seconds": 45,
    "target_mac": "AA:BB:CC:DD:EE:FF",  # 占位，用户自行修改
    "broadcast_ip": "255.255.255.255",
    "port": 9,
    "send_count": 3,      # 静默模式发送次数
    "retry_interval": 3,  # 静默模式每次间隔(秒)
    # ---- 联动关机 ----
    "shutdown_link_enabled": False,
    "shutdown_target_mac": "",    # A 端联动关机目标 MAC: 接收端 B 的网卡 MAC（与 WOL 的 target_mac 独立）
    "shutdown_peer_ip": "",       # A 端可选兜底: B(接收端)的 IP（默认按 MAC 广播，不依赖 IP）
    "shutdown_port": 19009,       # A/B 两端必须一致
    "shutdown_secret": "",        # A/B 两端必须一致
    "shutdown_delay": 60,         # B 端收到信号后的关机延时(秒)
}

# ---------- 日志 ----------
def log(msg):
    try:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(f"[{ts}] {msg}\n")
    except Exception:
        pass

# ---------- 配置 ----------
def load_config():
    cfg = dict(DEFAULT_CONFIG)
    try:
        if os.path.exists(CONFIG_PATH):
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k in DEFAULT_CONFIG:
                    if k in data:
                        cfg[k] = data[k]
    except Exception as e:
        log(f"读取配置失败: {e}")
    return cfg

def save_config(cfg):
    try:
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        return True
    except Exception as e:
        log(f"保存配置失败: {e}")
        return False

# ---------- WOL 核心 ----------
def parse_mac(text):
    s = "".join(ch for ch in str(text).strip() if ch not in ":-. ")
    if len(s) != 12:
        raise ValueError("MAC 地址应为 12 位十六进制字符（如 AA:BB:CC:DD:EE:FF）")
    return bytes.fromhex(s)

def build_magic_packet(mac_bytes):
    """魔术包 = 6 字节 0xFF + 16 次重复的 MAC (共 102 字节)"""
    return b"\xff" * 6 + mac_bytes * 16

def send_wol(mac_bytes, broadcast_ip, port):
    packet = build_magic_packet(mac_bytes)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(packet, (broadcast_ip, int(port)))
    return len(packet)

# ---------- 联动关机: 信号 ----------
SHUTDOWN_MAGIC = b"WOLSHUT"
PING_MAGIC = b"WOLPING"
PONG_MAGIC = b"WOLPONG"
DISABLED_MAGIC = b"WOLDSAB"
SHUTDOWN_SERVICE_WATCH = "WOLShutdownWatch"      # A 端(发送)监测服务
SHUTDOWN_SERVICE_LISTEN = "WOLShutdownListener"  # B 端(接收)监听服务
SHUTDOWN_DEFAULT_PORT = 19009

def _make_signed(magic, secret):
    sig = hmac.new(str(secret).encode("utf-8"), magic, hashlib.sha256).digest()
    return magic + sig

def _verify_signed(data, magic, secret):
    if not secret or not isinstance(data, (bytes, bytearray)):
        return False
    if len(data) != len(magic) + 32:
        return False
    if bytes(data[:len(magic)]) != magic:
        return False
    expect = hmac.new(str(secret).encode("utf-8"), magic, hashlib.sha256).digest()
    return hmac.compare_digest(expect, bytes(data[len(magic):]))

MAC_LEN = 6

def _make_signed_mac(magic, mac_bytes, secret):
    """v2 签名包 = magic + 6 字节目标 MAC + HMAC(secret, magic+MAC)。
    通过 UDP 广播发送，收包方按「目标 MAC 是否是本机」筛选，不依赖对方 IP（IP 变化也能送达）。"""
    body = magic + bytes(mac_bytes)
    sig = hmac.new(str(secret).encode("utf-8"), body, hashlib.sha256).digest()
    return body + sig

def _verify_signed_mac(data, magic, mac_bytes, secret):
    if not secret or not isinstance(data, (bytes, bytearray)):
        return False
    if len(data) != len(magic) + MAC_LEN + 32:
        return False
    if bytes(data[:len(magic)]) != magic:
        return False
    mac = bytes(data[len(magic):len(magic) + MAC_LEN])
    if mac != bytes(mac_bytes):
        return False
    expect = hmac.new(str(secret).encode("utf-8"), magic + mac, hashlib.sha256).digest()
    return hmac.compare_digest(expect, bytes(data[len(magic) + MAC_LEN:]))

def mac_to_text(mac_bytes):
    return ":".join(f"{b:02X}" for b in bytes(mac_bytes))

def make_shutdown_packet(secret):
    """旧版关机包 = 'WOLSHUT'(7字节) + HMAC-SHA256(secret, 'WOLSHUT')(32字节) = 39 字节"""
    return _make_signed(SHUTDOWN_MAGIC, secret)

def verify_shutdown_packet(data, secret):
    return _verify_signed(data, SHUTDOWN_MAGIC, secret)

def make_shutdown_packet_mac(mac_bytes, secret):
    """v2 关机包 = 'WOLSHUT'(7) + 目标 MAC(6) + HMAC(secret, 'WOLSHUT'+MAC)(32) = 45 字节"""
    return _make_signed_mac(SHUTDOWN_MAGIC, mac_bytes, secret)

def verify_shutdown_packet_mac(data, mac_bytes, secret):
    return _verify_signed_mac(data, SHUTDOWN_MAGIC, mac_bytes, secret)

def make_ping_packet(secret):
    """连通测试请求包"""
    return _make_signed(PING_MAGIC, secret)

def verify_ping_packet(data, secret):
    return _verify_signed(data, PING_MAGIC, secret)

def make_ping_packet_mac(mac_bytes, secret):
    """v2 连通测试请求包（带目标 MAC）"""
    return _make_signed_mac(PING_MAGIC, mac_bytes, secret)

def verify_ping_packet_mac(data, mac_bytes, secret):
    return _verify_signed_mac(data, PING_MAGIC, mac_bytes, secret)

def make_pong_packet(secret):
    """连通测试应答包"""
    return _make_signed(PONG_MAGIC, secret)

def verify_pong_packet(data, secret):
    return _verify_signed(data, PONG_MAGIC, secret)

def make_pong_packet_mac(mac_bytes, secret):
    """v2 连通测试应答包（回显目标 MAC，A 端可确认回包来自目标机）"""
    return _make_signed_mac(PONG_MAGIC, mac_bytes, secret)

def verify_pong_packet_mac(data, mac_bytes, secret):
    return _verify_signed_mac(data, PONG_MAGIC, mac_bytes, secret)

def make_disabled_packet(secret):
    """B 端已收到但未启用联动时的应答包"""
    return _make_signed(DISABLED_MAGIC, secret)

def verify_disabled_packet(data, secret):
    return _verify_signed(data, DISABLED_MAGIC, secret)

def make_disabled_packet_mac(mac_bytes, secret):
    return _make_signed_mac(DISABLED_MAGIC, mac_bytes, secret)

def verify_disabled_packet_mac(data, mac_bytes, secret):
    return _verify_signed_mac(data, DISABLED_MAGIC, mac_bytes, secret)

_PLACEHOLDER_MAC = bytes.fromhex("AABBCCDDEEFF")

def _target_mac_of(cfg):
    """WOL 唤醒目标 MAC（模块二 target_mac）：仅用于 WOL 唤醒。
    未填 / 非法 / 仍是默认占位 AA:BB:CC:DD:EE:FF 时返回 None。"""
    try:
        text = str(cfg.get("target_mac", "") or "").strip()
        if not text:
            return None
        b = parse_mac(text)
        if b == _PLACEHOLDER_MAC:
            return None
        return b
    except Exception:
        return None

def _shutdown_mac_of(cfg):
    """关机联动目标 MAC：独立字段 shutdown_target_mac（= 接收端 B 的网卡 MAC），与 WOL 的 target_mac 分开。
    未填 / 非法 / 仍是默认占位 AA:BB:CC:DD:EE:FF 时返回 None。"""
    try:
        text = str(cfg.get("shutdown_target_mac", "") or "").strip()
        if not text:
            return None
        b = parse_mac(text)
        if b == _PLACEHOLDER_MAC:
            return None
        return b
    except Exception:
        return None

def _peer_ip_of(cfg):
    return str(cfg.get("shutdown_peer_ip", "") or "").strip()

def _broadcast_addr_of(cfg):
    try:
        addr = str(cfg.get("broadcast_ip", "") or "").strip()
    except Exception:
        addr = ""
    return addr or "255.255.255.255"

def _shutdown_port_of(cfg):
    try:
        return int(cfg.get("shutdown_port", SHUTDOWN_DEFAULT_PORT))
    except Exception:
        return SHUTDOWN_DEFAULT_PORT

def local_macs():
    """枚举本机网卡 MAC（6 字节列表），供接收端按 MAC 匹配广播包"""
    macs = []
    def _add(b):
        try:
            b = bytes(b)
        except Exception:
            return
        if len(b) == 6 and b not in macs:
            macs.append(b)
    try:
        node = int(uuid.getnode()).to_bytes(6, "big")
        # uuid.getnode 取不到真实 MAC 时会伪造（组播位 0x01 置位），过滤掉
        if not (node[0] & 0x01):
            _add(node)
    except Exception:
        pass
    try:
        # 注意：getmac 在中文系统输出 GBK，这里按字节取（MAC 是 ASCII），避免解码异常
        r = subprocess.run(["getmac", "/fo", "csv", "/nh"], capture_output=True, timeout=10)
        for line in (r.stdout or b"").splitlines():
            m = re.search(rb"([0-9A-Fa-f]{2}(?:[-:][0-9A-Fa-f]{2}){5})", line)
            if m:
                _add(bytes.fromhex(m.group(1).decode("ascii").replace("-", "").replace(":", "")))
    except Exception:
        pass
    return macs


def probe_peer(cfg, attempts=3, timeout=1.5):
    """测试到 B 端监听服务的 UDP 连通性: 发 PING 等 PONG。返回 (ok, detail)
    与关机信号同一路径：有目标 MAC 时按 MAC 广播(填了对方 IP 则同时单播)，否则旧版按 IP 单播。"""
    secret = str(cfg.get("shutdown_secret", "") or "").strip()
    peer = _peer_ip_of(cfg)
    port = _shutdown_port_of(cfg)
    bcast = _broadcast_addr_of(cfg)
    mac = _shutdown_mac_of(cfg)
    if not secret or (mac is None and not peer):
        msg = "请先填写「密钥」和「联动目标 MAC(B)」（或「对方 IP」）"
        log(f"连通测试失败: {msg}")
        return False, msg
    if mac is not None:
        pkt = make_ping_packet_mac(mac, secret)
        dests = [(bcast, port)]
        if peer:
            dests.append((peer, port))
        desc = f"MAC {mac_to_text(mac)}"
    else:
        pkt = make_ping_packet(secret)
        dests = [(peer, port)]
        desc = f"{peer}:{port}"
    total = max(1, int(attempts))
    window = max(0.2, float(timeout))
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            except Exception:
                pass
            for i in range(total):
                t0 = time.time()
                for d in dests:
                    try:
                        s.sendto(pkt, d)
                    except Exception as e:
                        log(f"连通测试第{i+1}次发送失败({d[0]}:{d[1]}): {e}")
                deadline = t0 + window
                while True:
                    remain = deadline - time.time()
                    if remain <= 0:
                        break
                    s.settimeout(max(0.15, remain))
                    try:
                        data, addr = s.recvfrom(2048)
                    except socket.timeout:
                        break
                    except OSError:
                        break
                    if mac is not None and verify_pong_packet_mac(data, mac, secret):
                        ms = max(1, int((time.time() - t0) * 1000))
                        msg = f"连通正常: 目标 {desc} 回复 ({ms} ms，来自 {addr[0]}:{addr[1]})"
                        log("连通测试通过: " + msg)
                        return True, msg
                    if verify_pong_packet(data, secret):
                        ms = max(1, int((time.time() - t0) * 1000))
                        msg = f"连通正常: {addr[0]}:{addr[1]} 回复 ({ms} ms)"
                        log("连通测试通过: " + msg)
                        return True, msg
                    disabled = ((mac is not None and verify_disabled_packet_mac(data, mac, secret))
                                or verify_disabled_packet(data, secret))
                    if disabled:
                        msg = f"已连到对方 {addr[0]}:{addr[1]}，但对方未启用「启用关机联动」"
                        log("连通测试: " + msg)
                        return False, msg
                    log(f"连通测试第{i+1}次: 收到非预期回复 来自 {addr[0]}:{addr[1]}")
                log(f"连通测试第{i+1}次: 超时（目标 {desc}）")
        msg = (f"连通失败: 目标 {desc} 无有效回复。"
               f"请检查: B 端监听服务是否运行 / 防火墙放行 UDP {port} / 两端密钥一致 / 同一局域网")
        log("连通测试失败: " + msg)
        return False, msg
    except Exception as e:
        msg = f"连通测试异常: {e}"
        log(msg)
        return False, msg


def send_shutdown_signal(cfg, attempts=3):
    """A 端向 B 端发关机信号。
    优先「按 MAC 广播」：UDP 广播(广播地址:端口) 带 6 字节目标 MAC，不依赖对方 IP；
    填了「对方 IP」时同时向该 IP 单播同一包兜底；无可用的目标 MAC 时退回旧版按 IP 单播。"""
    secret = str(cfg.get("shutdown_secret", "") or "").strip()
    peer = _peer_ip_of(cfg)
    port = _shutdown_port_of(cfg)
    bcast = _broadcast_addr_of(cfg)
    mac = _shutdown_mac_of(cfg)
    if not secret or (mac is None and not peer):
        log("关机信号未发送: 缺少密钥，且既没有可用的目标 MAC(B) 也没有对方 IP")
        return False
    total = max(1, int(attempts))
    sent = 0
    for _ in range(total):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                except Exception:
                    pass
                if mac is not None:
                    pkt = make_shutdown_packet_mac(mac, secret)
                    ok_one = False
                    try:
                        s.sendto(pkt, (bcast, port))
                        ok_one = True
                    except Exception as e:
                        log(f"关机信号广播发送失败: {e}")
                    if peer:
                        try:
                            s.sendto(pkt, (peer, port))
                            ok_one = True
                        except Exception as e:
                            log(f"关机信号单播兜底失败: {e}")
                    if ok_one:
                        sent += 1
                else:
                    pkt = make_shutdown_packet(secret)
                    s.sendto(pkt, (peer, port))
                    sent += 1
        except Exception as e:
            log(f"关机信号发送失败: {e}")
    ok = sent > 0
    if mac is not None:
        target = f"MAC {mac_to_text(mac)}（广播 {bcast}:{port}" + (f"，单播 {peer}:{port}" if peer else "") + "）"
    else:
        target = f"{peer}:{port}（IP 单播）"
    log(f"关机信号{'已发送' if ok else '发送失败'}: 目标 {target} x{sent}")
    return ok

_wevtapi = None
def _query_recent_1074_xml():
    """进程内调用 Windows 事件日志 API(wevtapi.dll) 查询最近一条 1074 事件 XML。
    不创建子进程——关机/注销期间新起 wevtutil.exe 会因 0xc0000142 弹错并阻塞关机通知"""
    global _wevtapi
    if _wevtapi is None:
        lib = ctypes.WinDLL("wevtapi.dll")
        lib.EvtQuery.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        lib.EvtQuery.restype = ctypes.c_void_p
        lib.EvtNext.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
                                wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        lib.EvtNext.restype = wintypes.BOOL
        lib.EvtRender.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                                  ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD)]
        lib.EvtRender.restype = wintypes.BOOL
        lib.EvtClose.argtypes = [ctypes.c_void_p]
        lib.EvtClose.restype = wintypes.BOOL
        _wevtapi = lib
    # EvtQueryChannelPath(1) | EvtQueryReverseDirection(0x200)
    res = _wevtapi.EvtQuery(None, "System", "*[System[(EventID=1074)]]", 0x1 | 0x200)
    if not res:
        return ""
    try:
        ev = ctypes.c_void_p()
        cnt = wintypes.DWORD(0)
        if not _wevtapi.EvtNext(res, 1, ctypes.byref(ev), 0, 0, ctypes.byref(cnt)) or not cnt.value or not ev.value:
            return ""
        try:
            used = wintypes.DWORD(0)
            props = wintypes.DWORD(0)
            # EvtRenderEventXml(1)；先取所需字节数
            _wevtapi.EvtRender(None, ev, 1, 0, None, ctypes.byref(used), ctypes.byref(props))
            if used.value <= 2:
                return ""
            buf = ctypes.create_unicode_buffer(used.value // 2 + 1)
            if not _wevtapi.EvtRender(None, ev, 1, used.value, ctypes.cast(buf, ctypes.c_void_p),
                                      ctypes.byref(used), ctypes.byref(props)):
                return ""
            return buf.value
        finally:
            _wevtapi.EvtClose(ev)
    finally:
        _wevtapi.EvtClose(res)

def recent_1074_is_restart():
    """看系统日志最近的 1074 关机事件(3 分钟窗口):True=重启(不联动),False=关机/无记录"""
    try:
        raw = _query_recent_1074_xml()
        if not raw:
            return False
        m_time = re.search(r"SystemTime='([^']+)'", raw)
        if m_time:
            try:
                ts = datetime.strptime(m_time.group(1)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
                if (datetime.now(timezone.utc) - ts).total_seconds() > 180:
                    return False  # 不是本次关机事件
            except Exception:
                pass
        m_val = re.search(r"Name=['\"]param5['\"]>([^<]*)<", raw)
        val = (m_val.group(1) if m_val else "").strip()
        return ("重启" in val) or ("restart" in val.lower())
    except Exception as e:
        log(f"读取 1074 事件失败: {e}")
        return False  # 判断不了时按关机处理

def local_shutdown(cfg):
    """B 端收到有效信号后执行本机关机(带延时, 期间可 shutdown /a 取消)"""
    try:
        delay = int(cfg.get("shutdown_delay", 60))
    except Exception:
        delay = 60
    try:
        subprocess.run(["shutdown", "/s", "/t", str(delay), "/c", "WOL 联动关机"],
                       capture_output=True, timeout=15)
        log(f"已发起本机关机: shutdown /s /t {delay} (期间可 shutdown /a 取消)")
        return True
    except Exception as e:
        log(f"发起关机失败: {e}")
        return False

# ---------- 权限与计划任务 ----------
def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False

def script_path():
    return os.path.abspath(__file__)

def run_powershell(script):
    """以 UTF-16LE+base64 编码执行 PowerShell 脚本，规避命令行引号与中文路径转义问题"""
    try:
        encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
        cmd = ["powershell", "-NoProfile", "-NonInteractive",
               "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30,
                           encoding=("mbcs" if os.name == "nt" else "utf-8"),
                           errors="replace")
        return r.returncode == 0, (r.stdout or "").strip(), (r.stderr or "").strip()
    except Exception as e:
        return False, "", str(e)

def task_exists():
    """查询计划任务是否存在（用 cmdlet，避免 schtasks 的 /RL 坑）"""
    ps = (
        f"$t = Get-ScheduledTask -TaskName '{TASK_NAME}' -ErrorAction SilentlyContinue\n"
        "if ($t) { Write-Output 'YES' } else { Write-Output 'NO' }"
    )
    ok, out, err = run_powershell(ps)
    return ok and "YES" in out

def _tray_run_command():
    """用户登录自启项的命令行：exe --tray（源码运行时带脚本路径）"""
    if is_frozen():
        return f'"{sys.executable}" --tray'
    return f'"{sys.executable}" "{script_path()}" --tray'

def _run_key_exists():
    ps = (
        f"$v = (Get-ItemProperty -Path '{RUN_KEY_PS}' -Name '{RUN_VALUE_NAME}' "
        "-ErrorAction SilentlyContinue)." + RUN_VALUE_NAME + "\n"
        "if ($v) { Write-Output 'YES' } else { Write-Output 'NO' }\n"
    )
    ok, out, err = run_powershell(ps)
    return ok and "YES" in out

def autostart_actual_states():
    """一次查询两项真实状态: 开机自启(Run 键) / 开机发送 WOL(SYSTEM 任务)
    每项 True / False / None(查询失败无法判断)"""
    ps = (
        "$ErrorActionPreference = 'SilentlyContinue'\n"
        f"$r = (Get-ItemProperty -Path '{RUN_KEY_PS}' -Name '{RUN_VALUE_NAME}')." + RUN_VALUE_NAME + "\n"
        f"$t = Get-ScheduledTask -TaskName '{TASK_NAME}'\n"
        "if ($r) { Write-Output 'TRAY_ON' } else { Write-Output 'TRAY_OFF' }\n"
        "if ($t) { Write-Output 'TASK_ON' } else { Write-Output 'TASK_OFF' }\n"
    )
    ok, out, err = run_powershell(ps)
    if not ok:
        return {"tray": None, "boot_wol": None}
    return {
        "tray": True if "TRAY_ON" in out else (False if "TRAY_OFF" in out else None),
        "boot_wol": True if "TASK_ON" in out else (False if "TASK_OFF" in out else None),
    }

def set_autostart(enable):
    """注册/注销「开机自启」（当前用户登录项 HKCU Run: exe --tray，登录后隐藏到托盘），返回 (ok, msg)"""
    if not is_admin():
        return False, "需要管理员权限"
    try:
        if enable:
            cmd_val = _tray_run_command().replace("'", "''")
            ps_run = (
                "$ErrorActionPreference = 'Stop'\n"
                "try {\n"
                f"Set-ItemProperty -Path '{RUN_KEY_PS}' -Name '{RUN_VALUE_NAME}' "
                f"-Value '{cmd_val}' -Type String\n"
                "Write-Output 'OK'\n"
                "} catch { Write-Output ('ERR:' + $_.Exception.Message) }\n"
            )
            ok, out, err = run_powershell(ps_run)
            if not (ok and "OK" in out):
                return False, "注册失败(登录项): " + (out or err).strip()
            return True, "已开启开机自启（登录后自动隐藏到托盘）"
        else:
            ps_run = (
                f"Remove-ItemProperty -Path '{RUN_KEY_PS}' -Name '{RUN_VALUE_NAME}' "
                "-ErrorAction SilentlyContinue\n"
                "Write-Output 'OK'\n"
            )
            ok, out, err = run_powershell(ps_run)
            if not (ok and "OK" in out):
                return False, "注销失败(登录项): " + (out or err).strip()
            return True, "已关闭开机自启"
    except Exception as e:
        return False, f"操作失败: {e}"

def set_boot_wol(enable):
    """注册/注销「开机发送 WOL」（SYSTEM 计划任务 WOLSender_AutoStart: exe --silent），返回 (ok, msg)"""
    if not is_admin():
        return False, "需要管理员权限"
    try:
        if enable:
            if is_frozen():
                execute = sys.executable
                argument = "--silent"
            else:
                execute = sys.executable
                argument = f'"{script_path()}" --silent'
            # 单引号内的路径：把内部单引号翻倍转义
            ex = execute.replace("'", "''")
            arg = argument.replace("'", "''")
            ps_task = (
                "$ErrorActionPreference = 'Stop'\n"
                "try {\n"
                f"$action = New-ScheduledTaskAction -Execute '{ex}' -Argument '{arg}'\n"
                "$trigger = New-ScheduledTaskTrigger -AtStartup\n"
                "$trigger2 = New-ScheduledTaskTrigger -AtLogOn\n"
                "$triggers = @($trigger, $trigger2)\n"
                "$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries\n"
                "$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' "
                "-LogonType ServiceAccount -RunLevel Highest\n"
                f"Register-ScheduledTask -TaskName '{TASK_NAME}' -Action $action "
                "-Trigger $triggers -Settings $settings -Principal $principal -Force | Out-Null\n"
                "Write-Output 'OK'\n"
                "} catch { Write-Output ('ERR:' + $_.Exception.Message) }\n"
            )
            ok, out, err = run_powershell(ps_task)
            if not (ok and "OK" in out):
                return False, "注册失败(开机任务): " + (out or err).strip()
            return True, "已开启开机发送 WOL（系统开机 / 用户登录时自动发送）"
        else:
            ps_task = (
                "$ErrorActionPreference = 'Stop'\n"
                "try {\n"
                f"$t = Get-ScheduledTask -TaskName '{TASK_NAME}' -ErrorAction SilentlyContinue\n"
                f"if ($t) {{ Unregister-ScheduledTask -TaskName '{TASK_NAME}' -Confirm:$false }}\n"
                "Write-Output 'OK'\n"
                "} catch { Write-Output ('ERR:' + $_.Exception.Message) }\n"
            )
            ok, out, err = run_powershell(ps_task)
            if not (ok and "OK" in out):
                return False, "注销失败(开机任务): " + (out or err).strip()
            return True, "已关闭开机发送 WOL"
    except Exception as e:
        return False, f"操作失败: {e}"

def run_elevated(flag):
    """以管理员权限启动自身执行 --enable/disable-autostart、--enable/disable-bootwol 等内部参数"""
    try:
        if is_frozen():
            ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, flag, None, 0)
        else:
            params = f'"{script_path()}" {flag}'
            ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 0)
        return ret > 32
    except Exception:
        return False

# ---------- Windows 服务 (ctypes 直调 advapi32, 不依赖 pywin32) ----------
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

SERVICE_WIN32_OWN_PROCESS = 0x10
SERVICE_STOPPED = 1
SERVICE_STOP_PENDING = 3
SERVICE_RUNNING = 4
SERVICE_ACCEPT_STOP = 0x1
SERVICE_ACCEPT_SHUTDOWN = 0x4
SERVICE_CONTROL_STOP = 1
SERVICE_CONTROL_INTERROGATE = 4
SERVICE_CONTROL_SHUTDOWN = 5

class _SERVICE_STATUS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwCurrentState", wintypes.DWORD),
        ("dwControlsAccepted", wintypes.DWORD),
        ("dwWin32ExitCode", wintypes.DWORD),
        ("dwServiceSpecificExitCode", wintypes.DWORD),
        ("dwCheckPoint", wintypes.DWORD),
        ("dwWaitHint", wintypes.DWORD),
    ]

_SERVICE_MAIN_FUNC = ctypes.WINFUNCTYPE(None, wintypes.DWORD, ctypes.c_void_p)
_HANDLER_FUNC = ctypes.WINFUNCTYPE(wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                                    ctypes.c_void_p, ctypes.c_void_p)

class _SERVICE_TABLE_ENTRY(ctypes.Structure):
    _fields_ = [
        ("lpServiceName", ctypes.c_wchar_p),
        ("lpServiceProc", _SERVICE_MAIN_FUNC),
    ]

advapi32.StartServiceCtrlDispatcherW.argtypes = [ctypes.POINTER(_SERVICE_TABLE_ENTRY)]
advapi32.StartServiceCtrlDispatcherW.restype = wintypes.BOOL
advapi32.RegisterServiceCtrlHandlerExW.argtypes = [wintypes.LPCWSTR, _HANDLER_FUNC, ctypes.c_void_p]
advapi32.RegisterServiceCtrlHandlerExW.restype = wintypes.HANDLE
advapi32.SetServiceStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(_SERVICE_STATUS)]
advapi32.SetServiceStatus.restype = wintypes.BOOL

def _run_service(service_name, on_shutdown=None, main_loop=None):
    """运行一个 Windows 服务:注册 handler,报告 RUNNING,执行可选主循环,处理 STOP/SHUTDOWN"""
    handle_box = [None]
    stop_event = threading.Event()

    def report(state, accepted=0):
        st = _SERVICE_STATUS()
        st.dwServiceType = SERVICE_WIN32_OWN_PROCESS
        st.dwCurrentState = state
        st.dwControlsAccepted = accepted
        st.dwWin32ExitCode = 0
        st.dwServiceSpecificExitCode = 0
        st.dwCheckPoint = 0
        st.dwWaitHint = 0
        if handle_box[0]:
            advapi32.SetServiceStatus(handle_box[0], ctypes.byref(st))

    def handler(control, event_type, event_data, context):
        if control == SERVICE_CONTROL_STOP:
            report(SERVICE_STOP_PENDING, 0)
            stop_event.set()
        elif control == SERVICE_CONTROL_SHUTDOWN:
            if on_shutdown is not None:
                try:
                    on_shutdown()
                except Exception as exc:
                    log(f"关机处理异常: {exc}")
            stop_event.set()
        return 0

    handler_ref = _HANDLER_FUNC(handler)

    def service_main(argc, argv):
        handle_box[0] = advapi32.RegisterServiceCtrlHandlerExW(service_name, handler_ref, None)
        if not handle_box[0]:
            return
        report(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
        log(f"服务已启动: {service_name}")
        try:
            if main_loop is not None:
                main_loop(stop_event)
            else:
                stop_event.wait()
        except Exception as exc:
            log(f"服务主循环异常: {exc}")
        finally:
            report(SERVICE_STOPPED)

    main_ref = _SERVICE_MAIN_FUNC(service_main)

    table = (_SERVICE_TABLE_ENTRY * 2)()
    table[0].lpServiceName = service_name
    table[0].lpServiceProc = main_ref
    advapi32.StartServiceCtrlDispatcherW(table)
    return 0

def _watch_on_shutdown():
    """A 端收到系统关机通知:区分关机/重启,发 UDP 关机信号给 B"""
    log("收到系统关机通知")
    if recent_1074_is_restart():
        log("最近关机事件为重启,跳过联动关机")
        return
    cfg = load_config()
    if not bool(cfg.get("shutdown_link_enabled")):
        log("联动关机未启用,跳过")
        return
    send_shutdown_signal(cfg)

def _listen_main_loop(stop_event):
    """B 端监听 UDP:收到有效关机包 -> 本机关机。
    兼容两种包：v2 = magic + 目标 MAC(6) + HMAC（按 MAC 匹配本机，可广播送达，不依赖 IP）；
    v1 = magic + HMAC（旧版按 IP 单播）。"""
    cfg = load_config()
    port = _shutdown_port_of(cfg)
    macs = local_macs()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", port))
        sock.settimeout(1.0)
        if macs:
            log(f"关机监听服务已就绪, UDP 端口 {port}, 本机 MAC: {', '.join(mac_to_text(m) for m in macs)}")
        else:
            log(f"关机监听服务已就绪, UDP 端口 {port}（未能枚举本机 MAC，只能接收旧版按 IP 的包）")
        last_trigger = 0.0
        while not stop_event.is_set():
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            cfg = load_config()
            secret = str(cfg.get("shutdown_secret", ""))
            enabled = bool(cfg.get("shutdown_link_enabled"))
            # 先处理连通测试包（无论联动是否启用都回复，便于定位问题）
            ping_mac = None
            for m in macs:
                if verify_ping_packet_mac(data, m, secret):
                    ping_mac = m
                    break
            if ping_mac is not None:
                if enabled:
                    sock.sendto(make_pong_packet_mac(ping_mac, secret), addr)
                    log(f"收到连通测试包(按MAC), 已回复 {addr[0]}:{addr[1]}")
                else:
                    sock.sendto(make_disabled_packet_mac(ping_mac, secret), addr)
                    log(f"收到连通测试包(按MAC)但联动未启用, 已回复(未启用) {addr[0]}:{addr[1]}")
                continue
            if verify_ping_packet(data, secret):
                if enabled:
                    sock.sendto(make_pong_packet(secret), addr)
                    log(f"收到连通测试包, 已回复 {addr[0]}:{addr[1]}")
                else:
                    sock.sendto(make_disabled_packet(secret), addr)
                    log(f"收到连通测试包但联动未启用, 已回复(未启用) {addr[0]}:{addr[1]}")
                continue
            # 关机包：v2 按目标 MAC 匹配（广播可达），v1 旧版兼容
            shut_mac = None
            for m in macs:
                if verify_shutdown_packet_mac(data, m, secret):
                    shut_mac = m
                    break
            legacy_ok = verify_shutdown_packet(data, secret)
            if not enabled:
                if shut_mac is not None or legacy_ok:
                    log(f"收到关机包但联动未启用,忽略 {addr[0]}")
                continue
            if shut_mac is None and not legacy_ok:
                log(f"收到无效关机包(密钥不符或非本机目标),忽略 {addr[0]}:{addr[1]}")
                continue
            now = time.time()
            if now - last_trigger < 120:
                log(f"重复关机信号,忽略 {addr[0]}")
                continue
            last_trigger = now
            if shut_mac is not None:
                log(f"收到有效关机信号(目标 MAC {mac_to_text(shut_mac)}) 来自 {addr[0]}:{addr[1]}")
            else:
                log(f"收到有效关机信号(旧版按IP) 来自 {addr[0]}:{addr[1]}")
            local_shutdown(cfg)
    finally:
        try:
            sock.close()
        except Exception:
            pass

def run_shutdown_watch_service():
    _run_service(SHUTDOWN_SERVICE_WATCH, on_shutdown=_watch_on_shutdown)

def run_shutdown_listen_service():
    _run_service(SHUTDOWN_SERVICE_LISTEN, main_loop=_listen_main_loop)

def _ps_sq(s):
    return str(s).replace("'", "''")

def install_shutdown_service(kind):
    """安装并启动联动服务; kind='watch'(发送端A) 或 'listen'(接收端B)。需管理员权限"""
    if not is_admin():
        return False, "需要管理员权限"
    if kind not in ("watch", "listen"):
        return False, "未知的服务类型"
    service_name = SHUTDOWN_SERVICE_WATCH if kind == "watch" else SHUTDOWN_SERVICE_LISTEN
    service_arg = "--shutdown-watch-service" if kind == "watch" else "--shutdown-listen-service"
    display_name = "WOL 联动关机-发送端(A)" if kind == "watch" else "WOL 联动关机-接收端(B)"
    if is_frozen():
        bin_path = f'"{sys.executable}" {service_arg}'
    else:
        bin_path = f'"{sys.executable}" "{script_path()}" {service_arg}'
    cfg = load_config()
    try:
        port = int(cfg.get("shutdown_port", SHUTDOWN_DEFAULT_PORT))
    except Exception:
        port = SHUTDOWN_DEFAULT_PORT
    fw_block = ""
    if kind == "listen":
        fw_block = (
            f"$fwName = 'WOLShutdownListener_UDP{port}'\n"
            "$oldFw = Get-NetFirewallRule -DisplayName $fwName -ErrorAction SilentlyContinue\n"
            "if ($oldFw) { $oldFw | Remove-NetFirewallRule -ErrorAction SilentlyContinue }\n"
            f"New-NetFirewallRule -DisplayName $fwName -Direction Inbound -Protocol UDP "
            f"-LocalPort {port} -Action Allow -Profile Any | Out-Null\n"
        )
    ps = (
        "$ErrorActionPreference = 'Stop'\n"
        "try {\n"
        f"$name = '{_ps_sq(service_name)}'\n"
        f"$bin = '{_ps_sq(bin_path)}'\n"
        f"$disp = '{_ps_sq(display_name)}'\n"
        "$old = Get-Service -Name $name -ErrorAction SilentlyContinue\n"
        "if ($old) {\n"
        "  Stop-Service -Name $name -Force -ErrorAction SilentlyContinue\n"
        "  Start-Sleep -Milliseconds 500\n"
        "  $wmi = Get-WmiObject -Class Win32_Service -Filter \"Name='$name'\" -ErrorAction SilentlyContinue\n"
        "  if ($wmi) { $wmi.Delete() | Out-Null }\n"
        "  Start-Sleep -Milliseconds 800\n"
        "}\n"
        "$s = $null\n"
        "for ($i = 0; $i -lt 6; $i++) {\n"
        "  try { $s = New-Service -Name $name -BinaryPathName $bin -DisplayName $disp -StartupType Automatic; break }\n"
        "  catch { Start-Sleep -Milliseconds 800 }\n"
        "}\n"
        "if (-not $s) { throw '服务创建失败' }\n"
        + fw_block +
        "Start-Service -Name $name\n"
        "Write-Output 'OK'\n"
        "} catch { Write-Output ('ERR:' + $_.Exception.Message) }\n"
    )
    ok, out, err = run_powershell(ps)
    if ok and "OK" in out:
        return True, ("已安装并启动 发送端(A) 监测服务" if kind == "watch"
                      else "已安装并启动 接收端(B) 监听服务")
    return False, "安装失败: " + (out or err).strip()

def stop_shutdown_services():
    """停止正在运行的发送端/接收端联动服务（不卸载，保留服务登记与防火墙规则）。需管理员权限"""
    if not is_admin():
        return False, "需要管理员权限"
    ps = (
        "$ErrorActionPreference = 'SilentlyContinue'\n"
        "foreach ($n in @('WOLShutdownWatch','WOLShutdownListener')) {\n"
        "  $s = Get-Service -Name $n -ErrorAction SilentlyContinue\n"
        "  if ($s -and $s.Status -ne 'Stopped') {\n"
        "    Stop-Service -Name $n -Force -ErrorAction SilentlyContinue\n"
        "  }\n"
        "}\n"
        "Write-Output 'OK'\n"
    )
    ok, out, err = run_powershell(ps)
    if ok and "OK" in out:
        return True, "已停止联动后台服务"
    return False, "停止服务失败: " + (out or err).strip()

def uninstall_shutdown_services():
    """卸载发送端/接收端联动服务并移除 B 端防火墙规则。需管理员权限"""
    if not is_admin():
        return False, "需要管理员权限"
    ps = (
        "$ErrorActionPreference = 'SilentlyContinue'\n"
        "$names = @('WOLShutdownWatch','WOLShutdownListener')\n"
        "foreach ($name in $names) {\n"
        "  $old = Get-Service -Name $name -ErrorAction SilentlyContinue\n"
        "  if ($old) {\n"
        "    Stop-Service -Name $name -Force -ErrorAction SilentlyContinue\n"
        "    Start-Sleep -Milliseconds 500\n"
        "    $wmi = Get-WmiObject -Class Win32_Service -Filter \"Name='$name'\" -ErrorAction SilentlyContinue\n"
        "    if ($wmi) { $wmi.Delete() | Out-Null }\n"
        "  }\n"
        "}\n"
        "$fw = Get-NetFirewallRule -DisplayName 'WOLShutdownListener_UDP*' -ErrorAction SilentlyContinue\n"
        "if ($fw) { $fw | Remove-NetFirewallRule -ErrorAction SilentlyContinue }\n"
        "Write-Output 'OK'\n"
    )
    ok, out, err = run_powershell(ps)
    if ok and "OK" in out:
        return True, "已卸载联动关机服务"
    return False, "卸载失败: " + (out or err).strip()

def query_shutdown_services():
    """查询两个联动服务状态, 返回 {'watch': 'Running'/'Stopped'/'Missing', 'listen': ...}"""
    ps = (
        "foreach ($n in @('WOLShutdownWatch','WOLShutdownListener')) {\n"
        "  $s = Get-Service -Name $n -ErrorAction SilentlyContinue\n"
        "  if ($s) { Write-Output ($n + ':' + $s.Status) } else { Write-Output ($n + ':Missing') }\n"
        "}"
    )
    ok, out, err = run_powershell(ps)
    res = {}
    for line in (out or "").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            res[k.strip()] = v.strip()
    return {
        "watch": res.get(SHUTDOWN_SERVICE_WATCH, "Missing"),
        "listen": res.get(SHUTDOWN_SERVICE_LISTEN, "Missing"),
    }

def start_shutdown_services():
    """启动已登记但处于停止状态的联动服务（不重新安装、不改服务登记与配置）。需管理员权限"""
    if not is_admin():
        return False, "需要管理员权限"
    ps = (
        "$ErrorActionPreference = 'SilentlyContinue'\n"
        "foreach ($n in @('WOLShutdownWatch','WOLShutdownListener')) {\n"
        "  $s = Get-Service -Name $n -ErrorAction SilentlyContinue\n"
        "  if ($s -and $s.Status -ne 'Running') { Start-Service -Name $n -ErrorAction SilentlyContinue }\n"
        "}\n"
        "Start-Sleep -Milliseconds 600\n"
        "foreach ($n in @('WOLShutdownWatch','WOLShutdownListener')) {\n"
        "  $s = Get-Service -Name $n -ErrorAction SilentlyContinue\n"
        "  if ($s) { Write-Output ($n + ':' + $s.Status) }\n"
        "}\n"
        "Write-Output 'DONE'\n"
    )
    ok, out, err = run_powershell(ps)
    text = out or ""
    states = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            states[k.strip()] = v.strip()
    labels = ((SHUTDOWN_SERVICE_WATCH, "发送端(A)"), (SHUTDOWN_SERVICE_LISTEN, "接收端(B)"))
    running = [label for name, label in labels if states.get(name, "").lower() == "running"]
    not_running = [name for name, st in states.items() if st.lower() != "running"]
    if "DONE" in text and not not_running:
        if running:
            return True, "已启动联动服务: " + "、".join(running)
        return True, "没有需要启动的联动服务（均未安装或已在运行）"
    return False, "启动联动服务失败: " + (text or err or "").strip()[:200]

# ---------- 运行模式 ----------
def do_silent(on_log=None):
    """开机静默模式：可选延时后发送多次，不弹窗。on_log(str) 可选回调（托盘模式刷新状态用）"""
    def emit(msg):
        log(msg)
        if on_log is not None:
            try:
                on_log(msg)
            except Exception:
                pass
    cfg = load_config()
    if not cfg.get("boot_wol", False):
        emit("开机发送 WOL 未启用，跳过（--silent）")
        return True
    # 任务双触发器（系统启动时 + 用户登录时）：同一轮开机内只发送一次，避免登录时重复发 WOL
    now_ts = time.time()
    prev_ts = 0.0
    try:
        with open(SILENT_STAMP_PATH, "r", encoding="utf-8") as f:
            prev_ts = float((f.read() or "0").strip() or 0)
    except Exception:
        prev_ts = 0.0
    if prev_ts and (now_ts - prev_ts) < SILENT_DEDUP_SECONDS:
        emit(f"本轮已发送过 WOL（{int(now_ts - prev_ts)} 秒前），跳过本次触发（登录补发去重）")
        return True
    if cfg.get("delay_enabled"):
        try:
            d = int(cfg.get("delay_seconds", 45))
        except Exception:
            d = 45
        emit(f"静默模式：延时 {d} 秒后发送")
        time.sleep(max(0, d))
    else:
        emit("静默模式：立即发送")
    try:
        mac = parse_mac(cfg["target_mac"])
        ip = str(cfg["broadcast_ip"])
        port = int(cfg["port"])
        count = int(cfg.get("send_count", 3))
        interval = int(cfg.get("retry_interval", 3))
        for i in range(count):
            n = send_wol(mac, ip, port)
            emit(f"已发送 WOL 包({n}字节) 第{i+1}/{count}次 -> {ip}:{port}")
            if i < count - 1:
                time.sleep(max(0, interval))
        try:
            with open(SILENT_STAMP_PATH, "w", encoding="utf-8") as f:
                f.write(str(time.time()))
        except Exception:
            pass
        return True
    except Exception as e:
        emit(f"静默发送失败: {e}")
        return False

def selftest():
    """纯逻辑自检，不改动系统状态"""
    mac = parse_mac("AA:BB:CC:DD:EE:FF")
    pkt = build_magic_packet(mac)
    assert len(pkt) == 102, f"包长度错误: {len(pkt)}"
    assert pkt[:6] == b"\xff" * 6, "前导字节错误"
    assert pkt[6:] == mac * 16, "MAC 重复段错误"
    cfg = load_config()
    assert isinstance(cfg, dict) and "target_mac" in cfg, "配置读取失败"
    # 验证 PowerShell 注册脚本可正确构造且能被 EncodedCommand 编码（不实际注册）
    encoded = base64.b64encode(
        "$action = New-ScheduledTaskAction -Execute 'x.exe' -Argument '--silent'\n"
        "$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest".encode("utf-16le")
    ).decode("ascii")
    assert encoded and base64.b64decode(encoded).decode("utf-16le").find("Register") == -1, \
        "编码自检异常"
    # 会话结束决策：注销优先(lParam 带 ENDSESSION_LOGOFF) / 重启 / 关机
    assert session_end_decision(ENDSESSION_LOGOFF, False) == "logoff"
    assert session_end_decision(ENDSESSION_LOGOFF | 0x1, True) == "logoff"
    assert session_end_decision(0, True) == "restart"
    assert session_end_decision(0, False) == "shutdown"
    assert session_end_decision(1, False) == "shutdown"
    # 关机信号包: magic(7) + HMAC(32) = 39 字节, 正确密钥通过, 错误密钥/坏包拒绝
    sp = make_shutdown_packet("s3cret")
    assert len(sp) == len(SHUTDOWN_MAGIC) + 32, len(sp)
    assert verify_shutdown_packet(sp, "s3cret")
    assert not verify_shutdown_packet(sp, "wrong")
    assert not verify_shutdown_packet(b"bad", "s3cret")
    # 连通测试包: ping/pong/未启用 应答，各自魔数互不混淆，错误密钥拒绝
    ping = make_ping_packet("s3cret")
    pong = make_pong_packet("s3cret")
    dis = make_disabled_packet("s3cret")
    assert len(ping) == len(PING_MAGIC) + 32, len(ping)
    assert verify_ping_packet(ping, "s3cret") and not verify_ping_packet(ping, "wrong")
    assert verify_pong_packet(pong, "s3cret") and not verify_pong_packet(ping, "s3cret")
    assert verify_disabled_packet(dis, "s3cret") and not verify_disabled_packet(pong, "s3cret")
    assert not verify_shutdown_packet(ping, "s3cret") and not verify_ping_packet(sp, "s3cret")
    # v2 包（带 6 字节目标 MAC）：magic(7)+MAC(6)+HMAC(32)=45 字节；只接受 MAC 匹配且密钥正确的包
    m1 = parse_mac("B0:82:E2:A4:A5:70")
    m2 = parse_mac("34:5A:60:AF:1F:DF")
    sp2 = make_shutdown_packet_mac(m1, "s3cret")
    assert len(sp2) == len(SHUTDOWN_MAGIC) + 6 + 32 == 45, len(sp2)
    assert verify_shutdown_packet_mac(sp2, m1, "s3cret")
    assert not verify_shutdown_packet_mac(sp2, m2, "s3cret")      # 非本机 MAC 拒绝
    assert not verify_shutdown_packet_mac(sp2, m1, "wrong")      # 密钥不符拒绝
    assert not verify_shutdown_packet(sp2, "s3cret")             # v2 不能被旧版校验接受
    assert not verify_shutdown_packet_mac(sp, m1, "s3cret")      # v1 不能被 v2 校验接受
    ping2 = make_ping_packet_mac(m1, "s3cret")
    pong2 = make_pong_packet_mac(m1, "s3cret")
    dis2 = make_disabled_packet_mac(m1, "s3cret")
    assert len(ping2) == 45 and verify_ping_packet_mac(ping2, m1, "s3cret")
    assert verify_pong_packet_mac(pong2, m1, "s3cret") and not verify_pong_packet_mac(pong2, m2, "s3cret")
    assert verify_disabled_packet_mac(dis2, m1, "s3cret") and not verify_disabled_packet_mac(pong2, m1, "s3cret")
    assert not verify_shutdown_packet_mac(ping2, m1, "s3cret") and not verify_ping_packet_mac(sp2, m1, "s3cret")
    # 目标 MAC 解析辅助（默认占位 MAC 视为未配置）；WOL 的 target_mac 与联动的 shutdown_target_mac 是两个独立字段
    assert _target_mac_of({"target_mac": "AA:BB:CC:DD:EE:FF"}) is None
    assert _target_mac_of({"target_mac": "B0:82:E2:A4:A5:70"}) == m1
    assert _shutdown_mac_of({"shutdown_target_mac": ""}) is None
    assert _shutdown_mac_of({"shutdown_target_mac": "AA:BB:CC:DD:EE:FF"}) is None
    assert _shutdown_mac_of({"shutdown_target_mac": "B0:82:E2:A4:A5:70"}) == m1
    assert _shutdown_mac_of({"target_mac": "B0:82:E2:A4:A5:70"}) is None, "联动 MAC 不得回退到 WOL 的 target_mac"
    assert _target_mac_of({"shutdown_target_mac": "B0:82:E2:A4:A5:70"}) is None, "WOL MAC 不得读取联动字段"
    assert mac_to_text(m1) == "B0:82:E2:A4:A5:70"
    log("SELFTEST_OK")
    print("SELFTEST_OK")
    return True

# ---------- 系统托盘 ----------
def _tray_image():
    from PIL import Image, ImageDraw
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.ellipse((2, 2, 62, 62), fill=(30, 108, 200, 255))
    # 电源符号：开口圆环 + 顶部竖线
    d.arc((16, 18, 48, 50), start=-55, end=235, fill="white", width=5)
    d.line((32, 12, 32, 32), fill="white", width=5)
    return img


def start_tray(root, on_show, on_send, on_quit):
    """启动系统托盘图标（pystray 后台线程）。返回 icon 对象，失败返回 None"""
    try:
        import pystray
    except Exception as e:
        log(f"托盘不可用(pystray 导入失败): {e}")
        return None
    try:
        img = _tray_image()
    except Exception:
        from PIL import Image
        img = Image.new("RGB", (64, 64), (30, 108, 200))

    def _invoke(fn):
        try:
            root.after(0, fn)
        except Exception:
            pass

    menu = pystray.Menu(
        pystray.MenuItem("显示主界面", lambda icon, item: _invoke(on_show), default=True),
        pystray.MenuItem("立即唤醒（发送 WOL）", lambda icon, item: _invoke(on_send)),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("退出程序", lambda icon, item: _invoke(on_quit)),
    )
    try:
        icon = pystray.Icon("WOLSender", img, "WOL 唤醒发送器", menu)
        icon.run_detached()
        return icon
    except Exception as e:
        log(f"托盘启动失败: {e}")
        return None

# ---------- 用户会话关机监听（兼容「快速启动」混合关机） ----------
# 快速启动下开始菜单关机只注销用户会话、休眠内核会话，SYSTEM 服务收不到 SERVICE_CONTROL_SHUTDOWN；
# 但用户会话里的顶层窗口一定会收到 WM_QUERYENDSESSION，因此由 --tray 的托盘进程监听并补发信号。
ENDSESSION_LOGOFF = 0x80000000
_WM_QUERYENDSESSION = 0x0011
WM_APP_SHOW = 0x8001          # 外部(第二次启动)请求显示已有主窗口
_MUTEX_NAME = "Local\\WOLSender_UI_SingleInstance"
_ui_mutex_handles = []
_show_window_hook = None
_WNDPROC_TYPE = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT,
                                   wintypes.WPARAM, wintypes.LPARAM)
_session_watcher_refs = []


class _WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wintypes.UINT),
        ("lpfnWndProc", _WNDPROC_TYPE),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HICON),
        ("hCursor", wintypes.HANDLE),
        ("hbrBackground", wintypes.HANDLE),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
    ]


def session_end_decision(lparam, is_restart):
    """WM_QUERYENDSESSION 决策：logoff(注销) / restart(重启) / shutdown(关机)"""
    if (int(lparam) & 0xFFFFFFFF) & ENDSESSION_LOGOFF:
        return "logoff"
    if is_restart:
        return "restart"
    return "shutdown"


def handle_session_end(lparam, source="tray"):
    """用户会话收到关机消息：过滤注销/重启，其余(含快速启动关机)发联动信号"""
    decision = session_end_decision(lparam, recent_1074_is_restart())
    if decision == "logoff":
        log(f"会话结束为注销({source})，不联动")
        return
    if decision == "restart":
        log(f"会话结束且最近关机事件为重启({source})，跳过联动关机")
        return
    cfg = load_config()
    if not bool(cfg.get("shutdown_link_enabled")):
        log(f"收到系统关机消息({source})，但联动未启用，跳过")
        return
    log(f"收到系统关机消息({source})")
    send_shutdown_signal(cfg)


def start_session_watcher():
    """在独立线程创建隐藏顶层窗口，监听 WM_QUERYENDSESSION（供托盘/用户会话进程使用）"""
    try:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
    except Exception as e:
        log(f"会话监听不可用: {e}")
        return None

    def thread_main():
        try:
            kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
            kernel32.GetModuleHandleW.restype = ctypes.c_void_p
            user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT,
                                              wintypes.WPARAM, wintypes.LPARAM]
            user32.DefWindowProcW.restype = ctypes.c_ssize_t
            user32.CreateWindowExW.argtypes = [
                wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                wintypes.HWND, ctypes.c_void_p, wintypes.HINSTANCE, ctypes.c_void_p]
            user32.CreateWindowExW.restype = wintypes.HWND
            user32.RegisterClassW.argtypes = [ctypes.c_void_p]
            user32.RegisterClassW.restype = wintypes.ATOM
            user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND,
                                           wintypes.UINT, wintypes.UINT]
            user32.GetMessageW.restype = wintypes.BOOL
            user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
            user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
            user32.DispatchMessageW.restype = ctypes.c_ssize_t

            def wndproc(hwnd, msg, wparam, lparam):
                if msg == _WM_QUERYENDSESSION:
                    try:
                        handle_session_end(lparam, "tray")
                    except Exception as e:
                        log(f"会话关机处理异常: {e}")
                    return 1  # TRUE: 允许系统继续关机
                if msg == WM_APP_SHOW:
                    hook = _show_window_hook
                    if hook is not None:
                        try:
                            hook()
                        except Exception as e:
                            log(f"唤醒已有窗口失败: {e}")
                    return 0
                return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

            cb = _WNDPROC_TYPE(wndproc)
            _session_watcher_refs.append(cb)
            hinst = kernel32.GetModuleHandleW(None)
            wc = _WNDCLASSW()
            wc.style = 0
            wc.lpfnWndProc = cb
            wc.hInstance = hinst
            wc.lpszClassName = "WOLSenderSessionWatcher"
            atom = user32.RegisterClassW(ctypes.byref(wc))
            if not atom:
                err = ctypes.GetLastError()
                if err != 1410:  # ERROR_CLASS_ALREADY_EXISTS 同进程多实例时忽略
                    log(f"会话监听注册窗口类失败: {err}")
                    return
            hwnd = user32.CreateWindowExW(0, "WOLSenderSessionWatcher", "WOLSenderHidden",
                                          0, 0, 0, 0, 0, None, None, hinst, None)
            if not hwnd:
                log(f"会话监听创建窗口失败: {ctypes.GetLastError()}")
                return
            _session_watcher_refs.append(hwnd)
            log("会话关机监听已启动(托盘进程)")
            msg = wintypes.MSG()
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        except Exception as e:
            log(f"会话监听线程异常: {e}")

    t = threading.Thread(target=thread_main, daemon=True, name="session-watcher")
    t.start()
    return t

def _activate_existing_ui():
    """唤醒已在运行的实例：发 WM_APP_SHOW 给其隐藏窗口（托盘模式也能弹出主界面）"""
    try:
        user32 = ctypes.windll.user32
        user32.FindWindowW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p]
        user32.FindWindowW.restype = ctypes.c_void_p
        user32.PostMessageW.argtypes = [ctypes.c_void_p, wintypes.UINT,
                                        wintypes.WPARAM, wintypes.LPARAM]
        user32.PostMessageW.restype = wintypes.BOOL
        hwnd = user32.FindWindowW("WOLSenderSessionWatcher", "WOLSenderHidden")
        if hwnd:
            user32.PostMessageW(hwnd, WM_APP_SHOW, 0, 0)
            return True
        hwnd = user32.FindWindowW(None, "WOL 唤醒发送器")
        if hwnd:
            user32.ShowWindow(ctypes.c_void_p(hwnd), 9)  # SW_RESTORE
            user32.SetForegroundWindow(ctypes.c_void_p(hwnd))
            return True
    except Exception:
        pass
    return False


def acquire_ui_single_instance():
    """交互式界面单实例（按登录会话隔离，用命名互斥体）。
    返回 True=本进程是唯一实例；False=已有实例在运行（已尝试唤醒它）。
    注意：--silent / 服务模式不走此检查，避免与界面进程互斥。
    """
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
        k32.CreateMutexW.restype = ctypes.c_void_p
        handle = k32.CreateMutexW(None, False, _MUTEX_NAME)
        err = ctypes.get_last_error()
        if not handle:
            return True  # 创建失败时不阻止启动
        if err == 183:  # ERROR_ALREADY_EXISTS
            _activate_existing_ui()
            return False
        _ui_mutex_handles.append(handle)
        return True
    except Exception:
        return True

# ---------- GUI ----------
def build_gui(hidden=False, boot_send=True):
    import tkinter as tk
    from tkinter import ttk, messagebox

    cfg = load_config()
    root = tk.Tk()
    root.title("WOL 唤醒发送器")
    root.resizable(False, False)
    if hidden:
        root.withdraw()

    v_auto = tk.BooleanVar(value=bool(cfg["autostart"]))
    v_boot = tk.BooleanVar(value=bool(cfg.get("boot_wol", False)))
    v_delay = tk.BooleanVar(value=bool(cfg["delay_enabled"]))
    v_secs = tk.StringVar(value=str(cfg["delay_seconds"]))
    v_mac = tk.StringVar(value=str(cfg["target_mac"]))
    v_ip = tk.StringVar(value=str(cfg["broadcast_ip"]))
    v_port = tk.StringVar(value=str(cfg["port"]))
    status = tk.StringVar(value="就绪")
    # 联动关机配置
    v_slink = tk.BooleanVar(value=bool(cfg.get("shutdown_link_enabled", False)))
    v_smac = tk.StringVar(value=str(cfg.get("shutdown_target_mac", "")))
    v_speer = tk.StringVar(value=str(cfg.get("shutdown_peer_ip", "")))
    v_sport = tk.StringVar(value=str(cfg.get("shutdown_port", SHUTDOWN_DEFAULT_PORT)))
    v_ssecret = tk.StringVar(value=str(cfg.get("shutdown_secret", "")))
    v_sdelay = tk.StringVar(value=str(cfg.get("shutdown_delay", 60)))
    role = tk.StringVar(value="本机角色: 检测中…")

    def persist():
        c = load_config()
        c.update({
            "autostart": bool(v_auto.get()),
            "boot_wol": bool(v_boot.get()),
            "delay_enabled": bool(v_delay.get()),
            "target_mac": v_mac.get().strip(),
            "broadcast_ip": v_ip.get().strip(),
            "port": v_port.get().strip(),
            "shutdown_link_enabled": bool(v_slink.get()),
            "shutdown_target_mac": v_smac.get().strip(),
            "shutdown_peer_ip": v_speer.get().strip(),
            "shutdown_secret": v_ssecret.get().strip(),
        })
        try:
            c["delay_seconds"] = int(v_secs.get())
        except Exception:
            c["delay_seconds"] = v_secs.get()
        try:
            c["port"] = int(v_port.get())
        except Exception:
            pass
        try:
            c["shutdown_port"] = int(v_sport.get())
        except Exception:
            pass
        try:
            c["shutdown_delay"] = int(v_sdelay.get())
        except Exception:
            pass
        save_config(c)

    def sync_autostart_state():
        """启动后后台核对系统真实状态，校正两个勾选（修复配置与系统不一致）"""
        initial_auto = bool(v_auto.get())
        initial_boot = bool(v_boot.get())

        def worker():
            try:
                st = autostart_actual_states()
            except Exception:
                st = {"tray": None, "boot_wol": None}

            def apply():
                changed = False
                # 仅当期间用户没动过对应勾选时才校正，避免覆盖用户操作
                a = st.get("tray")
                if a is not None and bool(v_auto.get()) == initial_auto and initial_auto != a:
                    v_auto.set(a)
                    changed = True
                b = st.get("boot_wol")
                if b is not None and bool(v_boot.get()) == initial_boot and initial_boot != b:
                    v_boot.set(b)
                    changed = True
                if changed:
                    persist()
                    status.set("已同步开机设置状态")

            try:
                root.after(0, apply)
            except Exception:
                pass

        threading.Thread(target=worker, daemon=True).start()

    def wait_autostart(target, tries=15):
        """等待提权子进程写回配置，最多约 15 秒"""
        c = load_config()
        if bool(c.get("autostart")) == target:
            v_auto.set(target)
            status.set("已开启开机自启" if target else "已关闭开机自启")
            return
        if tries > 0:
            root.after(1000, lambda: wait_autostart(target, tries - 1))
        else:
            v_auto.set(bool(c.get("autostart")))
            status.set("设置超时，请以管理员身份运行后重试")

    def on_auto():
        enable = bool(v_auto.get())
        if is_admin():
            ok, msg = set_autostart(enable)
            v_auto.set(enable if ok else (not enable))
            persist()
            status.set(msg)
            messagebox.showinfo("开机自启", msg)
        else:
            flag = "--enable-autostart" if enable else "--disable-autostart"
            launched = run_elevated(flag)
            v_auto.set(not enable)  # 先还原，等子进程完成后刷新
            if not launched:
                status.set("请求提权失败")
                messagebox.showerror("权限不足", "无法请求管理员权限，请右键以管理员身份运行本程序。")
                return
            status.set("请在弹窗中确认，正在设置…")
            root.after(1000, lambda: wait_autostart(enable))

    def wait_boot_wol(target, tries=15):
        """等待提权子进程写回配置，最多约 15 秒"""
        c = load_config()
        if bool(c.get("boot_wol", False)) == target:
            v_boot.set(target)
            status.set("已开启开机发送 WOL" if target else "已关闭开机发送 WOL")
            return
        if tries > 0:
            root.after(1000, lambda: wait_boot_wol(target, tries - 1))
        else:
            v_boot.set(bool(c.get("boot_wol", False)))
            status.set("设置超时，请以管理员身份运行后重试")

    def on_boot():
        enable = bool(v_boot.get())
        if is_admin():
            ok, msg = set_boot_wol(enable)
            v_boot.set(enable if ok else (not enable))
            persist()
            status.set(msg)
            messagebox.showinfo("开机发送 WOL", msg)
        else:
            flag = "--enable-bootwol" if enable else "--disable-bootwol"
            launched = run_elevated(flag)
            v_boot.set(not enable)  # 先还原，等子进程完成后刷新
            if not launched:
                status.set("请求提权失败")
                messagebox.showerror("权限不足", "无法请求管理员权限，请右键以管理员身份运行本程序。")
                return
            status.set("请在弹窗中确认，正在设置…")
            root.after(1000, lambda: wait_boot_wol(enable))

    def on_send():
        persist()
        try:
            mac = parse_mac(v_mac.get())
            n = send_wol(mac, v_ip.get().strip(), int(v_port.get()))
            status.set(f"已发送 {n} 字节 -> {v_ip.get()}:{v_port.get()}")
            log(f"手动发送 WOL({n}字节) -> {v_ip.get()}:{v_port.get()}")
        except Exception as e:
            status.set(f"发送失败: {e}")
            messagebox.showerror("发送失败", str(e))

    def on_shutdown_peer():
        """手动「关机」按钮：立即向对方(B)发一次签名关机信号"""
        persist()
        c = load_config()
        if _shutdown_mac_of(c) is None and not _peer_ip_of(c):
            messagebox.showerror("缺少配置", "请先填写「联动目标 MAC(B)」（关机联动模块）= 接收端(B) 的网卡 MAC，或填写「对方 IP」兜底，再发送关机信号。")
            return
        if not str(c.get("shutdown_secret", "")).strip():
            messagebox.showerror("缺少配置", "请先填写「密钥」（发送端和接收端必须一致）。")
            return
        status.set("正在发送关机信号…")

        def worker():
            ok = send_shutdown_signal(c)
            if ok:
                mac_b = _shutdown_mac_of(c)
                if mac_b is not None:
                    msg = f"已发送关机信号（联动目标 MAC {mac_to_text(mac_b)}，广播送达；B 在线则进入延时关机）"
                else:
                    msg = f"已发送关机信号 -> {c.get('shutdown_peer_ip')}:{c.get('shutdown_port')}（B 在线则进入延时关机）"
            else:
                msg = "关机信号发送失败（详见 wol.log）"
            log("手动关机: " + msg)

            def finish():
                status.set(msg)
                (messagebox.showinfo if ok else messagebox.showerror)("关机", msg)

            root.after(0, finish)

        threading.Thread(target=worker, daemon=True).start()

    # ---------- 联动关机: 安装/卸载/角色显示 ----------
    def refresh_role():
        try:
            info = query_shutdown_services()
        except Exception:
            info = {}
        parts = []
        w = str(info.get("watch", "")).lower()
        l = str(info.get("listen", "")).lower()
        if w == "running":
            parts.append("发送端(A)")
        elif w == "stopped":
            parts.append("发送端(A,已停止)")
        if l == "running":
            parts.append("接收端(B)")
        elif l == "stopped":
            parts.append("接收端(B,已停止)")
        role.set("本机角色: " + ("、".join(parts) if parts else "未安装"))

    def auto_resume_services():
        """启动时若发现联动服务已登记但被停止（上次「退出程序」时停过），自动拉起。
        非管理员时通过 UAC 提权启动；--tray 登录自启(hidden)不主动弹 UAC，避免登录时打扰。"""
        try:
            info = query_shutdown_services()
        except Exception:
            return
        stopped = [k for k in ("watch", "listen") if str(info.get(k, "")).lower() == "stopped"]
        if not stopped:
            return

        def _wait_resumed(tries=40):
            try:
                inf = query_shutdown_services()
            except Exception:
                inf = {}
            left = [k for k in stopped if str(inf.get(k, "")).lower() == "stopped"]
            if not left:
                refresh_role()
                names = [("发送端(A)" if k == "watch" else "接收端(B)")
                         for k in stopped if str(inf.get(k, "")).lower() == "running"]
                if names:
                    msg = "已自动启动联动服务: " + "、".join(names)
                    status.set(msg)
                    log(msg)
                return
            if tries > 0:
                root.after(800, lambda: _wait_resumed(tries - 1))
            else:
                refresh_role()
                status.set("联动服务未能自动启动，请重新点对应角色按钮或重启系统")
                log("启动时自动启动联动服务超时: " + ",".join(left))

        if is_admin():
            ok, msg = start_shutdown_services()
            log("启动时自动启动联动服务: " + msg)
            root.after(500, _wait_resumed)
            return
        if hidden:
            log("检测到联动服务已停止（托盘自启不弹 UAC）；打开主界面时会自动拉起")
            return
        status.set("检测到联动服务已停止，正在请求管理员权限以自动启动…")
        if run_elevated("--start-shutdown-services"):
            root.after(1500, _wait_resumed)
        else:
            status.set("联动服务未启动（请求管理员权限失败），请右键以管理员身份运行或重启系统")
            log("启动时自动启动联动服务: 请求提权失败")

    def wait_install_state(kind, tries=15):
        info = query_shutdown_services()
        st = str(info.get(kind, "")).lower()
        if st == "running":
            status.set("发送端(A) 监测服务已安装并运行" if kind == "watch"
                       else "接收端(B) 监听服务已安装并运行")
            refresh_role()
            return
        if tries > 0:
            root.after(1000, lambda: wait_install_state(kind, tries - 1))
        else:
            status.set(f"等待服务启动超时: {st or '未知'}")
            refresh_role()

    def wait_removed(tries=15):
        info = query_shutdown_services()
        w = str(info.get("watch", "")).lower()
        l = str(info.get("listen", "")).lower()
        if w in ("missing", "") and l in ("missing", ""):
            status.set("联动服务已卸载")
            refresh_role()
            return
        if tries > 0:
            root.after(1000, lambda: wait_removed(tries - 1))
        else:
            status.set("卸载超时，请重试")
            refresh_role()

    def on_install_shutdown(kind):
        persist()
        c = load_config()
        if not str(c.get("shutdown_secret", "")).strip():
            messagebox.showerror("缺少配置", "请先填写「密钥」，发送端和接收端必须填相同内容。")
            return
        if kind == "watch" and _shutdown_mac_of(c) is None and not _peer_ip_of(c):
            messagebox.showerror("缺少配置", "发送端(A)需要填写「联动目标 MAC(B)」（关机联动模块）= 接收端(B)的网卡 MAC，或填写「对方 IP」兜底。")
            return
        if is_admin():
            ok, msg = install_shutdown_service(kind)
            status.set(msg)
            (messagebox.showinfo if ok else messagebox.showerror)("联动关机", msg)
            refresh_role()
            return
        flag = "--install-shutdown-watch" if kind == "watch" else "--install-shutdown-listen"
        if not run_elevated(flag):
            status.set("请求提权失败")
            messagebox.showerror("权限不足", "无法请求管理员权限，请右键以管理员身份运行本程序。")
            return
        status.set("请在弹窗中确认，正在安装…")
        root.after(1500, lambda: wait_install_state(kind))

    def on_uninstall_shutdown():
        if is_admin():
            ok, msg = uninstall_shutdown_services()
            status.set(msg)
            (messagebox.showinfo if ok else messagebox.showerror)("联动关机", msg)
            refresh_role()
            return
        if not run_elevated("--uninstall-shutdown"):
            status.set("请求提权失败")
            messagebox.showerror("权限不足", "无法请求管理员权限，请右键以管理员身份运行本程序。")
            return
        status.set("请在弹窗中确认，正在卸载…")
        root.after(1500, wait_removed)

    def on_test_connect():
        persist()
        c = load_config()
        if _shutdown_mac_of(c) is None and not _peer_ip_of(c):
            messagebox.showerror("缺少配置", "请先填写「联动目标 MAC(B)」（关机联动模块）= 接收端(B) 的网卡 MAC，或填写「对方 IP」，再测试连通。")
            return
        if not str(c.get("shutdown_secret", "")).strip():
            messagebox.showerror("缺少配置", "请先填写「密钥」（发送端和接收端必须一致）。")
            return
        status.set("正在测试到对方监听服务的连通性…")

        def worker():
            ok, msg = probe_peer(c)

            def finish():
                status.set(msg)
                (messagebox.showinfo if ok else messagebox.showerror)("连通测试", msg)

            root.after(0, finish)

        threading.Thread(target=worker, daemon=True).start()

    main = ttk.Frame(root, padding=16)
    main.grid()

    # 模块 1：开机自启（只负责程序自动运行，不包含发送 WOL）
    abox = ttk.LabelFrame(main, text="开机自启", padding=10)
    abox.grid(row=0, column=0, sticky="ew", pady=(0, 6))
    ttk.Checkbutton(abox, text="登录 Windows 后自动启动本程序（隐藏到系统托盘）",
                    variable=v_auto, command=on_auto)\
        .grid(row=0, column=0, sticky="w")

    # 模块 2：开机发送 WOL（独立开关 + 延时 + 目标信息 + 立即发送按钮）
    box = ttk.LabelFrame(main, text="开机发送 WOL", padding=10)
    box.grid(row=1, column=0, sticky="ew", pady=(0, 6))
    ttk.Checkbutton(box, text="系统开机 / 用户登录时自动发送 WOL（SYSTEM 静默执行，兼容快速启动）",
                    variable=v_boot, command=on_boot)\
        .grid(row=0, column=0, columnspan=3, sticky="w")
    ttk.Checkbutton(box, text="开机后延时", variable=v_delay, command=persist)\
        .grid(row=1, column=0, sticky="w", pady=(4, 0))
    ttk.Entry(box, textvariable=v_secs, width=6)\
        .grid(row=1, column=1, padx=(4, 2), pady=(4, 0), sticky="w")
    ttk.Label(box, text="秒后发送").grid(row=1, column=2, sticky="w", pady=(4, 0))
    ttk.Label(box, text="WOL 目标 MAC").grid(row=2, column=0, sticky="w", pady=2)
    ttk.Entry(box, textvariable=v_mac, width=24).grid(row=2, column=1, sticky="w", pady=2)
    ttk.Label(box, text="广播地址").grid(row=3, column=0, sticky="w", pady=2)
    ttk.Entry(box, textvariable=v_ip, width=24).grid(row=3, column=1, sticky="w", pady=2)
    ttk.Label(box, text="端口").grid(row=4, column=0, sticky="w", pady=2)
    ttk.Entry(box, textvariable=v_port, width=24).grid(row=4, column=1, sticky="w", pady=2)
    # 「开机」按钮：立即发送一次 WOL（放在目标信息右侧，纵向占满三行）
    ttk.Button(box, text="开机", command=on_send, width=10)\
        .grid(row=2, column=2, rowspan=3, sticky="nsew", padx=(14, 0), pady=2)

    for var in (v_mac, v_ip, v_port, v_secs, v_smac, v_speer, v_sport, v_ssecret, v_sdelay):
        var.trace_add("write", lambda *a: persist())

    # 模块 3：启用关机联动
    sbox = ttk.LabelFrame(main, text="启用关机联动（A 关机 → B 跟着关机）", padding=10)
    sbox.grid(row=2, column=0, sticky="ew", pady=(0, 6))

    ttk.Checkbutton(sbox, text="启用关机联动", variable=v_slink, command=persist)\
        .grid(row=0, column=0, columnspan=4, sticky="w")

    ttk.Label(sbox, text="联动目标 MAC(B)").grid(row=1, column=0, sticky="w", pady=2)
    ttk.Entry(sbox, textvariable=v_smac, width=18).grid(row=1, column=1, padx=(2, 8), pady=2, sticky="w")
    ttk.Label(sbox, text="端口").grid(row=1, column=2, sticky="w")
    ttk.Entry(sbox, textvariable=v_sport, width=6).grid(row=1, column=3, sticky="w", pady=2)

    ttk.Label(sbox, text="对方 IP(可选)").grid(row=2, column=0, sticky="w", pady=2)
    ttk.Entry(sbox, textvariable=v_speer, width=18).grid(row=2, column=1, padx=(2, 8), pady=2, sticky="w")
    ttk.Label(sbox, text="延时(秒)").grid(row=2, column=2, sticky="w")
    ttk.Entry(sbox, textvariable=v_sdelay, width=6).grid(row=2, column=3, sticky="w", pady=2)

    ttk.Label(sbox, text="密钥").grid(row=3, column=0, sticky="w", pady=2)
    ttk.Entry(sbox, textvariable=v_ssecret, width=18, show="*").grid(row=3, column=1, padx=(2, 8), pady=2, sticky="w")

    sbtns = ttk.Frame(sbox)
    sbtns.grid(row=4, column=0, columnspan=4, sticky="ew", pady=(6, 0))
    ttk.Button(sbtns, text="本机是发送端(A)：关机时通知对方",
               command=lambda: on_install_shutdown("watch"))\
        .grid(row=0, column=0, padx=(0, 4), sticky="ew")
    ttk.Button(sbtns, text="本机是接收端(B)：收到通知后关机",
               command=lambda: on_install_shutdown("listen"))\
        .grid(row=0, column=1, padx=4, sticky="ew")
    ttk.Button(sbtns, text="卸载联动", command=on_uninstall_shutdown)\
        .grid(row=0, column=2, padx=4, sticky="ew")
    ttk.Button(sbtns, text="测试连通", command=on_test_connect)\
        .grid(row=0, column=3, padx=(4, 0), sticky="ew")

    # 底部：左侧角色/说明，右侧「关机」按钮（位置 2）
    sbottom = ttk.Frame(sbox)
    sbottom.grid(row=5, column=0, columnspan=4, sticky="ew", pady=(4, 0))
    sbottom.columnconfigure(0, weight=1)
    sleft = ttk.Frame(sbottom)
    sleft.grid(row=0, column=0, sticky="w")
    ttk.Label(sleft, textvariable=role, foreground="#0a6")\
        .grid(row=0, column=0, sticky="w")
    ttk.Label(sleft,
              text="「WOL 目标 MAC」→ 唤醒用；「联动目标 MAC(B)」→ 关机联动用（两个字段独立，均为接收端 B 的网卡 MAC）；联动按 MAC 广播，IP 变了也能用，对方 IP 仅兜底；B 只填端口/密钥/延时；两端密钥和端口必须一致",
              foreground="#888", wraplength=430, justify="left")\
        .grid(row=1, column=0, sticky="w", pady=(2, 0))
    ttk.Button(sbottom, text="关机", command=on_shutdown_peer, width=10)\
        .grid(row=0, column=1, sticky="nsew", padx=(14, 0))

    ttk.Label(main, textvariable=status, foreground="#0a6")\
        .grid(row=3, column=0, sticky="w", pady=(4, 0))
    ttk.Label(main, text="配置改动即时保存到 wol_config.json", foreground="#888")\
        .grid(row=4, column=0, sticky="w", pady=(2, 0))

    # ---------- 托盘 / 窗口显示隐藏 ----------
    tray_icon = None

    def show_window():
        try:
            root.deiconify()
            root.lift()
            root.focus_force()
        except Exception:
            pass

    global _show_window_hook
    _show_window_hook = lambda: root.after(0, show_window)

    def hide_to_tray():
        try:
            root.withdraw()
        except Exception:
            pass

    def on_root_unmap(event):
        """点窗口「最小化」(-) 时直接收起到系统托盘（不在任务栏留图标）；
        仅当托盘可用时拦截，托盘不可用则保留任务栏最小化，避免窗口找不回来。"""
        if event.widget is not root or tray_icon is None:
            return
        try:
            if root.state() == "iconic":
                root.after(0, hide_to_tray)
        except Exception:
            pass

    def quit_app():
        persist()
        # 退出程序 = 彻底退出：若联动后台服务在运行也一并停止，释放 exe 文件占用
        running = []
        try:
            info = query_shutdown_services()
            if str(info.get("watch", "")).lower() == "running":
                running.append("发送端(A)")
            if str(info.get("listen", "")).lower() == "running":
                running.append("接收端(B)")
        except Exception:
            running = []

        def _all_stopped():
            try:
                inf = query_shutdown_services()
            except Exception:
                return False
            return all(str(inf.get(k, "")).lower() != "running" for k in ("watch", "listen"))

        if running:
            if not messagebox.askyesno(
                "退出程序",
                "检测到联动关机后台服务正在运行：" + "、".join(running) + "\n\n"
                "退出程序将同时停止这些后台服务（否则程序文件仍被占用、无法替换 exe），"
                "联动关机暂时失效。\n"
                "下次重启系统会自动恢复；或重新打开本程序，启动时会自动请求管理员权限把服务拉起。\n\n"
                "是否继续退出？",
            ):
                return
            status.set("正在停止联动后台服务…")
            try:
                root.update_idletasks()
            except Exception:
                pass
            launched = True
            try:
                if is_admin():
                    ok, msg = stop_shutdown_services()
                    log("退出时停止服务: " + msg)
                else:
                    launched = run_elevated("--stop-shutdown-services")
                    if not launched:
                        log("退出时停止服务: 请求提权失败")
            except Exception as e:
                log(f"退出时停止服务异常: {e}")
                launched = False
            if launched:
                # 等待服务进程真正退出（期间保持界面响应，最多约 30 秒）
                for _ in range(60):
                    if _all_stopped():
                        break
                    try:
                        root.update()
                    except Exception:
                        pass
                    time.sleep(0.5)
            if not _all_stopped():
                log("退出时后台服务未停止")
                messagebox.showwarning(
                    "后台服务未停止",
                    "未能停止联动后台服务（可能取消了管理员授权）。\n"
                    "界面将退出，但后台服务进程仍在运行，替换 exe 前请重新退出程序或在服务中手动停止。",
                )
        try:
            if tray_icon is not None:
                tray_icon.stop()
        except Exception:
            pass
        try:
            root.quit()
            root.destroy()
        except Exception:
            pass

    tray_icon = start_tray(root, show_window, on_send, quit_app)

    if tray_icon is not None:
        # 点窗口 × 或最小化(-) 都隐藏到托盘（程序继续在托盘运行），退出请用托盘菜单
        root.protocol("WM_DELETE_WINDOW", hide_to_tray)
        root.bind("<Unmap>", on_root_unmap, add="+")
    else:
        root.protocol("WM_DELETE_WINDOW", quit_app)

    if hidden:
        if tray_icon is None:
            # 托盘不可用时退回显示主窗口，避免程序"看不见"
            show_window()
        else:
            # 系统启动/登录自启：确保窗口不显示，只留在系统托盘
            hide_to_tray()
            if boot_send:
                status.set("开机自启：已隐藏到托盘，正在按配置发送 WOL…")
            else:
                status.set("已在托盘运行（登录自启）")

        if boot_send:
            def _boot_send():
                ok = do_silent(lambda msg: root.after(0, lambda m=msg: status.set(m)))
                final = "开机静默发送完成（已在托盘运行）" if ok else "开机静默发送失败（详见 wol.log）"
                root.after(0, lambda: status.set(final))

            threading.Thread(target=_boot_send, daemon=True).start()

    # 用户会话里监听 WM_QUERYENDSESSION（快速启动关机时服务收不到通知，由托盘进程补发）
    start_session_watcher()

    root.after(200, refresh_role)
    root.after(350, auto_resume_services)
    root.after(300, sync_autostart_state)
    root.mainloop()

# ---------- 入口 ----------
def ensure_config():
    """首次运行时把默认配置落盘，方便用户直接编辑"""
    if not os.path.exists(CONFIG_PATH):
        save_config(dict(DEFAULT_CONFIG))

def main():
    args = sys.argv[1:]
    if "--selftest" in args:
        selftest()
        return
    if "--silent" in args:
        do_silent()
        return
    if "--enable-autostart" in args:
        ok, msg = set_autostart(True)
        c = load_config(); c["autostart"] = ok; save_config(c)
        log(msg)
        return
    if "--disable-autostart" in args:
        ok, msg = set_autostart(False)
        c = load_config(); c["autostart"] = not ok; save_config(c)
        log(msg)
        return
    if "--enable-bootwol" in args:
        ok, msg = set_boot_wol(True)
        c = load_config(); c["boot_wol"] = ok; save_config(c)
        log(msg)
        return
    if "--disable-bootwol" in args:
        ok, msg = set_boot_wol(False)
        c = load_config(); c["boot_wol"] = not ok; save_config(c)
        log(msg)
        return
    if "--shutdown-watch-service" in args:
        run_shutdown_watch_service()
        return
    if "--shutdown-listen-service" in args:
        run_shutdown_listen_service()
        return
    if "--install-shutdown-watch" in args:
        ok, msg = install_shutdown_service("watch")
        log(msg)
        return
    if "--install-shutdown-listen" in args:
        ok, msg = install_shutdown_service("listen")
        log(msg)
        return
    if "--uninstall-shutdown" in args:
        ok, msg = uninstall_shutdown_services()
        log(msg)
        return
    if "--stop-shutdown-services" in args:
        ok, msg = stop_shutdown_services()
        log(msg)
        return
    if "--start-shutdown-services" in args:
        ok, msg = start_shutdown_services()
        log(msg)
        return
    if "--tray" in args:
        if not acquire_ui_single_instance():
            return
        ensure_config()
        build_gui(hidden=True, boot_send=False)
        return
    if "--hidden" in args:
        if not acquire_ui_single_instance():
            return
        ensure_config()
        build_gui(hidden=True)
        return
    # 默认（双击 GUI）：同样单实例，已有实例则唤起它并退出
    if not acquire_ui_single_instance():
        return
    ensure_config()
    build_gui()

if __name__ == "__main__":
    main()
