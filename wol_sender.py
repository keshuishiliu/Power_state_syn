# -*- coding: utf-8 -*-
"""
WOL 开机唤醒发送器 + 联动关机
- GUI 配置：开机自启、延时发送、目标 MAC、广播地址、端口
- "开启" 按钮：立即发送一次 WOL
- 开机自启：Windows 计划任务(PowerShell ScheduledTask cmdlet)，开机触发，以 SYSTEM 最高权限运行 --silent
- 联动关机(A→B)：A 端 Windows 服务监听关机事件(区分关机/重启)，发 UDP 关机包；B 端服务监听并执行 shutdown /s /t 60
- 配置与日志均放在 exe/脚本所在目录
"""
import os
import sys
import json
import time
import re
import hmac
import hashlib
import socket
import base64
import ctypes
import threading
import subprocess
from ctypes import wintypes
from datetime import datetime, timezone

APP_NAME = "WOLSender"
TASK_NAME = "WOLSender_AutoStart"

# ---------- 路径 ----------
def is_frozen():
    return getattr(sys, "frozen", False)

def base_dir():
    if is_frozen():
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))

CONFIG_PATH = os.path.join(base_dir(), "wol_config.json")
LOG_PATH = os.path.join(base_dir(), "wol.log")

DEFAULT_CONFIG = {
    "autostart": False,
    "delay_enabled": True,
    "delay_seconds": 45,
    "target_mac": "AA:BB:CC:DD:EE:FF",  # 占位，用户自行修改
    "broadcast_ip": "255.255.255.255",
    "port": 9,
    "send_count": 3,      # 静默模式发送次数
    "retry_interval": 3,  # 静默模式每次间隔(秒)
    # ---- 联动关机 ----
    "shutdown_link_enabled": False,
    "shutdown_peer_ip": "",       # A 端填: B(接收端)的 IP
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
SHUTDOWN_SERVICE_WATCH = "WOLShutdownWatch"      # A 端(发送)监测服务
SHUTDOWN_SERVICE_LISTEN = "WOLShutdownListener"  # B 端(接收)监听服务
SHUTDOWN_DEFAULT_PORT = 19009

def make_shutdown_packet(secret):
    """关机包 = 'WOLSHUT'(7字节) + HMAC-SHA256(secret, 'WOLSHUT')(32字节) = 39 字节"""
    sig = hmac.new(str(secret).encode("utf-8"), SHUTDOWN_MAGIC, hashlib.sha256).digest()
    return SHUTDOWN_MAGIC + sig

def verify_shutdown_packet(data, secret):
    if not secret or not isinstance(data, (bytes, bytearray)):
        return False
    if len(data) != len(SHUTDOWN_MAGIC) + 32:
        return False
    if bytes(data[:len(SHUTDOWN_MAGIC)]) != SHUTDOWN_MAGIC:
        return False
    expect = hmac.new(str(secret).encode("utf-8"), SHUTDOWN_MAGIC, hashlib.sha256).digest()
    return hmac.compare_digest(expect, bytes(data[len(SHUTDOWN_MAGIC):]))

def send_shutdown_signal(cfg, attempts=3):
    """A 端向 B 端发关机信号(UDP 单播, 连发 attempts 次)"""
    secret = str(cfg.get("shutdown_secret", "") or "").strip()
    peer = str(cfg.get("shutdown_peer_ip", "") or "").strip()
    try:
        port = int(cfg.get("shutdown_port", SHUTDOWN_DEFAULT_PORT))
    except Exception:
        port = SHUTDOWN_DEFAULT_PORT
    if not secret or not peer:
        log("关机信号未发送: 缺少对方 IP 或密钥")
        return False
    pkt = make_shutdown_packet(secret)
    sent = 0
    for _ in range(attempts):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.sendto(pkt, (peer, port))
            sent += 1
        except Exception as e:
            log(f"关机信号发送失败: {e}")
    ok = sent > 0
    log(f"关机信号{'已发送' if ok else '发送失败'}: {peer}:{port} x{sent}")
    return ok

def recent_1074_is_restart():
    """看系统日志最近的 1074 关机事件(3 分钟窗口):True=重启(不联动),False=关机/无记录"""
    try:
        r = subprocess.run(
            ["wevtutil", "qe", "System", "/q:*[System[(EventID=1074)]]",
             "/c:1", "/f:xml", "/rd:true"],
            capture_output=True, timeout=5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        raw = (r.stdout or b"").decode("utf-8", "replace")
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
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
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

def set_autostart(enable):
    """注册/注销开机自启计划任务（需管理员权限），返回 (ok, msg)"""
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
            ps = (
                "$ErrorActionPreference = 'Stop'\n"
                "try {\n"
                f"$action = New-ScheduledTaskAction -Execute '{ex}' -Argument '{arg}'\n"
                "$trigger = New-ScheduledTaskTrigger -AtStartup\n"
                "$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' "
                "-LogonType ServiceAccount -RunLevel Highest\n"
                f"Register-ScheduledTask -TaskName '{TASK_NAME}' -Action $action "
                "-Trigger $trigger -Principal $principal -Force | Out-Null\n"
                "Write-Output 'OK'\n"
                "} catch { Write-Output ('ERR:' + $_.Exception.Message) }\n"
            )
            ok, out, err = run_powershell(ps)
            if ok and "OK" in out:
                return True, "已开启开机自启"
            detail = (out or err).strip()
            return False, f"注册失败: {detail}"
        else:
            if not task_exists():
                return True, "开机自启本就未开启"
            ps = (
                "$ErrorActionPreference = 'Stop'\n"
                "try {\n"
                f"Unregister-ScheduledTask -TaskName '{TASK_NAME}' -Confirm:$false\n"
                "Write-Output 'OK'\n"
                "} catch { Write-Output ('ERR:' + $_.Exception.Message) }\n"
            )
            ok, out, err = run_powershell(ps)
            if ok and "OK" in out:
                return True, "已关闭开机自启"
            detail = (out or err).strip()
            return False, f"注销失败: {detail}"
    except Exception as e:
        return False, f"操作失败: {e}"

def run_elevated(flag):
    """以管理员权限启动自身执行 --enable-autostart / --disable-autostart"""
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
    """B 端监听 UDP:收到有效关机包 -> 本机关机"""
    cfg = load_config()
    try:
        port = int(cfg.get("shutdown_port", SHUTDOWN_DEFAULT_PORT))
    except Exception:
        port = SHUTDOWN_DEFAULT_PORT
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", port))
        sock.settimeout(1.0)
        log(f"关机监听服务已就绪, UDP 端口 {port}")
        last_trigger = 0.0
        while not stop_event.is_set():
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            cfg = load_config()
            if not bool(cfg.get("shutdown_link_enabled")):
                log(f"收到关机包但联动未启用,忽略 {addr[0]}")
                continue
            if not verify_shutdown_packet(data, str(cfg.get("shutdown_secret", ""))):
                log(f"收到无效关机包,忽略 {addr[0]}:{addr[1]}")
                continue
            now = time.time()
            if now - last_trigger < 120:
                log(f"重复关机信号,忽略 {addr[0]}")
                continue
            last_trigger = now
            log(f"收到有效关机信号 来自 {addr[0]}:{addr[1]}")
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
            f"-LocalPort {port} -Action Allow -Profile Private,Domain | Out-Null\n"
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

# ---------- 运行模式 ----------
def do_silent():
    """开机静默模式：可选延时后发送多次，不弹窗"""
    cfg = load_config()
    if cfg.get("delay_enabled"):
        try:
            d = int(cfg.get("delay_seconds", 45))
        except Exception:
            d = 45
        log(f"静默模式：延时 {d} 秒后发送")
        time.sleep(max(0, d))
    else:
        log("静默模式：立即发送")
    try:
        mac = parse_mac(cfg["target_mac"])
        ip = str(cfg["broadcast_ip"])
        port = int(cfg["port"])
        count = int(cfg.get("send_count", 3))
        interval = int(cfg.get("retry_interval", 3))
        for i in range(count):
            n = send_wol(mac, ip, port)
            log(f"已发送 WOL 包({n}字节) 第{i+1}/{count}次 -> {ip}:{port}")
            if i < count - 1:
                time.sleep(max(0, interval))
        return True
    except Exception as e:
        log(f"静默发送失败: {e}")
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
    # 关机信号包: magic(7) + HMAC(32) = 39 字节, 正确密钥通过, 错误密钥/坏包拒绝
    sp = make_shutdown_packet("s3cret")
    assert len(sp) == len(SHUTDOWN_MAGIC) + 32, len(sp)
    assert verify_shutdown_packet(sp, "s3cret")
    assert not verify_shutdown_packet(sp, "wrong")
    assert not verify_shutdown_packet(b"bad", "s3cret")
    log("SELFTEST_OK")
    print("SELFTEST_OK")
    return True

# ---------- GUI ----------
def build_gui():
    import tkinter as tk
    from tkinter import ttk, messagebox

    cfg = load_config()
    root = tk.Tk()
    root.title("WOL 唤醒发送器")
    root.resizable(False, False)

    v_auto = tk.BooleanVar(value=bool(cfg["autostart"]))
    v_delay = tk.BooleanVar(value=bool(cfg["delay_enabled"]))
    v_secs = tk.StringVar(value=str(cfg["delay_seconds"]))
    v_mac = tk.StringVar(value=str(cfg["target_mac"]))
    v_ip = tk.StringVar(value=str(cfg["broadcast_ip"]))
    v_port = tk.StringVar(value=str(cfg["port"]))
    status = tk.StringVar(value="就绪")
    # 联动关机配置
    v_slink = tk.BooleanVar(value=bool(cfg.get("shutdown_link_enabled", False)))
    v_speer = tk.StringVar(value=str(cfg.get("shutdown_peer_ip", "")))
    v_sport = tk.StringVar(value=str(cfg.get("shutdown_port", SHUTDOWN_DEFAULT_PORT)))
    v_ssecret = tk.StringVar(value=str(cfg.get("shutdown_secret", "")))
    v_sdelay = tk.StringVar(value=str(cfg.get("shutdown_delay", 60)))
    role = tk.StringVar(value="本机角色: 检测中…")

    def persist():
        c = load_config()
        c.update({
            "autostart": bool(v_auto.get()),
            "delay_enabled": bool(v_delay.get()),
            "target_mac": v_mac.get().strip(),
            "broadcast_ip": v_ip.get().strip(),
            "port": v_port.get().strip(),
            "shutdown_link_enabled": bool(v_slink.get()),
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

    def wait_autostart(target, tries=15):
        """等待提权子进程写回配置，最多约 15 秒"""
        c = load_config()
        if bool(c.get("autostart")) == target:
            v_auto.set(target)
            status.set("开机自启设置成功")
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
            v_auto.set(ok)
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

    # ---------- 联动关机: 安装/卸载/角色显示 ----------
    def refresh_role():
        try:
            info = query_shutdown_services()
        except Exception:
            info = {}
        parts = []
        if str(info.get("watch", "")).lower() == "running":
            parts.append("发送端(A)")
        if str(info.get("listen", "")).lower() == "running":
            parts.append("接收端(B)")
        role.set("本机角色: " + ("、".join(parts) if parts else "未安装"))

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
        if kind == "watch" and not str(c.get("shutdown_peer_ip", "")).strip():
            messagebox.showerror("缺少配置", "发送端(A)需要填写「对方 IP」= 接收端(B)的 IP。")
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

    main = ttk.Frame(root, padding=16)
    main.grid()

    ttk.Checkbutton(main, text="开机自启（开机后自动运行）", variable=v_auto, command=on_auto)\
        .grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 8))

    ttk.Checkbutton(main, text="开机后延时", variable=v_delay, command=persist)\
        .grid(row=1, column=0, sticky="w")
    ttk.Entry(main, textvariable=v_secs, width=6).grid(row=1, column=1, padx=(4, 2))
    ttk.Label(main, text="秒发送 WOL").grid(row=1, column=2, sticky="w")

    box = ttk.LabelFrame(main, text="WOL 目标信息", padding=10)
    box.grid(row=2, column=0, columnspan=3, sticky="ew", pady=(10, 6))
    ttk.Label(box, text="目标 MAC").grid(row=0, column=0, sticky="w", pady=2)
    ttk.Entry(box, textvariable=v_mac, width=24).grid(row=0, column=1, pady=2)
    ttk.Label(box, text="广播地址").grid(row=1, column=0, sticky="w", pady=2)
    ttk.Entry(box, textvariable=v_ip, width=24).grid(row=1, column=1, pady=2)
    ttk.Label(box, text="端口").grid(row=2, column=0, sticky="w", pady=2)
    ttk.Entry(box, textvariable=v_port, width=24).grid(row=2, column=1, pady=2)

    for var in (v_mac, v_ip, v_port, v_secs, v_speer, v_sport, v_ssecret, v_sdelay):
        var.trace_add("write", lambda *a: persist())

    sbox = ttk.LabelFrame(main, text="联动关机（A 关机 → B 跟着关机）", padding=10)
    sbox.grid(row=3, column=0, columnspan=3, sticky="ew", pady=(0, 6))

    ttk.Checkbutton(sbox, text="启用关机联动", variable=v_slink, command=persist)\
        .grid(row=0, column=0, columnspan=4, sticky="w")

    ttk.Label(sbox, text="对方 IP").grid(row=1, column=0, sticky="w", pady=2)
    ttk.Entry(sbox, textvariable=v_speer, width=16).grid(row=1, column=1, padx=(2, 8), pady=2)
    ttk.Label(sbox, text="端口").grid(row=1, column=2, sticky="w")
    ttk.Entry(sbox, textvariable=v_sport, width=6).grid(row=1, column=3, sticky="w", pady=2)

    ttk.Label(sbox, text="密钥").grid(row=2, column=0, sticky="w", pady=2)
    ttk.Entry(sbox, textvariable=v_ssecret, width=16, show="*").grid(row=2, column=1, padx=(2, 8), pady=2)
    ttk.Label(sbox, text="延时(秒)").grid(row=2, column=2, sticky="w")
    ttk.Entry(sbox, textvariable=v_sdelay, width=6).grid(row=2, column=3, sticky="w", pady=2)

    sbtns = ttk.Frame(sbox)
    sbtns.grid(row=3, column=0, columnspan=4, sticky="ew", pady=(6, 0))
    ttk.Button(sbtns, text="本机是发送端(A)：关机时通知对方",
               command=lambda: on_install_shutdown("watch"))\
        .grid(row=0, column=0, padx=(0, 4), sticky="ew")
    ttk.Button(sbtns, text="本机是接收端(B)：收到通知后关机",
               command=lambda: on_install_shutdown("listen"))\
        .grid(row=0, column=1, padx=4, sticky="ew")
    ttk.Button(sbtns, text="卸载联动", command=on_uninstall_shutdown)\
        .grid(row=0, column=2, padx=(4, 0), sticky="ew")

    ttk.Label(sbox, textvariable=role, foreground="#0a6")\
        .grid(row=4, column=0, columnspan=4, sticky="w", pady=(4, 0))
    ttk.Label(sbox,
              text="A(先关机那台)填对方IP=B的IP；B(跟着关那台)只填端口/密钥/延时；两端密钥和端口必须一致",
              foreground="#888", wraplength=420, justify="left")\
        .grid(row=5, column=0, columnspan=4, sticky="w", pady=(2, 0))

    ttk.Button(main, text="开启", command=on_send)\
        .grid(row=4, column=0, columnspan=3, pady=(6, 4), sticky="ew")
    ttk.Label(main, textvariable=status, foreground="#0a6")\
        .grid(row=5, column=0, columnspan=3, sticky="w", pady=(4, 0))
    ttk.Label(main, text="配置改动即时保存到 wol_config.json", foreground="#888")\
        .grid(row=6, column=0, columnspan=3, sticky="w", pady=(2, 0))

    root.after(200, refresh_role)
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
    ensure_config()
    build_gui()

if __name__ == "__main__":
    main()
