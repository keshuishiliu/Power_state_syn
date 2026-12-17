# Power_state_syn

**两台 Windows 电脑的电源状态联动工具**：A 开机时通过 WOL 唤醒 B；A 关机时 B 跟着关机。

单文件 exe（Python + tkinter 界面），无第三方运行时依赖，纯局域网、点对点通信。

---

## 功能

| 功能 | 说明 |
|---|---|
| **WOL 开机唤醒** | 系统启动后（或手动点「开启」）向目标机器网卡发送 WOL 魔术包唤醒 |
| **开机自启** | 勾选即注册 Windows 开机计划任务（SYSTEM 权限，静默运行，不弹窗） |
| **延时发送** | 开机后延时 N 秒（默认 45 秒）再发送，避开网卡/网络栈未就绪 |
| **关机联动** | A 关机时自动发 UDP 信号通知 B，B 收到后延时关机（默认 60 秒，可取消） |
| **区分重启** | A 只是**重启**时不通知 B（通过系统日志 1074 事件判断） |
| **密钥认证** | 关机信号带 HMAC-SHA256 校验，密钥不符直接丢弃 |
| **配置持久化** | 界面改动即时保存到 `wol_config.json`，下次启动自动加载 |

---

## 工作原理

```
┌──────────────── A 电脑（发送端）─────────────────┐        ┌──────────────── B 电脑（接收端）────────────────┐
│                                                  │        │                                                │
│  ① A 开机                                        │        │                                                │
│     └ 计划任务 WOLSender_AutoStart               │        │                                                │
│        exe --silent → 延时 → 广播 WOL 魔术包 ────┼──UDP 9─┼──▶ 网卡收到魔术包 → B 开机                    │
│                                                  │        │                                                │
│  ② A 关机                                        │        │                                                │
│     └ 服务 WOLShutdownWatch                      │        │                                                │
│        收到系统关机通知 → 查 1074 事件：重启? 跳过 │        │                                                │
│        → UDP 单播关机包（7 字节魔数+32 字节 HMAC）┼──UDP───┼──▶ 服务 WOLShutdownListener 收到             │
│                                                  │ 19009  │       → HMAC 校验 → 通过 → 关机                │
│                                                  │        │       → shutdown /s /t 60（可 shutdown /a 取消）│
└──────────────────────────────────────────────────┘        └────────────────────────────────────────────────┘
```

- **WOL 魔术包**：`6 × 0xFF + 16 × 目标 MAC(6 字节)` = 102 字节，UDP 广播到 `广播地址:端口`（默认 `255.255.255.255:9`）；静默模式连发 3 次、间隔 3 秒
- **关机信号包**：`b"WOLSHUT"`(7 字节) + `HMAC-SHA256(密钥, "WOLSHUT")`(32 字节) = 39 字节，UDP **单播**到对方 IP:端口（默认 19009）
- **服务框架**：`ctypes` 直接调用 `advapi32`（`StartServiceCtrlDispatcherW` 等），不依赖 `pywin32`

---

## 目录结构

```
Power_state_syn/
├─ WOLSender.exe            # 成品程序（自行构建，或从 Releases 获取）
├─ wol_sender.py            # 源码（全部逻辑：GUI、WOL、联动服务）
├─ WOLSender.spec           # PyInstaller 打包配置
├─ wol_config.json          # 运行配置（首次启动自动生成，不入库，含密钥）
├─ wol_config.example.json  # 配置示例（占位值，供参考）
├─ wol.log                  # 运行日志（不入库）
├─ README.md
└─ .gitignore
```

> `WOLSender.exe`、`wol_config.json`、`wol.log` 均**不入库**（二进制过大 / 含密钥）。
> `WOLSender.exe` 与 `wol_config.json` 必须放在**同一目录**，配置和日志始终生成在 exe 旁边。

---

## 快速开始

1. 准备 `WOLSender.exe`（从 Releases 下载，或按下方「构建」自行打包）。
2. 把 `WOLSender.exe` 放进一个固定目录，双击运行——首次启动会自动生成 `wol_config.json`。
3. 面向 A、B 两台机器分别操作（见下）。

### A 电脑（发送端：先开机、先关机的那台）

| 区域 | 要填/要勾 |
|---|---|
| WOL 唤醒 | 目标 MAC = **B 的网卡 MAC**；广播地址 `255.255.255.255`；端口 `9` |
| 开机自启 | 勾选（弹 UAC 点确认） |
| 联动关机 | 勾「启用关机联动」；**对方 IP = B 的 IP**；端口 `19009`；密钥（自定，两端一致） |
| 按钮 | 点「**本机是发送端(A)：关机时通知对方**」 |

### B 电脑（接收端：被唤醒、跟着关机的那台）

| 区域 | 要填/要勾 |
|---|---|
| WOL 唤醒 | 不配置（B 是被唤醒的一方） |
| 联动关机 | 勾「启用关机联动」；端口 `19009`；**与 A 相同的密钥**；延时 `60` 秒 |
| 按钮 | 点「**本机是接收端(B)：收到通知后关机**」 |

**角色口诀**：「关机时通知别人」= 发送端 A；「被通知后关机」= 接收端 B。
点完按钮后窗口会显示当前本机角色（`发送端(A)` / `接收端(B)` / `未安装`）。

> 两端**端口、密钥必须完全一致**；只有 A 需要填「对方 IP」；延时只有 B 端有意义。

### 前置条件（必须满足，否则 WOL 无效）

- 目标机 BIOS/UEFI 开启 **Wake on LAN / PCI-E 唤醒**，且关闭 ErP 深度节能
- 目标机网卡驱动：属性 → 电源管理 → 允许此设备唤醒计算机；高级 → 魔术包唤醒
- WOL 只在**同一广播域（同一局域网）**生效；跨网段需要路由器或常开中转设备
- 两台机器同一子网可直接用；B 端服务安装时会自动添加防火墙入站规则 `WOLShutdownListener_UDP<端口>`

---

## 界面与配置

### 界面

```
┌─ WOL 唤醒发送器 ──────────────────────────────┐
│ ☑ 开机自启                                    │
│ ☑ 开机后延时 [45] 秒发送 WOL                  │
│ 目标 MAC   [AA:BB:CC:DD:EE:FF      ]           │
│ 广播地址   [255.255.255.255        ]           │
│ 端口       [9                      ]           │
│                  [ 开启 ]   (立即手动发送一次) │
│ 状态：...                                      │
│ ── 联动关机 ──                                 │
│ ☑ 启用关机联动                                │
│ 对方 IP   [                       ]           │
│ 端口      [19009   ]  延时 [60] 秒            │
│ 密钥      [********] (掩码显示)                │
│ [本机是发送端(A)：关机时通知对方]             │
│ [本机是接收端(B)：收到通知后关机]             │
│ [卸载联动]    本机角色：未安装                 │
└────────────────────────────────────────────────┘
```

### `wol_config.json` 字段

| 字段 | 默认值 | 说明 |
|---|---|---|
| `autostart` | `false` | 开机自启计划任务是否已注册 |
| `delay_enabled` | `true` | 开机自启时是否延时发送 |
| `delay_seconds` | `45` | 开机后延时秒数 |
| `target_mac` | `AA:BB:CC:DD:EE:FF` | 被唤醒机器的网卡 MAC（占位，需改为真实值） |
| `broadcast_ip` | `255.255.255.255` | WOL 广播地址 |
| `port` | `9` | WOL 端口 |
| `send_count` | `3` | 静默模式发送次数 |
| `retry_interval` | `3` | 静默模式发送间隔（秒） |
| `shutdown_link_enabled` | `false` | 是否启用关机联动（服务执行时检查） |
| `shutdown_peer_ip` | `""` | A 端填写的对方（B）IP |
| `shutdown_port` | `19009` | 关机信号 UDP 端口，两端一致 |
| `shutdown_secret` | `""` | 共享密钥，两端一致（勿泄露） |
| `shutdown_delay` | `60` | B 收到信号后的关机延时（秒） |

旧版配置缺少的新字段会自动补默认值，向下兼容。

---

## 子系统与自启动

| 项目 | 名称 | 说明 |
|---|---|---|
| 开机计划任务 | `WOLSender_AutoStart` | 触发器「系统启动时」，SYSTEM 最高权限，执行 `WOLSender.exe --silent` |
| 发送端服务 | `WOLShutdownWatch` | 收到 `SERVICE_CONTROL_SHUTDOWN` → 判断非重启 → 发 UDP 关机包 |
| 接收端服务 | `WOLShutdownListener` | 监听 UDP 端口 → 校验 HMAC → `shutdown /s /t <延时>` |
| 防火墙规则 | `WOLShutdownListener_UDP<端口>` | 安装接收端服务时自动创建 UDP 入站规则，卸载时移除 |

- 服务安装/卸载通过 PowerShell 提权执行（UAC）
- 开机自启注册/注销使用 PowerShell ScheduledTask 命令（`Register-ScheduledTask` 等，避开 `schtasks /RL` 的参数兼容问题）
- 重启判断：读取“系统”日志最新 1074 事件，`param5` 为「重启 / restart」则跳过通知

### 命令行参数

| 参数 | 作用 |
|---|---|
| `--silent` | 静默运行：读配置 → 延时 → 发送 WOL → 退出（供计划任务/服务调用） |
| `--selftest` | 自检：验证魔术包字节、HMAC 校验、配置读取等，输出 `SELFTEST_OK` |
| `--enable-autostart` / `--disable-autostart` | 注册 / 注销开机计划任务 |
| `--install-shutdown-watch` | 安装 A 端发送服务（需管理员） |
| `--install-shutdown-listen` | 安装 B 端监听服务（需管理员） |
| `--uninstall-shutdown` | 卸载两类联动服务并清理防火墙规则（需管理员） |
| `--shutdown-watch-service` / `--shutdown-listen-service` | 内部使用：作为 Windows 服务入口运行 |

---

## 构建

环境要求：Windows 10/11，Python 3.10+（**必须带 tkinter**，如 python.org 官方安装包；部分精简版/嵌入式 Python 不含 tkinter，会导致打包产物运行时报 `Unhandled exception in script`）。

```bash
# 1. 建虚拟环境并安装 PyInstaller
python -m venv buildenv
buildenv\Scripts\python.exe -m pip install pyinstaller

# 2. 打包单文件（无控制台窗口）
buildenv\Scripts\python.exe -m PyInstaller --noconsole --onefile --name WOLSender wol_sender.py

# 3. 产物：dist\WOLSender.exe
```

> 打包时可用 `WOLSender.spec`：`buildenv\Scripts\python.exe -m PyInstaller WOLSender.spec`。
> 若重建打包目录，先清理 `build\`。建议在 `dist\` 验证一次：`dist\WOLSender.exe --selftest`。

---

## 注意事项 / 已知限制

- **强制关机 / 长按电源 / 直接断电**：收不到系统关机通知，不会发出联动信号
- **A 重启不联动 B**：按设计只对「真关机」生效
- **B 关机有 60 秒缓冲**：期间执行 `shutdown /a` 可取消
- **密钥安全**：`wol_config.json` 明文保存 `shutdown_secret`，不要提交/共享该文件；使用 UDP **单播**而非广播，避免误关同网段其他机器
- **UDP 可能丢包**：发送端连发 3 次；极端情况（对端瞬间断网/睡眠）仍可能收不到
- **路径依赖**：计划任务与服务登记的是 exe 的绝对路径，**移动 exe 后需要重新安装**（重新勾选开机自启 / 重新点安装按钮）
- **不能挪到其他机器照用服务**：每台机器需按自己的角色重新安装
- **系统版本**：Windows 10/11 已测；旧版 Windows 服务管理接口可能有差异
- 本工具仅用于**自己的局域网设备联动**；请勿将 UDP 端口暴露到公网或使用弱密钥

---

## 许可

个人项目，仅供学习与自用。
