# win_bt_iap2_probe.py：不用 ESP32 验证 "Bluetooth link segment"

用 Windows 自带蓝牙栈 + Python 标准库，检查已配对的 iPhone 是否：

1. 在 SDP 中暴露 iAP2 服务（UUID `00000000-deca-fade-deca-deafdecacafe`）并给出 RFCOMM channel；
2. 接受来自第三方主机的出站 RFCOMM 连接；
3. 收到 iAP2 detect 序列 `FF 55 02 00 EE 10` 后回送同样 6 字节。

参照上游项目 PlayPort（<https://github.com/youcci/playport>，`macos/bt-bridge/main.swift`）的 macOS helper 和其 link engine
（每 1 s 重发一次 detect，直到收到回送）。不做 link sync / MFi 认证。工具不配对、不扫描、不改设置；但实时 SDP 查询会让 Windows 刷新它自己缓存的该设备服务列表。
若手机与 Windows 未配对（或配对已失效），连接可能让手机或 Windows 弹出配对提示，请拒绝。

## 硬件要求

需要由 Microsoft 蓝牙栈驱动的 Bluetooth Classic BR/EDR radio；仅支持 BLE 的适配器（例如基于 nRF52840 的）无法使用。可用 `radios` 检查。

## 手工准备（只需一次）

1. iPhone：解锁，打开 设置 > 蓝牙，并停留在该页面（只有这时 iPhone 可被发现）。
2. Windows：设置 > 蓝牙和其他设备 > 添加设备 > 蓝牙，选中 iPhone，两边核对 6 位数字并确认。
   列表里没有 iPhone 时：设置 > 蓝牙和其他设备 > 设备 >「蓝牙设备发现」改为「高级」后重试。
3. `python tools/win_bt_iap2_probe.py paired` → iPhone 应显示 `paired=yes`，记下地址。

## 运行

```powershell
python tools/win_bt_iap2_probe.py probe AA:BB:CC:DD:EE:FF
```

运行时保持 iPhone 解锁、靠近电脑。其他命令：`radios`、`paired [--services]`、
`sdp ADDR [--all|--uuid U|--raw]`；完整参数见 `--help`。

## 结果判读

| 输出 / 退出码 | 含义 | 下一步 |
| --- | --- | --- |
| `RESULT: PASS`（0） | 1–3 步全部成立 | 记录日志，假设的 BT 段成立 |
| `PASS (with note)`（0） | 回送了 detect，但前面有别的字节 | 记录前缀字节；PlayPort 的 engine 会拒绝这种流 |
| `NO ECHO`（1） | RFCOMM 已连上，但没有回送 | 看日志里收到的字节（`FF 5A…` = iAP2 link 包，`FF 55…` = 疑似 iAP1） |
| 退出码 3 | Windows 不认识 / 未配对该地址 | 按上面步骤配对 |
| 退出码 4 + "none contains" | 手机可达，两次查询（含全量浏览）后所有 record 里都没有该 UUID（若浏览发现了该 UUID，会直接用其 channel 继续，不报此错） | 看自动列出的全部 record；有 deca-fade 系列就 `--uuid`/`--channel` 重试 |
| 退出码 4 + "answered but returned no SDP records at all" | 设备有应答，但没有返回任何 SDP record | 解锁手机后重试；仍为空则该设备不通过 SDP 暴露服务 |
| 退出码 4/5 + "no SDP records at all (...)"（浏览查询报错） | 很可能不可达 | 解锁、靠近、确认蓝牙开着后重试 |
| 退出码 5 `WSAECONNREFUSED` | 手机拒绝该 channel 的连接 | 加 `--encrypt` 重试（仅限仍处于配对状态的设备；若配对已失效，手机/Windows 可能弹出配对提示，请拒绝）；再试 `--via-uuid` |
| 退出码 5 `WSAETIMEDOUT` / timeout | 寻呼无响应 | 同上"不可达" |
| 退出码 6 `WSAEACCES` | 认证 / 安全失败 | 在 Windows 里删除 iPhone 重新配对，再加 `--encrypt` 试 |
| 退出码 7 | 本机问题（无 radio、蓝牙关闭） | `radios` 检查 |

## 已验证 / 未验证

已验证：`radios`、`paired`（只读）、参数校验、对不存在地址的 SDP / connect 失败路径（自然超时和短超时）、
基于 Windows SDP 缓存的 `WSALookupServiceNext` + SDP record 解析、`--encrypt` 的 setsockopt；
stage 5（detect 收发 / 判定）用本地 socketpair 模拟手机的各种行为验证过。
已用已配对的 iPhone 实测（Windows 自带蓝牙栈）：SDP 返回服务名 `Wireless iAP`、RFCOMM channel 1，
发送 detect 序列后手机原样回显（详见 `docs/FIRMWARE_ARCHITECTURE.md` 第 9 节）。
**未验证：** 其他 iPhone 型号 / iOS 版本、其他蓝牙适配器和 Windows 版本上的行为。
