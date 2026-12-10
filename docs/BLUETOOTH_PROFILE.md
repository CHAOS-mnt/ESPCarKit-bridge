# Bluetooth Profile 配置

本文档说明 ESP32 Bridge 的蓝牙身份（名称、CoD、EIR）、配对策略和 SDP record 是怎么配置的，以及哪些取值经过了验证。
所有选项都在 `idf.py menuconfig` → **ESP32 Bluetooth Bridge** 下，定义在
`firmware/esp32-bridge/main/Kconfig.projbuild`；代码里由 `main/app_config.c` 汇总成配置结构体后交给各组件，
组件自身不读取 Kconfig。

## 1. 两种连接方向

| 方向 | 做法 | 状态 |
|---|---|---|
| **Bridge 主动连出**（CarPlay 路径） | Host 发 `RFCOMM_CONNECT(mode = 1)`，Bridge 寻呼手机，对它做 SDP 查询（UUID `00000000-deca-fade-deca-deafdecacafe`），拿到 RFCOMM Channel 后连出 | **已在真机验证**，包括完整的 CarPlay 建立过程。这条路径**不需要** Bridge 发布任何 SDP record |
| 对端主动连入 | 对端查询 Bridge 发布的 SDP record（§4）后连入；桥接模式下只在有 READY 的 Host 且当前没有会话时接受（独立的回显测试模式在没有会话时接受任何连入）；Host 用不上就用 `RFCOMM_DISCONNECT` 关闭 | 不属于 CarPlay 路径。用 PC 连入测试 profile 可行。**不要在 iPhone 蓝牙列表里点击本设备**：手机会在约 1 秒后断开并要求忽略设备 |

### 外呼的寻呼

- 默认是「盲寻呼」：BTstack 在需要 ACL 时发 Create_Connection，带 Page Scan Repetition Mode R0 和无效的时钟偏移；
  页超时是 BTstack 默认的 0x6000（约 15.4 秒），超时（`0x04`）后固件立即报 `RFCOMM_CONNECT_FAILED`，不重试。
- 对一台已配对的 iPhone 实测（固件侧串口日志，10 次连接）：手机亮屏或刚锁屏时寻呼 0.2–3.0 秒（多数 1.2 秒以内），锁屏并闲置后两次分别为 10.9 秒和 6.0 秒；
  寻呼之后的 SDP + RFCOMM 每次 0.4–0.8 秒。另外，Host 一侧观察到端到端连接耗时 2–14 秒，一次约 16 秒后以 `0x04` Page Timeout 失败（这些数字没有对应的固件侧记录）。
  长时间寻呼推断跟手机状态（锁屏闲置时的页扫描行为）有关，不是固件的寻呼参数造成的；只测过一台 iPhone。
- 可选的时钟偏移缓存（`BRIDGE_PAGE_CLOCK_OFFSET_CACHE`，**默认关，实验性**）：用对端上次的时钟偏移和 PSR 寻呼，对照没有显示出好处（对照数据见 `docs/FIRMWARE_ARCHITECTURE.md` §9）；
  机制见 `docs/FIRMWARE_ARCHITECTURE.md` §5。每次外呼的耗时日志与此选项无关，始终开启。

## 2. GAP 身份

| 选项 | 默认值 | 说明 |
|---|---|---|
| `BRIDGE_BT_NAME` | `ESP32 Bridge` | 蓝牙本地名，也出现在 EIR 和 Bridge Protocol 的 `name` 字段 |
| `BRIDGE_BT_CLASS_OF_DEVICE` | `0x000420` | Major class Audio/Video，minor class Car audio，无 service class 位 |
| `BRIDGE_BT_CONNECTABLE_AT_BOOT` | `y` | 启动后是否开启 Page Scan |

EIR 由固件自动生成：完整本地名，加上所有已启用 profile 的服务 UUID（16-bit 和 128-bit 各一个列表）。
设备只在配对模式开启时可被发现。

CoD 和 EIR 的取值没有可靠出处，但在默认值下 iPhone 可以完成配对、接受 iAP2 会话并建立 CarPlay，所以至少这些默认值不妨碍主流程。

## 3. 配对与安全

| 选项 | 默认值 | 说明 |
|---|---|---|
| `BRIDGE_BT_IO_CAP_*` | `DISPLAY_YES_NO` | SSP IO Capability。与 iPhone 配对时走数值比较 |
| `BRIDGE_BT_REQUIRE_MITM` | `n` | 关闭时安全级别为 2（要求加密，接受 Just Works）；开启时为 3（要求 MITM 保护） |
| `BRIDGE_PAIRING_AT_BOOT_*` | `IF_NO_BONDS` | 启动时是否进入配对模式：从不 / 没有配对记录时 / 总是 |
| `BRIDGE_PAIRING_DURATION_S` | `300` | 启动时进入的配对模式持续多久 |
| `BRIDGE_PAIRING_AUTO_ACCEPT_NO_HOST` | `y` | 桥接模式下只在 Host 打开过 `HOST_CONFIRMS` 而当前没有 Host 在线时生效：`y` = 配对模式内（或对没有已存密钥的连接目标）接受，`n` = 拒绝。`HOST_CONFIRMS` 关闭时（默认，也是每次重启后的状态）确认请求总是自动接受，与本选项无关。回显测试模式下本选项始终适用 |

配对被允许的条件（实现在 `components/bluetooth/src/bt_bonding.c`）：

1. 配对模式开启；或者
2. 对端是 Host 发起的 `RFCOMM_CONNECT` 的目标，**并且**本机没有保存它的 Link Key。

其他情况一律对 IO Capability Request 回复否定应答。传统 PIN 配对始终拒绝。已配对设备在配对模式之外要求重新配对
也被拒绝：需要先 `DELETE_BOND` 或开启配对模式。Link Key 保存在 NVS 里（BTstack 自带的 TLV 实现），最多 16 条。

与 iPhone 配对的实测要点：

- 配件发起配对时，iPhone 必须解锁并停在 **设置 > 蓝牙** 页面，否则 iOS 在几十毫秒内自动否决
  （`PAIRING_COMPLETE(status = 0x05)`，随后 `RFCOMM_CONNECT_FAILED(bt_status = 0x66)`）。重连不受此限制。
- 手机「忽略此设备」后，Bridge 仍保存着旧密钥，连接会以 `bt_status = 0x63` 失败，需要删除配对记录后重新配对。

## 4. SDP Profile

Bridge 自己发布的 SDP record 只供对端连入（§1）使用，**不属于 CarPlay 路径**。

SDP record 用一张声明式的表描述，定义在 `components/bluetooth/src/bt_profiles.c`，由 `bt_sdp.c` 编译成 BTstack
需要的字节序列并注册。支持的数据元素：nil、无符号 / 有符号整数、UUID16 / 32 / 128、字符串、布尔、URL、
sequence、alternative，可以任意嵌套，Attribute ID 任意。Record 里的 RFCOMM Channel 与实际监听的 Channel
取自同一个配置值，不会不一致。要增删改属性，只需要改 `bt_profiles.c` 里对应 profile 的属性表。

两个 profile 可以同时启用，各用各的 RFCOMM Channel；同一时刻只支持一个 RFCOMM 会话。

### 4.1 Generic RFCOMM Test Profile

用于 PC / BlueZ 上的蓝牙通信测试，默认启用。

| 选项 | 默认值 |
|---|---|
| `BRIDGE_PROFILE_TEST_ENABLE` | `y` |
| `BRIDGE_PROFILE_TEST_CHANNEL` | `1` |
| `BRIDGE_PROFILE_TEST_UUID` | `6E0F1C2A-8B3D-4C5E-9A71-2F4B6D8E0A13`（本项目自定的测试 UUID） |
| `BRIDGE_PROFILE_TEST_NAME` | `ESP32 Bridge Serial` |

Record 内容：

| Attribute | 值 |
|---|---|
| ServiceClassIDList (0x0001) | 测试 UUID128，SerialPort (0x1101) |
| ProtocolDescriptorList (0x0004) | ((L2CAP), (RFCOMM, channel)) |
| BrowseGroupList (0x0005) | PublicBrowseRoot |
| LanguageBaseAttributeIDList (0x0006) | 英语，UTF-8，基址 0x0100 |
| BluetoothProfileDescriptorList (0x0009) | (SerialPort, 版本 1.2) |
| ServiceName (0x0100) | 配置的名称 |

带上 SerialPort 类是为了让 BlueZ 的工具和手机上的串口终端 App 能找到并打开它。
已验证（间接，PC 找到了服务并连入）：一台 Windows PC（自带蓝牙栈）可以查询到这个 record、发起配对、连入 Channel 1 并收发数据。

### 4.2 Configurable Accessory Profile

配件侧 iAP2 record，**默认关闭，未在硬件上验证**。

| 选项 | 默认值 |
|---|---|
| `BRIDGE_PROFILE_ACCESSORY_ENABLE` | `n` |
| `BRIDGE_PROFILE_ACCESSORY_CHANNEL` | `2` |
| `BRIDGE_PROFILE_ACCESSORY_UUID` | `00000000-deca-fade-deca-deafdecacaff` |
| `BRIDGE_PROFILE_ACCESSORY_NAME` | `Wireless iAP` |

Record 内容：ServiceClassIDList（配置的 UUID128）、ProtocolDescriptorList（(L2CAP), (RFCOMM, channel)）、
BrowseGroupList、LanguageBaseAttributeIDList、ServiceName。

**这些取值是未经验证的假设**，没有真机测试表明 iPhone 会连入它，是否还需要其他属性也未知。启用它不影响主动连出的路径。

## 5. RFCOMM 参数

| 选项 | 默认值 | 说明 |
|---|---|---|
| `BRIDGE_RFCOMM_MAX_FRAME_SIZE` | `1012` | 本机愿意接收的最大 RFCOMM 帧长，只对连入的通道生效。上限 1012 对应一个 3-DH5 基带包 |
| `BRIDGE_RFCOMM_INITIAL_CREDITS` | `4` | 通道建立时发给对端的 credit 数。必须满足 `credits × (8 + 最大帧长) ≤ B2H 缓冲 − 事件保留空间` |
| `BRIDGE_RFCOMM_TX_MAX_CHUNK` | `358` | Bridge 发往对端的每个 RFCOMM 帧最多携带的字节数，0 表示只受 MTU 限制 |
| `BRIDGE_BT_ACL_ALLOW_5SLOT` / `BRIDGE_BT_ACL_ALLOW_3MBPS` | `y` / `y` | 诊断用：关闭后在每条 ACL 链路建立时限制可用的基带包类型 |

`BRIDGE_RFCOMM_TX_MAX_CHUNK` 的保守默认值和两个 ACL 诊断开关都与一个硬件现象（与 RTL8761B USB 适配器之间的链路不稳定）有关，
见 `docs/FIRMWARE_ARCHITECTURE.md` §10.1。与 iPhone 实测协商出的 RFCOMM MTU 是 1007，与 Windows PC 是 1011。
