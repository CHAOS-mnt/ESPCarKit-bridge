# ESP32 Bluetooth Classic Bridge Protocol v1

本文档定义 ESP32 Bridge（下称 **Bridge**）与 Host Application（下称 **Host**，目标是 iPadOS App，
开发和测试时也可以是 `tools/host_test.py`）之间的通信协议。目标是：只读本文档、配合 `tools/mock_bridge.py`，
就能独立实现一个兼容的客户端（例如 Swift `ESP32Transport`），不需要阅读固件源码。

- 协议版本：**1**
- 传输：协议与承载无关，两种承载上的字节流完全相同。参考固件的**产品承载是 BLE**（LE L2CAP 通道，§14，默认开启）；
  **TCP 承载**（单条 TCP 连接，Bridge 监听，Host 主动连接）是开发 / 测试用的可选承载，参考固件默认关闭（编译选项 `BRIDGE_TCP_ENABLE`）。
  下文凡写「TCP」的地方，指的是这条字节流的 TCP 形式，BLE 上的对应关系见 §14
- 默认端口：**7654**（可配置，仅 TCP 承载）
- mDNS（可选，仅 TCP 承载；BLE 承载靠广播和 GATT 特征发现，§14.1）：服务类型 `_espbt-bridge._tcp`，TXT 记录 `proto=1`、`name=<蓝牙本地名>`，支持配对的固件还有 `pair=0` 或 `pair=1`（配对窗口是否开着，§4.5）
- 字节序：所有多字节整数均为 **大端（network byte order）**
- 本协议与平台无关，不依赖 BTstack 的任何内部数据结构，也不依赖 PlayPort 的任何接口

## 1. 设计选择

**单连接 + 二进制帧**，而不是独立的 Control Socket 和 Data Socket。依据：

1. 控制事件和数据之间有严格的先后关系（`RFCOMM_OPENED` 必须先于该会话的第一个 `DATA`，
   该会话的最后一个 `DATA` 必须先于 `RFCOMM_CLOSED`）。单连接天然保序，双连接需要额外的同步机制。
2. 生命周期只有一个：TCP 断开即 Host Session 结束，不存在「一条断了另一条还在」的半开状态。
3. ESP32 的 socket 和内存都有限，一个连接一套缓冲区。
4. Swift `NWConnection` 和 Python `socket` 实现一个 8 字节定长头的分帧都很简单。

代价是控制命令和数据共享同一条流，Host→Bridge 方向存在队头阻塞，见 [§8 流量控制](#8-流量控制与缓冲)。

RFCOMM payload 在 `DATA` 帧里原样传输，不做 Hex / Base64 / 转义。Bridge 不解析 payload。

## 2. 帧格式

TCP 是字节流：一次 read 可能拿到半个帧，也可能拿到多个帧。**接收方必须按下面的头部自行重组帧**，
不得假设一次 read / write 对应一个帧，也不得假设一个 `DATA` 帧对应一个 RFCOMM 包或一个上层协议包。

每个帧 = 8 字节头 + `length` 字节 payload：

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 1 | `magic0` | 固定 `0x45`（`'E'`） |
| 1 | 1 | `magic1` | 固定 `0x42`（`'B'`） |
| 2 | 1 | `type` | 消息类型，见 §3 |
| 3 | 1 | `flags` | v1 保留。发送方填 0，接收方忽略 |
| 4 | 2 | `id` | 含义取决于 `type`：命令 / 响应 / PING / PONG 为 Request ID；`DATA` 为 RFCOMM Session ID；其余填 0 |
| 6 | 2 | `length` | payload 字节数，`0..4096` |

- **最大 payload 长度 `MAX_PAYLOAD` = 4096**。`length > 4096` 是致命错误（`FRAME_TOO_LARGE`）。
- `magic` 不匹配是致命错误（`BAD_MAGIC`）——说明流已失步，不尝试重新同步，直接断开。
- 帧头格式在所有协议版本中保持不变；协议版本在握手的 `HELLO` / `HELLO_ACK` 中协商。

### 前向兼容规则

- 任何消息体都可能在以后的小版本里**在末尾追加字段**。接收方必须忽略自己不认识的尾部字节。
- 消息体短于本文档规定的最小长度：命令返回 `INVALID_PARAM`；事件直接忽略。
- Host 收到不认识的 `type`：忽略该帧（仍按 `length` 跳过 payload）。
- Bridge 在 READY 状态下收到的帧按下列顺序处理：
  1. `HELLO` 或 `AUTH`：`ERROR(UNEXPECTED_MESSAGE)` 并断开。
  2. 已定义的命令（§3 中 H→B 的 `0x20–0x2B`）且 `id = 0`：忽略，不回复。
  3. `0x20 ≤ type ≤ 0x3F`、不是已定义的命令、且 `id ≠ 0`（这包括 Host 误发的 `0x30`）：回复 `RESPONSE(UNSUPPORTED)`。
  4. 其余（未定义的类型、只应由 Bridge 发出的类型如 `PONG` 和各事件）：忽略。
- `BAD_MAGIC` 和 `FRAME_TOO_LARGE` 这两种分帧错误在任何状态下都优先于状态检查：握手完成前收到超长帧，
  得到的是 `FRAME_TOO_LARGE` 而不是 `UNEXPECTED_MESSAGE`。

## 3. 消息类型一览

方向：H→B 表示 Host 发给 Bridge，B→H 相反。

| type | 名称 | 方向 | `id` | 说明 |
|---:|---|---|---|---|
| `0x01` | `HELLO` | H→B | 0 | 握手第一步，版本范围 + 客户端随机数 |
| `0x02` | `HELLO_ACK` | B→H | 0 | 选定版本、Bridge 参数、服务端随机数 |
| `0x03` | `AUTH` | H→B | 0 | Host 的认证码 |
| `0x04` | `AUTH_OK` | B→H | 0 | Bridge 的认证码 |
| `0x05` | `PING` | H→B | Request ID | 心跳，payload 0..16 字节 |
| `0x06` | `PONG` | B→H | 同 PING | 原样回显 payload |
| `0x07` | `PAIR_REQUEST` | H→B | 0 | 配对：Host 的临时公钥（可选功能，§4.5） |
| `0x08` | `PAIR_RESPONSE` | B→H | 0 | 配对：Bridge 的临时公钥 |
| `0x0F` | `ERROR` | 双向 | 0 | **致命错误**，发送后立即关闭连接 |
| `0x20` | `GET_STATUS` | H→B | Request ID | 查询完整状态 |
| `0x21` | `RFCOMM_CONNECT` | H→B | Request ID | 主动建立 RFCOMM 连接 |
| `0x22` | `RFCOMM_DISCONNECT` | H→B | Request ID | 主动断开 RFCOMM |
| `0x23` | `BT_DISCONNECT` | H→B | Request ID | 断开 ACL 链路 |
| `0x24` | `SET_PAIRING_MODE` | H→B | Request ID | 开关配对模式（可发现 + 允许新配对） |
| `0x25` | `SET_CONNECTABLE` | H→B | Request ID | 开关 Page Scan |
| `0x26` | `PAIRING_REPLY` | H→B | Request ID | 回复配对确认请求 |
| `0x27` | `LIST_BONDS` | H→B | Request ID | 列出已配对设备 |
| `0x28` | `DELETE_BOND` | H→B | Request ID | 删除一条配对记录 |
| `0x29` | `CLEAR_BONDS` | H→B | Request ID | 删除全部配对记录 |
| `0x2A` | `INQUIRY_START` | H→B | Request ID | 开始扫描附近可被发现的蓝牙设备 |
| `0x2B` | `INQUIRY_CANCEL` | H→B | Request ID | 停止扫描 |
| `0x30` | `RESPONSE` | B→H | 同命令 | 命令响应 |
| `0x40` | `BRIDGE_READY` | B→H | 0 | 会话就绪 + 完整状态快照 |
| `0x41` | `BT_STATE` | B→H | 0 | 蓝牙控制器状态 / 扫描模式变化 |
| `0x42` | `ACL_CONNECTED` | B→H | 0 | 蓝牙 ACL 链路建立 |
| `0x43` | `ACL_DISCONNECTED` | B→H | 0 | 蓝牙 ACL 链路断开 |
| `0x44` | `PAIRING_CONFIRM_REQUEST` | B→H | 0 | 需要 Host 确认配对 |
| `0x45` | `PAIRING_COMPLETE` | B→H | 0 | 配对结束（成功或失败） |
| `0x46` | `RFCOMM_OPENED` | B→H | 0 | RFCOMM 会话建立 |
| `0x47` | `RFCOMM_CLOSED` | B→H | 0 | RFCOMM 会话结束 |
| `0x48` | `RFCOMM_CONNECT_FAILED` | B→H | 0 | 主动连接失败 |
| `0x49` | `INQUIRY_RESULT` | B→H | 0 | 扫描发现一台设备 |
| `0x4A` | `INQUIRY_COMPLETE` | B→H | 0 | 扫描结束 |
| `0x50` | `DATA` | 双向 | Session ID | 原始 RFCOMM 字节 |

Request ID 由 Host 选择，**不得为 0**，建议单调递增并在 `0xFFFF` 后回绕到 1。Bridge 对每个命令恰好回复一个
`id` 相同的 `RESPONSE`。Host 可以并发发出多个命令，响应按命令到达的顺序返回。
**一个命令引发的事件总是排在它的 `RESPONSE` 之后。**

### 公共字段编码

- **BD_ADDR**：6 字节，按书写顺序排列。`AA:BB:CC:DD:EE:FF` 编码为 `AA BB CC DD EE FF`。
  「无」用全 0 表示。
- **字符串**：1 字节长度 + UTF-8 字节，无终止符。
- **UUID128**：16 字节，按书写顺序（大端）。16-bit UUID `0xXXXX` 写成其 Bluetooth Base UUID 展开形式
  `0000XXXX-0000-1000-8000-00805F9B34FB`。

## 4. 握手与认证

```text
Host                                             Bridge
 |-- TCP connect（BLE：通道打开）---------------->|
 |-- HELLO(min_ver,max_ver,client_nonce,name) -->|
 |<-- HELLO_ACK(ver,flags,limits,server_nonce) --|     或 ERROR(UNSUPPORTED_VERSION) 后断开
 |-- AUTH(mac_host) ---------------------------->|
 |<-- AUTH_OK(mac_bridge) -----------------------|     或 ERROR(AUTH_FAILED) 后断开
 |<-- BRIDGE_READY(status snapshot) -------------|     会话进入 READY
 |<== 事件 / 响应 / DATA ========================>|
```

- Host 必须在 TCP 建立后（BLE：通道打开后）**5 秒**内完成 `HELLO` 和 `AUTH`，否则 Bridge 发送 `ERROR(HANDSHAKE_TIMEOUT)` 并断开。
- 握手期间收到任何其他类型的帧：`ERROR(UNEXPECTED_MESSAGE)` 并断开（§4.5 的 `PAIR_REQUEST` 除外）。
- Host **必须**在收到 `BRIDGE_READY` 之后再发送命令和 `DATA`；在此之前发出的帧可能被丢弃。

### 4.1 `HELLO`（`0x01`，H→B）

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 4 | `magic` | ASCII `"EBRG"` = `45 42 52 47` |
| 4 | 1 | `min_version` | Host 支持的最低协议版本 |
| 5 | 1 | `max_version` | Host 支持的最高协议版本 |
| 6 | 1 | `flags` | bit0 `ENCRYPTION`：Host 支持并请求会话加密（§4.6）。其余位保留，填 0。不支持加密的旧 Bridge 忽略这个字节 |
| 7 | 1 | 保留 | 填 0 |
| 8 | 16 | `client_nonce` | 16 字节密码学随机数，每次连接重新生成 |
| 24 | 1 | `name_len` | `0..32` |
| 25 | n | `name` | 客户端名称（UTF-8），仅用于日志 |

### 4.2 `HELLO_ACK`（`0x02`，B→H）

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 1 | `version` | 选定的协议版本 = 双方区间交集中的最大值 |
| 1 | 1 | `flags` | bit0 `AUTH_REQUIRED`：Bridge 是否校验认证码；bit1 `PAIRING_SUPPORTED`：Bridge 支持 §4.5 的配对；bit2 `PAIRING_OPEN`：配对窗口当前开着；bit3 `ENCRYPTED`：本次会话启用加密（§4.6），只在 Host 的 `HELLO.flags` 带 `ENCRYPTION` 时才可能置位。其余位保留，Host 必须忽略 |
| 2 | 2 | `max_payload` | 帧 payload 上限，v1 固定为 4096 |
| 4 | 2 | `idle_timeout_s` | Bridge 的空闲超时（秒），0 表示不启用。见 §9 |
| 6 | 3 | `fw_version` | 固件版本 major, minor, patch |
| 9 | 1 | 保留 | 0 |
| 10 | 16 | `server_nonce` | 16 字节密码学随机数，每次连接重新生成（防重放依赖于它） |
| 26 | 1 | `name_len` | |
| 27 | n | `name` | Bridge 名称（即蓝牙本地名） |

**版本不兼容**：如果 `[min_version, max_version]` 与 Bridge 支持的区间没有交集，Bridge 发送
`ERROR(UNSUPPORTED_VERSION)`，`detail` 字段高字节是 Bridge 支持的最低版本、低字节是最高版本，然后断开。
`min_version > max_version` 同样按 `UNSUPPORTED_VERSION` 处理。
`HELLO.magic` 错误、长度不足或 `name_len > 32` 按 `UNEXPECTED_MESSAGE` 处理。

### 4.3 `AUTH`（`0x03`，H→B）与 `AUTH_OK`（`0x04`，B→H）

两者的 payload 都是 32 字节认证码：

```text
mac_host   = HMAC-SHA256(key = PSK, msg = "EBRG1 host"   || client_nonce || server_nonce)
mac_bridge = HMAC-SHA256(key = PSK, msg = "EBRG1 bridge" || client_nonce || server_nonce)
```

- `PSK` 是 Bridge 上配置的访问令牌字符串的 UTF-8 字节（不含终止符）。
- 标签 `"EBRG1 host"`（10 字节）和 `"EBRG1 bridge"`（12 字节）是 ASCII，不含终止符。
- Bridge 校验 `mac_host`（常数时间比较）。失败则发送 `ERROR(AUTH_FAILED)` 并断开。
  `AUTH` 的 payload 不足 32 字节按 `UNEXPECTED_MESSAGE` 处理。
- Host **应当**校验 `mac_bridge`，以确认对端确实持有同一个 PSK。校验失败时 Host 发送 `ERROR(AUTH_FAILED)` 并断开。
- 如果 `HELLO_ACK.flags` 的 `AUTH_REQUIRED` 为 0（Bridge 以开发模式构建，关闭了认证）：Host 仍然发送 `AUTH`，
  内容为 32 字节任意值（建议全 0）；Bridge 回复的 `AUTH_OK` 为 32 字节 0，Host 不校验。
  **配置了 PSK 的 Host 遇到 `AUTH_REQUIRED = 0` 必须拒绝继续**（直接关闭连接，不发送 `AUTH`），防止被降级。

认证本身不是加密。**没有启用 §4.6 会话加密的会话**，握手之后的流量是明文且没有完整性保护：能在链路上改包的攻击者可以注入命令，
这样的会话只适合受信任的局域网。双方都支持时应当启用会话加密。

Host 先于 Bridge 出示认证码，所以抓到一次握手的人（或一个冒充 Bridge 的设备）可以对 PSK 做离线穷举。
因此 **PSK 应当是至少 128 位的随机值**（例如 32 个十六进制字符），不要用人能记住的口令。固件自动生成的令牌满足这一点。

PSK 的来源：固件默认要求认证。如果构建时没有配置令牌，固件在首次启动时生成一个随机令牌保存在 NVS，
并在串口日志里打印出来。怎样读取和使用这个令牌见 `firmware/esp32-bridge/README.md`。

### 4.4 单 Host 策略

Bridge 同一时刻只服务一个 Host Session。当已有 READY 的会话时，新的 TCP 连接仍可以进行握手；
**一旦新连接通过认证，它立即取代旧会话**：旧连接会收到 `ERROR(SESSION_REPLACED)` 并被关闭。
这样 Host 崩溃重启后不必等旧连接超时。握手未完成的连接不会影响现有会话；同时只允许一个握手中的 TCP 连接，
更多的连接会被直接关闭（不发送任何帧）。启用 BLE 承载时，BLE 上另外允许一个握手中的连接（§14.6）。

**收到 `SESSION_REPLACED` 的 Host 不得自动重连**：那意味着有另一个持有同一 PSK 的 Host 在工作，
自动重连只会让两者无休止地互相顶替，而每次顶替都会关闭 RFCOMM 会话。应当等用户操作后再连。

### 4.5 配对：自动设定 PSK（可选）

> **状态：固件、Python 工具、Mock Bridge 和一个 iPadOS Host App（不在本仓库）都已实现。经 TCP 和经 BLE 的配对都已在真机上走通
> （ESP32 ↔ 一个 iPadOS Host App）。长按清除绑定、窗口到时、旧 PSK 被拒等还没有在硬件上测过，见 `docs/FIRMWARE_ARCHITECTURE.md` §11。**

配对让 Host 不必由人手输入 PSK：在 Bridge 的**配对窗口**开着的时候，Host 和 Bridge 在握手里做一次密钥交换，
得到一个新的 PSK，双方各自保存。之后的连接仍然走普通的 `HELLO` / `AUTH`，与手动配置 PSK 没有任何区别。
手动输入令牌的方式继续可用。

```text
Host                                             Bridge
 |-- HELLO ------------------------------------->|
 |<-- HELLO_ACK(flags: PAIRING_OPEN) ------------|
 |-- PAIR_REQUEST(host_pub) -------------------->|
 |<-- PAIR_RESPONSE(bridge_pub) -----------------|     双方算出新的 PSK
 |-- AUTH(mac_host，用新 PSK) ------------------>|     Bridge 校验通过后才保存新 PSK
 |<-- AUTH_OK(mac_bridge，用新 PSK) -------------|     Host 校验通过后才保存新 PSK
 |<-- BRIDGE_READY ------------------------------|
```

**消息。** `PAIR_REQUEST`（`0x07`）和 `PAIR_RESPONSE`（`0x08`）的 payload 都是 32 字节的 X25519 公钥（RFC 7748 的编码），
`id` 为 0。每次配对双方都必须生成新的临时密钥对。

**密钥导出。**

```text
shared = X25519(自己的私钥, 对方的公钥)                      32 字节；全 0 时必须中止
okm    = HKDF-SHA256(IKM  = shared,
                     salt = client_nonce || server_nonce,     本次握手的两个随机数，共 32 字节
                     info = "EBRG1 pair" || host_pub || bridge_pub,   10 + 32 + 32 字节
                     L    = 32)
PSK    = okm 的小写十六进制文本                               64 个 ASCII 字符
```

得到的 PSK 是一个普通的令牌字符串，用法与 §4.3 完全相同（它的 UTF-8 字节作为 HMAC 的密钥）。
紧接着的 `AUTH` / `AUTH_OK` 用这个新 PSK 和**同一次握手的** `client_nonce`、`server_nonce` 计算。

**Host 何时可以配对。**

- **只在用户明确要求配对时才发起**（例如用户在界面上点了「配对」）。Host **不得**因为看到 `PAIRING_OPEN`、或因为收到 `AUTH_FAILED`
  就自动配对：广播、mDNS 记录和 `HELLO_ACK` 里的标志都没有经过认证，冒充的 Bridge 可以随意设置它们，
  自动配对会让 Host 把保存的 PSK 换成攻击者的。
- 已经保存着 PSK 的 Host 在新的配对完全成功（`mac_bridge` 校验通过）之前必须保留旧的 PSK。
- `AUTH_REQUIRED = 0` 时 Host 不得配对。

**规则。**

- Host 只有在 `HELLO_ACK.flags` 里 `AUTH_REQUIRED`、`PAIRING_SUPPORTED` 和 `PAIRING_OPEN` 都为 1 时才可以发 `PAIR_REQUEST`。
  窗口没开时收到 `PAIR_REQUEST`：`ERROR(PAIRING_NOT_ALLOWED)` 并断开。不支持配对的旧固件按握手期间的未知帧处理：
  `ERROR(UNEXPECTED_MESSAGE)` 并断开。
- `PAIR_REQUEST` 只能紧跟在 `HELLO_ACK` 之后、代替直接发 `AUTH`，每条连接只能发一次。payload 不是 32 字节、公钥导致 `shared` 全 0：
  `ERROR(UNEXPECTED_MESSAGE)` 并断开。
- 发出 `PAIR_REQUEST` 之后，Host **必须等收到 `PAIR_RESPONSE` 再发 `AUTH`**；Bridge 在发出 `PAIR_RESPONSE` 之前收到 `AUTH`：
  `ERROR(UNEXPECTED_MESSAGE)` 并断开。
- Host 一侧：`PAIR_RESPONSE` 不足 32 字节，或算出的 `shared` 全 0，必须放弃这次配对并关闭连接（可以先发 `ERROR(UNEXPECTED_MESSAGE)`），不保存任何东西。
- Bridge 计算密钥需要时间，`PAIR_RESPONSE` 可能在 `PAIR_REQUEST` 之后 1 秒左右才到。握手超时（5 秒）不变，仍从连接建立算起。
- **Bridge 只在 `AUTH` 校验通过之后才保存新 PSK**，同时关闭配对窗口并把自己标记为「已绑定」；在那之前的任何失败都不改变已保存的 PSK，
  窗口保持打开。**Host 只在 `mac_bridge` 校验通过之后才保存新 PSK。** `AUTH_OK` 在传输中丢失会导致两边不一致
  （Bridge 已换成新 PSK，Host 没有保存）；此时 Host 的后续连接会得到 `AUTH_FAILED`，需要重新打开窗口再配对一次。
  为了减少这种情况，Host 可以在发 `AUTH` 之前把候选 PSK 暂存，之后遇到 `AUTH_FAILED` 时用它再试一次。
- Bridge 只保存一个 PSK：新的配对取代原来的 PSK（包括手动配置的令牌和上一次配对的结果）。原来的 Host 在下次连接时会得到 `AUTH_FAILED`。
  配对连接认证通过后就是一个普通的 Host Session，按 §4.4 取代当时在线的会话；被取代的会话照常收到 `SESSION_REPLACED`，
  但它持有的 PSK 此时已经失效，之后再连接会得到 `AUTH_FAILED`。
- 同一时刻 Bridge 只处理一次配对。一次配对从 Bridge 接受 `PAIR_REQUEST` 开始，到那条连接的 `AUTH` 成功或失败、或连接关闭为止；
  这期间另一条连接（包括另一种承载上的）发来的 `PAIR_REQUEST` 得到 `ERROR(PAIRING_NOT_ALLOWED)`。
- Bridge 内部失败（密钥计算失败、新 PSK 无法保存）同样以 `ERROR(PAIRING_NOT_ALLOWED)` 结束，已保存的 PSK 不变。
- 关闭了认证的 Bridge（`AUTH_REQUIRED = 0`）不支持配对。**凡是 `PAIRING_SUPPORTED = 0` 的 Bridge，都把 `PAIR_REQUEST` 当作握手期间的未知帧**：
  `ERROR(UNEXPECTED_MESSAGE)` 并断开，与旧固件的表现相同。
- 窗口是否开着只在收到 `PAIR_REQUEST` 的那一刻判断。交换开始之后窗口到时，这一次配对仍然可以完成。
- Bridge 对 `PAIR_REQUEST` 的检查顺序：重复或位置不对 → 长度 → 窗口 / 是否有另一次配对在进行 → `shared` 是否全 0。
  `PAIR_REQUEST` 的 payload 必须恰好 32 字节（它不适用「忽略尾部字节」的规则）；`PAIR_RESPONSE` 的尾部字节 Host 应当忽略。
- READY 之后收到的 `PAIR_REQUEST` 按 §2 的规则 4 忽略。

**配对窗口。** 由 Bridge 自己决定何时打开，协议不提供打开它的命令。参考固件的行为：

- 短按板上的按键：打开窗口 60 秒。
- **尚未绑定的 Bridge** 上电后自动打开窗口一段时间（默认 5 分钟）。「已绑定」的含义是：**曾经有 Host 在这个 Bridge 上认证成功过**
  （不论 PSK 是配对得到的还是手动输入的），或者令牌是在构建时配置的。所以用串口上的令牌手动连接过一次的 Bridge 不会再自动开窗；
  只有从未被任何 Host 用过的新板子、以及长按清除绑定之后的板子才会。
- 长按按键（按住 5 到 15 秒后松开；松手时才生效，按得更久则忽略，这样烧录时按住 BOOT 键不会误触发）：清除绑定（换成一个新的随机令牌）并打开窗口；当时在线的 Host Session 会收到 `ERROR(AUTH_FAILED)` 并被断开
  （它持有的 PSK 已经失效，重连只会再次得到 `AUTH_FAILED`，需要重新配对）。握手进行到一半的连接按新令牌校验。蓝牙的配对记录不受影响。
- 一次成功的配对之后窗口立即关闭。
- 上电自动打开的窗口在首次有 Host 认证成功（Bridge 变为已绑定）时立即关闭；按键打开的窗口不受影响。

Host 可以在连接之前知道窗口是否开着：mDNS 的 TXT 记录 `pair`，以及 BLE 特征值里的标志字节（§14.2）。

**安全性。** 交换在明文通道上进行，属于「配对窗口 + 首次信任」，Bridge 没有显示屏，做不了数字比对。

- 只旁听的人得不到 PSK。
- 能主动冒充的人必须在窗口开着的时候在场。抢在真正的 Host 之前完成配对的攻击者会让真正的 Host 配对失败或之后认证失败，用户因此能察觉。
- **处在通信路径上的中继者**（局域网里的 ARP 欺骗、BLE 中继）可以同时与两边各完成一次配对，两边都显示成功，之后的流量都经过它；
  只有当它离开路径时才会暴露。这种攻击同样只能发生在窗口期内。
- 窗口期内攻击者可以占住握手名额（每种承载一个，§4.4）让配对无法进行，这只是拒绝服务。
- 窗口自动打开的未绑定 Bridge 在那段时间里可以被范围内的任何设备绑定，所以新板子应当尽快完成配对。
- 配对本身不加密握手之后的流量；要保护它需要同时启用会话加密（§4.6）。

### 4.6 会话加密（可选）

> **状态：固件、Python 工具（客户端、Mock Bridge）和一个 iPadOS Host App（不在本仓库）都已实现。经 BLE 承载的加密会话已在真机上验证：
> 参考固件的默认构建（只启用 BLE 承载）与一个 iPadOS Host App 之间建立过多个加密会话；配对后立即加密（同一条连接先配对、
> 再用新 PSK 认证并加密）在一个加密代码相同的实验构建上验证过。
> TCP 承载上的加密、错误路径（`DECRYPT_FAILED`、`ENCRYPTION_REQUIRED` 等）和固件侧「必须加密」的配置还没有在硬件上测过，见 `docs/FIRMWARE_ARCHITECTURE.md` §11。**

会话加密用握手里已经证明过的 PSK 保护握手之后的全部流量（机密性 + 完整性 + 顺序），在 TCP 和 BLE 两种承载上完全相同。
它不增加握手消息，不改变帧头格式，也不改变任何消息体。

**协商**

- Host 在 `HELLO.flags` 置 `ENCRYPTION`（bit0）表示支持并请求加密。
- Bridge 支持加密、要求认证（`AUTH_REQUIRED = 1`）且收到了这个请求时，在 `HELLO_ACK.flags` 置 `ENCRYPTED`（bit3），本次会话即启用加密。
  Host 没有请求时 Bridge 不得置位。关闭了认证的 Bridge 没有 PSK，不支持加密，永远不置位。
- **Host 的「要求加密」策略**：要求加密的 Host 收到不带 `ENCRYPTED` 的 `HELLO_ACK` 时必须直接关闭连接，不发送 `AUTH`。
  这是防降级的唯一手段——握手认证码不覆盖 flags，路径上的攻击者可以抹掉请求位让双方退回明文。
  建议：BLE 承载上默认要求；Host 一旦见过某个 Bridge 支持加密，之后对它一律要求。
- **Bridge 的「要求加密」配置**（固件 Kconfig，默认关）：打开后，对没有请求加密的 `HELLO` 回 `ERROR(ENCRYPTION_REQUIRED)` 并断开。
- Bridge 检查 `HELLO` 的顺序：格式错误 → `UNEXPECTED_MESSAGE`；版本无交集 → `UNSUPPORTED_VERSION`；然后才是没有请求加密 → `ENCRYPTION_REQUIRED`。
- Host 收到自己没有请求却带 `ENCRYPTED` 的 `HELLO_ACK`，或 `ENCRYPTED` 与 `AUTH_REQUIRED = 0` 同时出现，按协议错误处理：直接关闭连接。
- 不支持加密的旧 Bridge 忽略 `HELLO.flags`，`HELLO_ACK` 不带 `ENCRYPTED`；不支持加密的旧 Host 不置请求位。两种情况下会话都是明文，行为与以前相同。

**密钥**

```text
salt    = client_nonce || server_nonce                                              (32 bytes)
fl      = HELLO.flags || HELLO_ACK.flags                                            (2 bytes, as sent on the wire)
key_h2b = HKDF-SHA256(ikm = PSK, salt, info = "EBRG1 enc h2b" || fl, L = 32)        Host -> Bridge
key_b2h = HKDF-SHA256(ikm = PSK, salt, info = "EBRG1 enc b2h" || fl, L = 32)        Bridge -> Host
```

`PSK` 与 §4.3 相同（经配对得到 PSK 的握手里，就是那次配对导出的新 PSK，§4.5）。HKDF 按 RFC 5869；`info` 共 15 字节：
13 字节 ASCII 标签（不含终止符）后接两个 flags 字节——`HELLO` payload 的第 6 字节和 `HELLO_ACK` payload 的第 1 字节，各自按线上出现的值
（包括对方不认识的位）。这样握手里的 flags 被绑进密钥：路径上有人改动了任何一个 flags 位而会话仍然启用加密时，双方导出的密钥不同，
第一个加密帧就会校验失败。
两个 nonce 每次连接都是新的，所以每次会话的密钥都不同；会话结束后双方丢弃密钥。

**哪些帧加密**

- `HELLO`、`HELLO_ACK`、`PAIR_REQUEST`、`PAIR_RESPONSE`、`AUTH`、`AUTH_OK` 以及 `AUTH_OK` 之前 Bridge 发出的 `ERROR` 始终是明文。
- 启用加密的会话里：**Bridge 在 `AUTH_OK` 之后发出的每一个帧**（第一个是 `BRIDGE_READY`，也包括最后的 `ERROR`）和
  **Host 在 `AUTH` 之后发出的每一个帧**（包括 Host 的 `ERROR`）都加密，没有例外。

**加密帧的格式**

算法是 ChaCha20-Poly1305（RFC 8439 的 AEAD 构造）。设明文帧为 8 字节头 `H`（其中 `length = n`）加 `n` 字节 payload `P`：

```text
wire frame = H' || C || T
H'    = H with the length field replaced by n + 16
C, T  = ChaCha20-Poly1305-Seal(key of this direction, nonce, aad = H' (8 bytes), plaintext = P)    C: n bytes, T: 16 bytes
nonce = 00 00 00 00 || counter (64-bit big-endian)                                                  12 bytes
```

- `counter` 每个方向各自从 0 开始，该方向每发出一个加密帧加 1。帧里不携带计数器；接收方维护自己的期望值，每成功解开一帧加 1。
  TCP 和 L2CAP 都是可靠有序的，所以丢帧、重放、乱序、被篡改都会表现为校验失败。
- 帧头是明文，但受完整性保护（作为 AAD）。分帧照旧按 §2 进行：`magic`、线上的 `length ≤ 4096` 先检查，然后才解密。
- **线上的 `length` 上限仍是 4096，所以加密会话里明文 payload 的上限是 `max_payload − 16` = 4080 字节。**
  Host 在加密会话里必须按 4080 切分 `DATA`。这个上限对两个方向的所有帧类型都适用；Bridge 发出的帧远小于它
  （`DATA` 不超过 1024 字节，最长的 Status Body 几百字节），所以除了 Host 发出的 `DATA` 之外没有消息受影响。
- 接收方必须先校验再使用：校验通过之前不得根据 payload 的任何字节行事。校验通过后，上层看到的是明文帧（`length = n`），
  本文档其余各节的长度规则都针对明文帧。
- 线上 `length < 16` 或校验失败是致命错误：Bridge 发送 `ERROR(DECRYPT_FAILED)`（它自己发送方向的加密状态仍然完好，这个 `ERROR` 照常加密）
  并断开；Host 同样处理。不尝试重新同步。
- 发送方只有在一个帧确定要按这个顺序上线时才为它分配计数器。实现里如果会丢弃已排队但一个字节都没发出的帧
  （例如为了给最后的 `ERROR` 腾位置），必须保证线上实际出现的帧的计数器仍然连续；同一个（密钥，计数器）绝不能用于两个不同的、
  已经有字节离开设备的帧。
- 单 Host 策略（§4.4）下被取代的旧会话收到的 `ERROR(SESSION_REPLACED)` 用旧会话自己的密钥加密。

**安全性质与不解决的问题**

- 只旁听的人（局域网抓包、BLE 嗅探）得不到握手之后的任何内容，包括 `DATA` 里的 iAP2 流量（其中有 Wi-Fi 口令）。
- 不持有 PSK 的人无法注入、篡改、重放、调换帧，也无法丢掉中间的帧而不被发现。
- **截断无法与普通断线区分**：没有经过认证的关闭消息，路径上的攻击者可以在任意帧边界切断连接，丢掉其后的帧。
- 两个 nonce 必须来自密码学随机数发生器：一对 nonce 重复出现再加上重放的 `AUTH`，会让同一密钥流被重用。
- **没有前向保密**：会话密钥只由 PSK 和明文传输的 nonce 导出。PSK 一旦泄露（例如从串口日志、从 Host 的存储里），
  以前录下的所有会话都可以解密。更换 PSK（重新配对）只保护之后的会话。
- **PSK 的强度就是加密的强度**：§4.3 关于离线穷举的说明同样适用，PSK 必须是高熵随机值。
- 配对窗口内的中继攻击（§4.5）不受影响：中继者自己就是配对的一方，持有 PSK。
- 不隐藏流量特征：帧的类型、`id`、长度和时序都可见。
- 降级：见上面「要求加密」的两条；两边都不要求时，路径上的攻击者可以让会话退回明文。

## 5. 命令与响应

### 5.1 `RESPONSE`（`0x30`，B→H）

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 2 | `status` | 错误码，见 §10。0 = 成功 |
| 2 | 2 | `detail` | 附加信息。`status = BT_ERROR` 时是蓝牙协议栈 / HCI 状态码，否则为 0。任何需要调用蓝牙协议栈的命令在调用立即失败时都可能返回 `BT_ERROR` |
| 4 | n | `body` | 取决于命令，多数命令为空 |

`RESPONSE` 成功只表示**命令已被接受**。异步结果通过事件报告（例如 `RFCOMM_CONNECT` 的结果是
`RFCOMM_OPENED` 或 `RFCOMM_CONNECT_FAILED`）。

### 5.2 `GET_STATUS`（`0x20`）

请求体为空。响应 `body` 是 [§7 Status Body](#7-status-body)。
`GET_STATUS`、`LIST_BONDS`、`DELETE_BOND`、`CLEAR_BONDS` 在蓝牙控制器未就绪时也可以使用。

### 5.3 `RFCOMM_CONNECT`（`0x21`）

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 6 | `addr` | 目标设备 BD_ADDR |
| 6 | 1 | `mode` | 0 = 直接使用 `channel`；1 = 先用 `uuid` 做 SDP 查询得到 RFCOMM Channel |
| 7 | 1 | `channel` | RFCOMM Server Channel `1..30`（`mode = 0` 时有效，否则填 0） |
| 8 | 16 | `uuid` | UUID128（`mode = 1` 时有效，否则填 0） |

响应：`OK`（已开始）、`BUSY`、`BT_NOT_READY`、`INVALID_PARAM`、`BT_ERROR`。

- `INVALID_PARAM`：`mode` 不是 0 或 1；`mode = 0` 时 `channel` 不在 `1..30`；`addr` 全 0。当前 `mode` 用不到的字段被忽略。
- `BUSY`：已有 RFCOMM 会话、主动连接正在进行，**或上一个会话的拆除尚未完成**。最后一种情况是暂时的：
  Host Session 结束时 Bridge 会关闭当时的 RFCOMM 会话（§9.3），新 Host 在 `BRIDGE_READY` 里看到的是「无会话」，
  但拆除可能还要持续最多约 10 秒，期间 `RFCOMM_CONNECT` 返回 `BUSY`，手机的连入也会被拒绝。
  **Host 应把 `BUSY` 当作可重试的结果**，每隔 1 秒重试，直到成功或超过自己的期限。

结果事件：成功 → `RFCOMM_OPENED`（`direction = 1`）；失败 → `RFCOMM_CONNECT_FAILED`。
如果尚无 ACL 链路，Bridge 会自动建立。如果对端尚未配对，会触发配对流程：**Host 主动连接某个地址视为对该地址的
配对授权**，此时配对不受配对模式是否开启的限制，也不向 Host 发 `PAIRING_CONFIRM_REQUEST`（Bridge 自动接受，
用户在手机上确认），结束后照常发出 `PAIRING_COMPLETE`。

这项授权**只对 Bridge 没有保存 Link Key 的地址有效**。如果 Bridge 已经存有该地址的密钥，而对端却要求重新配对
（典型情况：用户在手机上「忽略此设备」，或者有别的设备在冒用这个地址），Bridge 会拒绝配对，连接以
`RFCOMM_CONNECT_FAILED(error = BT_ERROR)` 失败。恢复办法是 Host 先 `DELETE_BOND` 该地址再重新连接，
或者先开启配对模式（此时按配对模式的普通规则处理：`HOST_CONFIRMS` 开启的话会发 `PAIRING_CONFIRM_REQUEST`）。
Host 不应自动这样做，而应让用户确认——否则冒充者只要让连接失败一次就能诱使 Host 重新配对。
Bridge 内部有 30 秒的连接守护超时，超时的结果是 `RFCOMM_CONNECT_FAILED(error = TIMEOUT)`。

### 5.4 `RFCOMM_DISCONNECT`（`0x22`）

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 2 | `session_id` | 要断开的会话；0 = 当前会话或正在进行的主动连接 |

响应：`OK`、`NOT_CONNECTED`（没有会话，或 `session_id` 不是当前会话）。
之后会收到 `RFCOMM_CLOSED(reason = HOST_REQUEST)`；如果取消的是尚未建立的主动连接，收到的是
`RFCOMM_CONNECT_FAILED(error = CANCELLED)`。Bridge 中尚未发往 RFCOMM 的 Host 数据会被丢弃。

### 5.5 `BT_DISCONNECT`（`0x23`）

| 偏移 | 长度 | 字段 |
|---:|---:|---|
| 0 | 6 | `addr`（全 0 = 当前 ACL 对端） |

断开 ACL 链路。响应：`OK`、`NOT_CONNECTED`。之后会收到 `RFCOMM_CLOSED(reason = HOST_REQUEST)`（如果有会话）
和 `ACL_DISCONNECTED`。如果当时有一个经由该链路的主动连接正在进行，收到的是 `RFCOMM_CONNECT_FAILED(error = CANCELLED)`。

### 5.6 `SET_PAIRING_MODE`（`0x24`）

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 1 | `flags` | bit0 `ENABLE`；bit1 `HOST_CONFIRMS`：配对确认请求转发给 Host（否则 Bridge 自动接受） |
| 1 | 2 | `timeout_s` | 配对模式持续时间（秒），0 = 不自动关闭 |

配对模式开启时：设备可被发现（Inquiry Scan），接受来自未配对设备的配对并保存 Link Key。
配对模式关闭时：设备不可被发现，**对端发起的配对会被拒绝**，已配对设备仍可用已保存的 Link Key 重连。
这也包括已配对设备要求重新配对的情况（例如手机上「忽略此设备」之后）：需要先开启配对模式，
或者先 `DELETE_BOND` 再由 Host 主动连接它（§5.3）。
「可发现」标志位恒等于「配对模式开启且控制器处于 `WORKING`」。控制器离开 `WORKING` 状态时配对模式自动关闭。
状态变化通过 `BT_STATE` 事件通知。响应：`OK`、`BT_NOT_READY`。

`HOST_CONFIRMS` 的设置在配对模式关闭后仍然保留，直到下一次 `SET_PAIRING_MODE` 或 Bridge 重启。
Host Session 结束后，Bridge 无法再转发确认请求，会按固件配置的无 Host 策略处理（默认：配对模式开启时自动接受）。

### 5.7 `SET_CONNECTABLE`（`0x25`）

| 偏移 | 长度 | 字段 |
|---:|---:|---|
| 0 | 1 | `enable`（0 / 1） |

开关 Page Scan。关闭后任何设备都无法连入（已有连接不受影响）。默认开启。
响应：`OK`、`INVALID_PARAM`（`enable` 不是 0 或 1）、`BT_NOT_READY`。

### 5.8 `PAIRING_REPLY`（`0x26`）

| 偏移 | 长度 | 字段 |
|---:|---:|---|
| 0 | 6 | `addr` |
| 6 | 1 | `accept`（0 拒绝 / 1 接受） |

回复 `PAIRING_CONFIRM_REQUEST`。响应：`OK`、`NOT_FOUND`（该地址没有等待确认的配对）。
Host 若 **25 秒**内不回复，Bridge 自动拒绝该次配对。被 Host 拒绝或超时的配对以 `PAIRING_COMPLETE` 结束，
`status` 为非 0 的 HCI 错误码（通常是 `0x05`）。如果 Host Session 在等待回复期间结束，这次配对立即按无 Host 策略处理。

### 5.9 `LIST_BONDS`（`0x27`）

请求体为空。响应 `body`：

| 偏移 | 长度 | 字段 |
|---:|---:|---|
| 0 | 1 | `count` |
| 1 | 7 × count | 每条：`addr`(6) + `link_key_type`(1，HCI Link Key Type) |

Link Key 本身永远不会通过本协议传出。

### 5.10 `DELETE_BOND`（`0x28`）与 `CLEAR_BONDS`（`0x29`）

`DELETE_BOND` 请求体：`addr`(6)。响应：`OK`、`NOT_FOUND`。
`CLEAR_BONDS` 请求体为空。响应：`OK`。

两者都只删除保存的 Link Key，不会主动断开当前链路；需要的话再发 `BT_DISCONNECT`。

### 5.11 `INQUIRY_START`（`0x2A`）与 `INQUIRY_CANCEL`（`0x2B`）

扫描附近处于「可被发现」状态的 Bluetooth Classic 设备，用来让 Host 不必事先知道手机地址。
iPhone 只在解锁并停留在 **设置 > 蓝牙** 页面时可被发现。

`INQUIRY_START` 请求体：

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 1 | `duration` | 扫描时长，单位 1.28 秒，取值 1..48（约 1.3 秒到 61 秒）。其他值返回 `INVALID_PARAM` |
| 1 | 1 | `flags` | 保留，必须为 0，否则返回 `INVALID_PARAM` |

响应：`OK`、`INVALID_PARAM`、`BT_NOT_READY`、`BUSY`，以及控制器拒绝启动时的 `BT_ERROR`。返回 `OK` 之后，Bridge 为发现的每台设备发一个
`INQUIRY_RESULT`，最后**恰好发一个** `INQUIRY_COMPLETE`。

`INQUIRY_CANCEL` 请求体为空。响应：`OK`（扫描正在停止，随后会有 `INQUIRY_COMPLETE`，`reason` 通常是 1，例外见 §6.10）、
`NOT_CONNECTED`（当前没有扫描在进行）。扫描已经在停止过程中时再次取消，同样返回 `OK`，`INQUIRY_COMPLETE` 仍然只有一个。
取消与扫描自然结束同时发生时，Host 可能先收到 `INQUIRY_COMPLETE(reason = 0)`，然后取消命令得到 `NOT_CONNECTED`，这是正常的。

规则：

- **扫描与 RFCOMM 互斥。** 有 RFCOMM 会话存在、正在建立或正在拆除（§9.5 中除「空闲」以外的任何状态，
  以及会话已关闭但 Bridge 尚未清理完的短暂窗口）时，`INQUIRY_START` 返回 `BUSY`；扫描进行期间 `RFCOMM_CONNECT` 返回 `BUSY`，Host 应先 `INQUIRY_CANCEL` 并等到 `INQUIRY_COMPLETE`。
  扫描期间 Bridge 也不接受连入的 RFCOMM 连接。
- 同一时刻只有一次扫描；扫描进行期间再发 `INQUIRY_START` 返回 `BUSY`。
- 这里的 `BUSY` 都是暂时的，可以稍后重试（建议间隔 1 秒，与 §5.3 相同）。特别地：上一个 Host Session 结束时如果有扫描在进行，
  Bridge 需要一点时间停止它（通常几毫秒，最多约 5 秒），这期间新 Host 的 `INQUIRY_START` 和 `RFCOMM_CONNECT` 都会得到 `BUSY`，
  连入的 RFCOMM 也被拒绝。
- 旧固件、或编译时没有扫描支持的固件，对 `INQUIRY_START` 回复 `UNSUPPORTED`。
- 扫描不改变 Bridge 自身的可发现 / 可连接状态，也不涉及配对。
- Host Session 结束、蓝牙控制器离开 `WORKING` 时，扫描自动取消。前一种情况下没有 Host 可以接收 `INQUIRY_COMPLETE`。
- 这两个命令是在协议 v1 发布之后追加的。旧固件会按 §2 的规则回复 `RESPONSE(UNSUPPORTED)`，Host 可以据此判断
  Bridge 是否支持扫描。

### 5.12 `PING`（`0x05`）与 `PONG`（`0x06`）

`PING` 的 payload 为 0..16 字节任意内容，Bridge 回复 `id` 和 payload 都相同的 `PONG`。见 §9。
`id = 0` 的 `PING` 同样会得到回复；payload 超过 16 字节的 `PING` 被忽略（不回 `PONG`）。

## 6. 事件

事件的 `id` 均为 0。

### 6.1 `BRIDGE_READY`（`0x40`）

payload 是 [Status Body](#7-status-body)。它是握手后 Bridge 发出的第一个非握手帧，表示会话进入 READY；
其内容是一份**原子的状态快照**，之后的所有事件都是相对于这份快照的增量。Host 重连后应以它为准重建本地状态，
不要依赖断线前的记忆。

### 6.2 `BT_STATE`（`0x41`）

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 1 | `bt_state` | 0 `OFF`，1 `INITIALIZING`，2 `WORKING`，3 `ERROR` |
| 1 | 1 | `flags` | 同 Status Body 的 `flags`（只有 bit0、1、2、6 有意义） |
| 2 | 6 | `local_addr` | Bridge 自己的 BD_ADDR（未就绪时为 0） |
| 8 | 2 | `pairing_remaining_s` | 配对模式剩余秒数，向上取整；0 = 未开启或不限时 |

在控制器状态、`flags` 的 bit0 / 1 / 2 / 6、本机地址或配对模式的截止时间发生变化时发出。

### 6.3 `ACL_CONNECTED`（`0x42`）与 `ACL_DISCONNECTED`（`0x43`）

`ACL_CONNECTED`：`addr`(6) + `direction`(1：0 对端发起，1 Bridge 发起)。

`ACL_DISCONNECTED`：`addr`(6) + `hci_reason`(1，HCI 断开原因，例如 `0x08` 连接超时、`0x13` 对端主动断开、`0x16` 本端主动断开)。

### 6.4 `PAIRING_CONFIRM_REQUEST`（`0x44`）

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 6 | `addr` | |
| 6 | 4 | `numeric_value` | 6 位数字（0..999999） |
| 10 | 1 | `flags` | bit0 `SHOW_NUMERIC`：对端也显示同一数字，应让用户比对；为 0 时是 Just Works，数字无意义 |

只在 `HOST_CONFIRMS` 开启时发出。Host 必须用 `PAIRING_REPLY` 回复。

### 6.5 `PAIRING_COMPLETE`（`0x45`）

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 6 | `addr` | |
| 6 | 1 | `status` | 0 = 成功；否则为 HCI 错误码（例如 `0x05` 认证失败、`0x18` 不允许配对） |
| 7 | 1 | `bonded` | 1 = Link Key 已保存，重启后可重连 |

### 6.6 `RFCOMM_OPENED`（`0x46`）

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 2 | `session_id` | 本次 RFCOMM 会话的 ID，非 0 |
| 2 | 6 | `addr` | 对端 BD_ADDR |
| 8 | 1 | `channel` | RFCOMM Server Channel |
| 9 | 1 | `direction` | 0 = 对端连入；1 = Bridge 主动连出 |
| 10 | 2 | `mtu` | 协商出的 RFCOMM 最大帧长（仅供参考，Host 不需要按它切分） |

### 6.7 `RFCOMM_CLOSED`（`0x47`）

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 2 | `session_id` | |
| 2 | 1 | `reason` | 见下表 |
| 3 | 1 | `hci_reason` | `reason = ACL_LOST` 时为 HCI 断开原因，否则 0 |

| reason | 名称 | 含义 |
|---:|---|---|
| 0 | `REMOTE` | 对端关闭了通道，或原因未知 |
| 1 | `HOST_REQUEST` | Host 发了 `RFCOMM_DISCONNECT` / `BT_DISCONNECT` |
| 2 | `ACL_LOST` | 底层 ACL 链路断开 |
| 3 | `TX_STALL` | Host→RFCOMM 方向长时间无法发送，Bridge 主动关闭，见 §8 |
| 4 | `BRIDGE_ERROR` | Bridge 内部错误 |

### 6.8 `RFCOMM_CONNECT_FAILED`（`0x48`）

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 6 | `addr` | |
| 6 | 2 | `error` | 错误码（§10），常见：`BT_ERROR`、`NOT_FOUND`（SDP 没找到服务）、`TIMEOUT`、`CANCELLED` |
| 8 | 1 | `bt_status` | 蓝牙协议栈 / HCI 状态码（例如 `0x04` Page Timeout），无则为 0 |
| 9 | 1 | `stage` | 失败时正在进行的操作。0 = SDP 查询（`mode = 1` 且尚未得到 Channel），包括为了查询而寻呼、建立 ACL 失败的情况；1 = RFCOMM 建立，包括 `mode = 0` 时的寻呼和建立 ACL，以及两种模式下的配对。失败的具体原因看 `error` 和 `bt_status`，不要从 `stage` 推断 |

### 6.9 `INQUIRY_RESULT`（`0x49`）

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 6 | `addr` | 设备地址 |
| 6 | 3 | `cod` | Class of Device，24 位，大端 |
| 9 | 1 | `rssi` | 有符号 8 位，单位 dBm；`0x7F` 表示未知 |
| 10 | 1+n | `name` | 字符串（§3），取自设备的扩展查询响应，最长 32 字节，超出部分被截断（不会截在 UTF-8 字符中间）；设备没有提供名称时长度为 0 |

- 一次扫描里同一个地址通常只报告一次（以第一次收到的为准）。唯一的例外：第一次收到的响应名称为空（不论那一条是已报告还是因空间不足被丢弃）、
  之后又收到这台设备带名称的响应时，Bridge **补报一次**带名称的结果。所以同一地址最多出现两次，Host 应当按地址更新已有条目而不是追加。
- `INQUIRY_RESULT` 是**可丢弃的事件**：Bridge 的事件队列空间不足时，结果被丢弃并计入 `INQUIRY_COMPLETE.dropped`，
  不会因此触发 `SLOW_CONSUMER`。一次扫描里 Bridge 能记住的不同设备数量也有上限（固件默认 24 台），超出的同样计入 `dropped`。
- 名称为空不代表设备没有名称：只表示它的查询响应里没有带。本版本不做额外的名称查询。名称里的 NUL 字节视为结尾。
- 第一次响应带名称、但因空间不足被丢弃的设备，在本次扫描里不会再报告。第一次响应不带名称而被丢弃的设备，
  仍有一次机会通过上面的补报出现。
- `dropped` 是「未报告的结果数」的上限估计，不是精确的设备数：记录表满了之后，同一个未被记录的地址每出现一次都会计入一次；
  第一次响应已被丢弃的设备，它的补报每失败一次也计入一次。已经报告过的设备，补报失败不计入 `dropped`，下次收到带名称的响应时会重试。

### 6.10 `INQUIRY_COMPLETE`（`0x4A`）

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 1 | `reason` | 0 = 时间到，正常结束；1 = 被 `INQUIRY_CANCEL` 取消；2 = 出错或被 Bridge 中止（控制器离开 `WORKING`、控制器拒绝） |
| 1 | 1 | `bt_status` | HCI 状态码，无则为 0（例如控制器离开 `WORKING`、Bridge 内部超时） |
| 2 | 1 | `reported` | 本次扫描已发出的 `INQUIRY_RESULT` 数量（含补报名称的那些，所以可能多于设备数），饱和于 255 |
| 3 | 1 | `dropped` | 因队列空间不足或数量上限而没有报告的结果数（不是精确的设备数，见 §6.9），饱和于 255 |

`INQUIRY_COMPLETE` 不可丢弃，总是排在本次扫描的所有 `INQUIRY_RESULT` 之后。
控制器离开 `WORKING` 导致扫描中止时，`INQUIRY_COMPLETE(reason = 2)` 排在对应的 `BT_STATE` 之前。
取消之后如果控制器迟迟不确认（Bridge 内部超时），`reason` 是 2 而不是 1。

## 7. Status Body

`BRIDGE_READY` 的 payload 和 `GET_STATUS` 响应的 `body` 使用同一结构：

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 1 | `bt_state` | 0 `OFF`，1 `INITIALIZING`，2 `WORKING`，3 `ERROR` |
| 1 | 1 | `flags` | bit0 可发现；bit1 可连接；bit2 配对模式；bit3 ACL 已连接；bit4 RFCOMM 会话已建立；bit5 正在主动连接；bit6 `HOST_CONFIRMS` |
| 2 | 6 | `local_addr` | Bridge 的 BD_ADDR |
| 8 | 1 | `bond_count` | 已保存的配对数量 |
| 9 | 1 | `server_channel` | Bridge 监听的 RFCOMM Server Channel；0 = 未监听 |
| 10 | 6 | `acl_peer` | 当前 ACL 对端；无则为 0 |
| 16 | 2 | `session_id` | 当前 RFCOMM 会话 ID；无则为 0 |
| 18 | 6 | `rfcomm_peer` | |
| 24 | 1 | `rfcomm_channel` | |
| 25 | 1 | `rfcomm_direction` | 0 连入 / 1 连出 |
| 26 | 2 | `rfcomm_mtu` | |
| 28 | 4 | `uptime_s` | Bridge 启动后的秒数 |
| 32 | 4 | `free_heap` | 当前可用堆（字节） |
| 36 | 4 | `min_free_heap` | 启动以来的最小可用堆 |
| 40 | 4 | `rx_bytes` | RFCOMM→Host 累计字节数（模 2³²） |
| 44 | 4 | `tx_bytes` | Host→RFCOMM 累计字节数（模 2³²） |
| 48 | 4 | `dropped_bytes` | 因 Session ID 不匹配而丢弃的 Host 数据字节数 |
| 52 | 2 | `b2h_used` | Bridge→Host 缓冲区已用字节 |
| 54 | 2 | `b2h_capacity` | |
| 56 | 2 | `h2b_used` | Host→Bridge 缓冲区已用字节 |
| 58 | 2 | `h2b_capacity` | |
| 60 | 2 | `pairing_remaining_s` | 配对模式剩余秒数；0 = 未开启或不限时 |
| 62 | 1 | `wifi_rssi` | 有符号 8 位，dBm；0 = 不可用 |
| 63 | 1 | `name_len` | |
| 64 | n | `name` | 蓝牙本地名 |

最小长度 64 字节。补充说明：

- 控制器不在 `WORKING` 状态时 `local_addr` 为 0；没有 RFCOMM 会话时 `session_id` 和各 `rfcomm_*` 字段为 0。
- Host Session 结束时被 Bridge 静默关闭的会话（§5.3 的 `BUSY` 窗口）对新的 Host 按「无会话」报告，
  因为新 Host 从未见过它的 `RFCOMM_OPENED`。相反，当前 Host 自己用 `RFCOMM_DISCONNECT` 关闭的会话，
  在 `RFCOMM_CLOSED` 事件发出之前仍然按「有会话」报告，与事件流保持一致。
- `rx_bytes` 在数据从 RFCOMM 收到时累加，`tx_bytes` 在数据交给 RFCOMM 发送时累加。
- `dropped_bytes` **只**统计 Session ID 不匹配的数据。会话关闭或 `TX_STALL` 时丢弃的缓冲数据不计入任何计数器——
  会话已经结束，这些字节是否送达由上层协议自己判断。
- `b2h_used` 以字节计，包含排队帧的帧头。缓冲区容量不超过 65535 字节。

## 8. `DATA` 与流量控制

### 8.1 `DATA`（`0x50`，双向）

- `id` = RFCOMM Session ID（来自 `RFCOMM_OPENED.session_id`）。
- payload = 原始 RFCOMM 字节，`1..4096` 字节（加密会话里是 `1..4080`，§4.6）。`length = 0` 的 `DATA` 帧被忽略。
- **`DATA` 是字节流的切片，边界没有任何含义。** Bridge 会重新切分 Host 发来的数据：每个发往手机的 RFCOMM 帧
  不超过协商出的 MTU，也不超过固件配置的发送上限（默认 358 字节，见 `docs/FIRMWARE_ARCHITECTURE.md` §10.1）；
  Bridge 发给 Host 的 `DATA` 帧边界通常对应 RFCOMM 包，但 Host 不得依赖这一点。
  Bridge 发出的 `DATA` 帧 payload 不超过 1024 字节。
- Bridge 保证：一个会话的全部 `DATA` 位于它的 `RFCOMM_OPENED` 和 `RFCOMM_CLOSED` 之间，且字节不丢、不重、不乱序。

### 8.2 Session ID 的作用

RFCOMM 会话的关闭是异步的：Host 可能在 `RFCOMM_CLOSED` 到达之前又发出了几个 `DATA` 帧。
Session ID 让这种竞态无害：

- Bridge 收到 `id` 不等于当前会话 ID 的 `DATA`（包括当前没有会话的情况）时**静默丢弃**，
  计入 `dropped_bytes`，不报错。
- Host 收到 `id` 不是当前会话的 `DATA` 时同样应丢弃。

Session ID 从 1 开始，每建立一次 RFCOMM 会话加 1，`0xFFFF` 之后回绕到 1。Bridge 重启后重新从 1 开始，
所以 Host 必须在每次 `BRIDGE_READY` 时重置自己记录的会话状态。

### 8.3 Bridge → Host 方向（RFCOMM RX → TCP TX）

Bridge 有一个有界的发送缓冲区。它只在缓冲区有空间时才向手机发放 RFCOMM credit，所以当 Host 读得慢时：

```text
Host 不读 → TCP 发送窗口满 → Bridge 缓冲区满 → Bridge 停止发放 RFCOMM credit → 手机端被阻塞
```

数据不会被丢弃。Host 只需要正常地持续读 socket。

如果 Bridge 有待发送数据却连续 **10 秒**无法向 TCP 写入任何字节，它认为 Host 已失效，关闭 Host Session
（直接断开，不发送 `ERROR`）。**所以 Host 必须始终保持读取**，包括在自己的发送被阻塞的时候。

事件和数据共用这个缓冲区，其中保留了一部分空间只给事件使用。极端情况下事件也放不下时，
Bridge 以 `ERROR(SLOW_CONSUMER)` 关闭 Host Session——Host 重连后会从 `BRIDGE_READY` 拿到完整状态，不会漏掉状态变化。

### 8.4 Host → Bridge 方向（TCP RX → RFCOMM TX）

Bridge 有一个有界的接收缓冲区，并且只在 RFCOMM 允许发送时才把数据交给蓝牙协议栈。当手机收得慢时：

```text
手机不发 credit → Bridge 缓冲区满 → Bridge 停止读 TCP → TCP 接收窗口关闭 → Host 的 send 被阻塞
```

**背压就是 TCP 本身的流控，没有额外的应用层 credit。** Host 的实现要求：

- 用 `NWConnection.send(content:completion:)` 时，**等上一次 send 的 completion 回调后再提交下一块数据**
  （或限制自己在途的未完成 send 数量），不要无限制地把数据堆进 Network.framework。
- 用阻塞 socket 时，`sendall` 会自然阻塞。**读取必须放在另一个线程里**：发送被阻塞期间如果没人读 socket，
  Bridge 发往 Host 的数据会堵住，并在 10 秒后触发 §8.3 的断开。

**队头阻塞**：因为命令和数据共用一条流，当 Bridge 因为 RFCOMM 发不出去而停止读 TCP 时，
排在这些数据后面的命令（包括 `PING` 和 `RFCOMM_DISCONNECT`）也暂时到不了 Bridge。为了不让这种状态无限持续：

- 如果 Bridge 因缓冲区已满而停止读 TCP，且 RFCOMM 连续 **10 秒**一个字节都发不出去，Bridge 主动关闭该 RFCOMM 会话
  （`RFCOMM_CLOSED(reason = TX_STALL)`），丢弃缓冲的数据并恢复读取；之后到达的旧会话 `DATA` 因 Session ID 不匹配被丢弃。
  这个超时特意小于空闲超时（§9.2）。
- 在这种停读状态下，Bridge 不会因为收不到帧而触发空闲超时；恢复读取时空闲计时重新开始。
- Host 侧同理：**有发送尚未完成时，Host 不得做 §9.2 的存活判定**（它的 `PING` 根本没有到达 Bridge）。
- Host 想立即脱身，可以**强制中止** TCP 连接（发送 RST：`NWConnection.forceCancel()`，或 `SO_LINGER` 设为 0 后关闭）——
  Bridge 会随之关闭 RFCOMM 会话（§9）。普通的优雅关闭在这种状态下不会被立即察觉：FIN 排在 Bridge 尚未读取的数据后面，
  Bridge 要等恢复读取（最迟在 `TX_STALL` 触发时）才能看到它。

iAP2 自身有链路层窗口，正常情况下不会把数据量推到触发这条路径的程度。

### 8.5 缓冲区大小

默认两个方向各 8 KiB（可在固件中配置），当前占用可以从 Status Body 读到。Bridge 不会为了应付流量而扩大缓冲区。

## 9. 生命周期、心跳与恢复

### 9.1 Host Session

| 状态 | 进入条件 | 说明 |
|---|---|---|
| `CONNECTED` | TCP 建立 | 等待 `HELLO` |
| `AUTHENTICATING` | 收到合法 `HELLO` 并回复 `HELLO_ACK` | 等待 `AUTH` |
| `READY` | 认证通过，已发出 `AUTH_OK` 和 `BRIDGE_READY` | 正常工作 |
| `CLOSED` | TCP 关闭 / 致命错误 / 超时 / 被取代 | |

### 9.2 心跳与超时

- 空闲超时由 `HELLO_ACK.idle_timeout_s` 给出（默认 15 秒）。Bridge 在 READY 状态下连续这么久**没有收到任何帧**，
  就发送 `ERROR(IDLE_TIMEOUT)` 并关闭连接。任何帧都算活动，不仅是 `PING`。
- Host 在没有其他数据可发时，应每 `idle_timeout_s / 3` 秒（按实数计算，不取整）发送一个 `PING`。
- Host 用 `PONG` 检测 Bridge 是否存活：建议连续 `idle_timeout_s` 秒没有收到任何帧就判定连接失效并重连。
  **例外**：Host 自己有发送尚未完成（被背压阻塞）期间暂停这项判定，见 §8.4。
- `idle_timeout_s = 0` 表示 Bridge 不做空闲超时：Host 不需要发心跳，也不要套用上面的存活判定。
- 另外建议 Host 启用 TCP keepalive / `NWProtocolTCP.Options.enableKeepalive`，但不要只依赖它。

### 9.3 各种断开的处理策略

| 情况 | Bridge 的行为 |
|---|---|
| **没有 READY 的 Host Session 时有 RFCOMM 连入** | **拒绝**该 RFCOMM 连接（ACL 链路和配对不受影响）。握手中的连接不算 Host。没有 Host 就没人处理上层协议，拒绝比挂起更清晰；Host 就绪后可以等手机重试，或用 `RFCOMM_CONNECT` 主动连出 |
| **Host Session 结束（任何原因）** | **关闭当前 RFCOMM 会话**并取消进行中的主动连接，清空两个方向的缓冲。上层协议状态在 Host 里，Host 没了这条 RFCOMM 就没有意义。ACL 链路保持，配对模式和 `HOST_CONFIRMS` 设置保持 |
| **RFCOMM 会话结束** | **TCP 会话保留**。发送 `RFCOMM_CLOSED`，丢弃尚未发往 RFCOMM 的 Host 数据。已收到的 RFCOMM 数据会在 `RFCOMM_CLOSED` 之前全部送达 Host |
| **ACL 链路断开** | 先 `RFCOMM_CLOSED`（如果有会话），再 `ACL_DISCONNECTED`。`reason` 为 `ACL_LOST`；如果断开是 Host 用 `BT_DISCONNECT` / `RFCOMM_DISCONNECT` 要求的，则为 `HOST_REQUEST` |
| **扫描（§5.11）进行期间有 RFCOMM 连入** | 拒绝该 RFCOMM 连接（ACL 链路和配对不受影响） |
| **已有 RFCOMM 会话或主动连接正在进行时又有连入** | 拒绝新的连入。第一阶段只支持一个活动 RFCOMM 会话 |
| **Host 半关闭 TCP**（发送 FIN 但仍在读） | Bridge 停止读取，但在一小段时间内（默认最多 1 秒）仍把它当作 Host Session：等它已发出的命令都得到 `RESPONSE`、排队的帧都发完，然后关闭。之后按「Host Session 结束」处理 |
| **Wi-Fi 断开**（仅 TCP 承载） | Host Session 随 TCP 断开而结束（同上）；Bridge 自动重连 Wi-Fi 并继续监听，不需要重启 |
| **新 Host 通过认证** | 取代旧会话（§4.4），旧会话按「Host Session 结束」处理，然后新会话收到 `BRIDGE_READY` |

### 9.4 Host 的重连建议

- 连接失败或断开后按指数退避重连：0.5 s 起，每次翻倍，上限 5 s。
- 重连成功后以 `BRIDGE_READY` 的快照为准。因为 Host Session 结束时 RFCOMM 会被关闭，新会话开始时不会继承旧的
  RFCOMM 会话（`session_id` 为 0）；上层协议（iAP2）需要重新建立。
- 收到 `ERROR` 帧后不要立刻原样重试：`AUTH_FAILED`、`UNSUPPORTED_VERSION` 需要改配置才能恢复；
  `SESSION_REPLACED` 说明有另一个 Host 在工作，不得自动重连（§4.4）。
- 重连后立即发 `RFCOMM_CONNECT` 可能得到暂时的 `BUSY`（§5.3），按 1 秒间隔重试即可。

### 9.5 RFCOMM 会话状态（Host 视角）

```text
            RFCOMM_CONNECT(OK)                 RFCOMM_OPENED
   IDLE ─────────────────────────► CONNECTING ───────────────► OPEN
    ▲  ▲                               │                         │
    │  └───────────────────────────────┘                         │
    │        RFCOMM_CONNECT_FAILED                                │
    │                                                             │
    └─────────────────────────────────────────────────────────────┘
                              RFCOMM_CLOSED
   IDLE ──────────────────────────────────────────────────────► OPEN
                    RFCOMM_OPENED (direction = 0，对端连入)
```

## 10. 错误码

16 位无符号整数。`0x0000–0x00FF` 用于 `RESPONSE.status` 和事件里的 `error` 字段（非致命）；
`0x0100–0x01FF` 只出现在 `ERROR` 帧里（致命，连接随后关闭）。

| 值 | 名称 | 含义 |
|---:|---|---|
| `0x0000` | `OK` | 成功 |
| `0x0001` | `UNSUPPORTED` | 不认识的命令类型 |
| `0x0002` | `INVALID_PARAM` | 消息体长度或字段取值非法 |
| `0x0003` | `BUSY` | 已有会话或操作正在进行 |
| `0x0004` | `NOT_CONNECTED` | 没有对应的连接 / 会话 |
| `0x0005` | `BT_NOT_READY` | 蓝牙控制器尚未进入 `WORKING` |
| `0x0006` | `NOT_FOUND` | 没有对应的设备 / 配对记录 / SDP 服务 |
| `0x0007` | `TIMEOUT` | 操作超时 |
| `0x0008` | `BT_ERROR` | 蓝牙协议栈报错，具体状态码在 `detail` / `bt_status` |
| `0x0009` | `INTERNAL` | Bridge 内部错误（例如内存不足） |
| `0x000A` | `CANCELLED` | 操作被 Host 取消 |
| `0x0100` | `BAD_MAGIC` | 帧头 magic 错误，流已失步 |
| `0x0101` | `FRAME_TOO_LARGE` | `length` 超过 `MAX_PAYLOAD` |
| `0x0102` | `UNSUPPORTED_VERSION` | 协议版本没有交集 |
| `0x0103` | `AUTH_FAILED` | 认证码错误 |
| `0x0104` | `HANDSHAKE_TIMEOUT` | 握手超时 |
| `0x0105` | `UNEXPECTED_MESSAGE` | 当前状态下不允许的消息，或握手消息格式错误 |
| `0x0106` | `SESSION_REPLACED` | 被新的已认证 Host 取代 |
| `0x0107` | `IDLE_TIMEOUT` | 空闲超时 |
| `0x0108` | `SLOW_CONSUMER` | Host 读取太慢，事件队列溢出 |
| `0x0109` | `SHUTTING_DOWN` | Bridge 正在重启或关闭网络服务 |
| `0x010A` | `PAIRING_NOT_ALLOWED` | 配对无法进行：窗口没有打开、另一次配对正在进行，或 Bridge 内部失败（§4.5） |
| `0x010B` | `ENCRYPTION_REQUIRED` | Bridge 被配置为只接受加密会话，而 Host 的 `HELLO` 没有请求加密（§4.6） |
| `0x010C` | `DECRYPT_FAILED` | 加密会话里收到的帧校验失败或短于 16 字节（§4.6） |

### `ERROR`（`0x0F`）帧

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 2 | `code` | 致命错误码 |
| 2 | 2 | `detail` | 附加信息（`UNSUPPORTED_VERSION` 时为 `min << 8 | max`），否则 0 |
| 4 | 1 | `msg_len` | `0..64` |
| 5 | n | `msg` | 可读的 ASCII 说明，仅用于日志 |

`ERROR` 是尽力发送的：发送方随后立即关闭连接，接收方不能指望一定收到它。Host 也可以在主动放弃连接前发送
`ERROR`，Bridge 收到后记录日志并关闭连接。

## 11. 编码示例与测试向量

下列十六进制串是完整的帧（头 + payload）。同一批向量以机器可读的形式保存在
`tools/tests/vectors.json`，Python 实现和固件 C 实现都用它做测试。

握手示例使用的固定参数：

```text
PSK          = "test-psk"                       (74 65 73 74 2d 70 73 6b)
client_nonce = 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f
server_nonce = f0 f1 f2 f3 f4 f5 f6 f7 f8 f9 fa fb fc fd fe ff
```

### 11.1 `PING` / `PONG`

`PING`，`id = 1`，payload `"abcd"`：

```text
45 42 05 00 00 01 00 04   61 62 63 64
```

对应的 `PONG`：

```text
45 42 06 00 00 01 00 04   61 62 63 64
```

### 11.2 `HELLO`

`min_version = 1`，`max_version = 1`，`name = "py"`：

```text
45 42 01 00 00 00 00 1b
45 42 52 47  01 01  00 00
00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f
02  70 79
```

### 11.3 `HELLO_ACK`

`version = 1`，`AUTH_REQUIRED`，`max_payload = 4096`，`idle_timeout_s = 15`，固件 `0.1.0`，`name = "ESP32 Bridge"`：

```text
45 42 02 00 00 00 00 27
01  01  10 00  00 0f  00 01 00  00
f0 f1 f2 f3 f4 f5 f6 f7 f8 f9 fa fb fc fd fe ff
0c  45 53 50 33 32 20 42 72 69 64 67 65
```

### 11.4 `AUTH` 与 `AUTH_OK`

帧结构：

```text
AUTH     45 42 03 00 00 00 00 20   <32 字节 mac_host>
AUTH_OK  45 42 04 00 00 00 00 20   <32 字节 mac_bridge>
```

用上面的固定参数计算出的两个认证码（测试套件用标准库 `hmac` 重新计算并校验）：

- `mac_host` = `41918f07af50e245a035fd6d883e312b8da1953c4488c5dea2130a55412587c8`
- `mac_bridge` = `2b9b01c71ff99f0ef9f787f470dc5aa705d8a9ce5426de33ebf8e7d57086f3d4`

### 11.5 `RFCOMM_CONNECT`

`id = 7`，目标 `AA:BB:CC:DD:EE:FF`，`mode = 1`（SDP 查询），UUID `00000000-DECA-FADE-DECA-DEAFDECACAFE`：

```text
45 42 21 00 00 07 00 18
aa bb cc dd ee ff  01  00
00 00 00 00 de ca fa de de ca de af de ca ca fe
```

成功响应（`status = OK`，`detail = 0`，无 body）：

```text
45 42 30 00 00 07 00 04   00 00 00 00
```

### 11.6 `RFCOMM_OPENED`

`session_id = 3`，对端 `AA:BB:CC:DD:EE:FF`，`channel = 1`，`direction = 1`，`mtu = 990`：

```text
45 42 46 00 00 00 00 0c
00 03  aa bb cc dd ee ff  01  01  03 de
```

### 11.7 `DATA`

会话 3，5 字节 payload `ff 55 02 00 ee`：

```text
45 42 50 00 00 03 00 05   ff 55 02 00 ee
```

### 11.8 `RFCOMM_CLOSED`

`session_id = 3`，`reason = REMOTE`：

```text
45 42 47 00 00 00 00 04   00 03 00 00
```

### 11.9 `ERROR`

`AUTH_FAILED`，`msg = "bad mac"`：

```text
45 42 0f 00 00 00 00 0c   01 03  00 00  07  62 61 64 20 6d 61 63
```

### 11.10 `SET_PAIRING_MODE`

`id = 2`，开启配对模式并由 Host 确认，持续 120 秒：

```text
45 42 24 00 00 02 00 03   03  00 78
```

### 11.11 分包与粘包

接收方必须对下面两种输入得到完全相同的结果（两个帧：`PING id=1 "abcd"` 和 `DATA session=3 ff 55`）：

```text
一次 read 得到两个帧：
45 42 05 00 00 01 00 04 61 62 63 64 45 42 50 00 00 03 00 02 ff 55

每次 read 只得到 1 个字节：
45 | 42 | 05 | 00 | 00 | 01 | 00 | 04 | 61 | ... | ff | 55
```

### 11.12 `INQUIRY_START`

`id = 9`，`duration = 8`（约 10.2 秒），`flags = 0`：

```text
45 42 2a 00 00 09 00 02   08 00
```

### 11.13 `INQUIRY_RESULT`

设备 `5C:F7:E6:12:34:56`，`cod = 0x5A020C`，`rssi = -60`（`0xC4`），`name = "小明的iPhone"`（UTF-8，15 字节）：

```text
45 42 49 00 00 00 00 1a
5c f7 e6 12 34 56  5a 02 0c  c4
0f  e5 b0 8f e6 98 8e e7 9a 84 69 50 68 6f 6e 65
```

### 11.14 `INQUIRY_COMPLETE`

`reason = 0`（时间到），`bt_status = 0`，`reported = 3`，`dropped = 0`：

```text
45 42 4a 00 00 00 00 04   00 00 03 00
```

### 11.15 `HELLO_ACK`（支持配对，窗口开着）

与 11.3 相同，只是 `flags = 0x07`（`AUTH_REQUIRED` | `PAIRING_SUPPORTED` | `PAIRING_OPEN`）：

```text
45 42 02 00 00 00 00 27
01  07  10 00  00 0f  00 01 00  00
f0 f1 f2 f3 f4 f5 f6 f7 f8 f9 fa fb fc fd fe ff
0c  45 53 50 33 32 20 42 72 69 64 67 65
```

### 11.16 `PAIR_REQUEST` 与 `PAIR_RESPONSE`

`PAIR_REQUEST`，Host 的公钥（RFC 7748 §6.1 中 Alice 的公钥）：

```text
45 42 07 00 00 00 00 20
85 20 f0 09 89 30 a7 54 74 8b 7d dc b4 3e f7 5a
0d bf 3a 0d 26 38 1a f4 eb a4 a9 8e aa 9b 4e 6a
```

`PAIR_RESPONSE`，Bridge 的公钥（RFC 7748 §6.1 中 Bob 的公钥）：

```text
45 42 08 00 00 00 00 20
de 9e db 7d 7b 7d c1 b4 d3 5b 61 c2 ec e4 35 37
3f 83 43 c8 5b 78 67 4d ad fc 7e 14 6f 88 2b 4f
```

### 11.17 配对的密钥导出

一次完整的配对（§4.5）：`client_nonce` 和 `server_nonce` 是本节开头的固定参数（即 11.2 的 `HELLO` 和 11.15 的 `HELLO_ACK`），
两个临时私钥取自 RFC 7748 §6.1（Host = Alice，Bridge = Bob；这两个私钥是公开的测试值，只能用于测试）。
得到的 PSK 是 64 个 ASCII 字符，`mac_host` / `mac_bridge` 按 §4.3 用它计算（不是本节开头的 `"test-psk"`）。
十六进制串都是小写、按字节顺序书写：

```text
host_private   = 77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a
host_pub       = 8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a
bridge_private = 5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb
bridge_pub     = de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f
shared         = 4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742
hkdf_prk       = 66a5c287ef63a912de4c1d0efb5a4d8d1f443cb1164dfbbaacfe1610db8f25cb
PSK            = "398a07fae2bdd3f80a533c86dd3e5695d65e9344d148be9998f745bd43eb4410"
mac_host       = 7cf5eac62a005e189f4681cd4f1c7f13c5464c9f63bca6617a6e212be52c165c
mac_bridge     = 3609a7ce5f067b2e56690dcfeee9314af17a254a62c2e30baded709020ec840e
```

`hkdf_prk` 是 HKDF 的中间值（RFC 5869 的 PRK = HMAC-SHA256(salt, shared)），仅供调试。

### 11.18 `ERROR`（`PAIRING_NOT_ALLOWED`）

`msg = "pairing window closed"`：

```text
45 42 0f 00 00 00 00 1a   01 0a  00 00  15
70 61 69 72 69 6e 67 20 77 69 6e 64 6f 77 20 63 6c 6f 73 65 64
```

## 12. Swift 实现提示

```swift
// 帧头：8 字节，大端
struct FrameHeader {
    static let size = 8
    var type: UInt8
    var id: UInt16
    var length: UInt16

    init?(_ d: Data) {            // d.count == 8
        guard d[d.startIndex] == 0x45, d[d.startIndex + 1] == 0x42 else { return nil }  // BAD_MAGIC
        type   = d[d.startIndex + 2]
        id     = UInt16(d[d.startIndex + 4]) << 8 | UInt16(d[d.startIndex + 5])
        length = UInt16(d[d.startIndex + 6]) << 8 | UInt16(d[d.startIndex + 7])
        guard length <= 4096 else { return nil }                                        // FRAME_TOO_LARGE
    }
}

// 认证码
import CryptoKit
func mac(psk: Data, label: String, clientNonce: Data, serverNonce: Data) -> Data {
    var msg = Data(label.utf8); msg.append(clientNonce); msg.append(serverNonce)
    return Data(HMAC<SHA256>.authenticationCode(for: msg, using: SymmetricKey(data: psk)))
}
```

- 会话加密（§4.6）：密钥用 `HKDF<SHA256>.deriveKey(inputKeyMaterial:salt:info:outputByteCount: 32)`；每帧用
  `ChaChaPoly.seal(payload, using: key, nonce: nonce, authenticating: header)`，线上发送 `.ciphertext + .tag`
  （不要用 `.combined`，它把 nonce 放在最前面）；`header` 是 length 已改成「明文长度 + 16」的 8 字节帧头。
- 读循环：先 `receive(minimumIncompleteLength: 8, maximumLength: 8)` 取头，再按 `length` 取 payload
  （`length = 0` 时跳过）；或者自己维护一个累积缓冲区按头部切帧。两种方式都必须处理半包。
- 写：串行化所有 send，等上一个 completion 再发下一个（§8.4）。
- 一个 iAP2 包可能长达 65535 字节，而 `DATA` 的 payload 上限是 4096（加密会话里是 4080，§4.6）：超过上限时由 Host 切成多个连续的
  `DATA` 帧发送。因为 `DATA` 只是字节流的切片，接收方看到的结果与一次性发送完全相同。
- 上层应在收到 `RFCOMM_OPENED` 之后再开始发送（例如 iAP2 的检测序列）；会话建立之前发出的 `DATA` 没有合法的
  Session ID，会被丢弃。Bridge 不会在流的开头插入或丢弃任何字节。
- 把 `ESP32Transport` 对上层暴露成一个面向 RFCOMM 会话的字节流：`RFCOMM_OPENED` → 流打开，
  `DATA` → 收到字节，`RFCOMM_CLOSED` 或 TCP 断开 → 流关闭。

## 13. Mock Bridge

`tools/mock_bridge.py` 实现了与本文档完全相同的协议，并模拟一台「手机」。用法见 `firmware/esp32-bridge/README.md`
和 `python tools/mock_bridge.py --help`。它与真实固件在协议层面的已知差异列在该脚本的帮助信息里。

## 14. BLE 承载（参考固件的产品承载）

> **状态：固件已实现（编译选项 `BRIDGE_BLE_ENABLE`，默认开启，是参考固件对 Host 的产品承载）。已在真机上与一个 iPadOS Host App（不在本仓库）端到端走通：
> 发现、读特征、通道、握手、命令、iAP2 引导期间的数据，以及随后的 CarPlay 建立。大流量下的流控和长时间运行还没有数据，见 `docs/FIRMWARE_ARCHITECTURE.md` §11。**
> 仍然没有依据的：iOS 的后台限制、三种无线在满负荷下的共存表现。

Bridge 通过 Bluetooth LE 承载 Bridge Protocol 字节流，ESP32 不必接入 Wi-Fi，也不需要单独配网。TCP 承载只是开发 / 测试用的可选项（参考固件默认关闭）。
**帧格式、握手、认证、命令、事件、`DATA`、心跳和超时与 TCP 上完全相同**，本节只规定怎样建立和关闭这条字节流。
手机与 Host 之间的 CarPlay 音视频仍然走它们自己的 Wi-Fi，与本节无关。

### 14.1 角色与发现

- Bridge 是 LE Peripheral，Host 是 Central。Bridge 用它的公共地址做 LE 地址，但有些平台（iOS）不向应用暴露对端地址，
  所以 Host 应当用 §14.2 特征里的 `local_addr` 来区分多个 Bridge，而不是依赖 LE 地址或设备名。
- Bridge 在没有 LE 连接时持续发可连接广播。广播数据：Flags，以及完整的 128-bit 服务 UUID 列表，其中只有
  **Bridge 服务 UUID `8D0801BF-89A2-4607-B50C-B31A079D4CA0`**。扫描响应里带设备名（与蓝牙本地名相同，可能被截短）。
- 同一时刻 Bridge 只接受一条 LE 连接。

### 14.2 GATT 服务

Bridge 服务（UUID 同上）里只有一个只读特征：

| 特征 UUID | 属性 | 值 |
|---|---|---|
| `73BF7217-85BD-4B6E-AA27-17CFC068F17E` | Read | 见下表，无需加密或配对 |

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 2 | `psm` | L2CAP 通道的 PSM，大端 |
| 2 | 1 | `version_min` | Bridge 支持的最低协议版本 |
| 3 | 1 | `version_max` | Bridge 支持的最高协议版本 |
| 4 | 6 | `local_addr` | Bridge 的蓝牙地址，与 `BRIDGE_READY` 里的 `local_addr` 相同 |
| 10 | 1 | `flags` | bit0 `PAIRING_OPEN`：配对窗口当前开着（§4.5；注意位置与 `HELLO_ACK.flags` 里的 bit2 不同）。只有支持配对的固件才有这个字节；值会随窗口开关变化，Host 应当在连接后读取，不要缓存 |

Host 必须忽略自己不认识的尾部字节，并且**必须从这里读取 PSM，不得写死**（固件默认 `0x0081`，可配置）。

### 14.3 字节流

- Host 连接后，用读到的 PSM 打开一条 **LE L2CAP 面向连接通道**（LE Credit Based Flow Control Mode；
  iOS 上是 `CBPeripheral.openL2CAPChannel`，得到 `CBL2CAPChannel` 的一对流）。**不需要配对和加密**；
  Bridge 不支持 LE 配对，收到配对请求会拒绝。访问控制完全靠 §4 的握手。
- 通道打开后，两个方向各是一条可靠、有序的字节流，Host 在上面按 §4 发 `HELLO`，之后与 TCP 完全一样。
  **L2CAP SDU 的边界没有任何含义**：一帧可以跨多个 SDU，一个 SDU 可以含多帧，与 §2 对 TCP 的规定相同。
- 参考固件声明的 MPS 是 247 字节、MTU 是 492 字节。只要每个 K-frame 不超过 MPS（这是 L2CAP 本身的规则），Host 怎样把 SDU 切成 K-frame 都可以：
  参考固件统计实际收到的 K-frame 来核算 credit，并按字节精确预留接收空间。接收缓冲不小于 MTU + MPS − 1 = 738 字节（固件强制）时，任何分段方式都不会让数据流停住。
  任意分段由宿主测试覆盖；真机上验证了一台 iPad 的分段（参考固件 ↔ 一个 iPadOS Host App，同一条通道上连续 7 次 iAP2 引导）。
  实测（一台 iPad，Bridge 声明 MPS 247）：492 字节的 SDU 被分成 243 + 243 + 8 三个 K-frame，即 K-frame 载荷最多 243 字节；其他设备 / 系统版本没测。
  早期固件按「每个 SDU 用最少的 K-frame」估算，遇到这种分段每个满 SDU 漏掉 1 个 credit；用这台 iPad 作 Host 时，同一条通道上第 5 次 iAP2 引导就会停住，15 秒后以 `IDLE_TIMEOUT` 结束。
  Host 如果要兼容这类旧固件，只能每隔几次引导重开一次通道。
- 流量控制由 L2CAP 的 credit 完成。Bridge 来不及处理时不再发放 credit，Host 的写入会停住（等价于 TCP 的背压，
  §8.4 的规则照常适用，其中「强制关闭 TCP 连接」在 BLE 上对应关闭通道或断开 LE 连接）；Host 不读时 Bridge 的发送停住，
  §8.3 的写停滞超时照常适用。
- 每个 Bridge 同一时刻只开放一条通道。

### 14.4 超时与关闭

- LE 连接建立后 **10 秒**内必须打开通道，否则 Bridge 断开这条 LE 连接（这段时间留给服务发现、读特征和打开通道）。
- 握手超时（§4，默认 5 秒）从**通道打开**时开始计，超时后 Bridge 发 `ERROR(HANDSHAKE_TIMEOUT)` 并断开 LE 连接。
- Bridge 要结束会话时：先在通道上发 `ERROR`（如果适用），然后关闭通道并断开 LE 连接。
- LE 连接比 TCP 更容易意外中断。中断时正在进行的命令（例如一次 `RFCOMM_CONNECT`）的结果不会再送达：按 §9.3，Bridge 取消它，
  Host 重连后应当从 `BRIDGE_READY` 的状态重新开始，并准备好在最多约 10 秒内收到 `BUSY`（§5.3）。
- Host 关闭通道或断开 LE 连接都表示 Host Session 结束（§9.3「Host Session 结束」）。BLE 上没有半关闭。
- LE 连接断开后 Bridge 重新开始广播。Host 的重连建议（§9.4）同样适用。

### 14.5 安全说明

BLE 承载的攻击面比 TCP 大，因为射频范围内的任何设备都能参与：

- **L2CAP 通道本身不加密。** 没有启用会话加密（§4.6）时，握手之后的全部流量（包括 iAP2 引导阶段的内容）可以被附近的设备嗅探，
  与 §4 对 TCP 的说明相同，只是窃听者不需要先进入局域网。**BLE 承载上 Host 应当要求会话加密。**
- **任何设备都可以广播 Bridge 服务 UUID 并伪造特征值**（包括 `local_addr`）。Host 连上伪造的 Bridge 后会发出 `HELLO`
  和针对对方自选 `server_nonce` 的 `mac_host`，对方可以据此对 PSK 做离线猜测。因此：
  - 使用 BLE 承载时 **PSK 必须是高熵的**（固件自动生成的 128 位令牌满足要求；不要用人能记住的口令）。
  - **Bridge 不得在关闭认证的情况下启用 BLE 承载**；Host 在 BLE 上应当拒绝 `AUTH_REQUIRED = 0` 的 Bridge。
  - `local_addr` 只用于在多个 Bridge 之间做选择，**不是安全边界**。Host 只有在完成带认证的握手（`mac_bridge` 校验通过）之后，
    才可以把一个 Bridge 记为可信。
- Bridge 只在蓝牙控制器就绪后才广播，所以特征值里的 `local_addr` 不会是全 0；Host 读到全 0 时应当跳过该设备。

### 14.6 TCP 与 BLE 并存

- 参考固件默认只启用 BLE；TCP 承载需要开发构建时打开（`BRIDGE_TCP_ENABLE`），用于 `tools/host_test.py` 这类不能用 BLE 的工具。
- 两种承载可以同时启用，但**整个 Bridge 同一时刻仍然只有一个 Host Session**（§4.4）。无论从哪种承载进来，
  后完成认证的连接取代先前的会话，被取代的一方收到 `ERROR(SESSION_REPLACED)`。
- 握手中的连接每种承载各允许一个。
- `BRIDGE_READY` 和 Status Body 不区分承载方式。

## 15. 变更记录

| 版本 | 说明 |
|---|---|
| 1 | 初始版本 |
| 1（2026-12-08 追加） | 新增 `INQUIRY_START` / `INQUIRY_CANCEL`（`0x2A`、`0x2B`）和 `INQUIRY_RESULT` / `INQUIRY_COMPLETE`（`0x49`、`0x4A`）。纯追加，不改变已有消息；旧固件对新命令回复 `UNSUPPORTED` |
| 1（2026-12-09 追加） | 新增可选的会话加密（§4.6）：`HELLO.flags` bit0、`HELLO_ACK.flags` bit3、ChaCha20-Poly1305 保护 `AUTH` / `AUTH_OK` 之后的全部帧、错误码 `ENCRYPTION_REQUIRED` / `DECRYPT_FAILED`。固件、Python 工具和一个 iPadOS Host App 已实现，已在真机上经 BLE 走通。不改变帧头和任何消息体；未协商加密的会话行为不变 |
| 1（2026-12-08 追加） | 新增可选的配对功能（§4.5），固件已实现（2026-12-09 经 TCP 在真机上走通，其余见 §4.5 的状态说明）：`PAIR_REQUEST` / `PAIR_RESPONSE`（`0x07`、`0x08`）、`HELLO_ACK.flags` 的 bit1 / bit2、错误码 `PAIRING_NOT_ALLOWED`、mDNS TXT `pair`、BLE 特征值的 `flags` 字节。不改变已有消息 |
| 1（2026-12-08 追加） | 新增可选的 BLE 承载（§14）。固件已实现，已在真机上与一个 iPadOS Host App 走通。不改变帧格式和任何消息（当时默认关闭，2026-12-09 起见下一行） |
| 1（2026-12-09 追加） | 无协议变更。参考固件的承载角色调整：BLE（§14）是对 Host 的产品承载，默认开启；TCP 承载（含 Wi-Fi 和 mDNS）是开发 / 测试用的可选承载，默认关闭（`BRIDGE_TCP_ENABLE`）。帧、握手、配对（§4.5）和会话加密（§4.6）与承载无关，不受影响 |
| 1（2026-12-09 追加） | 无协议变更。§14.3 原先的说明「Host 一侧的协议栈应当用最少的 K-frame 发送每个 SDU」作废：参考固件改为统计实际收到的 K-frame 来核算 LE credit，并按字节预留接收空间（已在真机上验证）。起因：实测一台 iPad 每个 K-frame 的载荷最多 243 字节，旧固件按 247 估算，每个满 SDU 漏 1 个 credit；用 iPad 作 Host 时，同一通道第 5 次 iAP2 引导会停住 |
