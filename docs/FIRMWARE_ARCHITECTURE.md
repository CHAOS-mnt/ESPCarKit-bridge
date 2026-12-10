# Firmware Architecture

固件工程位于 `firmware/esp32-bridge/`。本文档描述模块划分、线程模型、流量控制和关键接口，
并记录源码调查得到的依据。对外协议见 [BRIDGE_PROTOCOL.md](BRIDGE_PROTOCOL.md)。

## 1. 依赖与版本

| 依赖 | 版本 | 说明 |
|---|---|---|
| ESP-IDF | `v5.4.5`（commit `5e2c8faca4791cfcd64457a26109ab64b2c7dfc4`） | BTstack ESP32 port 的 README 标注「Currently used for testing: ESP-IDF v5.4」；取同一小版本的最新补丁版 |
| BTstack | commit `80847419689c627717684551d3dde0e8c47299cf`（`v1.8.3` 之后 42 个提交） | 相对 `v1.8.3` 多了若干 SDP 解析的越界读修复（`sdp_util: avoid oob read in sdp_attribute_list_valid` 等），因此固定在该提交而不是 tag |
| 目标芯片 | `esp32`（ESP32-WROOM-32 / 32E），无 PSRAM | |

两者都克隆在项目内的 `.deps/`（不进 Git），由 `scripts/` 下的脚本按上表的提交检出。
BTstack 和 ESP-IDF 的源码**不做任何修改**。

### 源码调查结论

BTstack（`.deps/btstack`）：

- 树外工程的接法（`port/esp32/project-skeleton`）：设置环境变量 `BTSTACK_ROOT`，在工程 `CMakeLists.txt` 里
  `include($ENV{BTSTACK_ROOT}/port/esp32/components/btstack/cmake/BTstack_project.cmake)`，它把
  `port/esp32/components/`（`btstack` 和 `btstack_config` 两个组件）加入 `EXTRA_COMPONENT_DIRS`。
  工程自己的 `components/btstack_config/` 会覆盖默认的 `btstack_config.h`。
- `btstack_init()`（`btstack_port_esp32.c`）完成：内存池、FreeRTOS run loop、`hci_init(VHCI transport)`、
  基于 NVS 的 TLV（`btstack_tlv_esp32`）、**基于 TLV 的 Link Key DB**（`btstack_link_key_db_tlv`，
  容量 `NVM_NUM_LINK_KEYS`）。所以 Link Key 持久化直接用现成实现，不自己写。
- `components/btstack/CMakeLists.txt` 只在 `CONFIG_BTDM_CTRL_MODE_BTDM` 时才编译 `src/classic`。
  因此控制器必须配置成 **Dual Mode**：即使关掉 BLE 承载也是如此，因为 BR/EDR Only 下根本编译不出 Classic 部分。
  BLE 承载（BRIDGE_PROTOCOL.md §14，编译选项 `BRIDGE_BLE_ENABLE`，默认开启）另外用到 Dual Mode 里的 LE 部分。
  BLE 只用作 Host 承载：面向手机一侧不使用任何 BLE 功能，也不扫描 BLE 设备。
- 同一个 `CMakeLists.txt` 无条件编译 `src/ble`、`src/ble/gatt-service` 和 `src/mesh` 下的全部源文件，
  所以 `btstack_config.h` 里**不能去掉 `ENABLE_BLE`**，否则在不修改 BTstack 的前提下无法通过编译。
  本工程采用能通过编译的最小 BLE / Mesh 配置（各项的原因写在 `btstack_config.h` 的注释里）。
- BTstack port 的 VHCI 接收缓冲区按不含 H4 包类型字节的长度分配（`hci_transport_esp32_vhci.c`），拷贝时却包含该字节；
  当 `HCI_HOST_ACL_PACKET_LEN == HCI_ACL_PAYLOAD_SIZE` 时最大长度的 ACL 包会越界 1 字节。本工程不改 BTstack，
  而是在 `btstack_config.h` 里把 `HCI_INCOMING_PACKET_BUFFER_SIZE` 多留 1 字节来规避。
- BTstack 对「对端一直不应答」的 SDP 查询和 RFCOMM 建立 / 拆除没有超时，也无法取消进行中的 SDP 查询或尚未建成的通道。
  蓝牙后端为此加了一个看门狗：停留在过渡状态超过 60 秒就断开 ACL，让 BTstack 走正常的关闭路径清理状态。
- BTstack 不是线程安全的。`btstack_run_loop_execute_on_main_thread(&registration)` 是公开的跨线程入口：
  在互斥锁保护下把回调挂到链表（`btstack_linked_list_add_tail`，同一个 registration 已在链表里时不会重复添加），
  然后 `xTaskNotify` 唤醒 run loop；回调在执行前先被摘下，所以执行期间可以再次投递。
- RFCOMM：`rfcomm_register_service_with_initial_credits()` / `rfcomm_create_channel_with_initial_credits()`
  开启手动 credit 管理，之后用 `rfcomm_grant_credits()` 发放。发送必须走
  `rfcomm_request_can_send_now_event()` → `RFCOMM_EVENT_CAN_SEND_NOW` → `rfcomm_send()`。
  `RFCOMM_EVENT_CHANNEL_CLOSED` 不带原因。
- SDP：`sdp_register_service(const uint8_t *record)` 只保存指针，record 的内存必须在注销前一直有效；
  `sdp_unregister_service(handle)` 注销；`sdp_create_service_record_handle()` 分配 handle。
  主动连接时用 `sdp_client_query_rfcomm_channel_and_name_for_uuid128()` 查询对端的 RFCOMM Channel。
- 配对：`gap_set_bondable_mode(0)` **不会**拒绝 SSP general bonding（只是不保存 Link Key）。要在配对模式之外
  真正拒绝陌生设备，需要在 `btstack_config.h` 里定义 `ENABLE_EXPLICIT_IO_CAPABILITIES_REPLY`，然后对
  `HCI_EVENT_IO_CAPABILITY_REQUEST` 调用 `gap_ssp_io_capabilities_response()` 或 `gap_ssp_io_capabilities_negative()`。
  数值比较走 `HCI_EVENT_USER_CONFIRMATION_REQUEST` → `gap_ssp_confirmation_response()` / `gap_ssp_confirmation_negative()`。

参考项目：

- **PlayPort**（`macos/bt-bridge/main.swift`）不发布任何 SDP record。它是 RFCOMM **客户端**：确认手机已配对 →
  查询手机上 UUID 为 `00000000-deca-fade-deca-deafdecacafe` 的服务拿到 RFCOMM Channel → 主动打开 RFCOMM →
  在 stdin/stdout 与 RFCOMM 之间透明转发。它不设置设备名、CoD、EIR、IO Capability（用 macOS 系统默认值），
  配对由配件侧发起且自动接受数值比较。上层只需要：本机 BD_ADDR、已配对设备列表、连接、字节流、断开通知。
  → Bridge Protocol 的 `RFCOMM_CONNECT(mode = 1)` 对应这条路径。
- **TDS Car Kit / CarWithin** 里没有任何 Bluetooth Classic / RFCOMM 传输。iAP2 是通过同一台 iPhone 上的私有
  CoreAccessories 端点（`DirectAccessoryTransport`）跑的；它的接口只有 `start` / `sendData` / `onData` / `stop`，
  没有连接事件、MTU、对端地址。iAP2 解析器不做重同步，要求有序、无损、不插入不丢弃任何字节的流。
  iAP2 Identification 里需要配件的蓝牙 MAC（目前是随机生成的假地址）。
  → `ESP32Transport` 是 iPad 端全新的一层；Bridge 需要提供 RFCOMM 打开 / 关闭事件和自身的 BD_ADDR，协议里都有。
- 两个参考项目都**没有**给出「手机主动连入配件」所需的 SDP record、CoD、EIR 的取值（因此 Accessory Profile 是未验证的可配置项，见 §9）。

## 2. 模块

```text
firmware/esp32-bridge/
├── main/
│   ├── main.c                       app_main（main task 即 BT 线程），按 Kconfig 选择应用模式
│   ├── bridge_app.*                 bridge 模式的启动顺序：eventfd、访问令牌、bridge_init、蓝牙后端、可选的 TCP 承载和 mDNS
│   ├── echo_test.*                  独立的 RFCOMM 回显测试模式：只用 bt_port，不用 bridge_core
│   ├── app_config.*                 Kconfig → 类型化配置（各组件不直接读项目的 Kconfig）
│   └── Kconfig.projbuild            集中的配置入口
├── components/
│   ├── btstack_config/              本工程自己的 btstack_config.h（覆盖 BTstack port 默认值）
│   ├── bridge_core/                 与平台无关的核心（可在 Linux 上编译测试）
│   │   ├── include/
│   │   │   ├── bridge.h             公开入口：配置、bridge_init / bridge_start_network、统计、Host 配对 API
│   │   │   ├── bridge_proto.h       Bridge Protocol 编解码：帧头、流式解析器、全部消息体（纯函数；实现在 src/bridge_proto.c）
│   │   │   ├── bridge_platform.h    平台抽象：锁、线程、唤醒 fd、时间、随机数 / HMAC / AEAD、配对钩子、日志、堆统计
│   │   │   ├── bt_port.h            Bluetooth Classic 后端接口（见 §5）
│   │   │   └── bt_le_port.h         BLE 承载的后端接口：一条 LE L2CAP 通道，按字节表达接收窗口（见 §5）
│   │   └── src/
│   │       ├── bridge.c             配置、一次性分配、连接 bridge_manager 和各承载、统计、跨承载的 Host 仲裁（blink_*）
│   │       ├── bridge_link.h        BT 线程与承载共享的对象（一把互斥锁，见 §3）、单 Host 仲裁（代次、认领 / 释放、抢占）、承载唤醒
│   │       ├── bridge_manager.*     BT 线程一侧：RFCOMM 会话状态机、Host 生命周期、命令处理、策略、RFCOMM credit
│   │       ├── frame_queue.*        有界缓冲：B→H 帧队列、H→B 字节环、命令队列（自身不加锁，由 bridge_link 的锁保护）
│   │       ├── host_session.*       与承载无关的 Host 会话：握手 / 认证、READY 分发、ERROR 与致命关闭、出站分帧、各种超时
│   │       ├── bridge_enc.*         会话加密（协议 §4.6）：密钥导出、整帧就地加密 / 解密
│   │       ├── bridge_pairing.*     Host 配对（协议 §4.5）：配对状态、HKDF 密钥导出、X25519 结果信箱
│   │       ├── bplat_pairing_weak.c 配对钩子的弱默认实现（平台不支持 Host 配对时生效）
│   │       ├── ble_transport.*      BLE 承载（产品承载，默认开）：一条 LE L2CAP 通道驱动一个 host_session，全部在 BT 线程
│   │       └── tcp_transport.*      TCP 承载（开发 / 测试，默认不启动）：只有套接字和 select 循环，运行在 Net 线程
│   ├── bluetooth/                   bt_port.h / bt_le_port.h 的 BTstack 实现（全部在 BT 线程）
│   │   ├── include/
│   │   │   ├── bt_backend.h         后端的类型化配置和启动 / run loop 入口（bt_port.h 之外的部分）
│   │   │   └── bt_sdp.h             声明式 SDP record（实现在 src/bt_sdp.c：编译成二进制 record、注册、注销）
│   │   └── src/
│   │       ├── bt_internal.h        后端各文件共享的状态和钩子
│   │       ├── bt_controller.c      BTstack 启动、HCI 状态、tick 定时器、跨线程投递
│   │       ├── bt_gap.c             名称、CoD、EIR、扫描模式、ACL 连接跟踪
│   │       ├── bt_bonding.c         SSP、配对门控、Link Key 管理
│   │       ├── bt_profiles.c        两套 RFCOMM server profile 及其 SDP record（见 BLUETOOTH_PROFILE.md）
│   │       ├── bt_rfcomm.c          RFCOMM server / client、手动 credit、发送、外呼耗时日志
│   │       ├── bt_page.c            可选的外呼寻呼时钟偏移缓存（默认关）和耗时记录辅助
│   │       ├── bt_inquiry.c         蓝牙扫描（inquiry，协议 §5.11）
│   │       ├── bt_le.c              BLE 承载的后端（bt_le_port.h）：广播、GATT 特征、LE L2CAP 通道、接收 credit
│   │       └── le_rx_acct.*         单条 LE L2CAP 通道的接收 credit 核算（纯逻辑，逐条照搬 BTstack 的处理）
│   ├── network/                     只服务可选的 TCP 承载（默认不初始化，见下）
│   │   ├── wifi_manager.*           Wi-Fi station：编译配置里的凭据、DHCP、指数退避重连
│   │   └── bridge_mdns.*            可选的 mDNS 广告（_espbt-bridge._tcp）
│   └── platform_esp/                bridge_platform.h 的 ESP-IDF 实现
│       ├── include/platform_esp.h   ESP-IDF 专用的启动接口：eventfd VFS 注册、访问令牌、Host 配对支持
│       ├── platform_internal.h      组件内部共享的声明
│       ├── platform_esp.c           bplat_* 的实现
│       ├── platform_token.c         访问令牌（PSK）：编译配置、NVS 或首次生成；配对绑定标记的存储
│       ├── platform_aead.c          ChaCha20-Poly1305（mbedTLS）和启动自检
│       └── platform_pairing.c       Host 配对的 ESP-IDF 侧：X25519 工作任务、配对按键、指示灯、mDNS TXT pair
└── tests/host/                      bridge_core 的 Linux 宿主测试：单元测试（含假 Classic / BLE 后端）、C 编解码对 vectors.json、带模拟蓝牙后端的 bridge 模拟器 bridge_sim（tools/host_test.py 可直接测它）
```

**承载的取舍**：产品承载是 BLE（`BRIDGE_BLE_ENABLE`，默认开）；TCP 承载（Wi-Fi station、TCP server、mDNS）
是开发 / 测试用的可选项，Kconfig `BRIDGE_TCP_ENABLE`，默认关。关闭时固件不初始化 Wi-Fi 驱动、netif、默认事件循环和 mDNS，
也不启动 `bridge_net` 线程（`main/bridge_app.c` 只在 TCP 承载可用时调用 `bridge_start_network()`，线程在 `bridge_start_network()` 里创建）；
`bridge_init()` 仍会分配 TCP 会话的连接缓冲，只是不使用。`bridge_core` 里的 TCP 代码保留，因为宿主测试、模拟器、
Mock Bridge 和 `tools/host_test.py` 都靠它。

`bridge_core` 只依赖 C 标准库、POSIX socket / `select` 和 `bridge_platform.h`（线程、锁也经由它），不包含任何 ESP-IDF 或
BTstack 头文件。这样协议、状态机、流控、TCP 处理这些最容易出错的部分可以在没有硬件的情况下，用与真机
完全相同的源码在宿主机上跑完整的 Python 测试套件。

## 3. 线程模型

| 线程 | 来源 | 职责 |
|---|---|---|
| **BT 线程** | `app_main` 所在的 main task，执行 `btstack_run_loop_execute()` | 所有 BTstack 调用、`bluetooth/` 的全部回调、`bridge_manager` 的全部逻辑；BLE 承载（`ble_transport` 及其 `host_session`） |
| **Net 线程**（仅启用 TCP 承载时） | `bridge_start_network()`（`bridge_core/src/bridge.c`）创建，入口是 `tcp_transport` 的线程函数；`main/bridge_app.c` 只在启用了 TCP 承载、配置了 Wi-Fi、Wi-Fi 启动成功且取得了访问令牌（或关闭了认证）时调用它 | 唯一拥有所有 socket 的线程：`select()` 循环、accept、读写（`tcp_transport`），并驱动各连接的 `host_session`（握手、认证、分帧） |
| `x25519`、`pair_ui`（仅启用 Host 配对时，`BRIDGE_PAIRING_ENABLE` 默认开） | `platform_esp/platform_pairing.c` 创建 | `x25519`：自检后每次做一个 X25519 计算，结果经 `bridge_pairing_x25519_done` 交回并唤醒等待的承载；`pair_ui`：配对按键轮询、指示灯、配对窗口。只通过 `bridge_pairing_*`（在 `bridge_link` 的锁下）接触 bridge 状态，不调用 BTstack，不碰 socket |
| Wi-Fi / lwIP / 控制器任务（Wi-Fi 和 lwIP 仅启用 TCP 承载时） | ESP-IDF | 不直接接触 bridge 状态；Wi-Fi 事件只更新 `wifi_manager` 内部状态 |

默认的 BLE-only 构建没有 Net 线程：BLE 承载跑在 BT 线程上（§5）。本节和 §4 里 Net 线程一侧的描述以 TCP 承载为例。

规则：

- BTstack API 只在 BT 线程调用。Net 线程需要 BT 线程做事时，把请求放进共享队列，再调用
  `bt_port_post()`（内部是 `btstack_run_loop_execute_on_main_thread`），BT 线程随后在 `bridge_manager` 的 `on_post` 回调里处理。
- BT 线程的回调里**没有任何阻塞调用**：不碰 socket，只在很短的互斥锁保护下读写共享缓冲，然后写 eventfd 唤醒 Net 线程。
- Net 线程用非阻塞 socket，自己处理 partial read / write，从不长时间持有共享锁。
- socket 只有一个所有者（Net 线程），所以不存在「一个线程在读、另一个线程 close」的竞态。

### 共享对象（`bridge_link`，一把互斥锁保护）

```text
            BT 线程                                       承载线程（TCP：Net；BLE：BT）
  ┌──────────────────────────┐   b2h 帧队列（完整帧，有序）   ┌────────────────────────┐
  │ bridge_manager           │ ─────────────────────────────► │ 承载 + host_session    │
  │  RFCOMM RX → DATA 帧     │   事件 / 响应 / DATA 混排保序  │ (tcp_ / ble_transport) │
  │  事件、命令响应          │                                │  取整帧 → 承载发送     │
  │  Host 生命周期           │   h2b 字节环（DATA payload）   │                        │
  │  CAN_SEND_NOW → 取字节   │ ◄───────────────────────────── │  解析帧 → DATA 入环    │
  │  命令执行                │   命令队列（定长小结构体）     │  命令入队、认领 Host   │
  └──────────────────────────┘ ◄───────────────────────────── └────────────────────────┘
        ▲  bt_port_post()：承载 → BT          承载唤醒（TCP 是 eventfd）：BT → 承载  ▲
```

图里右侧方框的协议逻辑（分帧、握手、命令、认领 / 释放 Host）都在 `host_session` 里；`tcp_transport` 只提供套接字和 select 循环，
`ble_transport` 只提供 LE L2CAP 通道。BLE 承载跑在 BT 线程上，所以它的「唤醒」是标记后投递给 BT 线程，由 `bridge_manager`
在 `on_post` / `on_tick` 末尾调用它的服务函数（§5）。

- **b2h 帧队列**：字节环，里面是一个接一个的完整帧（8 字节头 + payload）。BT 线程是唯一写者，写入的就是
  最终要发到 TCP 上的字节。因为事件、响应和 `DATA` 都按产生顺序进同一个队列，协议要求的顺序保证
  （`RFCOMM_OPENED` → `DATA…` → `RFCOMM_CLOSED`）天然成立。Net 线程每次取出一个完整帧到自己的连接发送缓冲再发。
- **h2b 字节环**：只存 `DATA` 的 payload。Net 线程是唯一写者，写入时在同一把锁下比对帧的 Session ID 和
  当前会话 ID、连接的 Host 代次和 h2b 所属代次，不匹配就丢弃并计数——这保证了旧会话或旧 Host 的数据不会漏进新会话。
- **命令队列**：定长条目（类型、Request ID、最多 32 字节参数、发出它的 Host 代次）。
- **Host 生命周期**：不走命令队列。会话认证通过时用 `blink_host_claim()` 认领 Host（发布 `want_gen`），结束时用
  `blink_host_release()` 释放；BT 线程把自己已挂接的代次向 `want_gen` 收敛（挂接 / 摘除），并且在执行代次不同的命令之前先收敛。
  连接只有在认领之后才能发命令，所以 BT 线程看到的 Host 生命周期与命令严格有序，也不需要为生命周期预留队列空间。
- **Host 代次（generation）**：每个通过认证的连接一个递增编号（由 `blink_host_claim()` 分配，不论哪个承载）。BT 线程挂接 `gen` 时清空 b2h 队列、
  把队列标记为属于 `gen`，再写入 `BRIDGE_READY` 快照；Net 线程只在队列代次等于当前连接代次时才从中取帧。
  这样旧连接残留的帧永远不会发给新连接，`BRIDGE_READY` 一定是新连接收到的第一个帧，且快照与其后的事件之间没有空隙。

## 4. 流量控制

### RFCOMM → Host

- RFCOMM 通道使用手动 credit。每个 credit 允许对端发一个不超过 MTU 的 RFCOMM 包，对应 b2h 队列里一个
  `8 + MTU` 字节以内的 `DATA` 帧。
- `bridge_manager` 维护 `credits_outstanding`（已发放但对端尚未用掉的 credit）。只有当
  `(credits_outstanding + n) × (8 + MTU) ≤ b2h 数据可用空间` 时才再发放 n 个 credit，
  所以**收到的 RFCOMM 数据一定放得进队列，永远不需要丢弃**。
- **初始 credit 也必须算在内。** BTstack 在通道建立过程中自动发出初始 credit，不经过上面的公式。因此：
  配置必须满足 `initial_credits × (8 + 最大帧长) ≤ 队列容量 − 事件保留空间`（启动时校验，不满足则拒绝启动）；
  并且只有当「队列里已有的全部字节 + `initial_credits × (8 + 最大帧长)`」放得进数据空间时，才接受连入或发起连出
  （否则拒绝连入、对 `RFCOMM_CONNECT` 回复 `BUSY`）——否则上一个会话残留在队列里、Host 还没读走的数据会挤占
  新会话的初始 credit 对应的空间。通道建立期间，这部分空间同样视为已许诺，事件不能占用。
- b2h 队列留出一段只给事件 / 响应用的保留空间（`DATA` 不能占用）；反过来，事件也**不能**占用已经许诺给在途
  credit 的数据空间。事件放不下时说明 Host 长时间不读，以 `ERROR(SLOW_CONSUMER)` 结束 Host Session。
- Net 线程从队列取走帧后，如果 BT 线程此前因为空间不足而停发 credit（`credit_starved` 标志），就 `bt_port_post()` 让它重新计算。
  BT 线程「读取队列占用、计算可发放的 credit、设置 `credit_starved`」必须在**同一次持锁**内完成；
  分成两段会出现丢失唤醒：Net 线程在两段之间取空了队列并看到标志为假，于是不再投递，手机就停在 0 credit 上。
- Host 不读 → TCP 发送缓冲满 → Net 线程不再取帧 → 队列满 → 不发 credit → 手机被 RFCOMM 流控挡住。

### Host → RFCOMM

- Net 线程解析出 `DATA` 帧后，把 payload 尽量写入 h2b 字节环；写不完时保留剩余部分，并**把该连接从 `select`
  的读集合里拿掉**，直到 BT 线程消费后通过 eventfd 唤醒它。TCP 接收窗口随之关闭，背压传回 Host。
  命令队列满时同理。
- h2b 有数据时 `bridge_manager` 调用 `bt_port_rfcomm_request_send()`；在 `on_rfcomm_can_send` 回调里取出不超过
  MTU 的一段调用 `bt_port_rfcomm_send()`，还有剩余就再请求一次。没有忙等，也没有轮询。
- 如果 Net 线程因 h2b 已满而停读，且连续 `tx_stall_timeout`（默认 10 s，必须小于 Host 空闲超时）没有任何字节发出，
  关闭 RFCOMM 会话（`TX_STALL`），防止队头阻塞无限持续。h2b 只是非空但没有造成停读时不触发。

### 缓冲与内存

所有缓冲在启动时一次性分配，运行期间 `bridge_core` 不做动态分配，避免长时间运行后的堆碎片：
b2h 队列 8 KiB、h2b 环 8 KiB、每个连接槽（共 2 个：当前会话 + 握手中的候选）一个 4104 字节的接收帧缓冲和一个
1144 字节的发送帧缓冲（装得下一个加密的 `DATA` 帧加一个加密的 `ERROR` 帧）。b2h / h2b 的大小可以在 Kconfig 里调整。

### 会话加密（协议 §4.6）

实现在会话层（`bridge_core/src/host_session.c` + `bridge_enc.[ch]`），与承载无关，TCP 和 BLE 共用：

- 密钥在 `AUTH` 校验通过时由 PSK、两个 nonce 和双方的 flags 字节经 HKDF 导出（复用配对的 `bpair_hkdf_sha256`），
  存在会话结构里，会话进入关闭或被重置时清零。
- 发送：`AUTH_OK` 之后，帧在进入会话发送缓冲区的那一刻就地加密并取得计数器（b2h 队列里存的仍是明文帧）。
  致命错误时为给 `ERROR` 腾位置而丢弃的，只能是「一个字节都没交给承载」的尾部帧，计数器按丢弃的帧数回退，
  所以线上的计数器始终连续；已有字节发出的帧绝不丢弃或重新加密。加密失败时会话直接中止，绝不改发明文。
- 接收：帧完整后、第一次分发前在接收缓冲区里就地校验并解密，恰好一次；之后分发代码看到的是明文长度的帧头，
  因背压而重新分发的帧不会再解密。
- AEAD 是平台钩子 `bplat_chachapoly_seal` / `bplat_chachapoly_open`：ESP32 上是 mbedTLS 的 chachapoly
  （`platform_esp/platform_aead.c`，上下文放在调用者栈上，约 0.5 KiB；启动时用 RFC 8439 向量自检，
  自检失败则关闭加密，若配置为必须加密则不启动任何 Host 服务）；宿主测试用 `tests/host/chachapoly.c`。
  硬件验证情况见 §9、§11。
- Kconfig：`BRIDGE_ENCRYPTION_ENABLE`（默认开，Host 请求时才启用）和 `BRIDGE_ENCRYPTION_REQUIRED`（默认关）。
  关闭认证的构建不支持加密。

## 5. Bluetooth 后端接口（`bt_port.h`）

`bridge_manager` 通过这个接口使用蓝牙；真机上由 `components/bluetooth/` 用 BTstack 实现，宿主测试里由一个
模拟手机的假后端实现。除特别说明外，所有函数都只能在 BT 线程调用，所有回调都在 BT 线程发生。

```c
typedef enum { BT_PORT_OFF = 0, BT_PORT_INITIALIZING = 1, BT_PORT_WORKING = 2, BT_PORT_ERROR = 3 } bt_port_state_t;

typedef struct { uint8_t addr[6]; uint8_t link_key_type; } bt_port_bond_t;

/* ---- 回调：后端 → bridge_manager ---- */
typedef struct {
    void (*on_state)(bt_port_state_t state);                       /* 控制器状态变化 */
    void (*on_acl_connected)(const uint8_t addr[6], bool outgoing);
    void (*on_acl_disconnected)(const uint8_t addr[6], uint8_t hci_reason);
    /* 需要确认配对。bridge 同步或稍后调用 bt_port_pairing_reply()。 */
    void (*on_pairing_confirm)(const uint8_t addr[6], uint32_t numeric, bool show_numeric);
    void (*on_pairing_complete)(const uint8_t addr[6], uint8_t hci_status, bool bonded);
    /* 对端请求连入。返回 true 接受。 */
    bool (*on_rfcomm_incoming)(const uint8_t addr[6], uint8_t channel);
    void (*on_rfcomm_opened)(const uint8_t addr[6], uint8_t channel, uint16_t mtu,
                             bool outgoing, uint8_t initial_credits);
    /* 主动连接失败。stage: 0 = SDP，1 = RFCOMM。error 是 Bridge Protocol 错误码。 */
    void (*on_rfcomm_connect_failed)(const uint8_t addr[6], uint8_t stage, uint16_t error, uint8_t bt_status);
    /* 收到一个 RFCOMM 包（消耗一个 credit）。len <= mtu。指针只在回调期间有效。 */
    void (*on_rfcomm_data)(const uint8_t *data, uint16_t len);
    /* 现在可以调用一次 bt_port_rfcomm_send()。 */
    void (*on_rfcomm_can_send)(void);
    /* 会话结束。acl_lost 为 true 时 hci_reason 有效；此时保证先于对应的 on_acl_disconnected。 */
    void (*on_rfcomm_closed)(bool acl_lost, uint8_t hci_reason);
    void (*on_tick)(void);                                         /* 周期性调用，周期 <= 250 ms */
    void (*on_post)(void);                                         /* bt_port_post() 的落点 */
} bt_port_callbacks_t;

void bt_port_set_callbacks(const bt_port_callbacks_t *cb);

/* ---- 状态查询 ---- */
bt_port_state_t bt_port_get_state(void);
void        bt_port_get_local_addr(uint8_t addr[6]);
const char *bt_port_get_local_name(void);
uint8_t     bt_port_get_server_channel(void);      /* 0 = 没有监听 */
uint32_t    bt_port_now_ms(void);

/* ---- GAP / 配对 ---- */
void bt_port_set_discoverable(bool enable);
void bt_port_set_connectable(bool enable);
/* 是否允许与未配对设备配对并保存 Link Key。关闭时陌生设备的配对被拒绝。 */
void bt_port_set_pairing_allowed(bool allowed);
void bt_port_pairing_reply(const uint8_t addr[6], bool accept);
int  bt_port_acl_disconnect(const uint8_t addr[6]);   /* 0 = 已发起；非 0 = 没有该连接 */

/* ---- Bonding ---- */
int  bt_port_bond_count(void);
int  bt_port_bond_list(bt_port_bond_t *out, int max);
bool bt_port_bond_delete(const uint8_t addr[6]);      /* false = 不存在 */
void bt_port_bond_clear(void);

/* ---- RFCOMM（同时最多一个会话或一个进行中的主动连接） ---- */
/* uuid128 非 NULL 时先做 SDP 查询；否则直接用 channel。返回 0 = 已开始，否则是 Bridge Protocol 错误码。
   主动连接期间，目标地址被视为已授权配对。 */
uint16_t bt_port_rfcomm_connect(const uint8_t addr[6], uint8_t channel, const uint8_t *uuid128);
/* 关闭会话，或取消进行中的主动连接。结果通过 on_rfcomm_closed / on_rfcomm_connect_failed(CANCELLED) 报告。 */
void bt_port_rfcomm_disconnect(void);
void bt_port_rfcomm_grant_credits(uint8_t credits);
void bt_port_rfcomm_request_send(void);               /* 之后会回调 on_rfcomm_can_send，可能在本函数返回前 */
/* 只能在 on_rfcomm_can_send 里调用，len <= mtu。返回 0 = 成功。 */
int  bt_port_rfcomm_send(const uint8_t *data, uint16_t len);

/* ---- 线程安全 ---- */
void bt_port_post(void);                              /* 任意线程：让 BT 线程尽快调用 on_post()，可合并 */
```

**外呼的寻呼步骤（`bt_rfcomm.c` / `bt_page.c`）。** 默认情况下 `bt_port_rfcomm_connect` 直接开始 SDP 查询，BTstack 在需要 ACL 时自己发
Create_Connection（「盲寻呼」：PSR R0、无时钟偏移，页超时默认 0x6000 ≈ 15.36 秒；超时 `0x04` 时固件立即报 `RFCOMM_CONNECT_FAILED`，没有内部重试）。
只有在 Kconfig `BRIDGE_PAGE_CLOCK_OFFSET_CACHE` 打开**且**缓存里有目标地址的未过期偏移时，才会停留在 `RF_PAGE` 状态：固件自己发 HCI_Create_Connection
（带缓存的偏移，PSR 未知时按 R2），等 Command Status（上限 3 秒，超时或被拒绝则退回 BTstack 的盲寻呼），然后照常开始 SDP 查询。
缓存是 4 项的 RAM 表：每次 ACL 建立后和 RFCOMM 打开后读一次 HCI_Read_Clock_Offset，中心 / 外设角色读到的值分开存、优先用中心角色的，控制器重启时清空，
最大年龄 `BRIDGE_PAGE_CLOCK_OFFSET_MAX_AGE_S`（默认 86400）。只用公开的 BTstack API，没有改 BTstack。
`BRIDGE_PAGE_AB_TEST`（依赖缓存选项，默认关）让连续的外呼在缓存寻呼和盲寻呼之间交替，仅用于测量。
每次外呼的耗时日志（tag `bt_rfcomm`，`connect +N ms: …` 与一行 `connect timing: page … sdp … rfcomm … total … (cached offset: yes/no)`）与这些选项无关，始终开启。
缓存默认关，因为硬件对照没有显示出好处（§9、§11）。

**策略在 `bridge_manager`，机制在后端。** 配对模式的开关和超时、`HOST_CONFIRMS`、无 Host 时拒绝连入、
各种守护超时，都由 `bridge_manager` 通过 `on_tick` 和上面的函数实现；后端只负责把这些意图翻译成 BTstack 调用。

蓝牙扫描（协议 §5.11）在这个接口上另有两个函数和两个回调：`bt_port_inquiry_start(duration_units)`、`bt_port_inquiry_stop()`、
`on_inquiry_result(addr, cod, rssi, name, name_len)`、`on_inquiry_complete(bt_status, cancelled)`，约定以 `bt_port.h` 里的注释为准。
去重、名称截断、可丢弃策略和看门狗都在 `bridge_manager.c`；后端（`bt_inquiry.c`）只负责调用 BTstack，并跟踪 BTstack 内部的查询状态
以绕开它的两个问题（命令尚未发出时调用停止，查询之后仍会启动；控制器拒绝命令时没有任何结束事件）。

Host 会话逻辑（握手、认证、分帧、READY 分发、超时、半关闭排空）在 `host_session.[ch]` 里，不依赖套接字；`tcp_transport.c`
只负责套接字和 select 循环并驱动它。「当前 Host」的代数分配和抢占在 `bridge_link`（`blink_host_claim` / `blink_host_release`），
为 TCP 和 BLE 两种承载共用（BLE 承载见下）。
从新代数被认领的那一刻起，旧代数的命令和数据不再生效（会话层和 `process_link` / `cb_on_rfcomm_can_send` 两层检查）。
`net_wait_*` 等待标志是按承载的位掩码；跑在蓝牙线程上的承载用 `blink_register_bt_carrier` 注册服务函数，被唤醒时只做标记并投递，
由管理器在 `on_post` / `on_tick` 末尾调用（`blink_run_services`），不会重入。注册必须在 `bt_port_set_callbacks` 和网络线程启动之前完成。

BLE 承载由两部分组成：后端 `components/bluetooth/src/bt_le.c` 和 `bridge_core/src/ble_transport.c`。

后端 `bt_le.c`（接口 `bt_le_port.h`）按字节数表达接收窗口，内部换算成 L2CAP credit：
MPS 247、MTU 492。credit 按实际收到的 K-frame 核算：`bt_le.c` 用 BTstack 公开的 `hci_dump_init()` 装了一个自定义 `hci_dump_t`，
在 BTstack 处理之前看到每个入站 HCI ACL 包，交给纯逻辑模块 `le_rx_acct.[ch]`（宿主测试 `tests/host/test_le_rx_acct.c`）；该模块逐条照搬 BTstack 的 ACL 重组和
`l2cap_credit_based_handle_pdu`。接收空间按字节预留：已收到的半个 SDU 的字节、已完整但还没交付的 SDU 的字节，再加上对端手上每个 credit 按 247 字节算。
只要上报的空间够，收到 K-frame 时（不必等整个 SDU 交付）就能补发 credit；接收缓冲不小于 MTU + MPS − 1 = 738 字节时，任何分段方式都不会死锁。
不能按 SDU 长度估算 credit，因为 Host 的分段方式无法假设：实测一个 iPad Host 每个 K-frame 的载荷最多 243 字节（492 字节的 SDU 被分成 243 + 243 + 8）。
同一个钩子还把 BTstack 的 ERROR 级日志（令牌桶限流后）转到串口。

`ble_transport.c` 跑在蓝牙线程上，驱动同一个 `host_session`；会话暂停时未处理的字节进入有界缓冲，上报的接收空间等于缓冲余量；
定时靠 `blink_set_bt_deadline` + 管理器的 100 ms tick。缓冲只在启用 BLE 时分配，约 6.7 KB。

## 6. 策略摘要

与 BRIDGE_PROTOCOL.md §9.3 一致，这里只列固件侧的实现要点：

- **配对**：默认 IO Capability 为 `DisplayYesNo`。配对只在以下情况被允许：配对模式开启，或对端是 Host
  发起的 `RFCOMM_CONNECT` 的目标**且本机没有保存它的 Link Key**。其他情况对 `IO Capability Request` 回复否定应答。
  因此已配对设备在配对模式之外要求重新配对（包括作为 `RFCOMM_CONNECT` 的目标）一律被拒绝：密钥有效的已配对设备
  根本不会走到 IO Capability 交换，这种请求只可能是对端丢了密钥或者有人冒用地址，放行的话冒充者可以用 Just Works 把密钥换掉。
  RFCOMM（连入和连出）要求链路已加密（BTstack security level 2：需要加密，不要求 MITM 保护，Just Works 的密钥也满足）。
- **配对模式**：启动时是否进入由 Kconfig 决定（默认：没有任何配对记录时进入，持续 300 秒）。
- **访问控制**：Host 承载（BLE，启用时还有 TCP）默认要求 PSK 认证。Kconfig 里没有配置令牌时，首次启动随机生成 128 位令牌存入 NVS，
  之后每次启动在串口日志打印（可用 Kconfig 关闭）。ESP32 的硬件随机数只有在射频工作时或启用了引导阶段的
  熵源时才是真随机；令牌在启动早期、Wi-Fi（如果启用）和蓝牙启动之前生成，期间用 `bootloader_random_enable()` 打开
  SAR ADC 熵源，并按 ESP-IDF 给出的该熵源的产出速率放慢读取。
  关闭认证需要显式的 Kconfig 选项。
- **Host Session 结束**：BT 线程摘除 Host（detach）→ 关闭 RFCOMM / 取消主动连接 → 清空缓冲 → 配对确认改按无 Host 策略处理。
- **恢复**：Host 重连即恢复，全程不需要重启。TCP 承载另外处理 Wi-Fi 断线：自动重连；监听 socket 绑定在 `INADDR_ANY`，Wi-Fi 重连后继续可用。

## 7. Wi-Fi 与蓝牙共存

本节只适用于启用了可选 TCP 承载（`BRIDGE_TCP_ENABLE`）的开发构建；默认的 BLE-only 构建不启动 Wi-Fi，没有 Wi-Fi / 蓝牙共存问题。

- 原版 ESP32 的 Wi-Fi 和蓝牙共用一个 2.4 GHz 射频，靠软件共存（`CONFIG_ESP_COEX_SW_COEXIST_ENABLE=y`）做时分复用。
- 本工程里经过 ESP32 的 Wi-Fi 流量只有 Bridge Protocol 的控制和 iAP2 字节流，量很小；CarPlay 音视频不经过 ESP32，
  因此不针对吞吐做优化。
- Wi-Fi 使用 Modem Sleep（`WIFI_PS_MIN_MODEM`），做法取自 ESP-IDF 自带的 Wi-Fi / 蓝牙共存示例。
  v5.4.5 的文档没有把它写成硬性要求，这里作为推荐配置采用。
- 为了给蓝牙协议栈腾出 IRAM，关闭了 `CONFIG_ESP_WIFI_IRAM_OPT` 和 `CONFIG_ESP_WIFI_RX_IRAM_OPT`
  （IRAM 占用从接近 100% 降到约 81%），代价是 Wi-Fi 吞吐下降，对本工程的流量没有影响。
- 蓝牙 inquiry / page 期间 Wi-Fi 延迟会上升，Host 的心跳超时（默认 15 s）留了足够余量。

## 8. 日志与诊断

- 各模块使用独立的 ESP-IDF log tag：蓝牙 `bt_ctrl`、`bt_gap`、`bt_bond`、`bt_sdp`、`bt_rfcomm`、`bt_inq`、`bt_le`；承载 `ble`、`tcp`（Host 会话的日志用所在承载的 tag）；网络 `wifi`、`mdns`；应用 `app`、`echo`、`bridge`、`bplat`、`pair`、`hpair`、`token`、`aead`。
  级别按 Kconfig 的三组（`BRIDGE_LOG_LEVEL_BT` / `_NET` / `_APP`，`ble` 归入网络组）设置，`token` 不低于 warning；`bt_inq` 和 `aead` 不在这三组里，用 ESP-IDF 的默认级别。都可以按 tag 调整。
- 周期性统计（默认每 30 s，Kconfig 可关）：可用堆、最小可用堆、两个方向的累计字节数、缓冲占用、会话状态。
- HCI 抓包（BTstack 的 `CONFIG_BTSTACK_HCI_DUMP_STDOUT`）默认关闭；payload 十六进制日志（`BRIDGE_LOG_PAYLOAD`）只在回显测试模式下有效，默认关闭。
- 自动生成的访问令牌默认每次启动打印一行（`BRIDGE_TOKEN_LOG_AT_BOOT`，可关闭；新生成时总会打印一次；Kconfig 里配置的令牌从不打印）。payload 日志打开时会输出 iAP2 内容。

## 9. 已确认的事实与未验证的假设

| 项 | 状态 |
|---|---|
| BTstack 在 ESP32 上经 VHCI 运行、RFCOMM / SDP / SSP / Link Key TLV 的 API 与本文一致 | 已对照固定版本源码确认 |
| iPhone 上 iAP2 服务的 UUID 是 `00000000-deca-fade-deca-deafdecacafe`，已配对的普通蓝牙主机可以查询它并主动连出，发送 `FF 55 02 00 EE 10` 后手机原样回显 | **已实测**：Windows 自带蓝牙栈（`tools/win_bt_iap2_probe.py`）和 ESP32 上的本固件（SDP 查询后主动连出，RFCOMM MTU 1007）都收到原样回显。SDP 返回服务名 `Wireless iAP`、RFCOMM channel 1、Profile SerialPort |
| 配件侧 iAP2 record 的 UUID（`…decacaff`）及其它属性、无线 CarPlay 所需的 CoD / EIR | **未验证**。参考项目里没有出处，属于公开资料层面的认识；做成可配置的 Accessory Profile |
| iOS 会接受由 ESP32 发起的 iAP2 蓝牙会话并据此向 iPad 的 IP 发起无线 CarPlay | **已在真机上验证**（未安装任何配套 App 的 iPhone → ESP32 上的本固件 → 一个 iPadOS Host App，不在本仓库）：CarPlay 画面显示在 iPad 上，触控和音频正常。蓝牙身份（ESP32）与 IP 接收端身份（iPad）可以分离，不需要配件自建 AP，也不需要 ESP32 发布 iAP2 的 SDP record。AirPlay 建立后 CarPlay 不再依赖蓝牙链路（见表后「CarPlay 建立之后的蓝牙链路」）。未测：重连、断线恢复、长时间运行、通话 / Siri |
| ESP32 控制器在 Wi-Fi 共存下保持 RFCOMM 链路稳定（只涉及 TCP 承载的开发构建；默认的 BLE-only 构建不启动 Wi-Fi） | **与 iPhone 之间已实测**：60 KB 往返逐字节一致，会话正常关闭（发送帧长上限 358 字节）；CarPlay 建立后 iAP2 链路保持（见表后说明）。长时间稳定性未测。**与一个 RTL8761B USB dongle 之间不稳定**：寻呼经常失败，ESP32 发出的数据偶尔得不到确认并卡住链路，原因未查明，见 §10.1 |
| 对已知手机用缓存的时钟偏移寻呼比盲寻呼快 | **未证明**。10 次对照（一台 iPhone，缓存寻呼与盲寻呼交替）：第 2–8 次（亮屏或刚锁屏，逐次状态未记录）两种都在 0.2–1.2 秒，第 1 次（启动后首次、盲、尚无缓存）2.97 秒，原因未查明；锁屏闲置后两种都慢（盲 10.9 秒、缓存 6.0 秒，各一个样本）；长时间寻呼推断跟手机状态有关。缓存默认关 |
| 控制器接受固件自己发的 Create_Connection（带偏移、PSR R2）；HCI_Read_Clock_Offset 读回稳定 | **已实测**：5 次缓存寻呼的 Create_Connection 都被接受，没有回退或错误；偏移 `0x2944` → `0x2946`（约 3 分钟）。事件 `0x20`（PSR 变化）从未出现 |
| ESP32 为 ACL 外设角色时读到的偏移要取反（`PAGE_NEGATE_PERIPHERAL_READ`，按规范字面推断） | **未验证**：测试中 ESP32 始终是中心角色，这条路径从未执行；控制器在外设角色下是否按规范字面返回也未知 |
| 其他型号手机的寻呼行为 | **未验证**，只测了一台 iPhone |

**CarPlay 建立之后的蓝牙链路。** AirPlay 建立之后，CarPlay 不再依赖蓝牙链路：iPhone 关闭蓝牙或 ESP32 断电，CarPlay 都不中断。
iPhone 在 AirPlay 会话开始后会通过 iAP2 发 `disableBluetooth`，要求配件断开蓝牙。Bridge 不解析 iAP2，是否照做由 Host 决定：
Host 可以照做（发 `RFCOMM_DISCONNECT`，CarPlay 结束后再重连），这时 CarPlay 运行期间 Bridge 通常没有 RFCOMM 会话，Host 会话里只有心跳；
Host 也可以选择不执行、让 RFCOMM 保持打开，这时 iAP2 链路一直保持，iPhone 约每秒发一条几十到一百多字节的消息，上表 Wi-Fi 共存一行说的就是这种情况。

**已在硬件上验证的功能**（未注明承载的项与承载无关；经 TCP 的结果用的是启用 TCP 承载的开发构建）：

- ESP32 正常启动，蓝牙控制器初始化成功；默认 BLE-only 构建不初始化 Wi-Fi，空闲堆约 131 KB。
- SSP 配对：Bridge 发起（对 iPhone）和对端发起（PC）两种都成功；配对记录在重启和重新烧录后保留，之后免配对重连。
- RFCOMM：主动连出到 iPhone（MTU 1007），PC 连入。
- 与 iPhone 之间 60 KB 往返逐字节一致。
- `tools/host_test.py test bad-frames`（握手错误、错误 PSK、版本不匹配、未知命令、非法参数、过期数据、坏帧头、超长帧）对真机通过（经 TCP）。
- Host 断开后 Bridge 约 30–60 毫秒内关闭 RFCOMM，Host 可以立即重连（经 TCP）。
- BLE 承载与一个 iPadOS Host App 端到端走通（多次连接），包括多次 iAP2 引导和 CarPlay。
- Host 配对（协议 §4.5）：经 TCP 和经 BLE 都成功。
- 会话加密（协议 §4.6）：mbedTLS chachapoly 启动自检通过，经 BLE 建立过多个加密会话。

已知问题与限制见 §10，尚未在硬件上验证的事项见 §11。

## 10. 已知问题与限制

### 10.1 与 RTL8761B USB 适配器之间的链路不稳定（原因未查明）

用一个 RTL8761B USB 蓝牙适配器（Windows 主机）作为经典蓝牙对端时：

- 对端寻呼 ESP32 经常失败，有时连续几分钟连不上。
- ESP32 发出的数据偶尔得不到对端确认并卡在控制器里，此后这条链路上的后续数据、RFCOMM 断开和链路管理
  应答都被堵住，30–50 秒后 ACL 以 `0x22`（LMP Response Timeout）断开。反方向（适配器到 ESP32）始终正常。
- 在没有发送帧长上限的固件上，数据部分超过 358 字节的帧（需要比 2-DH3 更大的基带包）在 11 次会话里每次都卡死；
  加上 358 字节的上限后大为改善（一次 13 KB 往返逐字节一致），但仍出现过一次 68 字节的小帧未送达。

同一块 ESP32 与 iPhone 之间没有出现这些现象（寻呼每次成功，60 KB 往返逐字节一致）。因此问题与这个适配器或
这条链路的射频条件有关，可能的因素包括适配器本身、Wi-Fi 共存、测试时 Wi-Fi 路由器离得很近且使用 40 MHz 带宽，都没有得到验证。
`BRIDGE_BT_ACL_ALLOW_5SLOT` 和 `BRIDGE_BT_ACL_ALLOW_3MBPS` 两个开关就是为进一步排查准备的，尚未在硬件上试过。

后果：用这个适配器做的随机负载、连续传输、背压测试没有跑成；全长（最大约 1 KB）的 RFCOMM 帧发往 iPhone
是否可靠没有测过，所以 `BRIDGE_RFCOMM_TX_MAX_CHUNK` 的默认值保守地取 358。

### 10.2 Bridge 无法察觉链路卡死

`tx_bytes` 和 `tools/host_test.py` 的「delivery to RFCOMM confirmed」表示数据已交给蓝牙控制器，不表示对端已收到。
出现 §10.1 的卡死时，如果积压的包少于控制器的缓冲数量，Bridge 这一侧看不到任何异常，直到 ACL 断开。

### 10.3 ESP32 只支持 2.4 GHz Wi-Fi

只与可选的 TCP 承载（开发构建）有关；默认的 BLE-only 构建不使用 Wi-Fi。

用路由器时没有影响（2.4 GHz 与 5 GHz 同属一个局域网，Host 只需要和 ESP32 在同一个网段）。如果用 iPhone 个人热点组网，热点必须开启
「最大兼容性」降到 2.4 GHz，CarPlay 的音视频也会走 2.4 GHz 并与 ESP32 的蓝牙共用频段。
不要把 ESP32 接到访客网络或开启了客户端隔离的网络上。

### 10.4 协议与功能上的限制

- 蓝牙扫描（inquiry，协议 §5.11）已实现并在硬件上测过，但 iPhone 只在亮屏并停在蓝牙设置页面时才扫得到
  （屏幕熄灭或离开该页面后扫描正常结束、结果为 0）；手机地址也可以由 Host 配置或从已有的配对列表得到。
- 同一时刻只支持一个 RFCOMM 会话和一个 Host Session。
- （TCP 承载）同一时刻只允许一个握手中的 TCP 连接：局域网里一个不断重连的未认证客户端可以让崩溃后重连的 Host 抢不到握手机会
  （已建立的会话不受影响）。TCP 承载只面向受信任的局域网。
- 没有协商会话加密（协议 §4.6）的会话，握手之后的流量没有加密和完整性保护。
  测试时用 `tools/host_test.py --encryption {auto,require,off}`，Mock Bridge 和模拟器用 `--no-encryption` / `--require-encryption` 切换。
- 蓝牙后端的两个边角情况可能让连接尝试长时间占用：等待 SDP 客户端时目标链路已存在；BTstack 的 SDP 客户端
  在一次失败后停在等待状态。后者在不修改 BTstack 的前提下无法修复，重启可恢复。
- 上板用 `tools/host_test.py` 测试需要带 TCP 承载的开发构建（`BRIDGE_TCP_ENABLE`）；它只走 TCP，不能用于默认的 BLE-only 构建。

### 10.5 未实现

TCP Client 模式、OTA、多设备并发。

## 11. 未验证事项

以下各项没有在硬件上验证过（或只验证了其中注明的部分）。

- **默认 BLE-only 构建**：基本路径已上板验证（§9）；下面列出的配对、加密错误路径等仍未逐项实测。
- **Host 配对**：经 TCP 和经 BLE 的首次配对已在真机上成功，重启后保持已绑定且不自动打开配对窗口。未测：
  按住按键 5–15 秒清除绑定；按住超过 15 秒被忽略；配对窗口到时；旧 PSK 被拒；配对中途断开；存盘失败；LED；BLE 特征值里的配对标志。
- **会话加密**：TCP 承载上的加密会话；接近 4080 字节的 `DATA` 和大流量；`DECRYPT_FAILED` / `ENCRYPTION_REQUIRED` 等错误路径；
  固件侧「必须加密」的配置（`BRIDGE_ENCRYPTION_REQUIRED`）；加密会话里的 Host 抢占；长时间运行。
- **访问令牌**：首次启动生成令牌的路径（`bootloader_random`）没有在硬件上执行过（测试用的板子上已有令牌）。
- **TCP 承载**：Wi-Fi 断线重连、路由器重启后的恢复。
- **蓝牙后端的错误路径**：关闭过程中断链、连接尝试的同步失败、看门狗强制释放、连入失败的通知。
- **经典蓝牙配对策略**：配对门控拒绝陌生设备、`HOST_CONFIRMS` 下的确认转发与超时、已配对地址在配对模式外被拒绝。
- **ACL 包类型限制**：`BRIDGE_BT_ACL_ALLOW_5SLOT`、`BRIDGE_BT_ACL_ALLOW_3MBPS` 两个开关；全长 RFCOMM 帧发往 iPhone（见 §10.1）。
- **外呼寻呼的时钟偏移缓存**（`BRIDGE_PAGE_CLOCK_OFFSET_CACHE`，默认关）：好处没有被证明（§9）。缓存开启时的加固路径都没有在硬件上触发过：
  `RF_PAGE` 的 3 秒上限、`RF_PAGE` 期间取消、Connection Complete 先于 Command Status、命令槽被占用超过 1 秒、控制器拒绝该命令后回退到盲寻呼。
  ESP32 为外设角色时读到的偏移的符号约定从未执行过；其他手机上的表现未知。缓存关闭时的耗时日志已在硬件上见过。
- **会话策略**：`TX_STALL`、Host 抢占、Host 半关闭在真机上的表现。
- **Accessory Profile**（配件侧 iAP2 record，§9）。
- **完整 CarPlay 链路**：重连、断线恢复、长时间运行、通话 / Siri。
- **长时间运行**：超过约一小时的连续运行（硬件上最长一次连续运行约 47 分钟）。
- **BLE 承载的 credit 精确核算**（§5）：一个 iPad Host 的分段方式已实测，同一条通道连续 7 次引导通过。未验证：其他 Host 设备的分段方式；
  长时间会话里的日志量；通道关闭时的汇总日志（`rx summary`）；违反流控的处理路径（正常的 iOS 不会触发）；
  `CONFIG_BTSTACK_HCI_DUMP_STDOUT` 打开时的串接模式（只做过语法检查，没有完整构建过）。
- **BLE 承载的其他部分**：大流量下的流控和背压（小流量的握手、命令和 iAP2 引导已走通）；一次原因不明的断开
  （通道就绪后立刻 `RFCOMM_CONNECT`，手机信号弱，8 秒后 Host 一侧流结束，没有固件日志，之后未能重现）；
  弱信号下 Host 一侧 CoreBluetooth 报错后通道关闭的两次断开（推断是 LE 链路丢失或 iOS 自身的问题，没有固件日志确认）；
  启用 SM 之后的首次经典蓝牙配对；向 Bridge 发起 BLE 配对的中心设备（固件配置为拒绝）；SM 首次启动生成密钥；
  BLE 满负荷时与经典蓝牙、Wi-Fi 的共存；蓝牙线程的栈余量。
- **蓝牙扫描**：取消扫描、连续快速开始和停止、扫描期间有设备连入、周围设备很多时的表现（实测最多同时两台）、
  VHCI 接收环满时丢事件的情况。
- **其他平台**：用 BlueZ 作为经典蓝牙对端的全部测试步骤，以及 Linux 版构建脚本 `scripts/build-firmware.sh`。
