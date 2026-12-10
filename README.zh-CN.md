# ESPCarKit Bridge

**无线 CarPlay 的 ESP32 Bluetooth Classic Bridge**

[English](README.md)

低成本无线 CarPlay 接收器的 ESP32 侧。原版 ESP32 通过 VHCI 运行 BTstack，作为透明的 Bluetooth Classic
传输适配器：连接 iPhone 的 iAP2 RFCOMM 服务（通过 SDP 查询得到），并把 RFCOMM 字节流原样经 Bridge Protocol
（[`docs/BRIDGE_PROTOCOL.md`](docs/BRIDGE_PROTOCOL.md)）转发给 Host。Host 是一个 iPadOS App（独立项目，不在本仓库），
负责 iAP2 及以上的全部协议。CarPlay 音视频走 Wi-Fi 在 iPhone 与 iPad 之间直连，不经过 ESP32。

```text
  iPhone  <--- Bluetooth Classic (RFCOMM) --->  ESP32  <--- BLE (L2CAP 通道) --->  iPad Host App
     \                                                                               /
      '---------- Wi-Fi 直连：CarPlay 音频 / 视频（不经过 ESP32）-----------------'
```

产品使用的 Host 承载是 BLE（ESP32 做外设，使用 LE L2CAP 面向连接通道）。另有 TCP 承载（Wi-Fi station + TCP server + mDNS），
供开发和测试使用，默认关闭（Kconfig `BRIDGE_TCP_ENABLE`）。协议本身与承载无关。

## ESP32 做什么、不做什么

做：

- Bluetooth Classic：SDP 查询、配对（SSP）、与手机建立 RFCOMM 连接。
- 把 RFCOMM payload 当作不透明字节与 Host 双向转发，流控端到端传递（承载背压、有界缓冲、RFCOMM credit）。
- Bridge Protocol：基于预共享密钥的 HMAC-SHA256 双向认证握手、Host 配对（X25519 得到 PSK）、可选的会话加密（ChaCha20-Poly1305）。
- 同一时间一个 Host 会话、一个 RFCOMM 会话。

不做：

- 不解析、生成或修改 RFCOMM payload。没有 iAP2、MFi 认证、CarPlay / AirPlay、音视频。
- BLE 只用于把 Bridge Protocol 承载到 Host，不做 LE 配对，也没有任何面向手机的 BLE 功能。

## 硬件要求

- 原版 ESP32（WROOM-32 / WROOM-32E），4 MB flash。不需要 PSRAM，也不需要外置蓝牙芯片。不支持其他 ESP32 系列芯片。
- BTstack 是唯一的蓝牙 Host Stack（Bluedroid 和 NimBLE 已关闭）；控制器必须是 Dual Mode，因为 BTstack 的 ESP32 port
  只在该模式下才编译 Classic 部分。

## 状态

已在真实硬件上端到端验证：未安装任何 App 的 iPhone、ESP32、iPadOS Host App，CarPlay 显示在 iPad 上。
已知问题和限制见 `docs/FIRMWARE_ARCHITECTURE.md` 第 10 节，尚未验证的项目见同一文档第 11 节。
蓝牙后端、平台层和网络层没有自动化测试，靠代码审查和硬件测试覆盖。

## 仓库结构

```text
firmware/esp32-bridge/   ESP-IDF 工程：main/、components/{bridge_core,bluetooth,network,platform_esp,btstack_config}，
                         tests/host/（bridge_core 的宿主测试，Linux gcc）
tools/                   Python（只用标准库）：协议库、客户端、host_test.py、
                         mock_bridge.py（无硬件开发 Host）、tests/（含共享测试向量）
scripts/                 build-firmware.ps1（主用）、build-firmware.sh（Linux，未实测）
docs/                    BRIDGE_PROTOCOL.md、FIRMWARE_ARCHITECTURE.md、BLUETOOTH_PROFILE.md
THIRD_PARTY_NOTICES.md
```

## 快速开始

固定的依赖版本：ESP-IDF v5.4.5 和 BTstack commit `80847419689c627717684551d3dde0e8c47299cf`，由构建脚本取到 `.deps/`。

```powershell
pwsh scripts\build-firmware.ps1                 # 取依赖并构建
pwsh scripts\build-firmware.ps1 menuconfig      # 配置（ESP32 Bluetooth Bridge 菜单）
pwsh scripts\build-firmware.ps1 -p <PORT> flash monitor
```

无硬件开发 Host：

```powershell
python tools/mock_bridge.py --psk test-psk --phone-mode echo
python tools/host_test.py --psk test-psk test all
python -m unittest discover -s tools/tests -v   # Python 测试
```

构建、烧录、配置（访问令牌、可选的 TCP 开发构建）和测试的细节见
[`firmware/esp32-bridge/README.md`](firmware/esp32-bridge/README.md)（英文）。

## 文档

- [`docs/BRIDGE_PROTOCOL.md`](docs/BRIDGE_PROTOCOL.md)：Bridge Protocol v1（帧、握手、配对、加密、BLE 承载）。
- [`docs/FIRMWARE_ARCHITECTURE.md`](docs/FIRMWARE_ARCHITECTURE.md)：依赖、模块、设计、已知问题（第 10 节）、未验证项（第 11 节）。
- [`docs/BLUETOOTH_PROFILE.md`](docs/BLUETOOTH_PROFILE.md)：蓝牙 profile、SDP 和配对细节。
- [`firmware/esp32-bridge/README.md`](firmware/esp32-bridge/README.md)：构建、配置、烧录、测试。
- [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)：第三方组件与许可证。

## 许可证

本仓库自身的代码采用 [MIT 许可证](LICENSE)。

固件链接了 BTstack，其许可证只允许非商业用途；商业用途需要向 BlueKitchen GmbH 取得许可，并且以二进制形式再分发时必须随附
BTstack 的声明。因此由本仓库构建出的固件二进制受 BTstack 条款约束。详情以及其他第三方组件（ESP-IDF 等）见
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。

## 商标与关联声明

Apple、iPhone、iPad、CarPlay 是 Apple Inc. 的商标。本项目与 Apple 没有关联，也未获得其认可，未经 MFi 认证，
不包含任何 MFi 材料（证书、私钥或认证协处理器相关代码）。
