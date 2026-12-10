# ESPCarKit Bridge

[English](README.md)

[ESPCarKit](https://github.com/CHAOS-mnt/ESPCarKit) 的配套 ESP32 固件，负责给 iPad 端提供无线 CarPlay 握手所需的经典蓝牙桥接。

## 原理

```text
  iPhone  <--- 经典蓝牙 (RFCOMM) --->  ESP32  <--- BLE (L2CAP) --->  ESPCarKit (iPad)
     \                                                                      /
      '----------------- Wi-Fi：CarPlay 音视频（不经过 ESP32）---------------'
```

无线 CarPlay 建立连接时需要先通过经典蓝牙与 iPhone 握手。ESP32 运行 BTstack 连上 iPhone 的 iAP2 RFCOMM 服务，再把原始字节流通过 BLE（LE L2CAP）转发给 iPad 上的 [ESPCarKit](https://github.com/CHAOS-mnt/ESPCarKit)。握手完成后，CarPlay 音视频经 Wi-Fi 在 iPhone 和 iPad 之间传输，不经过 ESP32。

默认通过 BLE 连接 Host；调试时也可以在 `menuconfig` 里开启 `BRIDGE_TCP_ENABLE` 改走 Wi-Fi/TCP。

## 硬件要求

**原版 ESP32**（WROOM-32 / WROOM-32E，4 MB Flash，无需 PSRAM）。

> 不支持 ESP32-S3 / C3 / C6 等其他型号，它们没有经典蓝牙。

## 刷入固件

### 直接下载（推荐）

前往 [Releases](https://github.com/CHAOS-mnt/ESPCarKit-bridge/releases) 下载预编译的合并固件（`.bin`），用 `esptool` 烧录到 `0x0` 即可：

```powershell
esptool --chip esp32 --port <PORT> --baud 460800 write_flash 0x0 espcarkit-bridge.bin
```

也可以使用乐鑫官方网页烧录工具 [ESP Launchpad](https://espressif.github.io/esp-launchpad/) 或 Flash Download Tool 将固件刷入 `0x0`。

首次上电会自动开启 5 分钟配对窗口，在 iPad 上打开 [ESPCarKit](https://github.com/CHAOS-mnt/ESPCarKit) 直接配对即可；绑定后短按 `BOOT` 键（GPIO0）可开启 60 秒配对窗口，长按 5～15 秒松开可清除绑定。

### 自行编译

构建脚本会自动将 ESP-IDF（`v5.4.5`）和 BTstack（`80847419689c627717684551d3dde0e8c47299cf`）拉取到 `.deps/`：

```powershell
pwsh scripts\build-firmware.ps1                 # 拉取依赖并编译
pwsh scripts\build-firmware.ps1 menuconfig      # 配置（ESP32 Bluetooth Bridge）
pwsh scripts\build-firmware.ps1 -p <PORT> flash monitor
```

TCP 调试构建、配对细节与测试说明详见 [`firmware/esp32-bridge/README.md`](firmware/esp32-bridge/README.md)（英文）。

## 开发与文档

手头没有开发板时，可以用 `tools/` 下的 Python 模拟器联调 Host 端：

```powershell
python tools/mock_bridge.py --psk test-psk --phone-mode echo
python tools/host_test.py --psk test-psk test all
python -m unittest discover -s tools/tests -v
```

设计文档：

- [`docs/BRIDGE_PROTOCOL.md`](docs/BRIDGE_PROTOCOL.md) — Bridge Protocol v1 协议
- [`docs/FIRMWARE_ARCHITECTURE.md`](docs/FIRMWARE_ARCHITECTURE.md) — 固件架构与已知问题
- [`docs/BLUETOOTH_PROFILE.md`](docs/BLUETOOTH_PROFILE.md) — 蓝牙 Profile 与配对细节

## 许可证

本仓库代码采用 [MIT 许可证](LICENSE)。编译出的固件链接了 **BTstack**，仅限非商业用途（详见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)）。

Apple、iPhone、iPad、CarPlay 为 Apple Inc. 商标，本项目与 Apple 无关。
