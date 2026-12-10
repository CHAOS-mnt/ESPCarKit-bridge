# ESPCarKit Bridge

[中文](README.zh-CN.md)

Companion ESP32 firmware for [ESPCarKit](https://github.com/CHAOS-mnt/ESPCarKit). It provides the Bluetooth Classic bridge needed to bring up wireless CarPlay on iPad.

## How it works

```text
  iPhone  <--- Bluetooth Classic (RFCOMM) --->  ESP32  <--- BLE (L2CAP) --->  ESPCarKit (iPad)
     \                                                                              /
      '--------------------- Wi-Fi: CarPlay audio / video (not via ESP32) ---------'
```

Wireless CarPlay starts with a Bluetooth Classic handshake to the iPhone. The ESP32 runs BTstack to connect to the iPhone's iAP2 RFCOMM service and relays the raw byte stream over BLE (LE L2CAP) to [ESPCarKit](https://github.com/CHAOS-mnt/ESPCarKit) on the iPad. Once connected, CarPlay audio and video go over Wi-Fi between the iPhone and the iPad and never pass through the ESP32.

BLE is the default transport to the Host. For desktop debugging, you can enable Wi-Fi/TCP via `BRIDGE_TCP_ENABLE` in `menuconfig`.

## Hardware

**Original ESP32** (WROOM-32 / WROOM-32E, 4 MB flash, no PSRAM needed).

> Other ESP32 variants (S3, C3, C6, etc.) are not supported because they lack Bluetooth Classic.

## Flashing

### Prebuilt firmware (recommended)

Download the merged firmware `.bin` from [Releases](https://github.com/CHAOS-mnt/ESPCarKit-bridge/releases) and flash it to `0x0`:

```powershell
esptool --chip esp32 --port <PORT> --baud 460800 write_flash 0x0 espcarkit-bridge.bin
```

You can also flash it to `0x0` using Espressif's web flasher ([ESP Launchpad](https://espressif.github.io/esp-launchpad/)) or Flash Download Tool.

On first boot, the bridge automatically opens a 5-minute pairing window—just open [ESPCarKit](https://github.com/CHAOS-mnt/ESPCarKit) on your iPad to pair. Once bound, short-press `BOOT` (GPIO0) to open a 60s pairing window, or hold `BOOT` for 5–15s and release to clear the binding.

### Build from source

The build script fetches ESP-IDF (`v5.4.5`) and BTstack (`80847419689c627717684551d3dde0e8c47299cf`) into `.deps/` automatically:

```powershell
pwsh scripts\build-firmware.ps1                 # fetch dependencies and build
pwsh scripts\build-firmware.ps1 menuconfig      # configure under "ESP32 Bluetooth Bridge"
pwsh scripts\build-firmware.ps1 -p <PORT> flash monitor
```

See [`firmware/esp32-bridge/README.md`](firmware/esp32-bridge/README.md) for TCP dev builds, pairing details, and test instructions.

## Development & docs

Without hardware, you can develop against the Python mock bridge in `tools/`:

```powershell
python tools/mock_bridge.py --psk test-psk --phone-mode echo
python tools/host_test.py --psk test-psk test all
python -m unittest discover -s tools/tests -v
```

Design docs (in Chinese):

- [`docs/BRIDGE_PROTOCOL.md`](docs/BRIDGE_PROTOCOL.md) — Bridge Protocol v1
- [`docs/FIRMWARE_ARCHITECTURE.md`](docs/FIRMWARE_ARCHITECTURE.md) — Firmware architecture and known issues
- [`docs/BLUETOOTH_PROFILE.md`](docs/BLUETOOTH_PROFILE.md) — Bluetooth profile and pairing

## License

Code in this repo is licensed under [MIT](LICENSE). Compiled firmware links **BTstack**, which is non-commercial only (see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)).

Apple, iPhone, iPad, and CarPlay are trademarks of Apple Inc. This project is not affiliated with Apple.
