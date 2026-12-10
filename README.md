# ESPCarKit Bridge

**ESP32 Bluetooth Classic bridge for wireless CarPlay**

[中文](README.zh-CN.md)

The ESP32 side of a low-cost wireless CarPlay receiver. An original ESP32 runs BTstack (through VHCI) as a
transparent Bluetooth Classic transport adapter: it connects to the iPhone's iAP2 RFCOMM service (found via SDP)
and relays the RFCOMM byte stream, unchanged, to a Host over the Bridge Protocol
([`docs/BRIDGE_PROTOCOL.md`](docs/BRIDGE_PROTOCOL.md)). The Host is an iPadOS app (a separate project, not part
of this repository) that handles iAP2 and everything above it. CarPlay audio and video go over Wi-Fi directly
between the iPhone and the iPad and never pass through the ESP32.

```text
  iPhone  <--- Bluetooth Classic (RFCOMM) --->  ESP32  <--- BLE (L2CAP channel) --->  iPad Host App
     \                                                                                    /
      '------------------ Wi-Fi direct: CarPlay audio / video (not via ESP32) ------------'
```

The product carrier to the Host is BLE (the ESP32 is the peripheral, using an LE L2CAP connection-oriented
channel). A TCP carrier (Wi-Fi station + TCP server + mDNS) exists for development and testing and is off by
default (Kconfig `BRIDGE_TCP_ENABLE`). The protocol itself is carrier-independent.

## What the ESP32 does and does not do

Does:

- Bluetooth Classic: SDP lookup, pairing (SSP), RFCOMM connection to the phone.
- Relays RFCOMM payload to and from the Host as opaque bytes, with end-to-end flow control
  (carrier back-pressure, bounded buffers, RFCOMM credits).
- Bridge Protocol: handshake with HMAC-SHA256 mutual authentication over a pre-shared key, Host pairing
  (X25519 to PSK), optional session encryption (ChaCha20-Poly1305).
- One Host session and one RFCOMM session at a time.

Does not:

- Parse, generate or modify RFCOMM payload. No iAP2, no MFi authentication, no CarPlay / AirPlay, no audio or video.
- Use BLE for anything except carrying the Bridge Protocol to the Host (no LE pairing, no phone-facing BLE features).

## Hardware requirements

- Original ESP32 (WROOM-32 / WROOM-32E), 4 MB flash. No PSRAM and no external Bluetooth chip are needed.
  Other ESP32 variants are not supported.
- BTstack is the only Bluetooth host stack (Bluedroid and NimBLE are disabled); the controller must run in
  Dual Mode, because BTstack's ESP32 port only builds its Classic code in that mode.

## Status

Verified end to end on real hardware: an iPhone with no app installed, the ESP32, and the iPadOS Host App, with
CarPlay shown on the iPad. Known issues and limitations are in `docs/FIRMWARE_ARCHITECTURE.md` section 10;
items not yet verified are in section 11 of the same document. The Bluetooth back end, platform and network
layers have no automated tests; they are covered by code review and hardware testing.

## Repository layout

```text
firmware/esp32-bridge/   ESP-IDF project: main/, components/{bridge_core,bluetooth,network,platform_esp,btstack_config},
                         tests/host/ (host-side tests of bridge_core, Linux gcc)
tools/                   Python (standard library only): protocol library, client, host_test.py,
                         mock_bridge.py (develop a Host without hardware), tests/ with shared test vectors
scripts/                 build-firmware.ps1 (main), build-firmware.sh (Linux, untested)
docs/                    BRIDGE_PROTOCOL.md, FIRMWARE_ARCHITECTURE.md, BLUETOOTH_PROFILE.md
THIRD_PARTY_NOTICES.md
```

## Quick start

Pinned dependencies: ESP-IDF v5.4.5 and BTstack commit `80847419689c627717684551d3dde0e8c47299cf`, both fetched
into `.deps/` by the build script.

```powershell
pwsh scripts\build-firmware.ps1                 # fetch dependencies, build
pwsh scripts\build-firmware.ps1 menuconfig      # configure (ESP32 Bluetooth Bridge menu)
pwsh scripts\build-firmware.ps1 -p <PORT> flash monitor
```

Develop a Host without hardware:

```powershell
python tools/mock_bridge.py --psk test-psk --phone-mode echo
python tools/host_test.py --psk test-psk test all
python -m unittest discover -s tools/tests -v   # Python tests
```

Build, flash, configuration (access token, optional TCP development build) and test details are in
[`firmware/esp32-bridge/README.md`](firmware/esp32-bridge/README.md).

## Documentation

The design documents and `THIRD_PARTY_NOTICES.md` are written in Chinese.

- [`docs/BRIDGE_PROTOCOL.md`](docs/BRIDGE_PROTOCOL.md): Bridge Protocol v1 (frames, handshake, pairing, encryption, BLE carrier).
- [`docs/FIRMWARE_ARCHITECTURE.md`](docs/FIRMWARE_ARCHITECTURE.md): dependencies, modules, design, known issues (section 10), unverified items (section 11).
- [`docs/BLUETOOTH_PROFILE.md`](docs/BLUETOOTH_PROFILE.md): Bluetooth profile, SDP and pairing details.
- [`firmware/esp32-bridge/README.md`](firmware/esp32-bridge/README.md): build, configure, flash, test.
- [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md): third-party components and licenses.

## License

This repository's own code is released under the [MIT License](LICENSE).

The firmware links BTstack, whose license allows non-commercial use only; commercial use requires a license from
BlueKitchen GmbH, and BTstack's notice must accompany binary redistribution. Firmware binaries built from this
repository are therefore subject to BTstack's terms. Details, and the other third-party components (ESP-IDF and
others), are in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

## Trademarks and affiliation

Apple, iPhone, iPad and CarPlay are trademarks of Apple Inc. This project is not affiliated with or endorsed by
Apple and is not MFi certified. It contains no MFi material (certificates, keys, or authentication coprocessor
code).
