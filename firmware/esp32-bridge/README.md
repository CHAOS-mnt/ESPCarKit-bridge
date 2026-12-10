# ESP32 Bluetooth Classic Bridge – firmware

ESP-IDF project for the original ESP32 (4 MB flash, no PSRAM). BTstack is the only Bluetooth host
stack (via VHCI); it is used for Bluetooth Classic toward the phone and for the BLE Host carrier. Bluedroid and NimBLE are disabled. Design: `docs/FIRMWARE_ARCHITECTURE.md`.

| Dependency | Version | Location |
|---|---|---|
| ESP-IDF | v5.4.5 (`5e2c8fac…`) | `.deps/esp-idf`, tools in `.deps/espressif` |
| BTstack | `80847419689c627717684551d3dde0e8c47299cf` | `.deps/btstack` (used out-of-tree via `BTSTACK_ROOT`) |
| espressif/mdns | 1.15.1 (managed component, only with mDNS enabled) | `managed_components/` |

## Build

```powershell
pwsh scripts\build-firmware.ps1            # verify/fetch .deps, install tools if missing, build
pwsh scripts\build-firmware.ps1 -SkipDepsCheck build   # skip the git checks
```

The script checks out the pinned ESP-IDF tag and BTstack commit in `.deps` (cloning them if
missing), installs the ESP-IDF tools into `.deps\espressif`, sets `IDF_TOOLS_PATH`, `IDF_PATH`,
`BTSTACK_ROOT`, `PIP_CACHE_DIR`, exports `IDF_TARGET=esp32` and
`IDF_COMPONENT_CACHE_PATH` (`.deps/component-cache`) and passes all other arguments to `idf.py`.
It never runs `idf.py set-target` (that would reset `sdkconfig`) and stops if `sdkconfig` or the
build directory names another target (`fullclean` / `clean` are not blocked by that check). A
relative `-B` / `--build-dir` is rewritten to a path under `firmware\esp32-bridge`; a build
directory whose name does not start with `build` is not git-ignored (warning). `-DryRun` changes
nothing (no clone, checkout, tool install or `idf.py`) and only prints what would run. It prints
the artifact sizes and the free space in the app partition.
`scripts/build-firmware.sh` is the (untested) Linux equivalent.

Building by hand: set `IDF_TOOLS_PATH`, `IDF_PATH`, `BTSTACK_ROOT`, `PIP_CACHE_DIR`,
`IDF_COMPONENT_CACHE_PATH` and `IDF_TARGET=esp32`, dot-source `.deps\esp-idf\export.ps1`, then
`idf.py -C firmware\esp32-bridge build`. The project refuses to configure without `BTSTACK_ROOT`.

## Configure

```powershell
pwsh scripts\build-firmware.ps1 menuconfig
```

Everything project-specific is under **ESP32 Bluetooth Bridge** (`main/Kconfig.projbuild`):

- **Application mode** – *Bridge* (default) or *Standalone RFCOMM echo test* (see below).
- **Bluetooth** – name, Class of Device, SSP IO capability (default DisplayYesNo), MITM requirement,
  connectable at boot, pairing mode at boot (never / if no bonds / always) and its duration,
  automatic pairing confirmation without a Host, RFCOMM initial credits and max frame size.
- **Bluetooth profiles** – *Generic RFCOMM Test Profile* (vendor UUID + SerialPort 0x1101, channel 1)
  and *Configurable Accessory Profile* (UUID `00000000-deca-fade-deca-deafdecacaff`, "Wireless iAP",
  channel 2, off by default – all values are unverified assumptions, the attribute table is in
  `components/bluetooth/src/bt_profiles.c`).
- **Bluetooth LE carrier** – `BRIDGE_BLE_ENABLE` (default **on**): the product carrier towards the Host
  (LE L2CAP channel, `docs/BRIDGE_PROTOCOL.md` section 14); PSM and no-channel timeout.
- **Wi-Fi / TCP carrier (development)** – `BRIDGE_TCP_ENABLE` (default **off**) turns on the optional
  TCP carrier: Wi-Fi station, TCP server and mDNS (`_espbt-bridge._tcp`, TXT `proto=1`,
  `name=<bt name>`; `BRIDGE_MDNS_ENABLE`, on by default only with TCP and used only with TCP). SSID, password and reconnect
  back-off only matter with it. With it off no Wi-Fi driver, network interface or mDNS is
  initialised; `espressif/mdns` is fetched and linked only while `BRIDGE_MDNS_ENABLE=y` (a `y` stored by an older configuration keeps it linked, unused). Existing `sdkconfig`
  files build BLE-only until `BRIDGE_TCP_ENABLE` is enabled, even if an SSID is stored.
- **Bridge / Host session** – port 7654 (TCP carrier only; the other options also apply to BLE sessions), access token, auth-disable switch, session encryption
  (`BRIDGE_ENCRYPTION_ENABLE`, default on, used when the Host requests it; `BRIDGE_ENCRYPTION_REQUIRED`,
  default off, refuses Hosts that do not), buffer sizes (B2H / H2B at most
  65535 bytes, event reserve at least 400), timeouts (the RFCOMM transmit stall timeout, default
  10 s, must be smaller than the Host idle timeout, default 15 s).
- **Host pairing (automatic access token)** – `BRIDGE_PAIRING_ENABLE` (default **on**): lets a Host
  obtain the access token automatically over X25519 during an open pairing window instead of
  copying it from the serial log. Auto-opens for 300 s at boot while unbound; short-pressing the
  pairing button (default GPIO0 = `BOOT`) opens a 60 s window; holding 5–15 s and releasing clears
  the binding. Disabled at run time if a build-time `BRIDGE_ACCESS_TOKEN` is set.
- **Logging and diagnostics** – log levels per module group (the `token` tag never goes below
  warning), BTstack info log, payload hex dump (echo test only), statistics period.
  HCI packet dump: *Component config → BTstack Configuration → Dump HCI traffic*.

**Credentials** (Wi-Fi password, access token) default to empty strings. Set them in menuconfig;
they are stored in `firmware/esp32-bridge/sdkconfig`, which is git-ignored. Never put them in
`sdkconfig.defaults`. The Wi-Fi driver runs with RAM storage, so credentials are not written to NVS.
The Wi-Fi password and a configured token are stored in the application image, and a generated
token in NVS, unencrypted: anyone with physical access to the flash can read them.

The **default build is BLE-only**: the BLE carrier is the product carrier, and the TCP carrier
(`BRIDGE_TCP_ENABLE`, default off) is not part of the run path. No Wi-Fi, network interface or mDNS
is initialised, no `bridge_net` thread is started, and no network configuration is needed.

### TCP development build

`tools/host_test.py` only speaks TCP, so testing on a board with it needs a build with the TCP
carrier: `menuconfig` -> ESP32 Bluetooth Bridge -> Wi-Fi / TCP carrier (development) -> enable
`TCP carrier over Wi-Fi`, then enter the SSID and password. They are stored in
`firmware/esp32-bridge/sdkconfig` (git-ignored; do not print, copy or commit that file).

A safer way that leaves the main build untouched is a separate build directory plus a local extra
defaults file containing `CONFIG_BRIDGE_TCP_ENABLE=y`, the SSID and the password. Because it holds
the Wi-Fi password, keep it in a git-ignored place, e.g. `firmware/esp32-bridge/sdkconfig.local`
(`.gitignore` covers that name and `build*/`), and never commit it. The matching `idf.py` arguments
(passed through by the build script):

```powershell
pwsh scripts\build-firmware.ps1 -B build-tcp -D SDKCONFIG=<absolute path>/build-tcp/sdkconfig `
    -D "SDKCONFIG_DEFAULTS=sdkconfig.defaults;<extra defaults file>" build
```

Notes:

- A build with TCP and mDNS makes the component manager rewrite the tracked
  `firmware/esp32-bridge/dependencies.lock` (it adds `espressif/mdns`). The committed lock file
  matches the default BLE-only build; do not commit that change, and revert it with
  `git checkout -- firmware/esp32-bridge/dependencies.lock`. The mdns version is pinned to 1.15.1
  by `components/network/idf_component.yml`.
- A stored SSID does not start Wi-Fi unless `BRIDGE_TCP_ENABLE` is on (bridge mode; the echo test
  mode still does).
- The ESP32 is 2.4 GHz only. The Host only has to be on the same subnet; the SSID need not be the
  same. Do not attach the ESP32 to a guest network or a network with client isolation.

## Flash and monitor

```powershell
pwsh scripts\build-firmware.ps1 -p <PORT> flash monitor     # Ctrl+] leaves the monitor
pwsh scripts\build-firmware.ps1 -p <PORT> erase-flash       # also deletes all Bluetooth bonds and the token
```

On some boards the auto-download circuit does not work and `flash` fails ("Failed to connect" /
`Wrong boot mode detected (0x13)`): hold the **BOOT** button while esptool is connecting
("Connecting....") and release it once the flash write starts. If it is released too late, the chip
resets into download mode (serial shows `waiting for download`); release the button and reset once
more. After flashing, press **EN**/reset (or let `monitor` reset the board) to start the firmware.

Partition table (`partitions.csv`): NVS 64 KiB (BTstack link keys, PHY data, the generated access
token), phy_init 4 KiB, factory app 2 MiB.

## Bridge mode (default)

RFCOMM <-> Host (BLE, optionally TCP) bridge (Bridge Protocol v1, `docs/BRIDGE_PROTOCOL.md`). Start-up order
(`main/bridge_app.c`): NVS → eventfd VFS → access token → Wi-Fi (TCP carrier only) → `bridge_init` →
Bluetooth (controller on, BLE carrier) → TCP service on port 7654 and mDNS (TCP carrier only) →
BTstack run loop.

- **Carriers.** The Host connects over BLE (default, no Wi-Fi). The TCP carrier is a development /
  testing option: set `BRIDGE_TCP_ENABLE`, `BRIDGE_WIFI_SSID` and `BRIDGE_WIFI_PASSWORD` in
  menuconfig. With TCP enabled but no SSID the firmware logs an error and runs without TCP. With
  neither carrier enabled it brings up Bluetooth Classic only (pairing works), does not generate
  a token and logs a warning that no Host can connect.
- **Using `tools/host_test.py` against a board** (it cannot use BLE): enable `BRIDGE_TCP_ENABLE`, set
  the SSID/password of a network the PC is on, rebuild and flash, read the board's IP address from
  the `wifi` log line (or mDNS, if `BRIDGE_MDNS_ENABLE` is on), and pass it as `--host` together with `--psk` (the token from the `token` log line).
  Wi-Fi shares the radio with Bluetooth, so expect lower Bluetooth throughput than BLE-only.
- **Host pairing (default).** With `BRIDGE_PAIRING_ENABLE` (default on) and no build-time
  `BRIDGE_ACCESS_TOKEN`, you do **not** need to read or copy the token over serial for normal use:
  on first boot (while unbound), the bridge automatically opens a 5-minute pairing window so the
  Host app can negotiate and save a 64-hex-character token via X25519 (stored in NVS). Once bound,
  a short press of the `BOOT` button (GPIO0) opens a 60 s pairing window, and holding `BOOT` for
  5–15 s then releasing clears the binding (generates a fresh random token and reopens the pairing
  window).
- **Access token (manual / CLI).** If *Access token (PSK)* is empty, the first boot generates a random 128-bit
  token (32 hex characters) as the initial NVS token (replaced when a Host pairs) and prints it framed by `=====` lines:

  ```text
  W (...) token: ================================================================
  W (...) token: Generated a new Host access token (stored in NVS):
  W (...) token:     ACCESS TOKEN: 0123456789abcdef0123456789abcdef
  W (...) token: COPY IT into the Host app.
  W (...) token: ================================================================
  ```

  On later boots, with *Log the stored access token at every boot* (`BRIDGE_TOKEN_LOG_AT_BOOT`,
  default on) the stored token is logged again as a single line,
  `W (...) token: ACCESS TOKEN: <32 hex>`, so it can be read after flashing without having had
  the serial port open at the first boot. Hand the token to the Host (for `tools/host_test.py`:
  `--psk-file <file>`, `--psk`, or the environment variable `EBRIDGE_PSK`). The token and the
  Wi-Fi password are stored in flash in plain text; anyone with physical access can read them.
  Turn the option off on devices whose serial console
  is exposed to people who must not learn the token; later boots then log only
  `using the access token stored in NVS (32 characters)`. A token set in menuconfig is never
  logged. The token is generated before Wi-Fi (if used) and Bluetooth start, with the internal entropy source
  (`bootloader_random_enable()`) switched on only for that moment; a configured token must have at
  least 16 characters. If the option is off and you missed the first-boot banner, `erase-flash` (also deletes the bonds) generates a new one on the
  next boot, or set a token in menuconfig. If no token can be obtained, no Host carrier (BLE or TCP)
  is started – they never run without authentication unless *INSECURE: disable Host authentication*
  is set.
- Periodic statistics: a `bridge: stats: ...` line every *Statistics log period* seconds.

## Standalone echo test (no bridge core)

With *Application mode → Standalone RFCOMM echo test* the firmware brings up Wi-Fi (optional
here) and Bluetooth without the bridge core, logs every
Bluetooth event, confirms pairing automatically while pairing mode is on, accepts one RFCOMM
session and echoes all received bytes back (credit-based flow control, can-send-now driven).
Example with BlueZ (pairing mode must be on: first boot without bonds, or "always"):

```sh
bluetoothctl -- scan on            # find the bridge, then: pair <addr> / trust <addr>
sdptool browse <addr>              # test profile: SerialPort, RFCOMM channel 1
sudo rfcomm connect /dev/rfcomm0 <addr> 1
picocom /dev/rfcomm0               # typed characters come back
```

## Connecting an iPhone (practical notes)

Example with `tools/host_test.py` (TCP development build; `<addr>` is the iPhone's Bluetooth address):

```powershell
python tools/host_test.py --host <IP> --psk-file <token file> send --addr <addr> --hex ff550200ee10 --wait 5
```

Expected: `RFCOMM_OPENED ... outgoing mtu=1007`, then `ff 55 02 00 ee 10` comes back.

- **First pairing:** the iPhone must be unlocked and showing Settings > Bluetooth. Otherwise iOS
  rejects the pairing within tens of milliseconds and the connect fails
  (`PAIRING_COMPLETE(0x05)`, `RFCOMM_CONNECT_FAILED`).
- **Reconnects** need no pairing; the stored link key is used.
- **Do not tap the bridge in the iPhone's Bluetooth list.** The phone connects, then drops the
  link by itself and asks to forget the device.
- After **"Forget This Device"** on the iPhone, the stored key is invalid and the connect fails
  (`bt_status 0x63`). Delete the bond first (`python tools/host_test.py --host <IP> --psk-file <file> bonds delete <addr>`, or the
  `DELETE_BOND` command from any Host), then pair again.
- The iPhone echoes every iAP2 detect sequence it receives, so repeated `ff 55 02 00 ee 10`
  can serve as echo test data.

## Automated tests

Run from the repository root.

| Test | Command | Environment |
|---|---|---|
| Python protocol library, client, Mock Bridge, tools | `python -m unittest discover -s tools/tests` | Windows / Linux, standard library only |
| Firmware core unit tests (frame codec against `vectors.json`, frame queues, bridge state machine) | `bash firmware/esp32-bridge/tests/host/run_tests.sh` | Linux gcc |
| `host_test.py` full suite against the firmware-core simulator | `bash firmware/esp32-bridge/tests/host/run_host_test.sh all` | Linux gcc |
| Transport and policy checks | `bash firmware/esp32-bridge/tests/host/run_transport_checks.sh` | Linux gcc |

The three host-test scripts compile the same `bridge_core` sources as the firmware against a fake
Bluetooth back end that simulates a phone. On Windows, run them through WSL with an existing gcc:

```powershell
wsl -- bash <repo path in WSL>/firmware/esp32-bridge/tests/host/run_tests.sh
```

Covered: frame encoding/decoding and test vectors, arbitrary fragmentation and coalescing, invalid
lengths and types, version mismatch, authentication failure, handshake and idle timeouts, single-Host
preemption, all commands and their error paths, the connection state machine, session lifecycle
policy, stale session data, data integrity in both directions, backpressure in both directions,
`TX_STALL`, abnormal disconnect and reconnect, and behavioural agreement between the Mock Bridge and
the firmware core.

**No automated tests:** `components/bluetooth` (the BTstack back end), `platform_esp`, `network` and
`main`. They are covered by code review and by testing on hardware only.

## Mock Bridge

Without hardware, develop a Host against `tools/mock_bridge.py`:

```powershell
python tools/mock_bridge.py --psk test-psk --phone-mode echo
python tools/host_test.py --psk test-psk test all
```

`--help` lists all options, the interactive console commands and the known differences from the
real firmware.

## Further reading

Known issues and limitations: `docs/FIRMWARE_ARCHITECTURE.md` section 10. Items that have not
been verified: section 11 of the same document.
