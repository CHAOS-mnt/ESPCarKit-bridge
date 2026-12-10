# Third-Party Notices

本仓库自身的代码采用 MIT 许可证（见 `LICENSE`）；下文的第三方许可条款适用于相应的组件，以及由本仓库构建出的固件二进制。

除下文「仅用于宿主测试的代码」一节所列之外，本仓库不包含任何第三方源码。下列依赖在构建时取得并链接进固件：BTstack 和 ESP-IDF 由 `scripts/build-firmware.ps1` 克隆到 `.deps/`；
`espressif/mdns` 在 `BRIDGE_MDNS_ENABLE=y` 时由 ESP-IDF 的组件管理器下载到 `firmware/esp32-bridge/managed_components/` 并链接进固件。该选项只在启用（默认关闭的）TCP 承载 `BRIDGE_TCP_ENABLE` 时默认打开；已经存有 `BRIDGE_MDNS_ENABLE=y` 的 `sdkconfig` 即使关着 TCP 也会下载并链接它（但不会启动）。
两个目录都不进 Git。
它们各自的许可证适用于由此构建出的固件二进制。

## 链接进固件的组件

| 组件 | 版本 | 许可证 | 来源 |
|---|---|---|---|
| BTstack | commit `80847419689c627717684551d3dde0e8c47299cf` | BlueKitchen 许可证（见下） | https://github.com/bluekitchen/btstack |
| ESP-IDF | `v5.4.5`（`5e2c8faca4791cfcd64457a26109ab64b2c7dfc4`） | Apache License 2.0 | https://github.com/espressif/esp-idf |
| espressif/mdns | `1.15.1` | Apache License 2.0 | https://components.espressif.com/components/espressif/mdns |

ESP-IDF 自身包含多个第三方组件，各有其许可证，其中被本固件用到的主要有：FreeRTOS（MIT）、lwIP（BSD 3-Clause）、
mbedTLS（Apache 2.0）、newlib（BSD 系列），以及以二进制形式提供的 Wi-Fi 和蓝牙控制器库（Espressif 的许可条款）。
完整清单见 ESP-IDF 文档的 Copyrights and Licenses 一节。

BTstack 的 ESP32 port 会把它自带的若干第三方源码目录一并编译（`3rd-party/` 下的 bluedroid SBC 编解码器、
lc3-google、micro-ecc、hxcmod-player、md5、qr-code-generator、yxml 等）；本固件不调用它们，链接时未被引用的部分会被丢弃。

### BTstack 的许可证需要特别注意

BTstack 的许可证在 BSD 3-Clause 的基础上增加了第 4 条：

> Any redistribution, use, or modification is done solely for personal benefit and not for any commercial
> purpose or for monetary gain.

也就是说，**BTstack 只能免费用于非商业用途**。任何商业用途都需要向 BlueKitchen GmbH 购买商业许可
（contact@bluekitchen-gmbh.com）。以二进制形式再分发固件时，还必须随附 BTstack 的版权声明、许可条件和免责声明
（`.deps/btstack/LICENSE`）。

## 仅用于宿主测试的代码

| 文件 | 来源 | 许可证 | 说明 |
|---|---|---|---|
| `firmware/esp32-bridge/tests/host/x25519.c` | 按文件头的说明，域运算和 Montgomery 阶梯沿用 TweetNaCl 的 `crypto_scalarmult`（Bernstein 等人），并改写为不含未定义行为的形式 | TweetNaCl 为公有领域（public domain） | X25519（RFC 7748），只用于 Linux 宿主测试和模拟器；**不链接进固件**（固件用 mbedTLS 的 X25519） |
| `firmware/esp32-bridge/tests/host/chachapoly.c` | 按文件头的说明，Poly1305 的 26 位肢运算和进位链沿用 poly1305-donna-32（Andrew Moon）；ChaCha20 和 AEAD 构造按 RFC 8439 编写 | poly1305-donna 为公有领域 / MIT | ChaCha20-Poly1305（RFC 8439），只用于 Linux 宿主测试和模拟器；**不链接进固件**（固件用 mbedTLS 的 chachapoly） |

## 仅作参考、未包含任何代码的项目

下列项目在开发过程中被阅读以了解协议和连接流程，本仓库没有复制它们的代码：

| 项目 | 用途 |
|---|---|
| PlayPort（https://github.com/youcci/playport） | 无线 CarPlay 蓝牙连接流程的参考 |
| TDS Car Kit（https://github.com/thomasdye12/tds-car-kit） | iPadOS Host App（独立项目，不在本仓库）的基础 |
| CarWithin（https://github.com/xmz28/CarWithin） | Swift 协议实现的参考 |

## 商标与认证

Apple、iPhone、iPad、CarPlay、AirPlay 是 Apple Inc. 的商标。本项目与 Apple 没有关联，未经 MFi 认证。
本仓库不包含任何 MFi 证书、私钥或认证协处理器相关的内容；ESP32 固件不实现 iAP2、MFi 认证或 CarPlay 协议，
只透明转发 RFCOMM 字节流。

Python 工具（`tools/`）只使用 Python 标准库。
