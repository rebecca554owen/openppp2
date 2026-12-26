# 包格式（内部）

> Status: 内部 — 与实现耦合
> Type: 基于源码的线上格式实现说明
> Last verified: 2026-12-16
> Parent index: [参考索引](README_CN.md)
> Peer documents: [English](PACKET_FORMATS.md) · [链路层协议](LINKLAYER_PROTOCOL_CN.md) · [传输握手与会话 ID](TRANSMISSION_PACK_SESSIONID_CN.md)

> **边界：**这些内容是当前 C++ 实现细节，不是公共 SDK 或正式兼容性规范。
> 本文刻意不提供原始数据包样本。
> **查阅边界：** 本页用于查找基于源码的数据包和分帧细节，不是分步用户指南。配置选择见[配置文件参考](CONFIGURATION_CN.md)；部署、运维和排障见[运维与排障](../operations/OPERATIONS_CN.md)和[部署](../operations/DEPLOYMENT_CN.md)。

## 常规隧道帧

`ITransmission` 负责常规隧道分帧。它先完成分帧和解密，
`VirtualEthernetLinklayer` 才会看到 opcode。

| 条件 | 当前形式 |
|---|---|
| 握手前，或启用 `key.plaintext` 时 | 先生成二进制 transmission packet，再套入 base94；解码时按相反顺序处理。选择 base94 本身并不能说明当前二进制 cipher 对象是否存在。 |
| 初始 base94 发送 / 接收 | 发送端输出 7 字节头（4 字节 simple 区加 3 字节验证区）；接收端在验证该形式前也期待该形式。 |
| 后续 base94 发送 / 接收 | 每个方向各自在状态改变后使用 4 字节 simple 头。这是有状态的实现行为，不是协商出的头版本。 |
| 握手完成且禁用 `key.plaintext` 时 | 使用带 3 字节长度头的直接二进制路径。payload 是否使用 cipher 仍取决于当前两个 cipher 对象是否都存在。 |

base94 头中随机生成的 key 和 filler 值位于可打印 ASCII 范围 `0x20`–`0x7e`。二进制
packet 路径还可能应用受配置控制的变换。两者均不构成安全性或互操作性保证。

## AEAD 记录层（v2.1.12+，启用 transport-auth 时）

在 TCP / 普通 WebSocket 承载上完成 transport-auth 握手后，会话的数据面切换到
AEAD 记录层；不再使用上面的 base94 / 3 字节长度头分帧。

- 记录布局：`ciphertext_len`（4 字节大端）|| `sequence`（8 字节大端）|| 密文 || 16 字节 tag。
- Nonce：4 字节 HKDF 派生前缀 || 8 字节大端序列号。
- AAD（20 字节）：`OPP2` || major(2) || minor(2) || 承载类型（0 TCP / 1 WebSocket）|| 方向（0 client-to-server / 1 server-to-client）|| 密文长度（4 字节大端）|| 序列号（8 字节大端）。
- 密钥：对 Noise exporter 输出做 HKDF-SHA256，按方向与 key/nonce 用途各用一个 label；exporter 绑定握手 transcript、ivv、承载类型与协商的 transport-auth key id。
- 算法取 `key.transport`；非 AEAD 或 key 长度不对会回退 `aes-256-gcm`。
- 序列号原子分配；重放、乱序、长度篡改和 tag 不匹配都会被拒绝，且不推进接收计数。

## Static-echo UDP 编解码器

`VirtualEthernetPacket.cpp` 中的 `PACKET_HEADER` 由当前 static-echo UDP 调用方使用，
包括 client static-echo channel 与 server static-echo 路径。它**不是**常规
`ITransmission` 隧道流量的分帧格式。

该 packed struct 是变换前的表示，而非固定的最终线上布局：可选的 protocol-header
加密会在 shuffle、masking 和最终 delta encoding 前重建从 `checksum` 开始的部分。

| 字段 | 源码类型 | 当前职责 |
|---|---|---|
| `mask_id` | `uint32_t` | 非零的包级混淆输入 |
| `header_length` | `uint8_t` | 混淆后的头长度值 |
| `session_id` | `int32_t` | 有符号的会话/包族选择值 |
| `checksum` | `uint16_t` | 在变换前的 header 和 payload 上计算的 Internet checksum |
| `posedo` endpoint | packed IPv4/port 字段 | UDP/IP 端点元数据 |

`mask_id` 是 `uint32_t`，不是字节。`checksum` 由 `ppp::net::native::inet_chksum`
计算；它是完整性/错误检查，**不是密码学认证**。

恢复后的 `session_id` 为负时选择 IP 路径，为正时选择 UDP 处理。解码后的
`VirtualEthernetPacket` 使用 `Protocol` 记录该结果，不存在 `VirtualEthernetPacket.udp`
字段。

## 职责分界

- 常规隧道分帧和链路层 payload 交付应以 `ITransmission` 行为为准。
- 仅在当前 static-echo UDP 编解码器路径中使用 `VirtualEthernetPacket::Pack` / `Unpack`。
- 所有变换顺序、尺寸和字段行为都与实现耦合；不要据此建立外部线上兼容性契约。

## 验证边界

当前 `tests/cpp/CMakeLists.txt` 没有以 `VirtualEthernetPacket.cpp` 为源的 target；CI
测试工作流会对该 manifest 运行 `ctest`。这份基于源码的说明不是数据包样本或
互操作性验证。

## 源码定位

- `ppp/transmissions/ITransmission.cpp` — 二进制/base94 帧选择及 7/4/3 字节头行为
- `ppp/app/protocol/VirtualEthernetPacket.{h,cpp}` — `PACKET_HEADER`、变换、checksum 和 `Protocol`
- `ppp/app/client/ExchangerStaticEchoChannel.cpp`、`ppp/app/server/VirtualEthernetDatagramPortStatic.cpp` 与 `ppp/app/server/VirtualEthernetSwitcher.cpp` — 当前 static-echo UDP 使用路径
- `tests/cpp/CMakeLists.txt` 与 `.github/workflows/test.yml` — 当前测试 manifest 证据
