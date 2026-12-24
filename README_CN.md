# OPENPPP2

可选依赖：实验性 corocc L0 协程后端**默认关闭**，默认仍使用 Boost fcontext。
参见[构建与测试](docs/development/COROCC_BACKEND_CN.md)及
[设计说明](docs/adr/0003-corocc-coroutine-backend_CN.md)。

> Status: Current
> Type: Navigation
> Last verified: 2026-12-06
> 文档索引：[按任务查找文档](docs/README_CN.md) · English: [English](README.md)

[English](README.md) | 简体中文

OPENPPP2 是一个 C++ 网络运行时。根目录 CMake 项目构建原生 `ppp` 可执行文件和静态
`openppp2_lib` 库。本页是仓库入口；配置、运维和实现细节请从下方当前有效的任务页面进入。若来自不含源码树的解压包，相对源码链接需改用 [GitHub 文档索引](https://github.com/Miaocchi/openppp2/blob/main/docs/README_CN.md)或[在线手册](https://miaocchi.github.io/openppp2/zh/)；[English handbook](https://miaocchi.github.io/openppp2/)。

## 一条首次使用路径

首次运行原生 `ppp` 时，按以下顺序阅读：

1. [快速开始](docs/getting-started/README_CN.md)
2. [编写最小配置](docs/getting-started/CONFIGURE_CN.md)
3. [配置参考](docs/reference/CONFIGURATION_CN.md)与 [CLI 参考](docs/reference/CLI_REFERENCE_CN.md)——启动选定的客户端、服务端或代理模式
4. [运维清单与故障排查](docs/operations/OPERATIONS_CN.md)

## 按职责选择入口

| 职责或需求 | 当前规范入口 |
|---|---|
| 用户：安装、配置和使用 `ppp` | [快速开始](docs/getting-started/README_CN.md) · [任务指南](docs/guides/README_CN.md) |
| 运维人员：部署、观测、安全和排障 | [部署与运维](docs/operations/README_CN.md) |
| 开发者：理解或修改运行时 | [当前架构](docs/architecture/README_CN.md) · [开发文档](docs/development/README_CN.md) · [源码阅读指南](docs/development/SOURCE_READING_GUIDE_CN.md) |
| 参考：配置、CLI、接口和数据格式 | [参考手册](docs/reference/README_CN.md) · [项目接口全景图](docs/reference/PROJECT_INTERFACE_MAP_CN.md) |
| 历史依据与证据 | [历史归档](docs/archive/README_CN.md) · [ADR](docs/adr/README_CN.md) · [设计索引](docs/design/README_CN.md) |

## 核心与配套表面

- **核心 `ppp` 运行时：**`main.cpp`、`ppp/`、`common/`，以及根 CMake 按 Windows、
  Linux 或 Darwin 选择的平台源码。根项目仅在配置 `-DENABLE_TESTS=ON` 时纳入 `tests/`；
  支持的测试流程见[开发文档](docs/development/README_CN.md)。
- **Go 配套：**`go/` 为管理后端，`go/guardian/` 为本机守护并含独立 TUI 模块；见 [Go 产品索引](go/debug_CN.md)，不是根 CMake 目标。
- **Android：**`android/` 包含仓库内的 Flutter 应用与 Android/NDK 构建文件。
- **iOS：**`ios/` 包含 CMake 原生构建项目（`ios/CMakeLists.txt`，构建
  `openppp2_ios` / `OpenPPP2.xcframework`）与 Xcode 宿主应用及 Network
  Extension 项目（`ios/App/OpenPPP2.xcodeproj`），而 `ios/App/Package.swift`
  仅用于托管逻辑测试（`OpenPPP2LogicTests`）。
- **桌面端：**`desktop/` 包含共享 Rust 核心、Slint 原生 GUI 和 Svelte/Vite/Tauri 备用端；见[桌面发行入口](docs/operations/releases/v2.1.10.4.md)。

这些配套表面拥有独立的构建和就绪边界。在将 Guardian、Android、iOS 或桌面端作为生产部署
路径前，请先阅读其本地文档和清单；构建核心 `ppp` 不会构建它们。

## 主要运行时与构建选项

- **多路径（实验性，默认关闭）：**基于 VMUX 与已认证载体的可选
  `client.multipath` / `server.multipath` 配置。
- **VMUX TCP 意图路由（默认关闭）：**在协商为 `flow_v2` 的多路径会话上按流分类并
  选择路径的可选 `mux.intent` 功能。
- **固定版本 XTCP 用户态 TCP（`ENABLE_XTCP`）：**根 CMake 在支持的目标默认编入，其他平台构建入口可不同。核对具体构建开关；运行时仍以 `--tcp-stack=xtcp` 显式选择，参见[CLI 参考](docs/reference/CLI_REFERENCE_CN.md)。
- **Linux 构建档位：**只有明确满足所选特性组合要求时才选专用包，否则选通用兼容包；`-modern` 和其他独立组合见[平台档位](docs/guides/PLATFORMS_CN.md#2-linux)。

## `ppp` 启动链

引导前 `main.cpp` 先分发网络恢复命令与离线策略 CLI。常规运行时加载配置、解析角色、进入 executor 并启动选定流程；实现序列及关闭见[启动与生命周期](docs/architecture/STARTUP_AND_LIFECYCLE_CN.md)，调用方见[源码阅读指南](docs/development/SOURCE_READING_GUIDE_CN.md)。

## 当前文档与历史文档

上方链接的当前任务页和分类页是配置、CLI、运维及开发指导的规范入口。`docs/archive/`、
`docs/adr/` 和 `docs/design/` 下的内容保存历史依据、决策、计划或证据；除非当前页面明确
引用，否则不能替代当前说明。依赖文档前请核对其 Status、Type、Last verified、语言配对和
父级索引元数据。英中文导航页保持语义配对。
