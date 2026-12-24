# 诊断错误系统

> Status: Current
> Type: Reference
> Last verified: 8c8a888
> Parent index: [参考索引](README_CN.md)
> English: [English version](DIAGNOSTICS_ERROR_SYSTEM.md)
> Related: [错误处理 API](ERROR_HANDLING_API_CN.md) · [错误码](ERROR_CODES_CN.md)
> **查阅边界：** 本页用于查找诊断状态模型及其限制，不是分步用户指南。配置选择见[配置文件参考](CONFIGURATION_CN.md)；部署、运维和排障见[运维与排障](../operations/OPERATIONS_CN.md)和[部署](../operations/DEPLOYMENT_CN.md)。

## 架构

诊断子系统是头文件可见、面向实现的 C++ 设施 `ppp::diagnostics`。它不是单独
版本化的 SDK，也不承诺 ABI 兼容性。

```text
ErrorCodes.def（X-macro 目录）
  ├─ Error.h：ErrorCode 枚举和计数
  └─ ErrorHandler.cpp：描述符表
       └─ SetLastErrorCode
            ├─ 每线程错误码
            ├─ 进程级错误码和 tick 值原子变量
            └─ 同步的带 key 回调
```

`ErrorCodes.def` 是错误码目录的唯一来源；生成的数值范围及分类见
[错误码参考](ERROR_CODES_CN.md)。

## 状态模型

每个线程均有函数内 `thread_local` 存储，保存最近错误码。
`GetLastErrorCode()` 读取调用线程自己的状态；每次 setter 捕获一次 tick 供进程级观测。

`SetLastErrorCode()` 还会以 `memory_order_relaxed` 向两个独立的进程级原子变量
发布错误码和 tick 值。错误码先写入，tick 后写入，但二者既不打包也没有版本号。
getter 也分别读取，因此它们**不是**一致的错误记录：并发观测者可能得到来自不同
更新的错误码和 tick 值。

全局值只是尽力而为的最后写入观测，不是事件日志，也不是同步机制。连续 tick 值不
保证严格递增。

## 通知分发

状态发布后，`SetLastErrorCode()` 在设置者线程内同步分发；handler 列表不复制、无
mutex，嵌套 setter 仍发布状态。顺序、递归、异常、初始化期注册约束详见
[回调与注册 API](ERROR_HANDLING_API_CN.md#回调与注册)。

## 格式化与严重级别

描述符表为 `FormatErrorString`、`FormatErrorTriplet`、`GetErrorSeverity` 和
`GetErrorSeverityName` 提供错误码名称、消息和严重级别。setter 不会校验
`ErrorCode` 的取值范围；格式化或分类无效原始值时，会使用实现中的 unknown
描述符/分类回退。

`kFatal` 只是分类。诊断子系统不会自动停止、重启或监督进程，也没有 watchdog API。
需要升级处理的调用方必须自行拥有该策略。

## 实用方式

- 在失败路径中使用具名 `ErrorCode` 和 `SetLastError` 辅助函数。
- 在同一线程传播失败时读取 `GetLastErrorCode()`。
- 只有在跨线程展示可接受建议性结果时，才使用进程级快照。
- 回调在设置错误的路径中内联运行，应保持短小。
- 不要把目录数值、进程级快照或回调行为视为外部协议契约。

## 源码参考

- `ppp/diagnostics/ErrorCodes.def`
- `ppp/diagnostics/Error.h` 和 `Error.cpp`
- `ppp/diagnostics/ErrorHandler.h` 和 `ErrorHandler.cpp`
