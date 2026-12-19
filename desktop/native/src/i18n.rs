pub fn status(key: &str, english: bool) -> &str {
    let (en, zh) = match key {
        "starting" => ("Starting", "启动中"),
        "connecting" => ("Connecting", "连接中"),
        "connected" => ("Connected", "已连接"),
        "reconnecting" => ("Reconnecting", "重新连接中"),
        "disconnecting" | "stopping" => ("Disconnecting", "断开中"),
        "disconnected" => ("Disconnected", "未连接"),
        "recovery_pending" => ("Recovery pending", "待恢复网络"),
        "error" => ("Connection error", "连接异常"),
        _ => return key,
    };
    if english {
        en
    } else {
        zh
    }
}
