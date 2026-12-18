use crate::{AppWindow, TunnelField};
use openppp2_client_core::service::BootstrapPayload;
use slint::{Model, SharedString, VecModel};

pub fn copy(value: SharedString) {
    let _ = arboard::Clipboard::new().and_then(|mut board| board.set_text(value.to_string()));
}

pub fn render(w: &AppWindow, b: &BootstrapPayload, name: &str, en: bool) {
    let mut fields = Vec::new();
    let mut add = |english: &str, chinese: &str, value: Option<&str>| {
        fields.push(TunnelField {
            heading: value.is_none(),
            label: if en { english } else { chinese }.into(),
            value: match value {
                Some("") => "—",
                Some(v) => v,
                None => "",
            }
            .into(),
        });
    };
    let c = &b.connection;
    let stats = c.stats.as_ref().filter(|_| c.pid.is_some());
    add("Session", "会话", None);
    add("Node", "节点", Some(name));
    let mode = match (b.settings["connectionMode"] == "proxy", en) {
        (true, true) => "Local proxy",
        (true, false) => "本地代理",
        _ => "TUN",
    };
    add("Mode", "模式", Some(mode));
    add(
        "Privileges",
        "权限",
        Some(match (b.administrator, en) {
            (true, true) => "Administrator",
            (true, false) => "管理员",
            (false, true) => "Standard user",
            (false, false) => "普通用户",
        }),
    );
    add(
        "PID",
        "PID",
        Some(&c.pid.map(|pid| pid.to_string()).unwrap_or_default()),
    );
    add("Network", "网络配置", None);
    #[cfg(windows)]
    {
        let (adapter, gateway) = physical_route();
        add("Physical NIC", "物理出口", Some(&adapter));
        add("Gateway", "网关", Some(&gateway));
    }
    for (key, english, chinese) in [
        ("httpProxy", "HTTP", "HTTP"),
        ("socksProxy", "SOCKS", "SOCKS"),
    ] {
        add(
            english,
            chinese,
            Some(b.network[key].as_str().unwrap_or_default()),
        );
    }
    add("Transport", "传输路径", None);
    add(
        "Protocol",
        "协议",
        Some(stats.map_or("", |s| s.transport.as_str())),
    );
    add(
        "Path",
        "实际路径",
        Some(stats.map_or("", |s| s.effective_path.as_str())),
    );
    add(
        "TCP stack",
        "TCP 栈",
        Some(stats.map_or("", |s| s.tcp_stack.as_str())),
    );
    add(
        "MUX",
        "复用模式",
        Some(stats.map_or("", |s| s.effective_mux_mode.as_str())),
    );
    add(
        "MUX links",
        "复用链路",
        Some(
            &stats
                .map(|s| s.mux_active_links.to_string())
                .unwrap_or_default(),
        ),
    );
    add(
        "Scheduler",
        "调度策略",
        Some(stats.map_or("", |s| s.mux_scheduler.as_str())),
    );
    if let Some(s) = stats {
        if !s.mux_fallback_reason.is_empty() {
            add("Fallback", "回退原因", Some(&s.mux_fallback_reason));
        }
        add("P2P", "P2P 状态", Some(&s.p2p_state));
        if !s.p2p_gate_reason.is_empty() {
            add("P2P gate", "P2P 限制", Some(&s.p2p_gate_reason));
        }
        if let Some(m) = &s.multipath {
            add(
                "Multipath",
                "多路径",
                Some(&format!("{} · {}", m.state, m.active_paths)),
            );
        }
    }
    if mode == "TUN" {
        add(
            "TUN IP",
            "TUN 地址",
            Some(b.network["tunIp"].as_str().unwrap_or_default()),
        );
        add(
            "TUN gateway",
            "TUN 网关",
            Some(b.network["gateway"].as_str().unwrap_or_default()),
        );
    }
    add("Link quality", "链路质量", None);
    if let Some(s) = stats {
        add(
            "Grade",
            "质量评级",
            Some(&format!("{} {:.1}%", s.quality_grade, s.quality_percent)),
        );
        add(
            "OK / errors",
            "成功 / 错误",
            Some(&format!("{} / {}", s.success_count, s.error_count)),
        );
        add(
            "Active links",
            "活跃链路",
            Some(&s.active_links.to_string()),
        );
        if let Some(x) = &s.xtcp {
            add(
                "xTCP flows",
                "xTCP 活跃流",
                Some(&x.flows_active.to_string()),
            );
            add(
                "xTCP queue",
                "xTCP 队列",
                Some(&format!("{} B", x.queued_bytes)),
            );
            add(
                "Drop / submit",
                "丢弃 / 提交",
                Some(&format!("{} / {}", x.ingress_dropped, x.ingress_submitted)),
            );
        }
    } else {
        add("Grade", "质量评级", Some(""));
    }
    let old = w.get_sidebar();
    if old.row_count() == fields.len() {
        for (i, field) in fields.into_iter().enumerate() {
            if old.row_data(i).as_ref() != Some(&field) {
                old.set_row_data(i, field);
            }
        }
    } else {
        w.set_sidebar(std::rc::Rc::new(VecModel::from(fields)).into());
    }
}

#[cfg(windows)]
fn physical_route() -> (String, String) {
    use std::{
        cell::RefCell,
        time::{Duration, Instant},
    };
    thread_local! {
        static CACHE: RefCell<Option<(Instant, (String, String))>> = const { RefCell::new(None) };
    }
    CACHE.with(|slot| {
        let mut cache = slot.borrow_mut();
        if let Some((at, route)) = cache.as_ref() {
            if at.elapsed() < Duration::from_secs(15) {
                return route.clone();
            }
        }
        let result = read_route().unwrap_or_default();
        *cache = Some((Instant::now(), result.clone()));
        result
    })
}

#[cfg(windows)]
fn read_route() -> Option<(String, String)> {
    use windows_sys::Win32::{
        NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp},
        Networking::WinSock::AF_INET,
    };
    let mut table = std::ptr::null_mut();
    // The API allocates a variable-length IPv4 table. Only owned strings escape.
    unsafe {
        if GetIpForwardTable2(AF_INET, &mut table) != 0 || table.is_null() {
            return None;
        }
        let rows = std::slice::from_raw_parts(
            std::ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        );
        let best = rows
            .iter()
            .filter(|r| !r.Loopback && r.DestinationPrefix.PrefixLength == 0)
            .filter_map(|r| {
                let mut nic = MIB_IF_ROW2 {
                    InterfaceIndex: r.InterfaceIndex,
                    ..Default::default()
                };
                // HardwareInterface is the first bit of InterfaceAndOperStatusFlags.
                if GetIfEntry2(&mut nic) != 0
                    || nic.OperStatus != IfOperStatusUp
                    || nic.InterfaceAndOperStatusFlags._bitfield & 1 == 0
                {
                    return None;
                }
                let mut ip = MIB_IPINTERFACE_ROW {
                    Family: AF_INET,
                    InterfaceIndex: r.InterfaceIndex,
                    ..Default::default()
                };
                if GetIpInterfaceEntry(&mut ip) != 0 {
                    return None;
                }
                let end = nic
                    .Alias
                    .iter()
                    .position(|c| *c == 0)
                    .unwrap_or(nic.Alias.len());
                let alias = String::from_utf16_lossy(&nic.Alias[..end]);
                let next =
                    std::net::Ipv4Addr::from(r.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
                Some((
                    r.Metric as u64 + ip.Metric as u64,
                    (alias, next.to_string()),
                ))
            })
            .min_by_key(|(metric, _)| *metric)
            .map(|(_, pair)| pair);
        FreeMibTable(table.cast());
        best
    }
}
