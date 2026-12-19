use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddrV4},
    time::Instant,
};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Socket {
    pid: u32,
    local: SocketAddrV4,
    remote: SocketAddrV4,
}
#[derive(Default)]
pub struct FlowTable {
    active: BTreeMap<Socket, (Instant, String)>,
}
fn decode(words: &[u32]) -> Vec<Socket> {
    let Some((&count, data)) = words.split_first() else {
        return vec![];
    };
    let endpoint =
        |a: u32, p: u32| SocketAddrV4::new(Ipv4Addr::from(a.to_ne_bytes()), u16::from_be(p as u16));
    data.chunks_exact(6)
        .take(count as usize)
        .filter(|r| r[0] == 5)
        .map(|r| Socket {
            pid: r[5],
            local: endpoint(r[1], r[2]),
            remote: endpoint(r[3], r[4]),
        })
        .collect()
}

#[cfg(windows)]
fn sockets() -> Vec<Socket> {
    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            table: *mut u32,
            size: *mut u32,
            sorted: i32,
            family: u32,
            class: u32,
            reserved: u32,
        ) -> u32;
    }
    let mut size = 0;
    let mut data = Vec::new();
    for _ in 0..3 {
        let ptr = if data.is_empty() {
            std::ptr::null_mut()
        } else {
            data.as_mut_ptr()
        };
        // AF_INET, TCP_TABLE_OWNER_PID_ALL. Windows returns a byte count including the header.
        match unsafe { GetExtendedTcpTable(ptr, &mut size, 0, 2, 5, 0) } {
            0 => return decode(&data),
            122 if size <= 16 * 1024 * 1024 => data.resize((size as usize).div_ceil(4), 0),
            _ => break,
        }
    }
    vec![]
}
#[cfg(windows)]
fn name(pid: u32) -> String {
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, id: u32) -> *mut std::ffi::c_void;
        fn QueryFullProcessImageNameW(
            handle: *mut std::ffi::c_void,
            flags: u32,
            path: *mut u16,
            len: *mut u32,
        ) -> i32;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    }
    let mut path = [0u16; 1024];
    let mut size = path.len() as u32;
    // Only query the executable name for an endpoint matched to this session.
    unsafe {
        let handle = OpenProcess(0x1000, 0, pid);
        if !handle.is_null() {
            let ok = QueryFullProcessImageNameW(handle, 0, path.as_mut_ptr(), &mut size);
            CloseHandle(handle);
            if ok != 0 {
                return String::from_utf16_lossy(&path[..size as usize])
                    .rsplit('\\')
                    .next()
                    .unwrap_or("")
                    .to_owned();
            }
        }
    }
    format!("PID {pid}")
}
#[cfg(not(windows))]
fn sockets() -> Vec<Socket> {
    vec![]
}
#[cfg(not(windows))]
fn name(pid: u32) -> String {
    pid.to_string()
}

impl FlowTable {
    pub fn client(&self, client:u16, listener:u16)->Option<(&str,u64)> {
        self.active.iter().find(|(row,_)|row.local.port()==client &&
            row.remote.port()==listener && row.remote.ip().is_loopback())
            .map(|(_, (start,name))|(name.as_str(),start.elapsed().as_secs()))
    }
    pub fn sample(&mut self, kernel: u32, ports: &[u16]) -> Vec<(String, String, u64)> {
        self.merge(kernel, ports, sockets())
    }
    fn merge(
        &mut self,
        kernel: u32,
        ports: &[u16],
        rows: Vec<Socket>,
    ) -> Vec<(String, String, u64)> {
        let mut next = BTreeMap::new();
        let mut out = vec![];
        for row in &rows {
            let own = row.pid == kernel && !row.remote.ip().is_loopback();
            let paired = row.remote.ip().is_loopback()
                && ports.contains(&row.remote.port())
                && rows
                    .iter()
                    .any(|k| k.pid == kernel && k.local == row.remote && k.remote == row.local);
            if !own && !paired {
                continue;
            }
            let entry = self
                .active
                .remove(row)
                .unwrap_or_else(|| (Instant::now(), name(row.pid)));
            out.push((
                entry.1.clone(),
                row.remote.to_string(),
                entry.0.elapsed().as_secs(),
            ));
            next.insert(row.clone(), entry);
            if out.len() >= 128 {
                break;
            }
        }
        self.active = next;
        out
    }
}
#[test]
fn only_tracks_paired_clients() {
    let local = u32::from_ne_bytes([127, 0, 0, 1]);
    let a = 8080u16.to_be() as u32;
    let b = 55000u16.to_be() as u32;
    let sockets = decode(&[
        3,
        5,
        local,
        a,
        local,
        b,
        1,
        5,
        local,
        b,
        local,
        a,
        2,
        5,
        local,
        b + 1,
        local,
        a,
        3,
    ]);
    let mut table = FlowTable::default();
    let rows = table.merge(1, &[8080], sockets);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1, "127.0.0.1:8080");
    assert!(table.merge(1, &[8080], vec![]).is_empty());
}
