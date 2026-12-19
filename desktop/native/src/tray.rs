use tray_icon::{
    menu::{Menu, MenuEvent, MenuItem},
    Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
};
pub struct Tray {
    _icon: TrayIcon,
    toggle: MenuItem,
    quit: MenuItem,
    english: bool,
}
impl Tray {
    pub fn set_language(&mut self, english: bool) {
        if self.english != english {
            self.toggle.set_text(if english {
                "Connect / Disconnect"
            } else {
                "连接 / 断开"
            });
            self.quit.set_text(if english { "Quit" } else { "退出" });
            self.english = english;
        }
    }
}
pub fn install() -> Result<Tray, Box<dyn std::error::Error>> {
    let menu = Menu::new();
    let toggle = MenuItem::with_id("toggle", "连接 / 断开", true, None);
    let quit = MenuItem::with_id("quit", "退出", true, None);
    menu.append(&MenuItem::with_id("show", "OpenPPP2", true, None))?;
    menu.append(&toggle)?;
    menu.append(&quit)?;
    let icon = Icon::from_resource(1, Some((32, 32)))?;
    let tray = TrayIconBuilder::new()
        .with_tooltip("OpenPPP2")
        .with_icon(icon)
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .build()?;
    MenuEvent::set_event_handler(Some(|event: MenuEvent| {
        let _ = slint::invoke_from_event_loop(move || super::dispatch(event.id.as_ref()));
    }));
    TrayIconEvent::set_event_handler(Some(|event: TrayIconEvent| {
        if matches!(
            event,
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            }
        ) {
            let _ = slint::invoke_from_event_loop(|| super::dispatch("visibility"));
        }
    }));
    Ok(Tray {
        _icon: tray,
        toggle,
        quit,
        english: false,
    })
}
pub fn drag_window() {
    #[link(name = "user32")]
    extern "system" {
        fn GetActiveWindow() -> isize;
        fn GetCursorPos(point: *mut [i32; 2]) -> i32;
        fn ReleaseCapture() -> i32;
        fn PostMessageW(hwnd: isize, msg: u32, hit: usize, position: isize) -> i32;
    }
    unsafe {
        let hwnd = GetActiveWindow();
        let mut point = [0; 2];
        if hwnd != 0 && GetCursorPos(&mut point) != 0 {
            ReleaseCapture();
            // WM_NCLBUTTONDOWN, HTCAPTION. Queue outside Slint's pointer callback.
            PostMessageW(
                hwnd,
                0xa1,
                2,
                ((point[1] << 16) | (point[0] & 0xffff)) as isize,
            );
        }
    }
}
