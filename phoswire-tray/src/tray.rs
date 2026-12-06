//! The icon in the system tray (StatusNotifierItem over D-Bus; GTK 4 has no
//! tray of its own). It runs on a thread of ksni's and only passes what the
//! user picked to the GTK side, which does the work.

use ksni::menu::{CheckmarkItem, StandardItem};
use ksni::{Category, MenuItem, ToolTip};

pub enum Command {
    /// Show the connections window. Carries the XDG activation token the
    /// tray host gave, which Wayland needs to bring a window to the front.
    Open(Option<String>),
    Manage(Option<String>),
    Start,
    Stop,
    Learning(bool),
    Quit,
}

pub struct PhoswireTray {
    pub tx: async_channel::Sender<Command>,
    /// `None` until the service has been asked.
    pub running: Option<bool>,
    pub learning: bool,
    pub tooltip: String,
    icons: Vec<ksni::Icon>,
}

impl PhoswireTray {
    pub fn new(tx: async_channel::Sender<Command>) -> Self {
        PhoswireTray { tx, running: None, learning: false, tooltip: String::new(), icons: crate::icon::pixmaps() }
    }

    fn send(&self, command: Command) {
        let _ = self.tx.try_send(command);
    }
}

/// The activation token for the click being handled. It may arrive a
/// moment after the click itself, so wait for it briefly.
fn token() -> Option<String> {
    for _ in 0..20 {
        if let Some(t) = ksni::current_xdg_activation_token() {
            return Some(t);
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    None
}

impl ksni::Tray for PhoswireTray {
    fn id(&self) -> String {
        "phoswire".into()
    }

    fn title(&self) -> String {
        "Phoswire".into()
    }

    fn category(&self) -> Category {
        Category::SystemServices
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        self.icons.clone()
    }

    fn tool_tip(&self) -> ToolTip {
        ToolTip { title: "Phoswire".into(), description: self.tooltip.clone(), ..Default::default() }
    }

    /// A left click opens the connections window, as on Windows.
    fn activate(&mut self, _x: i32, _y: i32) {
        self.send(Command::Open(token()));
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let running = self.running;
        vec![
            StandardItem {
                label: "Show _connections".into(),
                activate: Box::new(|t: &mut Self| t.send(Command::Open(token()))),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "_Manage whitelist\u{2026}".into(),
                activate: Box::new(|t: &mut Self| t.send(Command::Manage(token()))),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "_Start Phoswire".into(),
                enabled: running == Some(false),
                activate: Box::new(|t: &mut Self| t.send(Command::Start)),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "S_top Phoswire".into(),
                enabled: running == Some(true),
                activate: Box::new(|t: &mut Self| t.send(Command::Stop)),
                ..Default::default()
            }
            .into(),
            CheckmarkItem {
                label: "_Learning mode".into(),
                enabled: running == Some(true),
                checked: self.learning,
                activate: Box::new(|t: &mut Self| t.send(Command::Learning(!t.learning))),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "E_xit tray icon".into(),
                activate: Box::new(|t: &mut Self| t.send(Command::Quit)),
                ..Default::default()
            }
            .into(),
        ]
    }
}
