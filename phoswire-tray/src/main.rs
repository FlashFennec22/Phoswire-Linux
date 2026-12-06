//! Phoswire tray: an icon in the system tray that opens a window listing
//! every whitelisted program, each folding open to show the addresses it is
//! connected to, and a window to manage the whitelist.
//!
//! It runs as the user and only looks, over the service's read-only viewer
//! socket. Changes (the whitelist, starting and stopping, learning mode) run
//! the `phoswire` command through `pkexec`, which asks for an
//! administrator's password; nothing graphical ever runs as root.
//!
//!   phoswire-tray            open the window (or bring it up if running)
//!   phoswire-tray --hidden   start with just the tray icon (for sign-in)

mod control;
mod icon;
mod manage;
mod names;
mod snapshot;
mod tray;
mod window;

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use gtk::{gio, glib};
use ksni::blocking::TrayMethods;

use phoswire::config::Mode;

use control::Outcome;
use manage::ManageWindow;
use names::Resolver;
use snapshot::{Service, Snapshot};
use window::ConnectionsWindow;

pub const APP_ID: &str = phoswire::systemd::APP_ID;

/// How often the service is asked while a window is open, and otherwise
/// (for the tray's tooltip and menu).
const REFRESH_SHOWN: Duration = Duration::from_secs(2);
const REFRESH_HIDDEN: Duration = Duration::from_secs(15);

/// Something the windows or the tray's menu ask for.
#[derive(Clone, Copy, Debug)]
pub enum Action {
    Start,
    Stop,
    SetMode(Mode),
    Manage,
}

fn main() -> glib::ExitCode {
    let app = adw::Application::builder().application_id(APP_ID).build();
    app.add_main_option(
        "hidden",
        glib::Char::from(0u8),
        glib::OptionFlags::NONE,
        glib::OptionArg::None,
        "Start with just the tray icon (for sign-in)",
        None,
    );
    let hidden = Rc::new(Cell::new(false));
    let h = hidden.clone();
    app.connect_handle_local_options(move |app, options| {
        if options.contains("hidden") {
            // Already running: then there is nothing to do, and certainly
            // no window to open at sign-in.
            if app.register(None::<&gio::Cancellable>).is_ok() && app.is_remote() {
                return std::ops::ControlFlow::Break(glib::ExitCode::SUCCESS);
            }
            h.set(true);
        }
        std::ops::ControlFlow::Continue(())
    });

    let tray: Rc<RefCell<Option<Rc<Tray>>>> = Rc::new(RefCell::new(None));
    let t = tray.clone();
    app.connect_startup(move |app| {
        *t.borrow_mut() = Some(Tray::start(app));
    });
    let first = Cell::new(true);
    app.connect_activate(move |_| {
        let Some(t) = tray.borrow().clone() else { return };
        if first.replace(false) && hidden.get() {
            return;
        }
        t.show_connections(None);
    });
    app.run()
}

/// Everything the tray process keeps: the icon, the windows, and the last
/// word from the service.
struct Tray {
    app: adw::Application,
    icon: Option<ksni::blocking::Handle<tray::PhoswireTray>>,
    names: Rc<Resolver>,
    connections: RefCell<Option<Rc<ConnectionsWindow>>>,
    manage: RefCell<Option<Rc<ManageWindow>>>,
    fetching: Cell<bool>,
    since_fetch: Cell<Duration>,
    _hold: Option<gio::ApplicationHoldGuard>,
}

impl Tray {
    fn start(app: &adw::Application) -> Rc<Tray> {
        let (tx, rx) = async_channel::unbounded();
        let icon = match tray::PhoswireTray::new(tx).spawn() {
            Ok(handle) => Some(handle),
            Err(e) => {
                eprintln!(
                    "phoswire-tray: no system tray to put the icon in ({e}); closing the window will quit. \
                     On GNOME, the AppIndicator extension provides one."
                );
                None
            }
        };
        // With an icon, the process stays when every window is closed.
        let hold = icon.as_ref().map(|_| app.hold());
        let this = Rc::new(Tray {
            app: app.clone(),
            icon,
            names: Rc::new(Resolver::start()),
            connections: RefCell::new(None),
            manage: RefCell::new(None),
            fetching: Cell::new(false),
            since_fetch: Cell::new(REFRESH_HIDDEN),
            _hold: hold,
        });

        let t = this.clone();
        glib::spawn_future_local(async move {
            while let Ok(command) = rx.recv().await {
                t.on_tray(command);
            }
        });
        let t = Rc::downgrade(&this);
        glib::timeout_add_local(Duration::from_secs(1), move || {
            let Some(t) = t.upgrade() else { return glib::ControlFlow::Break };
            let since = t.since_fetch.get() + Duration::from_secs(1);
            t.since_fetch.set(since);
            let due = if t.connections_visible() { REFRESH_SHOWN } else { REFRESH_HIDDEN };
            if since >= due {
                t.refresh();
            }
            glib::ControlFlow::Continue
        });
        this.refresh();
        this
    }

    fn on_tray(self: &Rc<Self>, command: tray::Command) {
        match command {
            tray::Command::Open(token) => self.show_connections(token),
            tray::Command::Manage(token) => self.show_manage(token),
            tray::Command::Start => self.act(Action::Start),
            tray::Command::Stop => self.act(Action::Stop),
            tray::Command::Learning(on) => self.act(Action::SetMode(if on { Mode::Learning } else { Mode::Normal })),
            tray::Command::Quit => self.app.quit(),
        }
    }

    fn action_handler(self: &Rc<Self>) -> Rc<dyn Fn(Action)> {
        let w = Rc::downgrade(self);
        Rc::new(move |action| {
            if let Some(t) = w.upgrade() {
                t.act(action);
            }
        })
    }

    fn show_connections(self: &Rc<Self>, token: Option<String>) {
        let win = self
            .connections
            .borrow_mut()
            .get_or_insert_with(|| {
                let w = ConnectionsWindow::new(&self.app, self.names.clone(), self.action_handler());
                // Without a tray icon, closing the window is quitting.
                w.window.set_hide_on_close(self.icon.is_some());
                w
            })
            .clone();
        present(&win.window, token);
        self.refresh();
    }

    fn show_manage(self: &Rc<Self>, token: Option<String>) {
        let w = Rc::downgrade(self);
        let changed: Rc<dyn Fn()> = Rc::new(move || {
            if let Some(t) = w.upgrade() {
                t.refresh();
            }
        });
        let win = self.manage.borrow_mut().get_or_insert_with(|| ManageWindow::new(&self.app, changed)).clone();
        present(&win.window, token);
        win.reload();
    }

    fn connections_visible(&self) -> bool {
        self.connections.borrow().as_ref().is_some_and(|w| w.window.is_visible())
    }

    /// Asks the service again, unless that is already under way.
    fn refresh(self: &Rc<Self>) {
        if self.fetching.replace(true) {
            return;
        }
        self.since_fetch.set(Duration::ZERO);
        let with_connections = self.connections_visible();
        let this = self.clone();
        glib::spawn_future_local(async move {
            let snap = gio::spawn_blocking(move || snapshot::fetch(with_connections)).await;
            this.fetching.set(false);
            if let Ok(snap) = snap {
                this.apply(snap);
            }
        });
    }

    fn apply(&self, snap: Snapshot) {
        if let Some(icon) = &self.icon {
            let (running, learning, tooltip) = (
                match snap.service {
                    Service::Running => Some(true),
                    Service::Stopped => Some(false),
                    _ => None,
                },
                snap.learning(),
                snap.tooltip(),
            );
            icon.update(move |t| {
                t.running = running;
                t.learning = learning;
                t.tooltip = tooltip;
            });
        }
        if let Some(w) = self.connections.borrow().as_ref().filter(|w| w.window.is_visible()) {
            w.update(snap);
        }
    }

    /// Does what was asked, through pkexec, then looks again.
    fn act(self: &Rc<Self>, action: Action) {
        if let Action::Manage = action {
            return self.show_manage(None);
        }
        let args: Vec<String> = match action {
            Action::Start => vec!["start".into()],
            Action::Stop => vec!["stop".into()],
            Action::SetMode(mode) => vec!["mode".into(), mode.to_string()],
            Action::Manage => unreachable!(),
        };
        let this = self.clone();
        glib::spawn_future_local(async move {
            if let Outcome::Failed(e) = control::run(args).await {
                let parent = this.connections.borrow().as_ref().map(|w| w.window.clone().upcast::<gtk::Window>());
                error_dialog(parent.as_ref().filter(|w| w.is_visible()), "That did not work", &e);
            }
            this.refresh();
        });
    }
}

/// Brings a window to the front. On Wayland that needs the activation
/// token the tray host passed with the click.
fn present(window: &impl IsA<gtk::Window>, token: Option<String>) {
    if let Some(token) = token {
        window.set_startup_id(&token);
    }
    window.present();
}

pub fn error_dialog(parent: Option<&gtk::Window>, heading: &str, body: &str) {
    let dialog = adw::AlertDialog::new(Some(heading), Some(body));
    dialog.add_response("close", "Close");
    dialog.present(parent);
}

/// `5m ago`, as the command line says it.
pub fn age(then: u64) -> String {
    let secs = phoswire::config::now().saturating_sub(then);
    match secs {
        0..=59 => format!("{secs}s ago"),
        60..=3599 => format!("{}m ago", secs / 60),
        3600..=86_399 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86_400),
    }
}
