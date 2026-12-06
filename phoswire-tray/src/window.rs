//! The connections window: every whitelisted program as a row that folds
//! open to show the addresses it is connected to.
//!
//! Refreshes change the rows in place rather than rebuilding the list, so
//! which programs are open and the scroll position survive the refresh
//! every couple of seconds, as in the Windows version.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::rc::Rc;

use adw::prelude::*;

use phoswire::config::{Mode, Rule, Source};
use phoswire::conns::Connection;

use crate::Action;
use crate::names::{Lookup, Resolver};
use crate::snapshot::{Service, Snapshot, display_name, plural};

pub struct ConnectionsWindow {
    pub window: adw::ApplicationWindow,
    title: adw::WindowTitle,
    banner: adw::Banner,
    banner_action: Cell<Option<Action>>,
    stack: gtk::Stack,
    empty: adw::StatusPage,
    list: gtk::ListBox,
    show_idle: gtk::CheckButton,
    /// One row per whitelisted program, by rule path.
    groups: RefCell<HashMap<String, Group>>,
    /// The rule paths shown, in the order they are in the list.
    shown: RefCell<Vec<String>>,
    names: Rc<Resolver>,
    last: RefCell<Option<Snapshot>>,
}

struct Group {
    row: adw::ExpanderRow,
    count: gtk::Label,
    rows: Vec<adw::ActionRow>,
    texts: Vec<(String, String)>,
}

impl ConnectionsWindow {
    pub fn new(app: &adw::Application, names: Rc<Resolver>, act: Rc<dyn Fn(Action)>) -> Rc<Self> {
        let title = adw::WindowTitle::new("Phoswire", "");
        let header = adw::HeaderBar::new();
        header.set_title_widget(Some(&title));
        let manage = gtk::Button::with_label("Manage whitelist\u{2026}");
        header.pack_start(&manage);

        let banner = adw::Banner::new("");

        let list = gtk::ListBox::new();
        list.set_selection_mode(gtk::SelectionMode::None);
        list.add_css_class("boxed-list");
        let clamp = adw::Clamp::builder()
            .maximum_size(1100)
            .child(&list)
            .margin_top(12)
            .margin_bottom(12)
            .margin_start(12)
            .margin_end(12)
            .build();
        let scroller = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vexpand(true)
            .child(&clamp)
            .build();
        let empty = adw::StatusPage::builder().icon_name(crate::APP_ID).build();
        let stack = gtk::Stack::new();
        stack.add_named(&scroller, Some("list"));
        stack.add_named(&empty, Some("empty"));

        let show_idle = gtk::CheckButton::with_label("Show programs without connections");
        let open_all = gtk::Button::with_label("Open all");
        let close_all = gtk::Button::with_label("Close all");
        let bottom = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(6)
            .margin_top(6)
            .margin_bottom(6)
            .margin_start(12)
            .margin_end(12)
            .build();
        let spacer = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        spacer.set_hexpand(true);
        bottom.append(&show_idle);
        bottom.append(&spacer);
        bottom.append(&open_all);
        bottom.append(&close_all);

        let view = adw::ToolbarView::new();
        view.add_top_bar(&header);
        view.add_top_bar(&banner);
        view.set_content(Some(&stack));
        view.add_bottom_bar(&bottom);

        let window = adw::ApplicationWindow::builder()
            .application(app)
            .title("Phoswire \u{2014} connections")
            .icon_name(crate::APP_ID)
            .default_width(900)
            .default_height(600)
            .content(&view)
            .build();

        let this = Rc::new(ConnectionsWindow {
            window,
            title,
            banner,
            banner_action: Cell::new(None),
            stack,
            empty,
            list,
            show_idle,
            groups: RefCell::new(HashMap::new()),
            shown: RefCell::new(Vec::new()),
            names,
            last: RefCell::new(None),
        });

        let a = act.clone();
        manage.connect_clicked(move |_| a(Action::Manage));
        let (w, a) = (Rc::downgrade(&this), act);
        this.banner.connect_button_clicked(move |_| {
            if let Some(action) = w.upgrade().and_then(|t| t.banner_action.get()) {
                a(action);
            }
        });
        let w = Rc::downgrade(&this);
        this.show_idle.connect_toggled(move |_| {
            if let Some(t) = w.upgrade() {
                t.render();
            }
        });
        for (button, expanded) in [(&open_all, true), (&close_all, false)] {
            let w = Rc::downgrade(&this);
            button.connect_clicked(move |_| {
                if let Some(t) = w.upgrade() {
                    t.groups.borrow().values().for_each(|g| g.row.set_expanded(expanded));
                }
            });
        }
        this
    }

    pub fn update(&self, snap: Snapshot) {
        *self.last.borrow_mut() = Some(snap);
        self.render();
    }

    fn render(&self) {
        let last = self.last.borrow();
        let Some(snap) = last.as_ref() else { return };
        self.show_state(snap);
        if snap.service != Service::Running {
            return;
        }

        let show_idle = self.show_idle.is_active();
        let wanted: Vec<_> = snap.apps.iter().filter(|a| show_idle || !a.connections.is_empty()).collect();
        if wanted.is_empty() {
            let (title, text) = match snap.apps.is_empty() {
                true => ("The whitelist is empty", "No program may connect. Add some with \u{201c}Manage whitelist\u{201d}, or switch to learning mode from the tray icon."),
                false => ("No connections", "No whitelisted program is connected to another machine right now."),
            };
            self.empty.set_title(title);
            self.empty.set_description(Some(text));
            self.stack.set_visible_child_name("empty");
        } else {
            self.stack.set_visible_child_name("list");
        }

        let mut groups = self.groups.borrow_mut();
        // Forget programs no longer on the whitelist.
        groups.retain(|path, g| {
            let keep = snap.apps.iter().any(|a| a.rule.path == *path);
            if !keep && g.row.parent().is_some() {
                self.list.remove(&g.row);
            }
            keep
        });
        for app in &wanted {
            let group = groups.entry(app.rule.path.clone()).or_insert_with(Group::new);
            group.update(&app.rule, &app.connections, &self.names);
        }
        // Put the rows in whitelist order, moving them only if it changed.
        let order: Vec<String> = wanted.iter().map(|a| a.rule.path.clone()).collect();
        if *self.shown.borrow() != order {
            for path in self.shown.borrow().iter() {
                if let Some(g) = groups.get(path).filter(|g| g.row.parent().is_some()) {
                    self.list.remove(&g.row);
                }
            }
            for path in &order {
                self.list.append(&groups[path].row);
            }
            *self.shown.borrow_mut() = order;
        }
    }

    /// The status line, the banner, and what to show when the service
    /// cannot be asked.
    fn show_state(&self, snap: &Snapshot) {
        let (banner, button, action): (Option<String>, Option<&str>, Option<Action>) = match (snap.service, snap.mode()) {
            (Service::Stopped, _) => (
                Some("Phoswire is stopped: only the system firewall applies.".into()),
                Some("Start"),
                Some(Action::Start),
            ),
            (Service::NotInstalled, _) => (Some("Phoswire is not installed.".into()), None, None),
            (Service::Unreachable, _) => (Some("The Phoswire service is not answering.".into()), None, None),
            (Service::Running, Some(Mode::Learning)) => {
                let until = match snap.status.as_ref().and_then(|s| s.learning_until) {
                    Some(t) => {
                        let mins = t.saturating_sub(phoswire::config::now()) / 60;
                        format!(" It switches back in {}h {}m.", mins / 60, mins % 60)
                    }
                    None => " It has no end time.".into(),
                };
                (
                    Some(format!("Learning mode: every program that connects is whitelisted.{until}")),
                    Some("Switch to normal"),
                    Some(Action::SetMode(Mode::Normal)),
                )
            }
            (Service::Running, Some(Mode::Disabled)) => (
                Some("Phoswire is disabled: it is not filtering.".into()),
                Some("Turn on"),
                Some(Action::SetMode(Mode::Normal)),
            ),
            _ => (None, None, None),
        };
        self.banner.set_title(banner.as_deref().unwrap_or(""));
        self.banner.set_button_label(button);
        self.banner.set_revealed(banner.is_some());
        self.banner_action.set(action);

        let subtitle = match (snap.service, snap.mode()) {
            (Service::Running, Some(mode)) => {
                let total: usize = snap.apps.iter().map(|a| a.connections.len()).sum();
                let busy = snap.apps.iter().filter(|a| !a.connections.is_empty()).count();
                let mode = match mode {
                    Mode::Normal => "Normal mode",
                    Mode::Learning => "Learning mode",
                    Mode::Disabled => "Disabled",
                };
                format!(
                    "{mode} \u{00b7} {} whitelisted program{}, {busy} with {total} open connection{}",
                    snap.apps.len(),
                    plural(snap.apps.len()),
                    plural(total)
                )
            }
            _ => snap.tooltip(),
        };
        self.title.set_subtitle(&subtitle);

        if snap.service != Service::Running {
            let (title, text) = match snap.service {
                Service::Stopped => ("Phoswire is stopped", "Start it from the tray icon\u{2019}s menu, or with the button above."),
                Service::NotInstalled => ("Phoswire is not installed", "Install it with \u{201c}sudo phoswire install --learning --hours 8\u{201d}."),
                _ => ("Not connected", snap.error.as_deref().unwrap_or("")),
            };
            self.empty.set_title(title);
            self.empty.set_description(Some(text));
            self.stack.set_visible_child_name("empty");
        }
    }
}

impl Group {
    fn new() -> Group {
        let row = adw::ExpanderRow::new();
        let count = gtk::Label::new(None);
        count.add_css_class("dim-label");
        row.add_suffix(&count);
        Group { row, count, rows: Vec::new(), texts: Vec::new() }
    }

    fn update(&mut self, rule: &Rule, connections: &[Connection], names: &Resolver) {
        self.row.set_title(&glib_escape(&display_name(&rule.path)));
        self.row.set_subtitle(&glib_escape(&subtitle(rule)));
        let n = connections.len();
        self.count.set_label(&match n {
            0 => "no connections".to_string(),
            n => format!("{n} connection{}", plural(n)),
        });
        self.row.set_enable_expansion(n > 0);

        let texts: Vec<(String, String)> = connections.iter().map(|c| row_texts(c, names)).collect();
        if texts == self.texts {
            return;
        }
        for r in self.rows.drain(..) {
            self.row.remove(&r);
        }
        for (title, subtitle) in &texts {
            let r = adw::ActionRow::builder().title(glib_escape(title)).subtitle(glib_escape(subtitle)).build();
            r.add_css_class("property");
            self.row.add_row(&r);
            self.rows.push(r);
        }
        self.texts = texts;
    }
}

/// The full path, and how the rule came about.
fn subtitle(rule: &Rule) -> String {
    let how = match rule.source {
        Source::Manual => "added by hand",
        Source::Learned => "learned",
    };
    let inbound = if rule.inbound { ", accepts inbound connections" } else { "" };
    format!("{}  ({how}{inbound})", rule.path)
}

/// The other machine's name (or address, until it is known), and the rest.
fn row_texts(c: &Connection, names: &Resolver) -> (String, String) {
    let address = SocketAddr::new(c.remote, c.remote_port).to_string();
    let host = match names.get(c.remote) {
        Lookup::Found(name) => name,
        Lookup::Pending | Lookup::NoName => c.remote.to_string(),
    };
    let direction = if c.inbound { "\u{2190} inbound" } else { "\u{2192} outbound" };
    (host, format!("{address} \u{00b7} {} \u{00b7} {direction} \u{00b7} pid {}", c.state, c.pid))
}

/// Row titles and subtitles are Pango markup; paths and names are not.
fn glib_escape(s: &str) -> String {
    gtk::glib::markup_escape_text(s).to_string()
}
