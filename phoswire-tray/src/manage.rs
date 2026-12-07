//! The whitelist window: lists every rule, and lets an administrator remove
//! rules, switch inbound connections on or off, and add programs picked in
//! the usual file dialog.
//!
//! The window itself runs as the user, reading over the viewer socket.
//! Each change runs the `phoswire` command through `pkexec` (`control`),
//! so it can do no more than the command line, and nothing it shows can be
//! changed without an administrator's password.

use std::cell::RefCell;
use std::os::unix::fs::PermissionsExt;
use std::rc::Rc;

use adw::prelude::*;
use gtk::{gio, glib};

use phoswire::config::{self, Rule, Source};
use phoswire::patterns;

use crate::control::{self, Outcome};
use crate::snapshot::{self, display_name, plural};

pub struct ManageWindow {
    pub window: adw::ApplicationWindow,
    title: adw::WindowTitle,
    stack: gtk::Stack,
    rules: gtk::ListBox,
    builtin: gtk::ListBox,
    error: adw::StatusPage,
    rows: RefCell<Vec<gtk::Widget>>,
    /// Called after every change, so the rest of the tray looks again too.
    changed: Rc<dyn Fn()>,
}

impl ManageWindow {
    pub fn new(app: &adw::Application, changed: Rc<dyn Fn()>) -> Rc<Self> {
        let title = adw::WindowTitle::new("Whitelist", "");
        let header = adw::HeaderBar::new();
        header.set_title_widget(Some(&title));
        let add = gtk::Button::builder().label("Add program\u{2026}").css_classes(["suggested-action"]).build();
        header.pack_start(&add);

        let rules = boxed_list();
        let builtin = boxed_list();
        let page = gtk::Box::new(gtk::Orientation::Vertical, 6);
        page.append(&rules);
        let always = gtk::Label::builder()
            .label("Always allowed, for name lookups, DHCP and connectivity checks only")
            .xalign(0.0)
            .margin_top(18)
            .css_classes(["heading"])
            .build();
        page.append(&always);
        page.append(&builtin);
        let clamp = adw::Clamp::builder()
            .maximum_size(1100)
            .child(&page)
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
        let error = adw::StatusPage::builder().icon_name("dialog-warning-symbolic").title("Cannot read the whitelist").build();
        let stack = gtk::Stack::new();
        stack.add_named(&scroller, Some("list"));
        stack.add_named(&error, Some("error"));

        let view = adw::ToolbarView::new();
        view.add_top_bar(&header);
        view.set_content(Some(&stack));

        let window = adw::ApplicationWindow::builder()
            .application(app)
            .title("Phoswire \u{2014} whitelist")
            .icon_name(crate::APP_ID)
            .default_width(900)
            .default_height(620)
            .hide_on_close(true)
            .content(&view)
            .build();

        let this =
            Rc::new(ManageWindow { window, title, stack, rules, builtin, error, rows: RefCell::new(Vec::new()), changed });
        let w = Rc::downgrade(&this);
        add.connect_clicked(move |_| {
            if let Some(t) = w.upgrade() {
                glib::spawn_future_local(async move { t.add_programs().await });
            }
        });
        this
    }

    /// Reads the whitelist again and shows it.
    pub fn reload(self: &Rc<Self>) {
        let this = self.clone();
        glib::spawn_future_local(async move {
            let result = gio::spawn_blocking(snapshot::rules).await.unwrap_or_else(|_| Err("crashed".into()));
            this.show(result);
        });
    }

    fn show(self: &Rc<Self>, result: Result<(Vec<Rule>, Vec<String>), String>) {
        let (rules, builtin) = match result {
            Ok(r) => r,
            Err(e) => {
                self.error.set_description(Some(&e));
                self.stack.set_visible_child_name("error");
                self.title.set_subtitle("");
                return;
            }
        };
        self.stack.set_visible_child_name("list");
        self.title.set_subtitle(&format!("{} rule{}", rules.len(), plural(rules.len())));

        for row in self.rows.borrow_mut().drain(..) {
            if let Some(list) = row.parent().and_downcast::<gtk::ListBox>() {
                list.remove(&row);
            }
        }
        let mut rows = self.rows.borrow_mut();
        if rules.is_empty() {
            let row = adw::ActionRow::builder()
                .title("The whitelist is empty")
                .subtitle("No program may connect to other machines.")
                .build();
            self.rules.append(&row);
            rows.push(row.upcast());
        }
        for rule in &rules {
            let row = self.rule_row(rule);
            self.rules.append(&row);
            rows.push(row.upcast());
        }
        for b in &builtin {
            let row = adw::ActionRow::builder().title(escape(b)).build();
            self.builtin.append(&row);
            rows.push(row.upcast());
        }
    }

    fn rule_row(self: &Rc<Self>, rule: &Rule) -> adw::ActionRow {
        let row = adw::ActionRow::builder()
            .title(escape(&display_name(&rule.path)))
            .subtitle(escape(&format!("{}\n{}", rule.path, tags(rule))))
            .subtitle_lines(3)
            .build();

        let inbound = gtk::Switch::builder()
            .active(rule.inbound)
            .valign(gtk::Align::Center)
            .tooltip_text("Accept connections that other machines start (for servers)")
            .build();
        let inbound_label = gtk::Label::builder().label("Inbound").css_classes(["dim-label"]).build();
        row.add_suffix(&inbound_label);
        row.add_suffix(&inbound);
        let remove = gtk::Button::builder()
            .icon_name("user-trash-symbolic")
            .valign(gtk::Align::Center)
            .tooltip_text("Remove from the whitelist")
            .css_classes(["flat"])
            .build();
        row.add_suffix(&remove);

        let (w, path) = (Rc::downgrade(self), rule.path.clone());
        inbound.connect_state_set(move |_, on| {
            if let Some(t) = w.upgrade() {
                let flag = if on { "--inbound" } else { "--outbound-only" };
                let args = vec!["allow".to_string(), flag.to_string(), path.clone()];
                glib::spawn_future_local(async move { t.change(args).await });
            }
            // The switch shows the rule as it is, after the reload.
            glib::Propagation::Stop
        });
        let (w, path) = (Rc::downgrade(self), rule.path.clone());
        remove.connect_clicked(move |_| {
            if let Some(t) = w.upgrade() {
                let path = path.clone();
                glib::spawn_future_local(async move { t.remove(path).await });
            }
        });
        row
    }

    async fn remove(self: Rc<Self>, path: String) {
        let body = format!(
            "{path}\n\nIt will no longer be able to connect to other machines, unless it is learned again in learning mode."
        );
        if !self.confirm(&format!("Remove {}?", display_name(&path)), &body, "Remove", true).await {
            return;
        }
        self.change(vec!["remove".into(), path]).await;
    }

    /// Picks programs in the file dialog and whitelists them.
    async fn add_programs(self: Rc<Self>) {
        let dialog = gtk::FileDialog::builder().title("Add programs to the whitelist").modal(true).build();
        let Ok(files) = dialog.open_multiple_future(Some(&self.window)).await else { return };
        let mut paths = Vec::new();
        let mut not_programs = Vec::new();
        for file in files.iter::<gio::File>().flatten() {
            let Some(path) = file.path() else { continue };
            let executable = std::fs::metadata(&path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
            match executable {
                true => paths.push(path.to_string_lossy().into_owned()),
                false => not_programs.push(path.display().to_string()),
            }
        }
        if !not_programs.is_empty() {
            self.error_dialog("Not a program", &format!("These cannot be run, so there is nothing to allow:\n\n{}", not_programs.join("\n")));
        }
        // As on Windows: a rule trusts whatever is at the path, so warn
        // before trusting a path someone other than root can change.
        let unprotected: Vec<&String> = paths.iter().filter(|p| !config::path_protected(p)).collect();
        if !unprotected.is_empty() {
            let list: Vec<&str> = unprotected.iter().map(|p| p.as_str()).collect();
            let body = format!(
                "Users other than root can replace {}, and whatever they put there instead would be allowed too:\n\n{}",
                if unprotected.len() == 1 { "this program" } else { "these programs" },
                list.join("\n")
            );
            if !self.confirm("Allow anyway?", &body, "Allow", false).await {
                return;
            }
        }
        for path in paths {
            // Versioned paths become patterns on the service's side.
            if !self.change(vec!["allow".into(), path]).await {
                break;
            }
        }
    }

    /// Runs one change through pkexec, reports a failure, and reloads.
    /// False if it did not go through.
    async fn change(self: &Rc<Self>, args: Vec<String>) -> bool {
        let done = match control::run(args).await {
            Outcome::Done => true,
            Outcome::Cancelled => false,
            Outcome::Failed(e) => {
                self.error_dialog("The change failed", &e);
                false
            }
        };
        self.reload();
        (self.changed)();
        done
    }

    async fn confirm(&self, heading: &str, body: &str, yes: &str, destructive: bool) -> bool {
        let dialog = adw::AlertDialog::new(Some(heading), Some(body));
        dialog.add_responses(&[("cancel", "Cancel"), ("yes", yes)]);
        let look = if destructive { adw::ResponseAppearance::Destructive } else { adw::ResponseAppearance::Suggested };
        dialog.set_response_appearance("yes", look);
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");
        dialog.choose_future(Some(&self.window)).await == "yes"
    }

    fn error_dialog(&self, heading: &str, body: &str) {
        crate::error_dialog(Some(self.window.upcast_ref()), heading, body);
    }
}

fn boxed_list() -> gtk::ListBox {
    let list = gtk::ListBox::new();
    list.set_selection_mode(gtk::SelectionMode::None);
    list.add_css_class("boxed-list");
    list
}

/// How the rule came about, and what to know about it.
fn tags(rule: &Rule) -> String {
    let mut tags = vec![match rule.source {
        Source::Manual => "added by hand".to_string(),
        Source::Learned => "learned".to_string(),
    }];
    tags.push(crate::age(rule.added));
    if patterns::is_pattern(&rule.path) {
        tags.push("any version".into());
    } else if rule.exact {
        tags.push("this version only".into());
    }
    if !config::rule_protected(&rule.path) {
        tags.push("unprotected path".into());
    }
    tags.join(" \u{00b7} ")
}

fn escape(s: &str) -> String {
    glib::markup_escape_text(s).to_string()
}
