// Hide console window on Windows in release builds.
// `--web` and `--help` attach a console before printing the URL.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod crypto;
mod vault;
mod web;

use crate::vault::{AttributeValue, Session};
use arboard::Clipboard;
use eframe::egui;
use std::collections::BTreeMap;
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::Instant;

struct PasswordManagerApp {
    session: Arc<Mutex<Session>>,
    web: Option<web::RunningWeb>,

    screen: Screen,

    pin_input: String,
    imported: bool,
    imported_data: BTreeMap<String, Vec<AttributeValue>>,
    import_label: String,

    search_input: String,

    service_name_input: String,
    input_fields: Vec<AttributeValue>,
    editing_service: Option<String>,
    error_message: Option<String>,

    clipboard: Option<Clipboard>,
    toast_message: Option<(String, Instant)>,

    new_password_input: String,
    confirm_password_input: String,
    change_password_error: Option<String>,

    delete_confirm_service: Option<String>,
}

#[derive(PartialEq, Clone)]
enum Screen {
    Input,
    Search,
    Add,
    ChangeMasterPassword,
}

impl PasswordManagerApp {
    fn new(session: Arc<Mutex<Session>>) -> Self {
        Self {
            session,
            web: None,
            screen: Screen::Input,
            pin_input: String::new(),
            imported: false,
            imported_data: BTreeMap::new(),
            import_label: String::new(),
            search_input: String::new(),
            service_name_input: String::new(),
            input_fields: vec![AttributeValue::default()],
            editing_service: None,
            error_message: None,
            clipboard: Clipboard::new().ok(),
            toast_message: None,
            new_password_input: String::new(),
            confirm_password_input: String::new(),
            change_password_error: None,
            delete_confirm_service: None,
        }
    }

    fn with_session<T>(&self, f: impl FnOnce(&mut Session) -> T) -> T {
        let mut guard = self.session.lock().unwrap_or_else(|err| err.into_inner());
        f(&mut guard)
    }

    fn shutdown_all(&mut self) {
        if let Some(mut web) = self.web.take() {
            web.shutdown();
        }
        self.with_session(|session| {
            session.logout_desktop();
            session.logout_web();
        });
    }

    fn switch_to_search(&mut self) {
        self.screen = Screen::Search;
        self.clear_add_fields();
    }

    fn switch_to_add(&mut self) {
        self.screen = Screen::Add;
    }

    fn clear_add_fields(&mut self) {
        crypto::zeroize_string(&mut self.service_name_input);
        for field in &mut self.input_fields {
            crypto::zeroize_string(&mut field.attribute);
            crypto::zeroize_string(&mut field.value);
        }
        self.input_fields = vec![AttributeValue::default()];
        self.editing_service = None;
        self.error_message = None;
    }

    fn submit_input(&mut self) {
        let mut password = std::mem::take(&mut self.pin_input);
        let result = self.with_session(|session| session.unlock_desktop(&password));
        if result.is_ok() && self.imported && !self.imported_data.is_empty() {
            let mut imported = std::mem::take(&mut self.imported_data);
            self.imported = false;
            self.with_session(|session| session.import_plaintext(&imported));
            for values in imported.values_mut() {
                for field in values {
                    crypto::zeroize_string(&mut field.attribute);
                    crypto::zeroize_string(&mut field.value);
                }
            }
        }
        crypto::zeroize_string(&mut password);
        match result {
            Ok(()) => self.switch_to_search(),
            Err(err) => self.import_label = err,
        }
    }

    fn submit_add(&mut self) {
        let fields = self.input_fields.clone();
        let name = self.service_name_input.clone();
        let replacing = self.editing_service.clone();
        match self
            .with_session(|session| session.upsert_desktop(&name, &fields, replacing.as_deref()))
        {
            Ok(()) => self.switch_to_search(),
            Err(err) => self.error_message = Some(err),
        }
    }

    fn edit_service(&mut self, service_name: &str) {
        self.editing_service = Some(service_name.to_string());
        self.switch_to_add();
        self.service_name_input = service_name.to_string();
        self.input_fields.clear();

        for attr in self.with_session(|session| session.raw_attributes(service_name)) {
            if let Some(parsed) = AttributeValue::from_str(&attr) {
                self.input_fields.push(parsed);
            }
        }

        if self.input_fields.is_empty() {
            self.input_fields.push(AttributeValue::default());
        }
    }

    fn delete_service(&mut self, service_name: &str) {
        if self
            .with_session(|session| session.delete_desktop(service_name))
            .is_ok()
        {
            self.toast_message = Some((format!("Deleted '{service_name}'"), Instant::now()));
        }
    }

    fn import_from_file(&mut self) {
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("Text Files", &["txt"])
            .pick_file()
        {
            if let Ok(content) = fs::read_to_string(&path) {
                let mut data: BTreeMap<String, Vec<AttributeValue>> = BTreeMap::new();
                let mut current_service: Option<String> = None;

                for line in content.lines() {
                    let line = line.trim();
                    if line.contains(" - ") {
                        if let Some((field, attribute)) = line.split_once(" - ") {
                            if let Some(ref svc) = current_service {
                                data.entry(svc.clone()).or_default().push(AttributeValue {
                                    attribute: field.to_string(),
                                    value: attribute.to_string(),
                                });
                            }
                        }
                    } else if !line.is_empty() {
                        current_service = Some(line.to_string());
                        data.entry(line.to_string()).or_default();
                    }
                }

                self.imported = true;
                self.imported_data = data;
                self.import_label = "Choose a master password to access and store all of your passwords.\nPlease write this password down somewhere and don't lose it.".to_string();
            }
        }
    }

    fn append_encrypted_file(&mut self) {
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("Text Files", &["txt"])
            .pick_file()
        {
            if let Some(message) = self.with_session(|session| session.append_encrypted_from(&path))
            {
                self.toast_message = Some((message, Instant::now()));
            }
        }
    }

    fn switch_to_change_password(&mut self) {
        self.screen = Screen::ChangeMasterPassword;
        crypto::zeroize_string(&mut self.new_password_input);
        crypto::zeroize_string(&mut self.confirm_password_input);
        self.change_password_error = None;
    }

    fn submit_change_password(&mut self) {
        let mut new_password = std::mem::take(&mut self.new_password_input);
        let mut confirm = std::mem::take(&mut self.confirm_password_input);
        let result = self.with_session(|session| {
            session.change_master_password_desktop(&new_password, &confirm)
        });
        crypto::zeroize_string(&mut new_password);
        crypto::zeroize_string(&mut confirm);
        match result {
            Ok(message) => {
                if let Some(message) = message {
                    self.toast_message = Some((message, Instant::now()));
                }
                self.change_password_error = None;
                self.switch_to_search();
            }
            Err(err) => self.change_password_error = Some(err),
        }
    }

    fn copy_to_clipboard(&mut self, text: &str) {
        if let Some(ref mut clipboard) = self.clipboard {
            let _ = clipboard.set_text(text.to_string());
            self.toast_message = Some(("Value copied to clipboard.".to_string(), Instant::now()));
        }
    }

    /// Tools → Web UI. Starts the loopback server on first use and opens it.
    fn open_web_ui(&mut self) {
        if self.web.is_none() {
            match web::spawn(Arc::clone(&self.session)) {
                Ok(running) => {
                    let url = running.url.clone();
                    web::announce_url(&url);
                    let opened = web::open_browser(&url);
                    self.web = Some(running);
                    let message = if opened {
                        "Web UI opened in your browser.".to_string()
                    } else {
                        "Web UI is running. Open the URL shown below.".to_string()
                    };
                    self.toast_message = Some((message, Instant::now()));
                }
                Err(err) => {
                    self.toast_message =
                        Some((format!("Could not start web UI: {err}"), Instant::now()));
                }
            }
        } else if let Some(running) = &self.web {
            let url = running.url.clone();
            let opened = web::open_browser(&url);
            let message = if opened {
                "Web UI opened in your browser.".to_string()
            } else {
                "Web UI is already running. Open the URL shown below.".to_string()
            };
            self.toast_message = Some((message, Instant::now()));
        }
    }
}

impl Drop for PasswordManagerApp {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

impl eframe::App for PasswordManagerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some((ref msg, instant)) = self.toast_message {
            if instant.elapsed().as_secs() < 3 {
                egui::TopBottomPanel::bottom("toast").show(ctx, |ui| {
                    ui.label(msg);
                });
            } else {
                self.toast_message = None;
            }
        }

        egui::CentralPanel::default().show(ctx, |ui| match self.screen {
            Screen::Input => self.show_input_screen(ui),
            Screen::Search => self.show_search_screen(ui, ctx),
            Screen::Add => self.show_add_screen(ui),
            Screen::ChangeMasterPassword => self.show_change_password_screen(ui),
        });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.shutdown_all();
    }
}

impl PasswordManagerApp {
    fn show_input_screen(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("Import").clicked() {
                self.import_from_file();
            }
        });

        if !self.import_label.is_empty() {
            ui.label(&self.import_label);
        }

        ui.add_space(10.0);

        let response = ui.add(
            egui::TextEdit::singleline(&mut self.pin_input)
                .password(true)
                .hint_text("Master Password"),
        );

        if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            self.submit_input();
        }

        ui.add_space(5.0);

        ui.horizontal(|ui| {
            if ui.button("Go").clicked() {
                self.submit_input();
            }
        });
    }

    fn show_search_screen(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let file_hidden = self.with_session(|session| session.file_is_hidden());

        ui.horizontal_wrapped(|ui| {
            if ui.button("Add Service").clicked() {
                self.switch_to_add();
            }

            ui.menu_button("Tools", |ui| {
                if ui.button("Web UI").clicked() {
                    self.open_web_ui();
                    ui.close();
                }
                if ui.button("Append File").clicked() {
                    self.append_encrypted_file();
                    ui.close();
                }
                if ui.button("Change Master Password").clicked() {
                    self.switch_to_change_password();
                    ui.close();
                }

                let button_text = if file_hidden {
                    "Show File"
                } else {
                    "Hide File"
                };
                if ui.button(button_text).clicked() {
                    let hidden = self.with_session(|session| {
                        let next = !session.file_is_hidden();
                        session.set_file_hidden(next);
                        session.file_is_hidden()
                    });
                    let msg = if hidden {
                        "Data file is now hidden in File Explorer"
                    } else {
                        "Data file is now visible in File Explorer"
                    };
                    self.toast_message = Some((msg.to_string(), Instant::now()));
                    ui.close();
                }
            });
        });

        if let Some(url) = self.web.as_ref().map(|running| running.url.clone()) {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label("Web UI is running in this app. Closing the window stops it.");
                if ui.small_button("Copy URL").clicked() {
                    self.copy_to_clipboard(&url);
                }
            });
            ui.label(egui::RichText::new(&url).small());
        }

        ui.add_space(5.0);

        let search_response =
            ui.add(egui::TextEdit::singleline(&mut self.search_input).hint_text("Search..."));

        let enter_pressed =
            search_response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

        ui.add_space(5.0);

        if ui.button("Search").clicked() || enter_pressed {
            // Filtering happens while drawing the list.
        }

        ui.add_space(10.0);
        ui.separator();

        let secret_data = self.with_session(|session| session.service_map());
        let search_lower = self.search_input.to_lowercase();
        let services: Vec<String> = secret_data
            .keys()
            .filter(|service| {
                search_lower.is_empty() || service.to_lowercase().contains(&search_lower)
            })
            .cloned()
            .collect();

        let mut service_to_edit: Option<String> = None;
        let mut service_to_delete: Option<String> = None;
        let mut value_to_copy: Option<String> = None;

        egui::ScrollArea::vertical().show(ui, |ui| {
            for service in &services {
                ui.horizontal(|ui| {
                    ui.strong(service);
                    if ui.small_button("Edit").clicked() {
                        service_to_edit = Some(service.clone());
                    }
                    if ui.small_button("Delete").clicked() {
                        service_to_delete = Some(service.clone());
                    }
                });

                if let Some(attributes) = secret_data.get(service) {
                    for attr in attributes {
                        if let Some((name, value)) = attr.split_once(':') {
                            let masked = "*".repeat(value.trim().len());
                            let display = format!("    {}: {}", name.trim(), masked);

                            if ui
                                .add(egui::Label::new(&display).sense(egui::Sense::click()))
                                .clicked()
                            {
                                value_to_copy = Some(value.trim().to_string());
                            }
                        } else {
                            ui.label(format!("    {attr}"));
                        }
                    }
                }
                ui.add_space(5.0);
            }
        });

        if let Some(service) = service_to_edit {
            self.edit_service(&service);
        }
        if let Some(service) = service_to_delete {
            self.delete_confirm_service = Some(service);
        }
        if let Some(value) = value_to_copy {
            self.copy_to_clipboard(&value);
            ctx.request_repaint();
        }

        if let Some(service_name) = self.delete_confirm_service.clone() {
            egui::Window::new("Confirm Delete")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(format!("Are you sure you want to delete '{service_name}'?"));
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.button("Yes, Delete").clicked() {
                            self.delete_service(&service_name);
                            self.delete_confirm_service = None;
                        }
                        if ui.button("Cancel").clicked() {
                            self.delete_confirm_service = None;
                        }
                    });
                });
        }
    }

    fn show_add_screen(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("Back").clicked() {
                self.switch_to_search();
            }
        });

        if let Some(ref err) = self.error_message {
            ui.colored_label(egui::Color32::RED, err);
        }

        ui.add_space(10.0);

        ui.add(egui::TextEdit::singleline(&mut self.service_name_input).hint_text("Service Name"));

        ui.add_space(5.0);

        ui.horizontal(|ui| {
            if ui.button("Add Field").clicked() {
                self.input_fields.push(AttributeValue::default());
            }
            if ui.button("Remove Field").clicked() {
                if self.input_fields.len() > 1 {
                    self.input_fields.pop();
                } else {
                    self.error_message = Some("Cannot remove last field.".to_string());
                }
            }
            if ui.button("Submit").clicked() {
                self.submit_add();
            }
        });

        ui.add_space(10.0);

        for i in 0..self.input_fields.len() {
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.input_fields[i].attribute)
                        .hint_text("Attribute")
                        .desired_width(100.0),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.input_fields[i].value)
                        .hint_text("Value")
                        .desired_width(150.0),
                );
            });
        }
    }

    fn show_change_password_screen(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("Cancel").clicked() {
                crypto::zeroize_string(&mut self.new_password_input);
                crypto::zeroize_string(&mut self.confirm_password_input);
                self.change_password_error = None;
                self.switch_to_search();
            }
        });

        if let Some(ref err) = self.change_password_error {
            ui.colored_label(egui::Color32::RED, err);
        }

        ui.add_space(10.0);

        ui.label("Enter new master password:");
        ui.add(
            egui::TextEdit::singleline(&mut self.new_password_input)
                .password(true)
                .hint_text("New Password"),
        );

        ui.add_space(5.0);

        ui.label("Confirm new master password:");
        let confirm_response = ui.add(
            egui::TextEdit::singleline(&mut self.confirm_password_input)
                .password(true)
                .hint_text("Confirm Password"),
        );

        ui.add_space(10.0);

        let enter_pressed =
            confirm_response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

        if ui.button("Change Password").clicked() || enter_pressed {
            self.submit_change_password();
        }

        ui.add_space(10.0);
        ui.separator();
        ui.label("Warning: This will re-encrypt all your passwords with the new master password.");
        ui.label("The old encrypted file will be backed up with a timestamp.");
    }
}

fn load_icon() -> Option<egui::IconData> {
    let icon_bytes = include_bytes!("../assets/icon.ico");
    let image = image::load_from_memory(icon_bytes).ok()?;
    let rgba = image.to_rgba8();
    Some(egui::IconData {
        rgba: rgba.into_raw(),
        width: image.width(),
        height: image.height(),
    })
}

fn print_help() {
    println!(
        "\
sdrowssap — local password vault

Usage:
  sdrowssap            Open the desktop window
  sdrowssap --web      Serve the UI at http://127.0.0.1:<port>/s/<token>/
  sdrowssap --help     Show this help

In the desktop window, Tools → Web UI serves the same session in a browser.
The vault file next to the executable is unchanged."
    );
}

#[cfg(windows)]
fn attach_console() {
    unsafe {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn AttachConsole(dwProcessId: u32) -> i32;
            fn AllocConsole() -> i32;
        }
        const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
        if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
            AllocConsole();
        }
    }
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let help = args.iter().any(|arg| arg == "--help" || arg == "-h");
    let web_mode = args.iter().any(|arg| arg == "--web" || arg == "-w");
    let unknown = args
        .iter()
        .any(|arg| !matches!(arg.as_str(), "--help" | "-h" | "--web" | "-w"));

    #[cfg(windows)]
    if help || web_mode || unknown {
        attach_console();
    }

    if unknown {
        eprintln!("Unknown argument.");
        print_help();
        std::process::exit(2);
    }
    if help {
        print_help();
        return Ok(());
    }
    if web_mode {
        if let Err(err) = web::run_blocking() {
            eprintln!("Could not start the web UI: {err}");
            std::process::exit(1);
        }
        return Ok(());
    }

    run_desktop()
}

fn run_desktop() -> eframe::Result<()> {
    let session = Arc::new(Mutex::new(Session::open_default()));

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([300.0, 400.0])
        .with_min_inner_size([250.0, 200.0]);

    if let Some(icon) = load_icon() {
        viewport = viewport.with_icon(std::sync::Arc::new(icon));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "sdrowssap",
        options,
        Box::new(move |_cc| Ok(Box::new(PasswordManagerApp::new(session)))),
    )
}
