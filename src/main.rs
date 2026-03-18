// Hide console window on Windows in release builds
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod crypto;

use arboard::Clipboard;
use crypto::PCrypt;
use eframe::egui;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

const FILE_NAME_VISIBLE: &str = "neddih.txt";
#[cfg(not(windows))]
const FILE_NAME_HIDDEN: &str = ".neddih.txt";

/// Get the directory where the data file is stored
fn get_data_dir() -> PathBuf {
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(dir) = exe_path.parent() {
            return dir.to_path_buf();
        }
    }
    PathBuf::from(".")
}

/// Get the file path, finding whichever version exists (hidden or visible)
/// On Windows, always returns the visible filename (hiding is done via attribute)
/// On Unix, returns whichever file exists, preferring hidden if both exist
fn get_file_path() -> PathBuf {
    let dir = get_data_dir();

    #[cfg(windows)]
    {
        // On Windows, we always use the same filename (hidden via attribute)
        dir.join(FILE_NAME_VISIBLE)
    }

    #[cfg(not(windows))]
    {
        // On Unix, check which file exists
        let hidden_path = dir.join(FILE_NAME_HIDDEN);
        let visible_path = dir.join(FILE_NAME_VISIBLE);

        if hidden_path.exists() {
            hidden_path
        } else if visible_path.exists() {
            visible_path
        } else {
            // Default to hidden for new files
            hidden_path
        }
    }
}

/// Set or unset the hidden attribute on the data file
/// Windows: Uses file attribute
/// macOS/Linux: Renames file to/from dot-prefix
fn set_file_hidden(hidden: bool) {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::ffi::OsStr;

        let file_path = get_file_path();
        if !file_path.exists() {
            return;
        }

        // Convert path to wide string for Windows API
        let wide_path: Vec<u16> = OsStr::new(&file_path)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        unsafe {
            const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;

            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn GetFileAttributesW(lpFileName: *const u16) -> u32;
                fn SetFileAttributesW(lpFileName: *const u16, dwFileAttributes: u32) -> i32;
            }

            let current_attrs = GetFileAttributesW(wide_path.as_ptr());
            if current_attrs == u32::MAX {
                return; // Error getting attributes
            }

            let new_attrs = if hidden {
                current_attrs | FILE_ATTRIBUTE_HIDDEN
            } else {
                current_attrs & !FILE_ATTRIBUTE_HIDDEN
            };

            SetFileAttributesW(wide_path.as_ptr(), new_attrs);
        }
    }

    #[cfg(not(windows))]
    {
        // On Unix, rename the file to add/remove dot prefix
        let dir = get_data_dir();
        let hidden_path = dir.join(FILE_NAME_HIDDEN);
        let visible_path = dir.join(FILE_NAME_VISIBLE);

        if hidden {
            // Rename to hidden (add dot prefix)
            if visible_path.exists() && !hidden_path.exists() {
                let _ = fs::rename(&visible_path, &hidden_path);
            }
        } else {
            // Rename to visible (remove dot prefix)
            if hidden_path.exists() && !visible_path.exists() {
                let _ = fs::rename(&hidden_path, &visible_path);
            }
        }
    }
}

/// Check if the data file is currently hidden
/// Windows: Checks file attribute
/// macOS/Linux: Checks if filename starts with dot
fn is_file_hidden() -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::ffi::OsStr;

        let file_path = get_file_path();
        if !file_path.exists() {
            return false;
        }

        let wide_path: Vec<u16> = OsStr::new(&file_path)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        unsafe {
            const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;

            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn GetFileAttributesW(lpFileName: *const u16) -> u32;
            }

            let attrs = GetFileAttributesW(wide_path.as_ptr());
            if attrs == u32::MAX {
                return false;
            }

            (attrs & FILE_ATTRIBUTE_HIDDEN) != 0
        }
    }

    #[cfg(not(windows))]
    {
        // On Unix, check if the hidden version exists
        let dir = get_data_dir();
        let hidden_path = dir.join(FILE_NAME_HIDDEN);
        let visible_path = dir.join(FILE_NAME_VISIBLE);

        // If hidden file exists (and visible doesn't), it's hidden
        // If both exist, prefer hidden state
        // If neither exists, default to "will be hidden"
        if hidden_path.exists() {
            true
        } else if visible_path.exists() {
            false
        } else {
            true // Default for new files
        }
    }
}

#[derive(Default, Clone)]
struct AttributeValue {
    attribute: String,
    value: String,
}

impl AttributeValue {
    fn has_text(&self) -> bool {
        !self.attribute.is_empty() && !self.value.is_empty()
    }

    fn to_string(&self) -> String {
        format!("{} : {}", self.attribute, self.value)
    }

    fn from_str(s: &str) -> Option<Self> {
        let (attr, val) = s.split_once(':')?;
        Some(Self {
            attribute: attr.trim().to_string(),
            value: val.trim().to_string(),
        })
    }
}

#[derive(PartialEq, Clone)]
enum Screen {
    Input,
    Search,
    Add,
    ChangeMasterPassword,
}

struct PasswordManagerApp {
    screen: Screen,
    pcrypt: PCrypt,

    // Input screen state
    pin_input: String,
    imported: bool,
    imported_data: BTreeMap<String, Vec<AttributeValue>>,
    import_label: String,

    // Search screen state
    search_input: String,
    secret_data: BTreeMap<String, Vec<String>>,

    // Add screen state
    service_name_input: String,
    input_fields: Vec<AttributeValue>,
    editing_service: Option<String>,
    error_message: Option<String>,

    // Clipboard
    clipboard: Option<Clipboard>,
    toast_message: Option<(String, std::time::Instant)>,

    // Change master password state
    new_password_input: String,
    confirm_password_input: String,
    change_password_error: Option<String>,

    // File visibility state
    file_hidden: bool,

    // Delete confirmation state
    delete_confirm_service: Option<String>,

    // Salt for current file (stored in memory after reading from file)
    current_salt: Option<String>,
}

impl Default for PasswordManagerApp {
    fn default() -> Self {
        // Check current hidden state and ensure file is hidden by default
        let file_hidden = is_file_hidden();
        if !file_hidden {
            set_file_hidden(true);
        }

        Self {
            screen: Screen::Input,
            pcrypt: PCrypt::new(),
            pin_input: String::new(),
            imported: false,
            imported_data: BTreeMap::new(),
            import_label: String::new(),
            search_input: String::new(),
            secret_data: BTreeMap::new(),
            service_name_input: String::new(),
            input_fields: vec![AttributeValue::default()],
            editing_service: None,
            error_message: None,
            clipboard: Clipboard::new().ok(),
            toast_message: None,
            new_password_input: String::new(),
            confirm_password_input: String::new(),
            change_password_error: None,
            file_hidden: true, // Start hidden by default
            delete_confirm_service: None,
            current_salt: None,
        }
    }
}

impl PasswordManagerApp {
    fn new(_cc: &eframe::CreationContext<'_>) -> Self {
        Self::default()
    }

    fn switch_to_search(&mut self) {
        self.screen = Screen::Search;
        self.clear_add_fields();
    }

    fn switch_to_add(&mut self) {
        self.screen = Screen::Add;
    }

    fn clear_add_fields(&mut self) {
        self.service_name_input.clear();
        self.input_fields = vec![AttributeValue::default()];
        self.editing_service = None;
        self.error_message = None;
    }

    /// Parse file content to extract salt and entries
    /// Returns (salt_option, entries_string)
    /// New format: salt|entries
    /// Legacy format: entries (no salt prefix)
    fn parse_file_content(content: &str) -> (Option<String>, String) {
        if let Some((salt, entries)) = content.split_once('|') {
            // Check if this looks like a valid base64 salt (16 bytes = ~24 chars base64)
            // and not like an IV:ciphertext pair
            if salt.len() >= 20 && salt.len() <= 28 && !salt.contains(':') && !salt.contains(';') {
                return (Some(salt.to_string()), entries.to_string());
            }
        }
        // Legacy format - no salt
        (None, content.to_string())
    }

    /// Build file content with salt prefix
    fn build_file_content(salt: &str, entries: &str) -> String {
        format!("{}|{}", salt, entries)
    }

    fn submit_input(&mut self) {
        let file_path = get_file_path();
        let file_content = fs::read_to_string(&file_path).unwrap_or_default();

        // Check if file exists and has content
        let has_existing_data = !file_content.is_empty();

        if has_existing_data {
            // Parse file to check for salt
            let (file_salt, entries) = Self::parse_file_content(&file_content);

            if let Some(salt) = file_salt {
                // File has salt - use it
                self.pcrypt.set_salt(&salt);
                self.current_salt = Some(salt);
                self.pcrypt.derive_key(&self.pin_input);
            } else {
                // Legacy file without salt - try to decrypt with legacy key first
                self.pcrypt.derive_key_legacy(&self.pin_input);

                // Try to decrypt to verify password is correct
                let mut can_decrypt = false;
                for item in entries.split(';') {
                    if let Some((iv, ct)) = item.split_once(':') {
                        if self.pcrypt.decrypt_data(iv, ct).is_some() {
                            can_decrypt = true;
                            break;
                        }
                    }
                }

                if can_decrypt {
                    // Password is correct - migrate file to new format with random salt
                    self.migrate_legacy_file(&entries);
                }
            }
        } else {
            // New file - generate a salt
            let salt = self.pcrypt.generate_salt();
            self.current_salt = Some(salt);
            self.pcrypt.derive_key(&self.pin_input);
        }

        if self.imported && !self.imported_data.is_empty() {
            self.export_imported_data();
        }

        self.refresh_list();

        // Check if the file exists and has data but nothing was decrypted (wrong password)
        if let Ok(encrypted_data) = fs::read_to_string(&file_path) {
            let (_, entries) = Self::parse_file_content(&encrypted_data);
            if !entries.is_empty() && self.secret_data.is_empty() {
                // File has data but nothing was decrypted - wrong password
                self.import_label = "Incorrect password. Please try again.".to_string();
                self.pin_input.clear();
                self.current_salt = None;
                return;
            }
        }

        self.switch_to_search();
    }

    /// Migrate a legacy file (without salt) to new format (with salt)
    fn migrate_legacy_file(&mut self, entries: &str) {
        // First, decrypt all data with legacy key (already derived)
        let mut decrypted_services: BTreeMap<String, Vec<String>> = BTreeMap::new();

        for item in entries.split(';') {
            if let Some((iv, ct)) = item.split_once(':') {
                if let Some(decrypted) = self.pcrypt.decrypt_data(iv, ct) {
                    let mut lines = decrypted.lines();
                    if let Some(service_name) = lines.next() {
                        let attributes: Vec<String> = lines.map(|s| s.to_string()).collect();
                        decrypted_services.insert(service_name.to_string(), attributes);
                    }
                }
            }
        }

        // Generate new salt and re-derive key
        let salt = self.pcrypt.generate_salt();
        self.current_salt = Some(salt.clone());
        self.pcrypt.derive_key(&self.pin_input);

        // Re-encrypt all services with new key
        let mut new_entries = Vec::new();
        for (service, attributes) in &decrypted_services {
            let mut data = vec![service.clone()];
            data.extend(attributes.clone());
            if let Some(entry) = self.add_service(&data) {
                new_entries.push(entry);
            }
        }

        // Write new file format
        let new_content = Self::build_file_content(&salt, &new_entries.join(";"));
        let _ = fs::write(get_file_path(), new_content);

        // Re-apply hidden attribute
        if self.file_hidden {
            set_file_hidden(true);
        }
    }

    fn refresh_list(&mut self) {
        if !self.pcrypt.has_key() {
            return;
        }

        let file_path = get_file_path();
        let file_content = match fs::read_to_string(&file_path) {
            Ok(data) => data,
            Err(_) => {
                // Create empty file with salt
                if let Some(ref salt) = self.current_salt {
                    let _ = fs::write(&file_path, Self::build_file_content(salt, ""));
                } else {
                    let _ = fs::write(&file_path, "");
                }
                return;
            }
        };

        if file_content.is_empty() {
            return;
        }

        // Parse file content to get entries (skip salt if present)
        let (_, entries) = Self::parse_file_content(&file_content);

        if entries.is_empty() {
            return;
        }

        self.secret_data.clear();

        for item in entries.split(';') {
            if let Some((iv, ct)) = item.split_once(':') {
                if let Some(decrypted) = self.pcrypt.decrypt_data(iv, ct) {
                    let mut lines = decrypted.lines();
                    if let Some(service_name) = lines.next() {
                        let attributes: Vec<String> = lines.map(|s| s.to_string()).collect();
                        self.secret_data.insert(service_name.to_string(), attributes);
                    }
                }
            }
        }
    }

    fn add_service(&self, data: &[String]) -> Option<String> {
        let plain = data.join("\n");
        let (iv, ct) = self.pcrypt.encrypt_data(&plain)?;
        Some(format!("{}:{}", iv, ct))
    }

    fn write_all_services(&self) {
        let mut all_entries = Vec::new();
        for (service, attributes) in &self.secret_data {
            let mut data = vec![service.clone()];
            data.extend(attributes.clone());
            if let Some(entry) = self.add_service(&data) {
                all_entries.push(entry);
            }
        }

        // Build file content with salt prefix
        let entries_str = all_entries.join(";");
        let file_content = if let Some(ref salt) = self.current_salt {
            Self::build_file_content(salt, &entries_str)
        } else {
            entries_str
        };

        let _ = fs::write(get_file_path(), file_content);
        // Re-apply hidden attribute after writing (file write may reset it)
        if self.file_hidden {
            set_file_hidden(true);
        }
    }


    fn submit_add(&mut self) {
        if self.service_name_input.is_empty() {
            self.error_message = Some("Service name cannot be empty.".to_string());
            return;
        }

        for field in &self.input_fields {
            if !field.has_text() {
                self.error_message = Some("Cannot have empty fields.".to_string());
                return;
            }
        }

        self.error_message = None;

        // If editing, remove old service
        if let Some(ref old_service) = self.editing_service.take() {
            self.secret_data.remove(old_service);
        }

        // Build service data
        let service_name = self.service_name_input.to_lowercase();
        let mut data = vec![service_name.clone()];
        for field in &self.input_fields {
            data.push(field.to_string());
        }

        // Add to secret_data
        let attributes: Vec<String> = self.input_fields.iter().map(|f| f.to_string()).collect();
        self.secret_data.insert(service_name, attributes);

        // Write to file
        self.write_all_services();

        self.switch_to_search();
    }

    fn edit_service(&mut self, service_name: &str) {
        self.editing_service = Some(service_name.to_string());
        self.switch_to_add();

        self.service_name_input = service_name.to_string();
        self.input_fields.clear();

        if let Some(attributes) = self.secret_data.get(service_name) {
            for attr in attributes {
                if let Some(av) = AttributeValue::from_str(attr) {
                    self.input_fields.push(av);
                }
            }
        }

        if self.input_fields.is_empty() {
            self.input_fields.push(AttributeValue::default());
        }
    }

    fn delete_service(&mut self, service_name: &str) {
        self.secret_data.remove(service_name);
        self.write_all_services();
        self.toast_message = Some((format!("Deleted '{}'", service_name), std::time::Instant::now()));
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

    fn export_imported_data(&mut self) {
        let file_path = get_file_path();
        let existing_content = fs::read_to_string(&file_path).unwrap_or_default();
        let (existing_salt, mut existing_entries) = Self::parse_file_content(&existing_content);

        // Use existing salt or current salt
        let salt = existing_salt.or_else(|| self.current_salt.clone());

        for (service, attrs) in &self.imported_data {
            if service.is_empty() {
                continue;
            }
            let mut data = vec![service.clone()];
            for attr in attrs {
                data.push(attr.to_string());
            }
            if let Some(entry) = self.add_service(&data) {
                // Append entry to entries string
                if existing_entries.is_empty() {
                    existing_entries = entry;
                } else {
                    existing_entries = format!("{};{}", existing_entries, entry);
                }
            }
        }

        // Write with salt prefix
        let new_content = if let Some(ref s) = salt {
            Self::build_file_content(s, &existing_entries)
        } else {
            existing_entries
        };
        let _ = fs::write(&file_path, new_content);

        self.imported_data.clear();
        // Re-apply hidden attribute after writing
        if self.file_hidden {
            set_file_hidden(true);
        }
    }

    fn append_encrypted_file(&mut self) {
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("Text Files", &["txt"])
            .pick_file()
        {
            let file_path = get_file_path();
            if let (Ok(original), Ok(new_content)) = (
                fs::read_to_string(&file_path),
                fs::read_to_string(&path),
            ) {
                // Backup
                let timestamp = chrono_lite_timestamp();
                let backup_path = format!("{}_backup_{}.txt", file_path.display(), timestamp);
                let _ = fs::write(&backup_path, &original);

                // Parse both files to extract entries (skip salt)
                let (original_salt, original_entries) = Self::parse_file_content(&original);
                let (_, new_entries) = Self::parse_file_content(&new_content);

                // Use original salt or current salt
                let salt = original_salt.or_else(|| self.current_salt.clone());

                // Combine entries (semicolon-separated)
                let mut entries: std::collections::HashSet<String> = original_entries
                    .split(';')
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .collect();

                for entry in new_entries.split(';').filter(|s| !s.is_empty()) {
                    entries.insert(entry.to_string());
                }

                let combined: Vec<String> = entries.into_iter().collect();
                let combined_str = combined.join(";");

                // Write with salt prefix
                let final_content = if let Some(ref s) = salt {
                    Self::build_file_content(s, &combined_str)
                } else {
                    combined_str
                };
                let _ = fs::write(&file_path, final_content);

                // Re-apply hidden attribute after writing
                if self.file_hidden {
                    set_file_hidden(true);
                }

                self.refresh_list();
                self.toast_message = Some((
                    format!("File appended and backed up as: {}", backup_path),
                    std::time::Instant::now(),
                ));
            }
        }
    }

    fn switch_to_change_password(&mut self) {
        self.screen = Screen::ChangeMasterPassword;
        self.new_password_input.clear();
        self.confirm_password_input.clear();
        self.change_password_error = None;
    }

    fn submit_change_password(&mut self) {
        // Validate passwords match
        if self.new_password_input.is_empty() {
            self.change_password_error = Some("New password cannot be empty.".to_string());
            return;
        }

        if self.new_password_input != self.confirm_password_input {
            self.change_password_error = Some("Passwords do not match.".to_string());
            return;
        }

        // Backup the old encrypted file with timestamp
        let file_path = get_file_path();
        if let Ok(original) = fs::read_to_string(&file_path) {
            let timestamp = chrono_lite_timestamp();
            let backup_path = format!("{}_before_password_change_{}.txt", file_path.display(), timestamp);
            let _ = fs::write(&backup_path, &original);

            // Generate a new salt for the new password
            let new_salt = self.pcrypt.generate_salt();
            self.current_salt = Some(new_salt);

            // Update the key with the new password and new salt
            self.pcrypt.derive_key(&self.new_password_input);

            // Re-encrypt all data with the new key
            self.write_all_services();

            self.toast_message = Some((
                format!("Master password changed. Old file backed up as: {}", backup_path),
                std::time::Instant::now(),
            ));
        }

        // Clear fields and go back to search
        self.new_password_input.clear();
        self.confirm_password_input.clear();
        self.change_password_error = None;
        self.switch_to_search();
    }

    fn copy_to_clipboard(&mut self, text: &str) {
        if let Some(ref mut clipboard) = self.clipboard {
            let _ = clipboard.set_text(text.to_string());
            self.toast_message = Some(("Value copied to clipboard.".to_string(), std::time::Instant::now()));
        }
    }
}


fn chrono_lite_timestamp() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format!("{}", duration.as_secs())
}

impl eframe::App for PasswordManagerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Show toast if active
        if let Some((ref msg, instant)) = self.toast_message {
            if instant.elapsed().as_secs() < 3 {
                egui::TopBottomPanel::bottom("toast").show(ctx, |ui| {
                    ui.label(msg);
                });
            } else {
                self.toast_message = None;
            }
        }

        egui::CentralPanel::default().show(ctx, |ui| {
            match self.screen {
                Screen::Input => self.show_input_screen(ui),
                Screen::Search => self.show_search_screen(ui, ctx),
                Screen::Add => self.show_add_screen(ui),
                Screen::ChangeMasterPassword => self.show_change_password_screen(ui),
            }
        });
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
                .hint_text("Master Password")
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
        ui.horizontal_wrapped(|ui| {
            if ui.button("Add Service").clicked() {
                self.switch_to_add();
            }

            ui.menu_button("Tools", |ui| {
                if ui.button("Append File").clicked() {
                    self.append_encrypted_file();
                    ui.close();
                }
                if ui.button("Change Master Password").clicked() {
                    self.switch_to_change_password();
                    ui.close();
                }

                let button_text = if self.file_hidden { "Show File" } else { "Hide File" };
                if ui.button(button_text).clicked() {
                    self.file_hidden = !self.file_hidden;
                    set_file_hidden(self.file_hidden);
                    let msg = if self.file_hidden {
                        "Data file is now hidden in File Explorer"
                    } else {
                        "Data file is now visible in File Explorer"
                    };
                    self.toast_message = Some((msg.to_string(), std::time::Instant::now()));
                    ui.close();
                }
            });
        });

        ui.add_space(5.0);

        let search_response = ui.add(
            egui::TextEdit::singleline(&mut self.search_input)
                .hint_text("Search...")
        );

        let enter_pressed = search_response.lost_focus()
            && ui.input(|i| i.key_pressed(egui::Key::Enter));

        ui.add_space(5.0);

        if ui.button("Search").clicked() || enter_pressed {
            // Search is handled by filtering below
        }

        ui.add_space(10.0);
        ui.separator();

        // List services
        let search_lower = self.search_input.to_lowercase();
        let services: Vec<String> = self.secret_data.keys()
            .filter(|s| search_lower.is_empty() || s.to_lowercase().contains(&search_lower))
            .cloned()
            .collect();

        // We need to collect edits to avoid borrowing issues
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

                if let Some(attributes) = self.secret_data.get(service) {
                    for attr in attributes {
                        if let Some((name, value)) = attr.split_once(':') {
                            let masked = "*".repeat(value.trim().len());
                            let display = format!("    {}: {}", name.trim(), masked);

                            if ui.add(egui::Label::new(&display).sense(egui::Sense::click())).clicked() {
                                value_to_copy = Some(value.trim().to_string());
                            }
                        } else {
                            ui.label(format!("    {}", attr));
                        }
                    }
                }
                ui.add_space(5.0);
            }
        });

        // Handle deferred actions
        if let Some(svc) = service_to_edit {
            self.edit_service(&svc);
        }
        if let Some(svc) = service_to_delete {
            self.delete_confirm_service = Some(svc);
        }
        if let Some(val) = value_to_copy {
            self.copy_to_clipboard(&val);
            ctx.request_repaint();
        }

        // Show delete confirmation dialog
        if let Some(ref service_name) = self.delete_confirm_service.clone() {
            egui::Window::new("Confirm Delete")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(format!("Are you sure you want to delete '{}'?", service_name));
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.button("Yes, Delete").clicked() {
                            self.delete_service(&service_name.clone());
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

        ui.add(
            egui::TextEdit::singleline(&mut self.service_name_input)
                .hint_text("Service Name")
        );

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
                        .desired_width(100.0)
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.input_fields[i].value)
                        .hint_text("Value")
                        .desired_width(150.0)
                );
            });
        }
    }

    fn show_change_password_screen(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("Cancel").clicked() {
                self.new_password_input.clear();
                self.confirm_password_input.clear();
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
                .hint_text("New Password")
        );

        ui.add_space(5.0);

        ui.label("Confirm new master password:");
        let confirm_response = ui.add(
            egui::TextEdit::singleline(&mut self.confirm_password_input)
                .password(true)
                .hint_text("Confirm Password")
        );

        ui.add_space(10.0);

        let enter_pressed = confirm_response.lost_focus()
            && ui.input(|i| i.key_pressed(egui::Key::Enter));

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

fn main() -> eframe::Result<()> {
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
        Box::new(|cc| Ok(Box::new(PasswordManagerApp::new(cc)))),
    )
}