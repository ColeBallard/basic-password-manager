//! Vault file access shared by the desktop window and the localhost web UI.
//!
//! The on-disk format is unchanged: `base64(salt)|iv:ciphertext;iv:ciphertext`
//! for current files, and `iv:ciphertext;...` with a static zero salt for
//! legacy files. Plaintext inside each ciphertext is the service name, a
//! newline, then `attribute : value` lines.

use crate::crypto::{self, PCrypt};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const FILE_NAME_VISIBLE: &str = "neddih.txt";
#[cfg(not(windows))]
const FILE_NAME_HIDDEN: &str = ".neddih.txt";

const INCORRECT_PASSWORD: &str = "Incorrect password. Please try again.";

/// One attribute/value pair, stored on disk as `attribute : value`.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct AttributeValue {
    pub attribute: String,
    pub value: String,
}

impl AttributeValue {
    pub fn has_text(&self) -> bool {
        !self.attribute.is_empty() && !self.value.is_empty()
    }

    pub fn to_string(&self) -> String {
        format!("{} : {}", self.attribute, self.value)
    }

    pub fn from_str(s: &str) -> Option<Self> {
        let (attr, val) = s.split_once(':')?;
        Some(Self {
            attribute: attr.trim().to_string(),
            value: val.trim().to_string(),
        })
    }
}

/// A service as shown in the browser before a value is revealed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicField {
    pub attribute: String,
    pub masked: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicService {
    pub name: String,
    pub fields: Vec<PublicField>,
}

/// Directory that holds the vault. This is the folder containing the executable.
pub fn data_dir() -> PathBuf {
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(dir) = exe_path.parent() {
            return dir.to_path_buf();
        }
    }
    PathBuf::from(".")
}

/// Path of the vault file, preferring the hidden name when one already exists.
pub fn default_vault_path() -> PathBuf {
    let dir = data_dir();

    #[cfg(windows)]
    {
        dir.join(FILE_NAME_VISIBLE)
    }

    #[cfg(not(windows))]
    {
        let hidden_path = dir.join(FILE_NAME_HIDDEN);
        let visible_path = dir.join(FILE_NAME_VISIBLE);
        if hidden_path.exists() {
            hidden_path
        } else if visible_path.exists() {
            visible_path
        } else {
            hidden_path
        }
    }
}

/// `salt|entries` for current files. Anything that does not look like a salt
/// prefix is returned unchanged so legacy vaults still open.
pub fn parse_file_content(content: &str) -> (Option<String>, String) {
    if let Some((salt, entries)) = content.split_once('|') {
        if salt.len() >= 20 && salt.len() <= 28 && !salt.contains(':') && !salt.contains(';') {
            return (Some(salt.to_string()), entries.to_string());
        }
    }
    (None, content.to_string())
}

pub fn build_file_content(salt: &str, entries: &str) -> String {
    format!("{salt}|{entries}")
}

fn timestamp() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format!("{}", duration.as_secs())
}

fn wipe_map(data: &mut BTreeMap<String, Vec<String>>) {
    let taken = std::mem::take(data);
    for (mut name, values) in taken {
        crypto::zeroize_string(&mut name);
        for mut value in values {
            crypto::zeroize_string(&mut value);
        }
    }
}

#[cfg(windows)]
fn set_hidden_attribute(path: &Path, hidden: bool) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    if !path.exists() {
        return;
    }

    let wide_path: Vec<u16> = OsStr::new(path)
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
            return;
        }

        let new_attrs = if hidden {
            current_attrs | FILE_ATTRIBUTE_HIDDEN
        } else {
            current_attrs & !FILE_ATTRIBUTE_HIDDEN
        };

        SetFileAttributesW(wide_path.as_ptr(), new_attrs);
    }
}

#[cfg(windows)]
fn hidden_attribute(path: &Path) -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    if !path.exists() {
        return false;
    }

    let wide_path: Vec<u16> = OsStr::new(path)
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

fn apply_hidden(path: &mut PathBuf, hidden: bool) {
    #[cfg(windows)]
    {
        set_hidden_attribute(path, hidden);
    }

    #[cfg(not(windows))]
    {
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        let hidden_path = dir.join(FILE_NAME_HIDDEN);
        let visible_path = dir.join(FILE_NAME_VISIBLE);

        if hidden {
            if visible_path.exists() && !hidden_path.exists() {
                let _ = fs::rename(&visible_path, &hidden_path);
            }
            *path = hidden_path;
        } else if hidden_path.exists() && !visible_path.exists() {
            let _ = fs::rename(&hidden_path, &visible_path);
            *path = visible_path;
        } else if visible_path.exists() {
            *path = visible_path;
        }
    }
}

fn path_is_hidden(path: &Path) -> bool {
    #[cfg(windows)]
    {
        hidden_attribute(path)
    }

    #[cfg(not(windows))]
    {
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        let hidden_path = dir.join(FILE_NAME_HIDDEN);
        let visible_path = dir.join(FILE_NAME_VISIBLE);
        if hidden_path.exists() {
            true
        } else if visible_path.exists() {
            false
        } else {
            true
        }
    }
}

struct Vault {
    path: PathBuf,
    pcrypt: PCrypt,
    secret_data: BTreeMap<String, Vec<String>>,
    current_salt: Option<String>,
    file_hidden: bool,
    unlocked: bool,
}

impl Vault {
    fn with_path(path: PathBuf) -> Self {
        Self {
            path,
            pcrypt: PCrypt::new(),
            secret_data: BTreeMap::new(),
            current_salt: None,
            file_hidden: false,
            unlocked: false,
        }
    }

    fn is_unlocked(&self) -> bool {
        self.unlocked && self.pcrypt.has_key()
    }

    fn lock_session(&mut self) {
        wipe_map(&mut self.secret_data);
        if let Some(salt) = self.current_salt.as_mut() {
            crypto::zeroize_string(salt);
        }
        self.current_salt = None;
        self.pcrypt.clear();
        self.unlocked = false;
    }

    fn any_entry_decrypts(&self, entries: &str) -> bool {
        for item in entries.split(';') {
            if let Some((iv, ct)) = item.split_once(':') {
                if self.pcrypt.decrypt_data(iv, ct).is_some() {
                    return true;
                }
            }
        }
        false
    }

    fn unlock(&mut self, password: &str) -> Result<(), String> {
        let file_content = fs::read_to_string(&self.path).unwrap_or_default();

        if !file_content.is_empty() {
            let (file_salt, entries) = parse_file_content(&file_content);
            if let Some(salt) = file_salt {
                self.pcrypt.set_salt(&salt);
                self.current_salt = Some(salt);
                self.pcrypt.derive_key(password);
                if !entries.is_empty() && !self.any_entry_decrypts(&entries) {
                    self.lock_session();
                    return Err(INCORRECT_PASSWORD.to_string());
                }
            } else {
                self.pcrypt.derive_key_legacy(password);
                if entries.is_empty() || !self.any_entry_decrypts(&entries) {
                    self.lock_session();
                    return Err(INCORRECT_PASSWORD.to_string());
                }
                self.migrate_legacy(&entries, password);
            }
        } else {
            let salt = self.pcrypt.generate_salt();
            self.current_salt = Some(salt);
            self.pcrypt.derive_key(password);
        }

        self.reload();
        self.unlocked = true;
        Ok(())
    }

    fn verify_password(&self, password: &str) -> bool {
        self.pcrypt.verify_pin(password)
    }

    /// Re-encrypt a legacy (zero-salt) vault with a random salt.
    fn migrate_legacy(&mut self, entries: &str, password: &str) {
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

        let salt = self.pcrypt.generate_salt();
        self.current_salt = Some(salt);
        self.pcrypt.derive_key(password);
        self.secret_data = decrypted_services;
        let _ = self.persist();
    }

    fn reload(&mut self) {
        if !self.pcrypt.has_key() {
            return;
        }

        let file_content = match fs::read_to_string(&self.path) {
            Ok(data) => data,
            Err(_) => {
                if let Some(ref salt) = self.current_salt {
                    let _ = fs::write(&self.path, build_file_content(salt, ""));
                } else {
                    let _ = fs::write(&self.path, "");
                }
                if self.file_hidden {
                    apply_hidden(&mut self.path, true);
                }
                return;
            }
        };

        if file_content.is_empty() {
            return;
        }

        let (_, entries) = parse_file_content(&file_content);
        if entries.is_empty() {
            return;
        }

        let mut loaded: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for item in entries.split(';') {
            if let Some((iv, ct)) = item.split_once(':') {
                if let Some(decrypted) = self.pcrypt.decrypt_data(iv, ct) {
                    let mut lines = decrypted.lines();
                    if let Some(service_name) = lines.next() {
                        let attributes: Vec<String> = lines.map(|s| s.to_string()).collect();
                        loaded.insert(service_name.to_string(), attributes);
                    }
                }
            }
        }

        wipe_map(&mut self.secret_data);
        self.secret_data = loaded;
    }

    fn encrypt_entry(&self, data: &[String]) -> Option<String> {
        let plain = data.join("\n");
        let (iv, ct) = self.pcrypt.encrypt_data(&plain)?;
        Some(format!("{iv}:{ct}"))
    }

    fn persist(&mut self) -> Result<(), String> {
        if !self.pcrypt.has_key() {
            return Err("Locked.".to_string());
        }

        let mut all_entries = Vec::new();
        for (service, attributes) in &self.secret_data {
            let mut data = vec![service.clone()];
            data.extend(attributes.clone());
            if let Some(entry) = self.encrypt_entry(&data) {
                all_entries.push(entry);
            }
        }

        let entries_str = all_entries.join(";");
        let file_content = if let Some(ref salt) = self.current_salt {
            build_file_content(salt, &entries_str)
        } else {
            entries_str
        };

        fs::write(&self.path, file_content)
            .map_err(|_| "Could not write the vault.".to_string())?;
        if self.file_hidden {
            apply_hidden(&mut self.path, true);
        }
        Ok(())
    }

    fn upsert(
        &mut self,
        name: &str,
        fields: &[AttributeValue],
        replacing: Option<&str>,
    ) -> Result<(), String> {
        if name.is_empty() {
            return Err("Service name cannot be empty.".to_string());
        }
        if fields.is_empty() || fields.iter().any(|field| !field.has_text()) {
            return Err("Cannot have empty fields.".to_string());
        }

        let mut next = self.secret_data.clone();
        if let Some(old) = replacing {
            next.remove(old);
        }
        let service_name = name.to_lowercase();
        let attributes: Vec<String> = fields.iter().map(AttributeValue::to_string).collect();
        next.insert(service_name, attributes);

        let previous = std::mem::replace(&mut self.secret_data, next);
        if let Err(err) = self.persist() {
            self.secret_data = previous;
            return Err(err);
        }
        let mut leftover = previous;
        wipe_map(&mut leftover);
        Ok(())
    }

    fn delete(&mut self, name: &str) -> Result<(), String> {
        if !self.secret_data.contains_key(name) {
            return Err("Service not found.".to_string());
        }
        let mut next = self.secret_data.clone();
        next.remove(name);
        let previous = std::mem::replace(&mut self.secret_data, next);
        if let Err(err) = self.persist() {
            self.secret_data = previous;
            return Err(err);
        }
        let mut leftover = previous;
        wipe_map(&mut leftover);
        Ok(())
    }

    fn import_plaintext(&mut self, imported: &BTreeMap<String, Vec<AttributeValue>>) {
        let existing_content = fs::read_to_string(&self.path).unwrap_or_default();
        let (existing_salt, mut existing_entries) = parse_file_content(&existing_content);
        let salt = existing_salt.or_else(|| self.current_salt.clone());

        for (service, attrs) in imported {
            if service.is_empty() {
                continue;
            }
            let mut data = vec![service.clone()];
            for attr in attrs {
                data.push(attr.to_string());
            }
            if let Some(entry) = self.encrypt_entry(&data) {
                if existing_entries.is_empty() {
                    existing_entries = entry;
                } else {
                    existing_entries = format!("{existing_entries};{entry}");
                }
            }
        }

        let new_content = if let Some(ref salt) = salt {
            build_file_content(salt, &existing_entries)
        } else {
            existing_entries
        };
        let _ = fs::write(&self.path, new_content);
        if self.file_hidden {
            apply_hidden(&mut self.path, true);
        }
        self.reload();
    }

    fn append_encrypted_from(&mut self, new_path: &Path) -> Option<String> {
        let original = fs::read_to_string(&self.path).ok()?;
        let new_content = fs::read_to_string(new_path).ok()?;

        let backup_stamp = timestamp();
        let backup_path = format!("{}_backup_{}.txt", self.path.display(), backup_stamp);
        let _ = fs::write(&backup_path, &original);

        let (original_salt, original_entries) = parse_file_content(&original);
        let (_, new_entries) = parse_file_content(&new_content);
        let salt = original_salt.or_else(|| self.current_salt.clone());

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
        let final_content = if let Some(ref salt) = salt {
            build_file_content(salt, &combined_str)
        } else {
            combined_str
        };
        let _ = fs::write(&self.path, final_content);
        if self.file_hidden {
            apply_hidden(&mut self.path, true);
        }
        self.reload();
        Some(format!("File appended and backed up as: {backup_path}"))
    }

    /// `Ok(None)` means the vault file could not be read, matching the desktop
    /// window, which returns to the list without changing the key in that case.
    fn change_master_password(&mut self, new_password: &str) -> Result<Option<String>, String> {
        if new_password.is_empty() {
            return Err("New password cannot be empty.".to_string());
        }

        let original = match fs::read_to_string(&self.path) {
            Ok(content) => content,
            Err(_) => return Ok(None),
        };
        let backup_path = format!(
            "{}_before_password_change_{}.txt",
            self.path.display(),
            timestamp()
        );
        let _ = fs::write(&backup_path, &original);

        let (mut old_key, mut old_salt) = self.pcrypt.key_material();
        let old_salt_text = self.current_salt.clone();
        let old_data = self.secret_data.clone();

        let new_salt = self.pcrypt.generate_salt();
        self.current_salt = Some(new_salt);
        self.pcrypt.derive_key(new_password);
        if let Err(err) = self.persist() {
            self.pcrypt.restore_key_material(old_key, old_salt);
            if let Some(key) = old_key.as_mut() {
                crypto::zeroize_bytes(key);
            }
            if let Some(salt) = old_salt.as_mut() {
                crypto::zeroize_bytes(salt);
            }
            self.current_salt = old_salt_text;
            self.secret_data = old_data;
            return Err(err);
        }

        if let Some(key) = old_key.as_mut() {
            crypto::zeroize_bytes(key);
        }
        if let Some(salt) = old_salt.as_mut() {
            crypto::zeroize_bytes(salt);
        }
        let mut leftover = old_data;
        wipe_map(&mut leftover);
        Ok(Some(format!(
            "Master password changed. Old file backed up as: {backup_path}"
        )))
    }

    fn masked_services(&self) -> Vec<PublicService> {
        self.secret_data
            .iter()
            .map(|(name, attributes)| PublicService {
                name: name.clone(),
                fields: attributes
                    .iter()
                    .map(|raw| {
                        if let Some((attribute, value)) = raw.split_once(':') {
                            let value = value.trim();
                            PublicField {
                                attribute: attribute.trim().to_string(),
                                masked: "*".repeat(value.len()),
                            }
                        } else {
                            PublicField {
                                attribute: raw.clone(),
                                masked: String::new(),
                            }
                        }
                    })
                    .collect(),
            })
            .collect()
    }

    #[cfg(test)]
    fn install_test_key(&mut self, key: [u8; 32]) {
        let salt = self.pcrypt.generate_salt();
        self.current_salt = Some(salt);
        self.pcrypt.set_raw_key(key);
        self.unlocked = true;
    }

    #[cfg(test)]
    fn load_test_key(&mut self, key: [u8; 32]) {
        let content = fs::read_to_string(&self.path).unwrap_or_default();
        let (salt, _) = parse_file_content(&content);
        let salt = salt.expect("vault file should have a salt prefix");
        assert!(self.pcrypt.set_salt(&salt));
        self.current_salt = Some(salt);
        self.pcrypt.set_raw_key(key);
        self.unlocked = true;
        self.reload();
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.lock_session();
    }
}

/// Desktop and browser access to one vault.
///
/// The browser must present the master password even when the desktop window
/// is already unlocked. Logging out of the browser keeps the desktop session,
/// and closing the desktop window keeps a browser session that is still
/// unlocked. Shutting the process down clears both.
pub struct Session {
    vault: Vault,
    desktop_unlocked: bool,
    web_unlocked: bool,
}

impl Session {
    pub fn open_default() -> Self {
        let path = default_vault_path();
        let mut session = Self::open_at(path);
        let hidden = path_is_hidden(&session.vault.path);
        session.vault.file_hidden = true;
        if !hidden {
            apply_hidden(&mut session.vault.path, true);
        }
        session
    }

    pub fn open_at(path: PathBuf) -> Self {
        Self {
            vault: Vault::with_path(path),
            desktop_unlocked: false,
            web_unlocked: false,
        }
    }

    pub fn unlock_desktop(&mut self, password: &str) -> Result<(), String> {
        if self.vault.is_unlocked() {
            if !self.vault.verify_password(password) {
                return Err(INCORRECT_PASSWORD.to_string());
            }
        } else {
            self.vault.unlock(password)?;
        }
        self.desktop_unlocked = true;
        Ok(())
    }

    pub fn unlock_web(&mut self, password: &str) -> Result<(), String> {
        if self.vault.is_unlocked() {
            if !self.vault.verify_password(password) {
                return Err(INCORRECT_PASSWORD.to_string());
            }
        } else {
            self.vault.unlock(password)?;
        }
        self.web_unlocked = true;
        Ok(())
    }

    pub fn import_plaintext(&mut self, data: &BTreeMap<String, Vec<AttributeValue>>) {
        if self.desktop_unlocked && self.vault.is_unlocked() {
            self.vault.import_plaintext(data);
        }
    }

    pub fn logout_web(&mut self) {
        self.web_unlocked = false;
        if !self.desktop_unlocked {
            self.vault.lock_session();
        }
    }

    pub fn logout_desktop(&mut self) {
        self.desktop_unlocked = false;
        if !self.web_unlocked {
            self.vault.lock_session();
        }
    }

    pub fn web_is_unlocked(&self) -> bool {
        self.web_unlocked && self.vault.is_unlocked()
    }

    pub fn file_is_hidden(&self) -> bool {
        self.vault.file_hidden
    }

    pub fn set_file_hidden(&mut self, hidden: bool) {
        self.vault.file_hidden = hidden;
        apply_hidden(&mut self.vault.path, hidden);
    }

    pub fn service_map(&self) -> BTreeMap<String, Vec<String>> {
        if !self.desktop_unlocked || !self.vault.is_unlocked() {
            return BTreeMap::new();
        }
        self.vault.secret_data.clone()
    }

    pub fn raw_attributes(&self, service: &str) -> Vec<String> {
        if !self.desktop_unlocked || !self.vault.is_unlocked() {
            return Vec::new();
        }
        self.vault
            .secret_data
            .get(service)
            .cloned()
            .unwrap_or_default()
    }

    pub fn upsert_desktop(
        &mut self,
        name: &str,
        fields: &[AttributeValue],
        replacing: Option<&str>,
    ) -> Result<(), String> {
        self.ensure(false)?;
        self.vault.upsert(name, fields, replacing)
    }

    pub fn delete_desktop(&mut self, name: &str) -> Result<(), String> {
        self.ensure(false)?;
        self.vault.delete(name)
    }

    pub fn append_encrypted_from(&mut self, path: &Path) -> Option<String> {
        if self.ensure(false).is_err() {
            return None;
        }
        self.vault.append_encrypted_from(path)
    }

    pub fn change_master_password_desktop(
        &mut self,
        new_password: &str,
        confirm: &str,
    ) -> Result<Option<String>, String> {
        self.ensure(false)?;
        if new_password != confirm {
            return Err("Passwords do not match.".to_string());
        }
        self.vault.change_master_password(new_password)
    }

    pub fn list_web(&self) -> Result<Vec<PublicService>, String> {
        self.ensure(true)?;
        Ok(self.vault.masked_services())
    }

    pub fn reveal_web(&self, service: &str, index: usize) -> Result<String, String> {
        self.ensure(true)?;
        let attributes = self
            .vault
            .secret_data
            .get(service)
            .ok_or_else(|| "Service not found.".to_string())?;
        let raw = attributes
            .get(index)
            .ok_or_else(|| "Field not found.".to_string())?;
        if let Some((_, value)) = raw.split_once(':') {
            Ok(value.trim().to_string())
        } else {
            Ok(raw.clone())
        }
    }

    pub fn fields_for_edit(&self, service: &str) -> Result<Vec<AttributeValue>, String> {
        self.ensure(true)?;
        let attributes = self
            .vault
            .secret_data
            .get(service)
            .ok_or_else(|| "Service not found.".to_string())?;
        Ok(attributes
            .iter()
            .filter_map(|raw| AttributeValue::from_str(raw))
            .collect())
    }

    pub fn upsert_web(
        &mut self,
        name: &str,
        fields: &[AttributeValue],
        replacing: Option<&str>,
    ) -> Result<(), String> {
        self.ensure(true)?;
        self.vault.upsert(name, fields, replacing)
    }

    pub fn delete_web(&mut self, name: &str) -> Result<(), String> {
        self.ensure(true)?;
        self.vault.delete(name)
    }

    pub fn change_master_password_web(
        &mut self,
        new_password: &str,
        confirm: &str,
    ) -> Result<Option<String>, String> {
        self.ensure(true)?;
        if new_password != confirm {
            return Err("Passwords do not match.".to_string());
        }
        self.vault.change_master_password(new_password)
    }

    fn ensure(&self, web: bool) -> Result<(), String> {
        let open = if web {
            self.web_unlocked
        } else {
            self.desktop_unlocked
        };
        if open && self.vault.is_unlocked() {
            Ok(())
        } else {
            Err("Locked.".to_string())
        }
    }

    #[cfg(test)]
    pub(crate) fn test_unlock_with_secret(&mut self, service: &str, attribute: &str, value: &str) {
        self.vault.install_test_key([9u8; 32]);
        self.desktop_unlocked = true;
        self.web_unlocked = true;
        self.upsert_desktop(
            service,
            &[AttributeValue {
                attribute: attribute.to_string(),
                value: value.to_string(),
            }],
            None,
        )
        .unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let mut path = std::env::temp_dir();
            path.push(format!("sdrowssap-{}-{nanos}-{n}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn field(attribute: &str, value: &str) -> AttributeValue {
        AttributeValue {
            attribute: attribute.to_string(),
            value: value.to_string(),
        }
    }

    #[test]
    fn parse_distinguishes_salted_files_from_legacy_files() {
        let (salt, entries) = parse_file_content("AAAAAAAAAAAAAAAAAAAAAA==|iv:ciphertext");
        assert_eq!(salt.as_deref(), Some("AAAAAAAAAAAAAAAAAAAAAA=="));
        assert_eq!(entries, "iv:ciphertext");

        let built = build_file_content(salt.as_deref().unwrap(), &entries);
        assert_eq!(built, "AAAAAAAAAAAAAAAAAAAAAA==|iv:ciphertext");

        let (salt, entries) = parse_file_content("ivvalue:ciphertext");
        assert!(salt.is_none());
        assert_eq!(entries, "ivvalue:ciphertext");

        // A short prefix is not a salt, and the whole line stays intact.
        let (salt, entries) = parse_file_content("short|rest");
        assert!(salt.is_none());
        assert_eq!(entries, "short|rest");
    }

    #[test]
    fn attribute_roundtrip_splits_on_the_first_colon() {
        let field = AttributeValue::from_str("url : https://example.com").unwrap();
        assert_eq!(field.attribute, "url");
        assert_eq!(field.value, "https://example.com");
        assert_eq!(field.to_string(), "url : https://example.com");
    }

    #[test]
    fn services_roundtrip_without_writing_plaintext() {
        let dir = TempDir::new();
        let path = dir.path().join("vault.txt");
        let mut session = Session::open_at(path.clone());
        session.test_unlock_with_secret("Email", "user", "ada");
        session
            .upsert_desktop(
                "Bank",
                &[field("password", "s3cret"), field("note", "door")],
                None,
            )
            .unwrap();

        let on_disk = fs::read_to_string(&path).unwrap();
        assert!(on_disk.contains('|'));
        assert!(!on_disk.contains("s3cret"));
        assert!(!on_disk.contains("ada"));
        let (salt, entries) = parse_file_content(&on_disk);
        assert!(salt.is_some());
        assert!(entries.contains(':'));

        let mut reopened = Session::open_at(path.clone());
        reopened.vault.load_test_key([9u8; 32]);
        reopened.desktop_unlocked = true;
        let map = reopened.service_map();
        assert_eq!(
            map.get("email").map(Vec::as_slice),
            Some(["user : ada".to_string()].as_slice())
        );
        assert!(map["bank"].iter().any(|line| line == "password : s3cret"));

        reopened
            .upsert_desktop("bank", &[field("password", "updated")], Some("bank"))
            .unwrap();
        reopened.delete_desktop("email").unwrap();

        let mut again = Session::open_at(path);
        again.vault.load_test_key([9u8; 32]);
        again.desktop_unlocked = true;
        let map = again.service_map();
        assert!(!map.contains_key("email"));
        assert_eq!(
            map.get("bank").map(Vec::as_slice),
            Some(["password : updated".to_string()].as_slice())
        );
        assert!(
            session
                .upsert_desktop("x", &[field("", "y")], None)
                .is_err()
        );
    }

    #[test]
    fn list_masks_values_and_reveal_returns_one_field() {
        let dir = TempDir::new();
        let mut session = Session::open_at(dir.path().join("vault.txt"));
        session.test_unlock_with_secret("mail", "password", "super-secret-value");
        let listed = session.list_web().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "mail");
        assert_eq!(listed[0].fields[0].attribute, "password");
        assert_eq!(
            listed[0].fields[0].masked,
            "*".repeat("super-secret-value".len())
        );
        assert!(!listed[0].fields[0].masked.contains("super"));
        assert_eq!(session.reveal_web("mail", 0).unwrap(), "super-secret-value");
        session.logout_web();
        session.logout_desktop();
        assert!(session.list_web().is_err());
        assert!(session.reveal_web("mail", 0).is_err());
    }

    #[test]
    fn wrong_master_password_does_not_change_the_file() {
        let dir = TempDir::new();
        let path = dir.path().join("neddih.txt");
        let mut session = Session::open_at(path.clone());
        session.unlock_desktop("horse-battery").unwrap();
        session
            .upsert_desktop("bank", &[field("pin", "1234")], None)
            .unwrap();
        let bytes = fs::read(&path).unwrap();
        drop(session);

        let mut locked = Session::open_at(path.clone());
        let err = locked.unlock_desktop("nope").unwrap_err();
        assert!(err.contains("Incorrect password"));
        assert_eq!(fs::read(&path).unwrap(), bytes);

        locked.unlock_desktop("horse-battery").unwrap();
        let map = locked.service_map();
        assert_eq!(map["bank"].as_slice(), ["pin : 1234".to_string()]);

        let message = locked
            .change_master_password_desktop("new-horse", "new-horse")
            .unwrap()
            .unwrap();
        assert!(message.contains("before_password_change"));
        drop(locked);

        let mut renamed = Session::open_at(path);
        assert!(renamed.unlock_desktop("horse-battery").is_err());
        renamed.unlock_desktop("new-horse").unwrap();
        assert_eq!(
            renamed.service_map()["bank"].as_slice(),
            ["pin : 1234".to_string()]
        );
    }

    #[test]
    fn legacy_vault_without_a_salt_still_opens() {
        let mut crypto = PCrypt::new();
        crypto.derive_key_legacy("legacy-password");
        let (iv, ciphertext) = crypto
            .encrypt_data("email\nuser : ada\npassword : hunter2")
            .unwrap();
        let dir = TempDir::new();
        let path = dir.path().join("legacy.txt");
        fs::write(&path, format!("{iv}:{ciphertext}")).unwrap();
        drop(crypto);

        let mut session = Session::open_at(path.clone());
        session.unlock_desktop("legacy-password").unwrap();
        let stored = fs::read_to_string(&path).unwrap();
        let (salt, _) = parse_file_content(&stored);
        assert!(
            salt.is_some(),
            "legacy file should be rewritten with a salt"
        );
        let map = session.service_map();
        assert_eq!(map["email"][0], "user : ada");
        assert_eq!(map["email"][1], "password : hunter2");
    }

    #[test]
    fn mismatched_new_passwords_do_not_derive_a_key() {
        let dir = TempDir::new();
        let mut session = Session::open_at(dir.path().join("vault.txt"));
        session.test_unlock_with_secret("mail", "password", "keep");
        let err = session
            .change_master_password_desktop("one", "two")
            .unwrap_err();
        assert!(err.contains("do not match"));
        assert_eq!(session.reveal_web("mail", 0).unwrap(), "keep");
    }
}
