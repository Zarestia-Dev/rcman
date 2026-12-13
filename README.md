<p align="center">
  <img src="assets/rcman-social-preview.png" alt="rcman">
</p>


[![Crates.io](https://img.shields.io/crates/v/rcman.svg)](https://crates.io/crates/rcman)
[![Documentation](https://docs.rs/rcman/badge.svg)](https://docs.rs/rcman)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![CI](https://github.com/Zarestia-Dev/rcman/workflows/CI/badge.svg)](https://github.com/Zarestia-Dev/rcman/actions)
[![MSRV](https://img.shields.io/badge/MSRV-1.88-blue)](https://github.com/rust-lang/rust/releases/tag/1.88.0)

A generic, **framework-agnostic** Rust library for managing application settings with backup/restore, sub-settings, and credential management.

> **Built with modern Rust best practices** — Comprehensive test coverage, CI-enforced quality gates (fmt, clippy, cargo-deny), and production-ready error handling.

## Quick Links

- [📖 API Documentation](https://docs.rs/rcman)
- [📦 Crates.io](https://crates.io/crates/rcman)
- [💡 Examples](./examples)
- [📝 Changelog](./CHANGELOG.md)
- [🤝 Contributing](./CONTRIBUTING.md)

## Features

| Feature                 | Description                                              |
| ----------------------- | -------------------------------------------------------- |
| **Settings Management** | Load/save with rich schema metadata for UI rendering     |
| **Configuration Vault** | Password-locked AES-256-GCM + Argon2id encryption with auto-lock |
| **Sub-Settings**        | Per-entity configs (e.g., one JSON per remote)           |
| **Profiles**            | Multiple named configurations (work, personal, etc.)     |
| **Schema Migration**    | Lazy migration for transparent data upgrades             |
| **Backup & Restore**    | Encrypted ZIP backups with AES-256                       |
| **Secret Settings**     | Auto-routes secrets to OS keychain                       |
| **External Configs**    | Include external files/commands in backups               |
| **Env Var Overrides**   | Override settings via environment variables (Docker/K8s) |
| **Atomic Writes**       | Crash-safe file writes (temp file + rename)              |
| **Cross-Platform**      | Pure Rust - Windows, macOS, Linux, Android               |

---

## Installation

```bash
cargo add rcman
```

### Feature Flags

| Feature          | Description                       | Default? |
| ---------------- | --------------------------------- | -------- |
| `json`           | JSON storage                      | ✅       |
| `toml`           | TOML storage                      | ❌       |
| `yaml`           | YAML storage                      | ❌       |
| `sqlite`         | SQLite database storage           | ❌       |
| `vault`          | Password-locked AES-256-GCM + Argon2id configuration encryption | ❌ |
| `backup`         | Backup/restore (zip)              | ✅       |
| `derive`         | `#[derive(SettingsSchema)]` macro | ❌       |
| `keychain`       | OS keychain support               | ❌       |
| `encrypted-file` | AES-256 encrypted file            | ❌       |
| `profiles`       | Multiple named configurations     | ❌       |
| `hot-reload`     | File watcher based live reload    | ❌       |
| `full`           | All features                      | ❌       |

**Examples:**

```bash
# Default (settings + backup)
cargo add rcman

# Minimal (just settings, no backup)
cargo add rcman --no-default-features --features json

# With OS keychain support
cargo add rcman --features keychain

# With hot-reload
cargo add rcman --features hot-reload

# Everything
cargo add rcman --features full
```

---

## Quick Start

### Choosing Your API Pattern

rcman offers two primary patterns depending on your needs:

#### 🎯 Type-Safe Pattern (Recommended)

Best for: Applications with a defined schema and need compile-time safety.

```rust
use rcman::{SettingsManager, SettingsSchema, SettingMetadata, settings, IndexMap};
use serde::{Serialize, Deserialize};

#[derive(Default, Serialize, Deserialize)]
struct MySettings { theme: String }

impl SettingsSchema for MySettings {
    fn get_metadata() -> IndexMap<String, SettingMetadata> {
        settings! { "ui.theme" => SettingMetadata::text("dark").meta_str("label", "Theme") }
    }
}

let manager = SettingsManager::builder("my-app", "1.0.0")
    .with_schema::<MySettings>()
    .build()?;

// Type-safe access!
let settings: MySettings = manager.get_all()?;

// In-place atomic mutation with full struct autocomplete!
let updated = manager.update(|s| {
    s.theme = "light".to_string();
})?;
```

#### 🔧 Dynamic Pattern

Best for: Plugins, dynamic configs, or when schema is defined externally.

```rust
use rcman::SettingsManager;

let manager = SettingsManager::builder("my-app", "1.0.0").build()?;

// Runtime access via metadata map
let settings = manager.metadata()?;
```

> **📖 See [examples/basic_usage.rs](examples/basic_usage.rs) for a complete walkthrough**

---

## Core Concepts

### 1. Settings Schema with Builder Pattern

Define settings using the clean builder API:

```rust
use rcman::{settings, SettingsSchema, SettingMetadata, opt, IndexMap};
use serde::{Deserialize, Serialize};

// The struct mirrors the keys: "ui.dark_mode" is `ui.dark_mode`.
#[derive(Default, Serialize, Deserialize)]
struct AppSettings {
    ui: Ui,
    api: Api,
    network: Network,
}

#[derive(Default, Serialize, Deserialize)]
struct Ui {
    dark_mode: bool,
    language: String,
    font_size: u32,
}

#[derive(Default, Serialize, Deserialize)]
struct Api {
    key: String,
}

#[derive(Default, Serialize, Deserialize)]
struct Network {
    allowed_ips: Vec<String>,
}

impl SettingsSchema for AppSettings {
    fn get_metadata() -> IndexMap<String, SettingMetadata> {
        settings! {
            // Toggle setting
            "ui.dark_mode" => SettingMetadata::toggle(false)
                .meta_str("label", "Dark Mode")
                .meta_str("category", "appearance")
                .meta_num("order", 1),

            // Select with options
            "ui.language" => SettingMetadata::select("en", vec![
                opt("en", "English"),
                opt("tr", "Turkish"),
                opt("de", "German"),
            ])
                .meta_str("label", "Language"),

            // Whole number with range (`number()` for fractional values)
            "ui.font_size" => SettingMetadata::integer(14_u32)
                .meta_str("label", "Font Size")
                .min(8.0).max(32.0).step(1.0),

            // Secret (auto-stored in keychain!)
            "api.key" => SettingMetadata::text("")
                .meta_str("label", "API Key")
                .meta_str("input_type", "password")
                .secret(),

            // List of strings
            "network.allowed_ips" => SettingMetadata::list(&["127.0.0.1".to_string()])
                .meta_str("label", "Allowed IPs")
                .meta_str("description", "IP addresses allowed to connect")
                .meta_str("category", "network"),
        }
    }
}
```

### Available Constructors

| Constructor                | Description                  | Validates                  |
| -------------------------- | ---------------------------- | -------------------------- |
| `text(default)`            | Text input                   | Pattern, `min_length`/`max_length` |
| `number(default)`          | Number input (fractions)     | Min/max                    |
| `integer(default)`         | Whole-number input           | Whole number, min/max      |
| `toggle(default)`          | Boolean toggle               | Type (boolean)             |
| `select(default, options)` | Dropdown with options        | Valid option               |
| `list(default)`            | List of strings              | Type (array), `min_items`/`max_items`, reserved values |
| `object(default)`          | Untyped JSON object (`serde_json::Value`) | -             |
| `info(default)`            | Read-only display (any type) | -                          |

> **UI-only types** (password, color, path, file, textarea): Use `text()` with `.meta_str("input_type", "password")` for UI hints.

### Chainable Setters

**Constraints (validated):**

- `.min(value)` - Minimum value for numbers
- `.max(value)` - Maximum value for numbers
- `.step(value)` - Step increment for numbers
- `.pattern(regex)` - Regex pattern for text validation
- `.secret()` - Mark as secret (keychain storage)

**Metadata (UI hints only):**

- `.meta_str(key, value)` - Add custom string metadata (e.g., label, description, placeholder)
- `.meta_bool(key, value)` - Add custom boolean metadata (e.g., advanced, readonly)
- `.meta_num(key, value)` - Add custom number metadata (e.g., order, priority)

### 2. Using the Derive Macro (Recommended)

Instead of implementing `SettingsSchema` manually, use `#[derive(DeriveSettingsSchema)]` for maximum Developer Experience (DX):

```toml
rcman = { version = "0.2", features = ["derive"] }
```

```rust
use rcman::DeriveSettingsSchema;
use serde::{Deserialize, Serialize};

#[derive(Default, Serialize, Deserialize, DeriveSettingsSchema)]
#[schema(category = "general")]
struct GeneralSettings {
    /// Toggle desktop system tray integration.
    #[setting(label = "Enable Tray", description = "Show tray icon in system bar")]
    tray_enabled: bool,

    /// TCP port for incoming connections.
    #[setting(label = "Port", min = 1024, max = 65535)]
    port: u16,

    /// Application display theme.
    #[setting(label = "Theme", options(("light", "Light"), ("dark", "Dark")))]
    theme: String,
}

// 1. Compile-Time Key Constants (Zero Runtime Cost, Zero Typo Risk)
assert_eq!(GeneralSettings::PORT, "general.port");
assert_eq!(GeneralSettings::THEME, "general.theme");

// 2. Strongly-Typed In-Place Mutation
let manager = rcman::SettingsManager::builder("my-app", "1.0.0")
    .with_schema::<GeneralSettings>()
    .build()?;

manager.update(|s| {
    s.port = 9090;
    s.theme = "dark".to_string();
})?;

// 3. Snapshot accessors generated on the struct
let mut snapshot = manager.get_all()?;
let _ = snapshot.general_theme();
snapshot.set_general_theme("dark".to_string());

// 4. Manager accessors generated as <SchemaName>ManagerAccessors trait
manager.set_general_theme("light".to_string())?;
let theme = manager.general_theme()?;
```

#### 💡 Rich IDE IntelliSense & Documentation Cards

When you use `#[derive(DeriveSettingsSchema)]`, `rcman-derive` generates structured Markdown doc comments for `rust-analyzer` at compile-time. When hovering over constants (`GeneralSettings::PORT`) or methods in your IDE, a rich information card is displayed with zero runtime overhead:

```text
⚙️ Setting: general.port

TCP port for incoming connections.

- 🏷️ Label: Port
- 🔤 Type: u16
- 📏 Range: 1024 .. 65535
- 🔒 Security: Plaintext config file
```

#### 🔀 Tagged-Union `enum` Support

Polymorphic configs (such as action types or provider definitions) can derive `DeriveSettingsSchema` directly with `#[serde(tag = "...")]`:

```rust
#[derive(Debug, Clone, Serialize, Deserialize, DeriveSettingsSchema)]
#[serde(tag = "kind")]
pub enum AlertAction {
    #[serde(rename = "webhook")]
    #[setting(label = "Webhook")]
    Webhook(WebhookAction),

    #[serde(rename = "email")]
    #[setting(label = "Email")]
    Email(EmailAction),
}

// Automatically generates discriminant selection metadata and constants:
assert_eq!(AlertAction::WEBHOOK, "webhook");
assert_eq!(AlertAction::EMAIL, "email");
```

---

### 1.1 Storage Backends (JSON, TOML, YAML, SQLite)

`rcman` supports multiple storage backends to persist your configuration data. By default, it uses pretty-printed JSON. You can easily switch to TOML, YAML, or a SQLite database via the builder:

```rust
use rcman::{SettingsManager, JsonStorage, TomlStorage, YamlStorage, SqliteStorage};

// 1. JSON Storage (Default)
let manager = SettingsManager::builder("my-app", "1.0.0")
    .with_storage::<JsonStorage>()
    .build()?;

// 2. TOML Storage (requires `toml` feature)
let manager = SettingsManager::builder("my-app", "1.0.0")
    .with_storage::<TomlStorage>()
    .build()?;

// 3. YAML Storage (requires `yaml` feature)
let manager = SettingsManager::builder("my-app", "1.0.0")
    .with_storage::<YamlStorage>()
    .build()?;

// 4. SQLite Storage (requires `sqlite` feature)
// Stores settings in a single-row SQLite table (`rcman_settings`), providing
// transactional, atomic writes and high robustness.
let manager = SettingsManager::builder("my-app", "1.0.0")
    .with_storage::<SqliteStorage>()
    .build()?;

// 5. Custom Storage Instance (e.g., custom SQLite table name and row key)
let sqlite_storage = SqliteStorage::new()
    .with_table("app_settings")
    .with_key("main_config");

let manager = SettingsManager::builder("my-app", "1.0.0")
    .with_storage_instance(sqlite_storage)
    .build()?;
```

---

### 2. Sub-Settings

Per-entity configuration files (e.g., one config per "remote"):

```rust
use rcman::{SettingsManager, SubSettingsConfig};
use serde_json::json;

// Register sub-settings via builder
let manager = SettingsManager::builder("my-app", "1.0.0")
    .with_sub_settings(SubSettingsConfig::new("remotes"))  // Multi-file mode (e.g. remotes/s3.json)
    .with_sub_settings(SubSettingsConfig::singlefile("backends"))  // Single-file mode (e.g. backends.json)
    .with_sub_settings(SubSettingsConfig::table("servers"))  // SQLite Table mode (e.g. servers.db with table `servers`)
    .build()?;

// Access sub-settings
let remotes = manager.sub_settings("remotes")?;

// CRUD operations
remotes.set("gdrive", &json!({"type": "drive"}))?;
let gdrive_config = remotes.get::<serde_json::Value>("gdrive")?;
let all_remotes = remotes.list()?;
remotes.delete("onedrive")?;
```

### 3. Hot Reload (Optional Feature)

Enable hot reload when you want external file edits to refresh manager state.

```toml
rcman = { version = "0.2", features = ["hot-reload"] }
```

```rust,no_run
use rcman::{HotReloadBackend, HotReloadConfig, HotReloadRuntime, SettingsManager};
use std::sync::Arc;

# fn example() -> rcman::Result<()> {
let manager = Arc::new(
    SettingsManager::builder("my-app", "1.0.0")
        .with_hot_reload_config(HotReloadConfig {
            debounce_ms: 200,
            poll_interval_ms: 1000,
            backend: HotReloadBackend::Auto,
        })
        .build()?,
);

let mut runtime = HotReloadRuntime::start(Arc::clone(&manager), HotReloadConfig::default(), |event| {
    println!("hot-reload event: {event:?}");
})?;

// ... app runs
runtime.stop();
# Ok(())
# }
```

Notes:

- The watcher is OS-triggered by default (`HotReloadBackend::Auto`), with optional polling mode.
- Debounce prevents reload storms for bursty writes.
- The active main settings file and every registered sub-settings store are watched; profile switches are followed.
- A sub-settings change drops that store's cache and emits `HotReloadEvent::SubSettingsChanged { name }`.

Optional schema validation (same metadata model as main settings):

```rust
use rcman::{SettingMetadata, SettingsSchema, SubSettingsConfig, opt, settings, IndexMap};

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct RemoteSchema;

impl SettingsSchema for RemoteSchema {
    fn get_metadata() -> IndexMap<String, SettingMetadata> {
        settings! {
            "type" => SettingMetadata::select("drive", vec![
                opt("drive", "Drive"),
                opt("s3", "S3"),
            ]),
            "endpoint" => SettingMetadata::text("https://example.com").pattern(r"^https?://.+"),
        }
    }
}

let config = SubSettingsConfig::new("remotes").with_schema::<RemoteSchema>();
```

Secret fields in sub-settings are supported too. Mark a sub-field with `.secret()` in
the sub-settings schema, and with `.with_credentials()` enabled the value is stored in
credential storage (keychain/encrypted backend) instead of the sub-settings file payload.

**Storage Modes:**

| Mode                 | Files Created                            | Use Case                                  |
| -------------------- | ---------------------------------------- | ----------------------------------------- |
| Multi-file (default) | `remotes/gdrive.json`, `remotes/s3.json` | Large configs, many entities              |
| Single-file          | `backends.json`                          | Small collections, simpler file structure |

---

### 2.1 Profiles

Profiles let you maintain multiple named configurations. Enable with the `profiles` feature:

```bash
cargo add rcman --features profiles
```

#### Main Settings Profiles (App-Wide)

Enable profiles for your main `settings.json` to switch entire app configurations:

```rust
use rcman::SettingsManager;
use serde_json::json;

let manager = SettingsManager::builder("my-app", "1.0.0")
    .with_profiles()  // Enable profiles for main settings
    .build()?;

// Profile management for main settings
manager.create_profile("work")?;
manager.switch_profile("work")?;
manager.active_profile()?  // "work"

// All settings are now isolated per profile
manager.save_setting("ui", "theme", &json!("dark"))?;
```

**Directory structure:**

```text
my-app/
├── .profiles.json
└── profiles/
    ├── default/
    │   └── settings.json
    └── work/
        └── settings.json
```

#### Sub-Settings Profiles

Enable profiles for specific sub-settings (e.g., different remote configs):

```rust
use rcman::{SettingsManager, SubSettingsConfig};
use serde_json::json;

// Enable profiles only for remotes
let manager = SettingsManager::builder("my-app", "1.0.0")
    .with_sub_settings(SubSettingsConfig::new("remotes").with_profiles())
    .build()?;

let remotes = manager.sub_settings("remotes")?;

// Add data to default profile
remotes.set("personal-gdrive", &json!({"type": "drive"}))?;

// Create and switch to work profile
remotes.profiles()?.create("work")?;
remotes.switch_profile("work")?;  // Seamless switch

// Now operations use the work profile
remotes.set("company-drive", &json!({"type": "sharepoint"}))?;

// Profile management
let profiles = remotes.profiles()?;
profiles.list()?;                            // ["default", "work"]
profiles.duplicate("work", "work-backup")?;  // Copy a profile
profiles.rename("work-backup", "archived")?; // Rename
profiles.delete("archived")?;                // Delete (can't delete active)
```

**Directory structure:**

```text
remotes/
├── .profiles.json
└── profiles/
    ├── default/
    │   └── gdrive.json
    └── work/
        └── company-drive.json
```

---

### 3. Schema Migration

Automatically upgrade old data formats when loading settings:

```rust
use rcman::{SettingsManager, SubSettingsConfig};
use serde_json::json;

// Main settings migration
let manager = SettingsManager::builder("my-app", "2.0.0")
    .with_migrator(|mut value| {
        // Upgrade v1 -> v2: rename "color" to "theme"
        if let Some(obj) = value.as_object_mut() {
            if let Some(ui) = obj.get_mut("ui").and_then(|v| v.as_object_mut()) {
                if let Some(color) = ui.remove("color") {
                    ui.insert("theme".to_string(), color);
                }
            }
        }
        value
    })
    .build()?;

// Sub-settings migration (per-entry for multi-file mode)
let remotes_config = SubSettingsConfig::new("remotes")
    .with_migrator(|mut value| {
        // Add version field to each remote
        if let Some(obj) = value.as_object_mut() {
            if !obj.contains_key("version") {
                obj.insert("version".into(), json!(2));
            }
        }
        value
    });

// Sub-settings migration (whole-file for single-file mode)
let backends_config = SubSettingsConfig::singlefile("backends")
    .with_migrator(|mut value| {
        // Migrate all backends at once
        if let Some(obj) = value.as_object_mut() {
            for (_name, backend) in obj.iter_mut() {
                if let Some(b) = backend.as_object_mut() {
                    b.insert("migrated".into(), json!(true));
                }
            }
        }
        value
    });
```

**How it works:**

1. Migrator runs automatically on first load after app update
2. If data changes, it's immediately written back to disk
3. Subsequent loads skip migration (no performance impact)
4. **Multi-file mode**: Migrator runs per-entry (each remote.json)
5. **Single-file mode**: Migrator runs on whole file (all entries at once)

---

### 4. Secret Settings (Automatic Keychain Storage)

Settings marked with `.secret()` are automatically stored in the most secure backend available on the platform:

```rust
// 1. In your schema
"api.key" => SettingMetadata::text("")
    .meta_str("label", "API Key")
    .meta_str("input_type", "password")
    .secret(),

// 2. Configure the manager with your choice of credentials provider!
// Automatic environment variable resolution (Keychain + Encrypted File fallback)
let manager = SettingsManager::builder("my-app", "1.0.0")
    .with_env_credentials() // Resolves MY_APP_SECRET and MY_APP_SECRET_PATH (optional: if unset, keyring only, then memory)
    .build()?;

// Or read the master password from a specific file
let manager = SettingsManager::builder("my-app", "1.0.0")
    .with_file_credentials("/path/to/secret.key")
    .build()?;

// Or provide the password directly/programmatically
let manager = SettingsManager::builder("my-app", "1.0.0")
    .with_password_credentials("my-master-password")
    .build()?;

// 3. Usage - automatically routes to secure storage!
manager.save_setting("api", "key", &json!("sk-123"))?;
// → Stored in OS keychain or encrypted file
// → Default fallback path: config_dir/secrets.enc
// → Custom fallback path: From MY_APP_SECRET_PATH
```

#### Bidirectional Secret Migration

When you update your schema to transition a setting between normal and secret (e.g., adding `.secret()` to an existing setting, or removing it), `rcman` automatically and transparently migrates the setting's value:
- **Normal to Secret**: The value is moved from the settings file (e.g., `settings.json`) to the secure credential store on startup.
- **Secret to Normal**: The value is moved from the credential store back to the settings file.

A profile-scoped `__rcman_secrets__` index tracks credential names for migration and cleanup. Older configurations use a one-time fallback scan to create the index. Migration prunes confirmed missing credentials while retaining entries whose existence cannot be checked.

#### Three-Tier Security Hierarchy

Credential writes fall back to volatile memory when no persistent backend is reachable (for example Docker without a keyring or password). Managed settings writes use the first reachable persistent backend; if none is reachable, new secrets are held in memory with a warning and are lost on restart. Errors from a reachable backend, and removals when a persistent fallback is configured, are returned to the caller:

| Tier             | Backend             | Persistence | Use Case                                                      |
| :--------------- | :------------------ | :---------- | :------------------------------------------------------------ |
| **1. Primary**   | **OS Keychain**     | ✅ Yes      | Desktop/Mobile apps with native keyring support.              |
| **2. Fallback**  | **Encrypted File**  | ✅ Yes      | Headless servers, Docker, or limited permission environments. |
| **3. Emergency** | **Volatile Memory** | ❌ No       | In-memory safety net for runtime transient OS keyring drops.  |

- **In-Memory Safety Net (Write/Read-Through):** Successful write and read operations populate an in-process volatile safety net, ensuring secrets remain accessible during runtime if the OS keychain daemon temporarily disconnects or locks.
- **External Changes:** Reads check persistent backends before cached values. A confirmed absence invalidates a cached credential; cached values remain available during backend read failures. Writes accepted only in volatile memory remain readable even when persistent backends return no entry.
- **Recovery:** Writes retry the primary backend, and reads prefer a value in the persistent fallback over an older primary value. `is_volatile_active()` reports writes held only in memory, not ordinary cached credentials.

Secret removal follows the schema default: saving that default removes the credential and its tracking entry. `SubSettings::set` preserves omitted secret fields; explicitly pass the default to clear one. A nullable `null` is a stored value when the schema default differs from `null`. Low-level `CredentialManager::remove` returns backend deletion errors; `clear` retains tracking when cleanup fails so it can be retried.

#### Platform Support

- **macOS/iOS**: Apple Keychain (`apple-native-keyring-store`)
- **Windows**: Credential Manager (`windows-native-keyring-store`)
- **Linux**: Secret Service (`zbus-secret-service-keyring-store`, pure Rust: no `libdbus` is needed)
- **Android**: Android KeyStore & EncryptedSharedPreferences (`android-native-keyring-store`, requires `ndk_context`)
- **Cross-Platform Fallback**: AES-256-GCM (Argon2id KDF)

##### Android Keyring Initialization (`ndk_context`)

On Android, `rcman` uses `android-native-keyring-store` to interface with the native Android KeyStore and `SharedPreferences`. This backend requires `ndk_context` to access the JavaVM and Application Context.

Before `rcman` can access the native Android KeyStore, your Android application (or UI framework such as Tauri v2) must initialize `ndk_context`:

```rust
// Example: Initializing ndk_context in Tauri v2 (mobile main window startup)
#[cfg(target_os = "android")]
window.with_webview(|webview| {
    webview.jni_handle().exec(|env, context, _webview| {
        if let Ok(vm) = env.get_java_vm() {
            let vm_ptr = vm.get_java_vm_pointer() as *mut std::ffi::c_void;
            let context_ptr = context.as_raw() as *mut std::ffi::c_void;
            unsafe {
                ndk_context::initialize_android_context(vm_ptr, context_ptr);
            }
        }
    });
});
```

> [!NOTE]
> **Graceful Fallback Handling:** If `ndk_context` has not been initialized when `rcman` attempts to access secret settings, `rcman` detects that `ndk_context` is uninitialized and safely defers native KeyStore access. Secret operations will automatically fall back to the secondary persistent tier (Encrypted File) or volatile memory tier without crashing.

#### Master Password Resolution (`SecretPasswordSource`)

The secondary "Encrypted File" tier requires a master password. To avoid hardcoding, you can resolve it at runtime:

- `SecretPasswordSource::env("VAR_NAME")` or `SecretPasswordSource::Environment("VAR_NAME".into())`: Load from an environment variable.
- `SecretPasswordSource::file(path)` or `SecretPasswordSource::File(path)`: Read from a secure file (e.g., a Docker secret).
- `SecretPasswordSource::provided(string)` or `SecretPasswordSource::Provided(string)`: Manually provided by the user.

---

### 5. Backup & Restore

Create, analyze, and restore encrypted backups using the builder pattern:

```rust
use rcman::{BackupOptions, ExportType, RestoreOptions};

// Create full backup with builder pattern
let backup_path = manager.backup()
    .create(&BackupOptions::new()
        .output_dir("./backups")
        .password("backup_password")
        .note("Weekly backup")
        .filename_suffix("full"))  // Custom filename: app_timestamp_full.rcman
    ?;

// Full backup behavior:
// - Main settings: included
// - Registered sub-settings: included
// - Registered external configs: included (by default)

// Create partial backup (only specific sub-settings)
let remotes_backup = manager.backup()
    .create(&BackupOptions::new()
        .output_dir("./backups")
        .export_type(ExportType::SettingsOnly)
        .include_settings(false)  // Don't include main settings
        .include_sub_settings("remotes")  // Only backup remotes
        .filename_suffix("remotes"))  // Creates: app_timestamp_remotes.rcman
    ?;

// Create backup for specific profiles (requires `profiles` feature)
#[cfg(feature = "profiles")]
let profile_backup = manager.backup()
    .create(&BackupOptions::new()
        .output_dir("./backups")
        .include_profile("work") // Only backup 'work' profile
        .filename_suffix("work_only"))
    ?;

// Analyze a backup before restoring (inspect contents, check encryption)
let analysis = manager.backup().analyze(&backup_path)?;
println!("Encrypted: {}", analysis.requires_password);
println!("Valid: {}", analysis.is_valid);
println!("Created by app v{}", analysis.manifest.backup.app_version);
if !analysis.warnings.is_empty() {
    println!("Warnings: {:?}", analysis.warnings);
}

// Restore with builder pattern
manager.backup()
    .restore(&RestoreOptions::from_path(&backup_path)
        .password("backup_password")
        .overwrite(true))
    ?;

// Secret export policy examples
use rcman::SecretBackupPolicy;

// 1) Never include secrets (default)
let _redacted = manager.backup().create(
    &BackupOptions::new()
        .output_dir("./backups")
        .secret_policy(SecretBackupPolicy::Exclude),
)?;

// 2) Include only when backup is encrypted
let _safe = manager.backup().create(
    &BackupOptions::new()
        .output_dir("./backups")
        .password("backup_password")
        .secret_policy(SecretBackupPolicy::EncryptedOnly),
)?;

// 3) Always include secrets (plaintext if no backup password)
let _unsafe = manager.backup().create(
    &BackupOptions::new()
        .output_dir("./backups")
        .secret_policy(SecretBackupPolicy::Include),
)?;

// For non-full exports, explicitly select external configs by id
let _partial_with_external = manager.backup().create(
    &BackupOptions::new()
        .output_dir("./backups")
        .export_type(ExportType::SettingsOnly)
        .include_settings(false)
        .include_sub_settings("remotes")
        .include_external("external_cfg"),
)?;
```

`SecretBackupPolicy::EncryptedOnly` falls back to redacted export when no backup password is provided.
When credentials are enabled, restore also rehydrates secret values back into credential storage and redacts them in the restored settings file.

| Secret Policy   | Backup Password | Exported Secret Value       |
| --------------- | --------------- | --------------------------- |
| `Exclude`       | Yes / No        | Redacted (`null` / omitted) |
| `EncryptedOnly` | Yes             | Included                    |
| `EncryptedOnly` | No              | Redacted (`null` / omitted) |
| `Include`       | Yes / No        | Included                    |

#### Vaults, secrets, and portability

An enabled vault must be unlocked before export or restore. Managed settings are
exported as values after applying `SecretBackupPolicy`; their vault envelopes are
not copied into the archive. Set `BackupOptions::password` to encrypt the backup
independently of the vault password. Without it, exported values are unencrypted,
even when the source uses a vault.

Restore writes managed settings using the destination's storage backend and vault.
A destination vault may use a different password from the source. Secret fields
require a configured credential store and are routed there during restore.
External files, command output, and provider content are copied as supplied;
schema secret filtering and vault conversion do not apply to their contents.
Restore extracts archive entries into a temporary directory, including plaintext
entries from encrypted archives; this directory is cleaned up when the operation
returns. Older backups containing raw vault envelopes must be re-exported from
an unlocked source before restoring.

#### Restore failures and concurrent access

Restore validates selected payloads before modifying managed settings. If a managed
write fails, rcman attempts to restore previous files and credentials. A rollback
failure is reported along with the original error; recoverable snapshots are
retained. This does not provide crash recovery across multiple files.

External imports run after managed settings commit. An external import failure
returns an error explicitly stating that managed settings were restored; they are
not rolled back. Use `.dry_run(true)` to preview selected items, and inspect
`RestoreResult::has_conflicts()` for skipped or pending items.

During a managed backup snapshot or restore transaction, conflicting managed calls
on overlapping configuration directories or the same credential namespace return
`Error::Busy` immediately. Retry after the operation finishes. Unrelated managers
can continue working. Nested backup/restore on the same resources is rejected.
Direct backend access, other processes, and vault auto-lock are outside this
coordination, so callers must coordinate independent writers.

---

### 6. Default Value Behavior

When you save a setting that equals its default, rcman **removes it from storage**:

- **Regular settings**: Removed from JSON file
- **Secret settings**: Removed from keychain

This keeps files minimal and allows changing defaults in code to auto-apply to users.

```rust
// Save non-default value (stored). `set` takes the full key and any
// `Serialize` value; `save_setting("ui", "theme", &json!("dark"))` is equivalent.
manager.set("ui.theme", "dark")?;

// Save default value (removed from storage)
manager.set("ui.theme", "light")?;  // "light" is default

// Or use reset() / reset_setting() to explicitly reset
manager.reset("ui.theme")?;
```

---

### 7. Environment Variable Overrides

Override settings via environment variables for Docker/Kubernetes deployments:

```rust
// Enable with prefix
let config = SettingsConfig::builder("my-app", "1.0.0")
    .with_env_prefix("MYAPP")
    .build();
```

**Format:** `{PREFIX}_{CATEGORY}_{KEY}` (all uppercase; `-` and `.` become `_`)

| Setting Key     | Environment Variable       |
| --------------- | -------------------------- |
| `ui.theme`      | `MYAPP_UI_THEME=dark`      |
| `core.port`     | `MYAPP_CORE_PORT=9090`     |
| `general.debug` | `MYAPP_GENERAL_DEBUG=true` |

**Priority:** Env Var > Stored Value > Default

**Type Parsing** follows the setting's type:

- Toggle → `true`/`false`, `yes`/`no`, `on`/`off` or `1`/`0` (any case)
- Text → the variable as it is, so `8080` stays a string
- Select → the variable as a string when it is one of the options, otherwise as for the types below
- Number, list and object → JSON (`20`, `2.5`, `["a","b"]`)

A value that does not pass the setting's validation is ignored and logged once.
`save_all()` does not store a field that still holds the value of its override.

**UI Detection:**

`metadata()` marks a setting whose variable is set with `rcman::meta::ENV_OVERRIDE`, and names the variable of every setting a variable can override with `rcman::meta::ENV_VAR`, set or not. `manager.env_var_name("ui.theme")` returns the same name for one key; it returns `None` when no prefix is configured, the key is unknown, or the setting is a secret (see below).

```rust
let metadata = manager.metadata()?;
for (key, setting) in metadata {
    let variable = setting.get_meta_str(rcman::meta::ENV_VAR);
    if setting.get_meta_bool(rcman::meta::ENV_OVERRIDE).unwrap_or(false) {
        println!("🔒 {key} is overridden by {}", variable.unwrap_or("an env var"));
    }
}
```

> **Note:** Secret settings (stored in keychain) are NOT affected by env var overrides by default.
> To enable, use `.env_overrides_secrets(true)`:
>
> ```rust
> SettingsConfig::builder("my-app", "1.0.0")
>     .with_env_prefix("MYAPP")
>     .env_overrides_secrets(true)  // Allow MYAPP_API_KEY to override keychain
>     .build()
> ```

---

### 8. Change Callbacks (Semantics)

Register listeners through the event manager:

```rust
manager.events().on_change(|key, old, new| {
    println!("{key}: {old:?} -> {new:?}");
});

manager.events().watch("ui.theme", |_key, _old, new| {
    println!("Theme updated to {new:?}");
});
```

Callback emission rules:

- `save_setting(...)`: emits only when the effective value actually changes.
- `reset_setting(...)`: same behavior as `save_setting(...)` (no event for no-op reset).
- `reset_all()`: emits one callback per key that changed to default, and returns the same changes as `Vec<SettingChange>` (as does `save_all()`).
- `switch_profile(...)` (with `profiles`): emits callbacks for keys whose effective values differ between profiles.

This makes callback streams deterministic and avoids noise for no-op operations.

---

### 9. Configuration Locking & Vault (AES-256-GCM + Argon2id)

The `vault` feature encrypts managed settings on disk with AES-256-GCM and derives
the encryption key from a password using Argon2id. Files remain encrypted while
the manager is unlocked. Locking removes the active key, invalidates manager caches,
and makes managed settings reads and writes return `Error::ConfigLocked`.

```rust
use rcman::{SettingsManager, SettingsConfig};
use std::time::Duration;

let config = SettingsConfig::builder("my-app", "1.0.0")
    .with_vault()
    .with_vault_password("master_password")
    .with_vault_lock_timeout(Duration::from_secs(300)) // Auto-lock after 5 min inactivity
    .build();

let manager = SettingsManager::new(config)?;

// Read the merged settings as JSON; schema defaults apply when a schema is registered.
let settings = manager.get_all_data()?;
assert!(settings.is_object());
assert!(manager.config().vault_password.is_none());

// Lock explicitly on demand (key is zeroized from memory)
manager.lock()?;
assert!(manager.is_locked());

// Attempting access while locked fails safely
let err = manager.get_all_data().unwrap_err();
assert!(err.is_locked());

// Unlock again
manager.unlock("master_password")?;
assert!(!manager.is_locked());

// Dynamic management
manager.change_vault_password("master_password", "new_password")?;
manager.disable_vault("new_password")?; // Decrypt back to plaintext
manager.enable_vault("new_password")?;  // Encrypt to vault envelope
```

For an existing application, register all sub-settings before calling
`enable_vault(password)`. The migration covers both single-file and multi-file
stores, SQLite table stores, and their profiles. `.with_vault()` enables startup
checks without requiring a password. Existing metadata is detected automatically;
provide `.with_vault_password(password)` to unlock it, or create a new vault on
first startup. A startup password also enables vault handling. Without metadata
or a password, plaintext settings remain usable.

For headless startup, use the same password-source type as credential storage:

```rust
use rcman::{SecretPasswordSource, SettingsManager, SubSettingsConfig};

let manager = SettingsManager::builder("my-app", "1.0.0")
    .with_sub_settings(SubSettingsConfig::singlefile("connections"))
    .with_vault()
    .with_vault_password_source(SecretPasswordSource::file("/run/secrets/vault"))
    .build()?;
```

Password sources are read during `build()`; missing or empty passwords fail
construction. Vault password files strip
trailing CR/LF characters while preserving spaces. The startup password is consumed
and zeroized during manager construction; `manager.config().vault_password` is
`None`, including while unlocked. Copies held by the caller, environment variables,
and password files remain under the application's control.

Vault identity, salt, KDF parameters, timeout, and an encrypted password verifier
live in `config_dir/.rcman-vault.json`, outside profile directories. Main settings
are optional; a vault containing only sub-settings or no settings can be reopened,
locked, and unlocked. Empty profiles do not create placeholder settings files.

Timeout changes require an unlocked vault and are persisted before updating the
running timer. Applications
should serialize vault migrations with settings edits; migration rollback handles
reported write failures but is not a crash-atomic transaction across files.

Registered encrypted files without metadata return `VaultNotFound`; damaged
metadata returns `InvalidVaultMetadata`. Password or metadata authentication failure
returns `VaultUnlockFailed`, since those causes cannot be distinguished cryptographically.
Unlocked startup, reads, and writes reject inserted plaintext and foreign encrypted
files. Locked startup checks registered data on unlock. Files from another vault
return `VaultMismatch`, even when both vaults use the same password. Authentication
failure under the active key returns `VaultDataAuthenticationFailed` with the
file/row. Offending files are preserved. Required secret migration completes before
unlock reports success, without changing active profiles or emitting profile switches.

Vault envelopes authenticate their headers and relative file/row identities.
Their `context` is an object such as `{"path":"remotes/primary.json"}`;
SQLite contexts also include an `entry` identifying the table and row. Inactivity
timeout is stored only in root metadata. `config().vault_requested` records the
startup option; `is_vault_enabled()` reports whether encryption is active.
Profile duplication and renaming re-encrypt data for the destination identity.
Enabling profiles on existing flat sub-settings (single-file or multi-file, default
migrator) re-encrypts them into the `default` profile; while the vault is locked the
flat data is left untouched and the migration completes on unlock. Other layout
changes (custom migrators, SQLite tables, main-settings profiles, `rollback_to_flat`)
require disabling the vault first. Moving the entire configuration directory
preserves relative identities. Managed
filenames must be valid UTF-8. Replaying an older envelope at the same identity
is outside the vault's guarantees. Replacing all metadata and data produces a
valid cloned vault; detecting that requires identity pinned outside this directory.

Auto-lock cannot discard migration keys before rollback completes. SQLite
migration scrubs freed database pages and truncates WAL history; readers that
prevent cleanup cause an error. This does not erase external backups or deleted
filesystem blocks. Argon2 inputs are validated before derivation and limited to
256 MiB, 10 passes, and 16 lanes.

- **Boot Detection**: rcman automatically detects root vault metadata at startup and boots into a locked state if no password is provided.
- **Sub-Settings Inheritance**: Registered sub-settings (e.g. per-entity remote files) automatically inherit vault encryption when enabled on the manager.
- **Inactivity Timeout**: Optional auto-lock timeout wipes the active key and blocks settings access when idle.
- **Memory Handling**: The active key buffer is zeroized upon locking or dropping. Values already returned to callers are not erased by locking.
- **Configurable KDF Presets**: Tailor Argon2id key derivation to your platform and use case:
  - `Argon2Preset::Standard`: 19 MiB, 2 passes, 1 lane (default).
  - `Argon2Preset::Fast`: 64 KiB, 1 pass, 1 lane (for tests and demos, not production data).
  - `Argon2Preset::Mobile`: 8 MiB, 1 pass, 1 lane (lower memory cost for constrained devices).
  - `Argon2Preset::HighSecurity`: 64 MiB, 3 passes, 4 lanes (higher derivation cost).
  - Custom: `builder.with_vault_kdf_params(Argon2Params::new(m_cost, t_cost, p_cost))`.
- **Envelope Stored Parameters**: KDF parameters are serialized directly into the on-disk `VaultEnvelope` (`kdf_params`), ensuring envelopes created with custom or fast profiles unlock seamlessly without manual client reconfiguration.

---

## Migration & Schema Evolution

rcman supports transparent schema migration for evolving your settings over time without breaking existing user configs.

### How Migration Works

Migrations run **lazily** on first settings load. If the migrator returns a modified value, rcman automatically saves the upgraded config.

### Basic Migration Example

```rust
use rcman::SettingsConfig;
use serde_json::Value;

let config = SettingsConfig::builder("my-app", "2.0.0")
    .with_migrator(|mut value| {
        // Runs once on load if config exists
        if let Some(obj) = value.as_object_mut() {
            // Example: Rename field
            if let Some(ui) = obj.get_mut("ui").and_then(|v| v.as_object_mut()) {
                if let Some(old_field) = ui.remove("color") {
                    ui.insert("theme".to_string(), old_field);
                }
            }

            // Example: Add new field with default
            if !obj.contains_key("features") {
                obj.insert("features".to_string(), serde_json::json!({
                    "telemetry": false
                }));
            }
        }
        value  // Return modified value
    })
    .build();
```

### Common Migration Patterns

#### 1. Renaming Settings

```rust
.with_migrator(|mut value| {
    if let Some(obj) = value.as_object_mut() {
        // Rename "network.timeout_ms" → "network.request_timeout"
        if let Some(net) = obj.get_mut("network").and_then(|v| v.as_object_mut()) {
            if let Some(timeout) = net.remove("timeout_ms") {
                net.insert("request_timeout".to_string(), timeout);
            }
        }
    }
    value
})
```

#### 2. Adding New Settings with Defaults

```rust
.with_migrator(|mut value| {
    if let Some(obj) = value.as_object_mut() {
        // Add new category if missing
        if !obj.contains_key("experimental") {
            obj.insert("experimental".to_string(), serde_json::json!({
                "beta_features": false,
                "debug_mode": false
            }));
        }
    }
    value
})
```

#### 3. Type Conversions

```rust
.with_migrator(|mut value| {
    if let Some(obj) = value.as_object_mut() {
        // Convert port from string to number
        if let Some(port) = obj.get("server").and_then(|v| v.get("port")) {
            if let Some(port_str) = port.as_str() {
                if let Ok(port_num) = port_str.parse::<u16>() {
                    obj.get_mut("server")
                        .and_then(|v| v.as_object_mut())
                        .map(|server| {
                            server.insert("port".to_string(), serde_json::json!(port_num));
                        });
                }
            }
        }
    }
    value
})
```

#### 4. Multi-Version Migrations

```rust
.with_migrator(|mut value| {
    // Check current schema version
    let version = value.get("_schema_version")
        .and_then(|v| v.as_u64())
        .unwrap_or(1);

    if version < 2 {
        // Migrate v1 → v2
        if let Some(obj) = value.as_object_mut() {
            // ... migration logic ...
            obj.insert("_schema_version".to_string(), serde_json::json!(2));
        }
    }

    if version < 3 {
        // Migrate v2 → v3
        if let Some(obj) = value.as_object_mut() {
            // ... migration logic ...
            obj.insert("_schema_version".to_string(), serde_json::json!(3));
        }
    }

    value
})
```

### Profile-Specific Migrations

When using profiles, you can migrate all profiles automatically:

```rust
let config = SettingsConfig::builder("my-app", "2.0.0")
    .with_profiles()  // Applies main migrator to all profiles when profiles are enabled
    .with_migrator(|mut value| {
        // This runs for main settings AND all profiles
        // ... migration logic ...
        value
    })
    .build();
```

### Testing Migrations

Always test your migrations with real user data:

```rust
#[test]
fn test_migration_v1_to_v2() {
    use serde_json::json;

    // Old format
    let old_config = json!({
        "ui": { "color": "dark" }
    });

    // Apply migration
    let migrator = |mut value: Value| {
        if let Some(obj) = value.as_object_mut() {
            if let Some(ui) = obj.get_mut("ui").and_then(|v| v.as_object_mut()) {
                if let Some(color) = ui.remove("color") {
                    ui.insert("theme".to_string(), color);
                }
            }
        }
        value
    };

    let new_config = migrator(old_config);

    // Verify
    assert_eq!(new_config["ui"]["theme"], "dark");
    assert!(new_config["ui"].get("color").is_none());
}
```

### Migration Best Practices

1. **Never delete data** - Rename or move instead
2. **Version your schema** - Use `_schema_version` field to track changes
3. **Test with real data** - Use copies of actual user configs
4. **Document breaking changes** - In CHANGELOG.md and migration comments
5. **Keep migrations forever** - Users might upgrade from any version
6. **One-way only** - Don't try to support downgrade paths
7. **Fail gracefully** - Log errors, don't crash on migration failure

### Migration Logging

```rust
.with_migrator(|mut value| {
    log::info!("Running schema migration to v2.0.0");

    // ... migration logic ...

    log::info!("Migration completed successfully");
    value
})
```

### Testing With Environment Variables

rcman uses dependency injection for env vars, making tests clean:

```rust
use rcman::{EnvSource, SettingsConfig};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct TestEnvSource {
    vars: Mutex<HashMap<String, String>>,
}

impl EnvSource for TestEnvSource {
    fn var(&self, key: &str) -> Result<String, std::env::VarError> {
        self.vars
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .ok_or(std::env::VarError::NotPresent)
    }
}

let test_env = Arc::new(TestEnvSource::default());
test_env
    .vars
    .lock()
    .unwrap()
    .insert("MYAPP_THEME".to_string(), "dark".to_string());

let config = SettingsConfig::builder("my-app", "1.0")
    .with_env_source(test_env)
    .build();
```

---

## Performance

- **In-Memory Caching**: Reads are O(1) after first load.
- **Lazy Computation**: Merged views are computed only when needed.
- **Smart Writes**: Disk I/O only occurs when values actually change.
- **Configurable Caching**: Choose between `Full`, `LRU`, or `None` strategies for sub-settings.

---

## Error Handling

All operations return typed errors:

```rust
use rcman::{Error, ValidationError};

match manager.set("ui.font_size", &40) {
    Ok(()) => println!("Saved!"),
    // `reason` is a `ValidationError`: match it to show a localized message.
    Err(Error::InvalidSettingValue { reason: ValidationError::AboveMax { max }, .. }) => {
        println!("At most {max}")
    }
    Err(Error::InvalidSettingValue { reason, .. }) => println!("Invalid: {reason}"),
    // A backup or restore is running; retry afterwards.
    Err(Error::Busy) => println!("Busy"),
    Err(e) => println!("Error: {e}"),
}
```

---

## Development

This project follows modern Rust library best practices. See [CONTRIBUTING.md](./CONTRIBUTING.md) for development guidelines.

### Quick Commands

```bash
cargo fmt -- --check      # Format code
cargo clippy -- -D clippy::all   # Run linter
cargo test -- --test-threads=1   # Run tests
cargo test docs     # Build docs
cargo deny check     # Check dependencies
```

### Quality Standards

- **MSRV**: Rust 1.88+
- **Code Quality**: `clippy -D warnings` enforced in CI
- **Test Coverage**: Comprehensive test suite with unit, integration, and edge case tests
- **Documentation**: Comprehensive doctests and API docs
- **Dependencies**: Audited via `cargo-deny` (licenses, advisories, duplicates)

### Pre-commit Hook (Optional)

```bash
git config core.hooksPath .githooks
chmod +x .githooks/pre-commit
```

---

## License

MIT
