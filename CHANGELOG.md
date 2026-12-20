# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.2.11] - 2026-12-20

### Added

- `SettingsManager::env_var_name(key)` returns the environment variable that overrides a setting, and `metadata()` carries it as `meta::ENV_VAR` for every setting a variable can override, whether or not the variable is set, so a settings UI can show which variable to set. Settings that cannot be overridden (no prefix configured, unknown key, a secret while `env_overrides_secrets` is off) have none.

### Fixed

- Creating a backup on Android shared storage (`/sdcard/Download`, `/sdcard/Documents`) no longer fails with "failed to persist temporary file: Permission denied (os error 13)". The archive was moved into place with `persist_noclobber`, which falls back to `link()` where the file system rejects `RENAME_NOREPLACE`, and apps may not call `link()`. It is now a plain rename, after a check that the name is free.

## [0.2.10] - 2026-12-07

### Fixed

- The Linux keychain no longer panics with "Cannot start a runtime from within a runtime" when it is read or written from async code in a program where another crate turns on zbus's `tokio` feature (an XDG portal client such as `ashpd`, which Tauri's dialog plugin uses). Each Secret Service call now runs on a thread of its own. 0.2.9 is affected; 0.2.8 used `libdbus` and is not.

## [0.2.9] - 2026-11-06

### Fixed

- Environment overrides of toggles accept `yes`/`no`, `on`/`off` and `1`/`0` as well as `true`/`false`. `0` and `off` used to be ignored, so a variable could not turn a setting off.
- Environment overrides of selects whose options are strings that look like numbers or booleans (`"1"`, `"true"`) keep the variable as a string instead of reading it as JSON, which no option matched.
- The environment variable of a setting is named with `-` and `.` in the prefix and the key replaced by `_`, as for the credential variables; a prefix such as `my-app` named a variable no shell can set.
- An invalid environment override is logged once per value. It was logged on every read of the setting.
- `save_all()` no longer stores the value of an environment override when the settings passed in come from `get_all()`: a field that still holds the override's value is left as it was stored, and a different value is saved. `update()` already did this.
- Saving settings that clear a secret no longer fails when the OS keyring cannot be set up at all (a container without D-Bus) and an encrypted-file fallback is configured. The cleared secret is removed from the fallback. A keyring that exists but cannot be reached (locked, offline) still blocks the removal, as it may hold a copy that would come back. The new `Error::CredentialStoreMissing` reports the first case.

### Changed

- The Linux keychain talks to the Secret Service with `zbus-secret-service-keyring-store` (pure Rust) instead of `dbus-secret-service-keyring-store`, so builds and installations no longer need the `libdbus` C library. Stored credentials keep the same attributes and stay readable.
- Restoring a sub-settings entry that the target's schema rejects (for example an action `kind` that exists only on another build of the application) skips that entry with `RestoreSkipReason::NotSupportedByTarget` instead of failing the whole restore. Other validation errors still abort it.

## [0.2.8] - 2026-10-13

### Added

- `BackupOptions::external()` and `RestoreOptions::external()` supply an `ExternalConfig` for a single operation, without registering a provider on the manager. A supplied export config is always included; on restore it takes precedence over a registered config with the same id.
- `ImportTarget::Deferred` (`ExternalConfig::import_deferred()`) returns the restored content in `RestoreResult::deferred` for the caller to apply, for example through an asynchronous API, instead of writing it. Nothing is written during a dry run.
- `BackupOptions::includes_secrets()` reports whether the policy and password allow secrets in the export.
- `SubSettingsManifestEntry::items()` and `profile_names()` list a manifest entry's items and profiles in a stable order.
- `SubSettings::update()` reads, changes and writes one entry under a single lock; returning `None` deletes it. Unlike `set_field()`, keys that contain dots stay literal, and concurrent updates cannot overwrite each other.
- `SettingsManager::set(key, &value)` and `reset(key)` take the full key (`"ui.theme"`) and any `Serialize` value. `save_setting` and `reset_setting` remain as the category/name forms.
- `SettingMetadata::integer()` creates a whole-number setting; the derive macro uses it for integer fields.
- Text settings accept `min_length`/`max_length` and list settings `min_items`/`max_items` (builder methods and derive attributes).
- `ValidationError` describes why a value was rejected, so applications can show localized messages; `Display` keeps the previous English text.
- `Error::Busy` (a backup, restore or vault operation is running), `Error::InvalidKey`, `Error::Deserialize { key, source }` and `Error::CredentialsDisabled`.
- `SettingChange`; `save_all()` and `reset_all()` return the settings they changed.
- Hot reload watches the active files of registered sub-settings stores and emits `HotReloadEvent::SubSettingsChanged { name }`.
- `SettingsManager::settings_path()` (the active profile's file) is public. `ExportCategoryType::as_str()`.
- `ReservedMatchMode` and `ListConstraints` are exported; `match_mode()` could not be called before.
- The manager builder gains `with_env_source`, `with_pretty_json` and `with_encrypted_fallback`.
- `validate_new_profile_name()` checks a name for a new profile: on top of `validate_profile_name()` it applies the Windows file-name rules on every OS (no `< > : " | ? *`, no trailing dot or space, no `CON`/`NUL`/`COM1`…), so profiles and their backups move between systems. `create`, `rename` and `duplicate` use it; existing profiles keep working.
- `SettingMetadata::normalize()`: a whole number sent as a float (`14.0`) is stored as an integer for integer settings, on save, in sub-settings, on restore and for environment overrides.
- `Error::InvalidEntryName`.

### Changed

- **Breaking:** `SettingMetadata::validate()` returns `ValidationError`, and `Error::InvalidSettingValue::reason` is a `ValidationError` instead of a `String`.
- **Breaking:** `save_all()` and `reset_all()` return `Vec<SettingChange>` instead of `()`.
- **Breaking:** `SubSettings::directory()` and `file_path()` return `Result`; they returned an empty path when the active profile could not be resolved, which made backups read the current directory.
- **Breaking:** `SettingsConfigBuilder::settings_file()` is renamed `with_settings_file()`, matching the manager builder.
- **Breaking:** `SettingMetadata::metadata` is an `IndexMap`, so custom metadata keeps its declaration order.
- **Breaking:** `HotReloadEvent` is `#[non_exhaustive]`.
- **Breaking:** derived `Option<T>` fields default to `null` (`None`) instead of `""`/`0`/`false`. Code that clears a secret by writing `""` should write `null`; a missing secret now reads back as `None`.
- **Breaking:** the unused `SchemaNotRegistered`, `TypeMismatch`, `LockError` and `VersionMismatch` error variants are removed. "Another settings operation is in progress" is now `Error::Busy` instead of `Error::Config`.
- The manager rejects a schema at startup when a key has an empty segment (`"ui."`), a constraint is inconsistent, or a default breaks its own constraints. An empty text default is treated as unset.
- `get_all()` uses the schema metadata defaults, so it agrees with `get()` when `Schema::default()` gives a different value.
- `select()`, `opt()` and `SettingOption::new()` accept any JSON value, such as numbers.
- `get_export_categories()` no longer returns English text: the main settings category is named `settings` without a description, like sub-settings. Localize by `id`.
- The derived `validate()` applies the same rules as saving, through the runtime metadata, instead of a separate copy (which recompiled regular expressions on every call).
- A derived schema's `<Name>ManagerAccessors` are available on managers whose schema nests it, not only on a manager of that exact type.
- With the vault, saving reads the settings file once instead of twice.
- Saving a setting's default is always accepted (it removes the stored value), so `reset_setting()` works for an unset default such as `""` with a pattern; restore and both `validate()`s follow the same rule.
- Numbers are compared by value, so `1` and `1.0` are the same setting value: no spurious change event, and the default is removed from the file.
- On Windows, `validate_profile_name()` also rejects names the file system cannot hold.
- Multi-file sub-settings reject entry names that are empty or contain a path separator (and, on Windows, `< > : " | ? *`); reads of such names report not found.
- Restoring sub-settings without overwrite reads the destination once instead of once per entry.
- Restore verifies the backup's SHA-256 checksum by default (`RestoreOptions::verify_checksum(false)` turns it off). Backups without a checksum are restored without the check.
- Environment variable overrides are validated like saved values (type, range, pattern, options, reserved values). An invalid override is ignored with a warning instead of making `get_all()` fail or bypassing a constraint. Text settings take the variable verbatim, so `12345` stays a string.
- A panic while the manager's internal gate is held (for example in a migrator) no longer makes every later call fail with `LockPoisoned`; the gate guards no in-memory state.
- With the `backup` feature, sub-settings reads take one operation guard instead of up to three.
- Temporary files are created with mode `0600` and the parent directory is synced after the rename.
- The vault key's `Debug` output is redacted; its memory is cleared by the `zeroize` crate instead of hand-written unsafe code, and verification compares keys with `subtle`.

- Sensitive external configs (`ExternalConfig::sensitive()`) are no longer exported unless the secret policy allows secrets: `Exclude` skips them, and `EncryptedOnly` skips them without a password. Previously the flag was only informational.
- `ImportTarget` has a new `Deferred` variant; exhaustive matches need an arm for it.

### Fixed

- Integer fields of a derived schema defaulted to a float (`14.0`), so `get::<u32>()` and the generated accessors failed on a fresh install, and a fractional value such as `12.5` was accepted and then made every `get_all()` fail. Integer settings now keep integer defaults and reject fractional values.
- Derived `Option<T>` fields defaulted to `0`/`""`/`false` instead of `None`, and `Vec<T>` defaults were converted to strings.
- `get_value()` rejected keys with more than two segments that `save_setting()` accepted; the derive macro now keys nested structs by their serialized path (including `serde(rename)`) at any depth.
- A nullable setting saved as `null` over a non-null default reverted to the default after a restart.
- `Error::is_not_found()` now covers a file read that failed because the file does not exist.
- A secret stored during a restore (main settings secrets are rehydrated this way) went only to the keychain and left an older copy in the encrypted-file fallback, which reads check first, so the old value was returned.
- A multi-file sub-settings entry named `../settings` overwrote the main settings file.
- Exporting a single sub-settings type whose name contains `/` (`alerts/rules`) failed with "Invalid backup filename".
- Keys nested more than two levels deep (`net.proxy.host`) were compared against a literal top-level key, so saving an unchanged value was reported as a change and rewritten. They are now read by path, like they are written.

## [0.2.7] - 2026-10-29

### Added

- `SubSettings::set_field_if_exists()` updates one field of an entry that already exists and returns `false` for a missing one, checking and writing under a single lock. Unlike `exists()` followed by `set_field()`, an entry deleted in between is not recreated holding only that field.

### Fixed

- Enabling profiles on sub-settings whose flat data is already vault-encrypted no longer fails startup with `Disable the vault before changing the profile storage layout`. With the vault unlocked, the data is re-encrypted into the `default` profile. While it is locked, startup succeeds, the flat data stays untouched, and `unlock` completes the migration, and profile `create`, `switch`, `delete`, `rename` and `duplicate` return `ConfigLocked` until then. Custom profile migrators and SQLite tables still require disabling the vault.
- Reject restoring a profile whose name differs from an existing one only by case, with the same error and for the same reason.
- Reject `create`, `duplicate` and `rename` when the new profile name differs from an existing one only by case. On Windows and macOS such profiles shared one directory, so deleting one removed the other's data. The error reports the existing profile's name.

## [0.2.6] - 2026-10-25

### Changed

- Mark `Error` as `#[non_exhaustive]` so variants can be added without breaking matches.

### Fixed

- Do not fail startup when the credential password environment variable (e.g. `MY_APP_SECRET`) is unset or empty; use the keychain without the encrypted file fallback and log a warning.
- Resolve the password environment variable through the configured `EnvSource`.
- Report a missing password environment variable as the new `Error::CredentialSourceMissing`, separate from `Error::Credential` (corrupt or unreadable data).
- Managed settings saves hold new secrets in volatile memory when no persistent credential backend is reachable, instead of failing with `No persistent credential backend available`. Removals with a configured persistent fallback and errors from reachable backends are still returned.

## [0.2.5] - 2026-10-25

### Fixed

- Return an empty credential read when the primary keychain is unavailable and no fallback value exists, while preserving volatile/cache reads and real backend errors.
- Propagate encrypted credential fallback initialization and filesystem errors instead of silently disabling the configured fallback.
- Keep primary credential corruption and lock errors visible during existence checks and managed commits; only classified backend outages may use cached reads or persistent fallback writes.

## [0.2.4] - 2026-10-17

### Fixed

- Serialize profile mutations with their owning store and invalidate its cache at commit; allow profile callbacks to read settings and replace themselves.
- Scope profile secret transfers and deletion to declared main keys or the sub-settings group, restore directories after failed commits, and preserve filesystem moves for unencrypted renames.
- Preserve unrelated SQLite row types during profile rebinding; keep independent sub-settings lazy when vault startup checks were not requested.
- Preserve extracted credentials when normalizers recreate secret defaults, avoid repeating migration before vault disable, and pin rotation keys before reading snapshots.
- Follow the active profile manifest for main and sub-settings paths and caches, including direct switches and active profile renames; copy and rename target-scoped secret credentials with their profile.
- Refuse conflicting main profile migration destinations, preserving both copies; allow retries after an identical payload was copied.
- Keep startup vault validation pinned during slow I/O, resolve password sources at construction, and consistently reject empty new passwords.
- Store readable structured vault contexts and keep timeout only in root metadata; distinguish requested startup handling from active encryption.
- Quote validated SQLite table identifiers so reserved words work in both main and sub-settings stores.
- Exercise legacy secret redaction without credential features while preserving rejection of managed plaintext secret writes.
- Complete schema and secret migration across main profiles before disabling vault encryption; preserve the locked state on failure and refuse plaintext output of pending secret fields.
- Keep independent sub-settings and credentials at the root when enabling main profiles, and migrate the configured main payload through its storage backend.
- Bind SQLite vault authentication to both table and row identity, including profile copies and renames.
- Preserve foreign vault files during cached writes and deletes; read migration snapshots without changing active profiles or scanning registered data repeatedly.
- Allow normal encrypted SQLite updates with concurrent WAL readers; keep plaintext-history cleanup in vault migration.

- Keep vault migration keys available through rollback, complete required secret migration on unlock, and reject plaintext replacements during ordinary vault reads.
- Authenticate vault headers and file/row identities without changing the unreleased format version; re-encrypt duplicated or renamed profiles and reject unsupported envelope formats and excessive Argon2 costs.
- Scrub SQLite freelist pages and WAL history during vault migration; report cleanup failures and preserve table migration atomicity.
- Propagate sub-settings bulk credential read and decoding errors instead of returning a partially populated map.
- Reject secret writes without a credential backend instead of writing plaintext; validate secret fields and preserve typed values across reads, updates, migration, and backup.
- Roll back managed setting/credential writes after backend failures; report incomplete rollback explicitly. Managed saves require a readable, writable primary credential backend rather than silently accepting volatile fallback writes. Cross-backend commits are not crash-atomic.
- Reject conflicting `update()` snapshots with `ConcurrentModification`; keep environment overrides out of persisted closure updates.
- Dispatch listeners and validators outside event-list locks, release settings write locks before notification, and emit each successful secret change once.
- Preserve corrupted settings files and keep single-file sub-settings caches unchanged after failed writes.
- Remove filesystem canonicalization from uncontended backup guards, avoid cloning all settings on unchanged saves, and cache compiled regexes with a bounded LRU.


### Added

- Independent `.rcman-vault.json` metadata with automatic creation and opening through the existing parameterless `with_vault()` and startup-password API; empty and sub-settings-only vaults no longer require main settings.
- Authenticated shared vault identities and distinct metadata, unlock, identity mismatch, and data authentication errors. Startup passwords unlock an existing vault or enroll registered plaintext stores on first startup.
- **Configuration Vault & Envelope (`vault` feature)**:
    - Added comprehensive at-rest configuration encryption using AES-256-GCM authenticated encryption and Argon2id key derivation.
    - Implemented `VaultEnvelope` containing format version, algorithm identifier (`aes-256-gcm+argon2id`), cryptographic salt, nonce, ciphertext, and optional KDF parameters.
    - Seamless in-memory unlocked caching: once unlocked, reads, writes, and validation operate with zero runtime decryption overhead.
    - Granular vault lifecycle management on `SettingsManager`:
        - `enable_vault(&self, password: &str) -> Result<()>`: Migrates existing plaintext configurations on disk into encrypted vault envelopes.
        - `enable_vault_with_params(&self, password: &str, params: Argon2Params) -> Result<()>`: Enables vault with custom Argon2id derivation parameters.
        - `disable_vault(&self, password: &str) -> Result<()>`: Decrypts all configuration files back to plain text formats.
        - `unlock(&self, password: &str) -> Result<()>`: Validates master password and enables transparent configuration access.
        - `lock(&self) -> Result<()>`: Purges decrypted caches and securely wipes in-memory cryptographic keys from RAM.
        - `verify_vault_password(&self, password: &str) -> Result<bool>`: Verifies a candidate master password without unlocking or mutating vault state (ideal for confirmation modals).
        - `vault_info(&self) -> Option<VaultInfo>`: Provides a complete diagnostic snapshot (`enabled`, `is_locked`, `lock_timeout`, `kdf_params`, `time_since_last_activity`).
        - `set_vault_lock_timeout(&self, timeout: Option<Duration>) -> Result<()>` and `vault_lock_timeout(&self) -> Option<Duration>`: Runtime auto-lock timeout adjustment.
        - `touch_vault(&self) -> Result<()>`: Resets the inactivity timer without performing file I/O.
        - `change_vault_password(&self, old_pw: &str, new_pw: &str) -> Result<()>`: Re-encrypts all configuration stores with new salt, nonce, and derived key.
        - `is_vault_enabled(&self) -> bool` and `is_locked(&self) -> bool`: State inspection helpers.
    - Automatic error gating: attempting to read or mutate settings while locked returns `Error::ConfigLocked`.
- **Vault-Aware Hot-Reload Coordination (`hot-reload` feature)**:
    - Added `HotReloadEvent::SkippedLocked`: when an external file modification occurs while the vault is locked, the in-memory cache is invalidated and the event is emitted without failing or spamming errors. Decryption occurs transparently once the user unlocks.
- **Vault State & Store Deduplication**:
    - Centralized authenticated file/row encryption and decryption internally across `SingleFileStore`, `MultiFileStore`, and `TableStore`.
    - Implemented `Display` for `VaultEvent` and added constant-time key comparisons.
- **Configurable Argon2id Parameters & Developer Presets**:
    - Added `Argon2Params` struct (`m_cost`, `t_cost`, `p_cost`) with predefined presets:
        - `Argon2Preset::Standard`: 19 MiB RAM, 2 iterations, 1 lane (OWASP production recommendation, default).
        - `Argon2Preset::Fast`: 64 KiB RAM, 1 iteration, 1 lane (near-instant execution for local development and test suites).
        - `Argon2Preset::Mobile`: 8 MiB RAM, 1 iteration, 1 lane (memory-conscious for Android and iOS devices).
        - `Argon2Preset::HighSecurity`: 64 MiB RAM, 3 iterations, 4 lanes (hardened protection for servers).
    - Presets and parameters are serialized directly within `VaultEnvelope.kdf_params`, ensuring cross-platform portability and automatic parameter auto-detection upon unlock.
    - Added `.with_vault_preset(...)` and `.with_vault_kdf_params(...)` across `SettingsConfigBuilder` and `SettingsManagerBuilder`.
- **Vault Lifecycle Event System (`EventManager`)**:
    - Added `VaultEvent` enum (`Unlocked`, `Locked`, `AutoLocked`, `PasswordChanged`, `Enabled`, `Disabled`).
    - Added `EventManager::on_vault_event`, `EventManager::on_vault_lock`, and `EventManager::on_vault_unlock` reactive listener methods.
    - Auto-lock detection automatically dispatches `VaultEvent::AutoLocked` when the configured inactivity threshold is exceeded.
- **Full Multi-Profile & Sub-Settings Vault Synchronization**:
    - `enable_vault`, `disable_vault`, and `change_vault_password` migrate registered main settings and sub-settings across their profiles, with best-effort rollback after reported failures.
    - Direct store-level re-encryption preserves existing keychain credentials, prevents redundant keychain writes, and avoids firing spurious `SubSettingsAction::Updated` notifications during key rotation.
- **Sub-Settings & Named Profiles Vault Inheritance**:
    - Sub-settings stores (`SingleFileStore`, `MultiFileStore`, and `TableStore`) automatically inherit the parent manager's vault configuration.
    - Profiles automatically inherit vault encryption; profile switching transparently operates with the active master key.
- **Seamless Vault Backup & Restore Integration**:
    - Backups generated from an unlocked vaulted manager export clean, decrypted configuration files so that `.rcman` zip archive encryption and `SecretBackupPolicy` (Include/Exclude/EncryptedOnly) operate on true configuration fields.
    - Restoring a backup archive onto an active vaulted manager automatically re-encrypts imported configuration files into `VaultEnvelope` format on disk.

## [0.2.3] - 2026-08-20

### Added

- **Pre-Configured Storage Instances with `with_storage_instance`**:
    - Added `SettingsManagerBuilder::with_storage_instance<NewS>(self, storage: NewS)` and `SettingsConfigBuilder::with_storage_instance<NewS>(self, storage: NewS)` allowing pre-configured storage backend instances (such as customized `SqliteStorage` with custom tables/keys, or `JsonStorage::compact()`) to be passed directly into the builder.
    - Added `SqliteStorage::table_name(&self) -> &str` and `SqliteStorage::key(&self) -> &str` getter methods.
    - Added `SettingsConfig::storage(&self) -> &S` getter.
    - Relaxed the `where S: Default` requirement on `SettingsManagerBuilder::build()`, allowing any `'static` storage backend to be built cleanly.
- **SQLite Sub-Settings Table Mode (`SubSettingsMode::Table`)**:
    - Added `SubSettingsMode::Table` variant gated behind `#[cfg(feature = "sqlite")]` to store each sub-settings entity as an individual row (`key`, `data`) in a dedicated SQLite table instead of multiple `.db` files (`MultiFile`) or a single serialized JSON map (`SingleFile`).
    - Added `SubSettingsConfig::table(name: impl Into<String>)` constructor and `.with_table(table_name: impl Into<String>)` builder method.
    - Implemented `TableStore` handling row-level CRUD, atomic schema creation, customizable caching (`Full`, `Lru`, `None`), lazy migrations (`with_migrator`), and profile switching.
    - Added `SubSettings::is_table(&self) -> bool` helper.
- **Closure-Based In-Place Mutation with `SettingsManager::update`**:
    - Added `SettingsManager::update<F>(&self, f: F) -> Result<Schema>` allowing developers to mutate settings using a closure with full compile-time struct field type-safety and IDE autocomplete.
    - Added `SettingsManager::save_all(&self, schema: &Schema) -> Result<()>` performing pre-validation, automatic secret/keychain routing, default value stripping, atomic disk writes, and change event dispatching.
- **Compile-Time `const` Key Identifiers in `rcman-derive`**:
    - `#[derive(SettingsSchema)]` now generates uppercase compile-time `pub const` key constants on derived structs (e.g. `ServerSettings::PORT = "network.custom_port"`), enabling zero-cost, typo-proof key access with full rust-analyzer autocomplete.
    - Generates a static `pub const ALL_KEYS: &'static [&'static str]` slice containing all compile-time keys defined on derived structs and tagged enums.
- **Rich IDE IntelliSense Cards Generated at Compile-Time**:
    - `rcman-derive` now generates clean, structured Markdown documentation cards for `rust-analyzer` attached to `pub const` keys, struct snapshot methods, and manager trait accessors.
    - Displays field doc comments, types, numeric ranges, regex patterns, dropdown options, security backend (OS Keychain vs plaintext), and dynamic custom metadata directly in IDE hover tooltips with zero runtime overhead.
- **Tagged-Union `enum` Support in `rcman-derive`**:
    - `#[derive(SettingsSchema)]` can now be derived directly on enums annotated with `#[serde(tag = "...")]`.
    - Automatically aggregates metadata from variant schemas (`<Variant as SettingsSchema>::get_metadata()`) and generates the tag discriminant selection metadata without manual boilerplate.
- **Strongly-Typed `settings.validate()` Method**:
    - Added `SettingsSchema::validate(&self) -> Result<(), Error>` trait method with backward-compatible default fallback validating against schema metadata.
    - `rcman-derive` now generates zero-overhead, compile-time strongly-typed `validate(&self)` implementations on derived structs and tagged enums checking numeric ranges (`min`/`max`), regex patterns (`pattern`), dropdown constraints (`options`), and nested schemas directly without JSON serialization overhead.
    - Added inherent `pub fn validate(&self) -> Result<(), Error>` on derived structs and enums so validation can be called directly without importing the `SettingsSchema` trait into scope.
- **Zero-Allocation Schema Metadata with `Cow<'static, str>`**:
    - Converted `SettingOption` (`label`, `description`), `TextConstraints` (`pattern`), and `ListConstraints` (`reserved`) to use `Cow<'static, str>` instead of heap-allocated `String`.
    - `opt()`, `SettingOption::new()`, `SettingMetadata::pattern()`, and `SettingMetadata::reserved()` now accept generic `Into<Cow<'static, str>>` parameters, allowing static string literals to be stored without heap allocation while seamlessly accepting dynamic strings.
    - Updated `rcman-derive` code generation to emit borrowed static string slices without `.to_string()` overhead.
- **Credential In-Memory Safety Net & Zero-Stale Fallback Caching**:
    - Implemented write-through and read-through in-memory caching in `CredentialManager` (`store_with_profile` and `get_with_profile`). Successful store and read operations now maintain an in-process volatile safety net to ensure uninterrupted secret availability if the OS keychain experiences transient disconnections during runtime.
    - Guaranteed zero-stale-data priority: `get_with_profile` always queries the live OS keychain first so that external modifications are immediately recognized, using volatile memory purely as a fault-tolerant safety net.

### Changed

- **Deterministic Setting Metadata Ordering with `IndexMap`**:
    - Replaced `std::collections::HashMap` with `indexmap::IndexMap` across `SettingsSchema::get_metadata()`, `SettingsManager::metadata()`, `SubSettingsConfig`, and `SubSettings::schema_metadata()`.
    - Re-exported `IndexMap` from the root of `rcman`.
    - Updated `#[derive(SettingsSchema)]` in `rcman-derive` to generate `IndexMap`, ensuring struct fields are returned and serialized in their exact declaration order.

### Fixed

- **Keychain Secret Cleanup & `CredentialManager::clear()` Fix**:
    - Fixed `CredentialManager::clear()` to read the persisted `__rcman_secrets__` index and purge all recorded secret keys from the credential backends instead of relying solely on the in-memory key cache.
    - Ensured `CredentialManager::clear()` explicitly removes the `__rcman_secrets__` metadata entry itself from the credential store.
    - Added automatic profile tracking (`__rcman_profiles__`) in `CredentialManager` so that calling `clear()` on the root service context automatically discovers and purges secrets across all active and named profiles.
    - Fixed startup fallback scan in `get_tracked_secrets` to avoid writing empty `__rcman_secrets__ = "[]"` entries into the OS keychain when no secret settings exist.

## [v0.2.2] - 2026-07-26

### Fixed

- Fixed an issue where the library was not able to initialize keyring on Android.

## [v0.2.1] - 2026-07-14

### Fixed

- Fixes an issue not skip the null values on restore if that value spefied as a null in schema.

## [v0.2.0] - 2026-07-10

### Fixed

- `CredentialManager::clear()` now invalidates `tracked_secrets_cache`
  after removing keys. Previously the cache retained stale entries,
  causing `get_tracked_secrets()` to report secrets that had been
  deleted.
- `EncryptedFileBackend::save_store()` now closes the temp file before
  renaming (fixes `SharingViolation` on Windows) and cleans up the temp
  file on rename failure (prevents stale `.tmp` accumulation).

### Added

- **Bidirectional Secret Migration with O(1) Startup Optimization**:
    - Automatically migrates settings between `settings.json` and credential storage when schema metadata transitions between secret and normal.
    - Implemented an optimized O(1) startup check using a profile-scoped `__rcman_secrets__` key inside the credential store.
    - Added a backward-compatible one-time fallback scan to dynamically upgrade existing configurations without breaking active secrets.
- **SQLITE Storage**: Added a new SQLITE storage backend for persistent storage of settings.

### Changed

- Keyring dependencies changed to submodules instead of main keyring package.

## [v0.1.9] - 2026-05-19

### Fixed

- Fixed an issue where the primary keyring backend was not working properly.

## [v0.1.8] - 2026-05-15

### Added

- Added native support for `serde_json::Value` fields in `SettingsSchema` macro generation. It creates a new `SettingType::Object` that safely bypasses strict schema validation constraints, allowing developers to embed untyped, dynamic JSON structures directly inside their schemas while automatically resolving to the appropriate table format in storage backends (e.g. TOML/JSON).

### Fixed

- Fixed an issue where the cannot export the subsettings secret keys.

## [v0.1.7] - 2026-04-12

### Added

- **Major Security Overhaul: Secure Runtime Credentials**
    - High-level **Developer Friendly API**: Added intent-based methods (`with_env_credentials`, `with_file_credentials`, `with_password_credentials`) to the builder for easier configuration.
    - Automatic **Fallback Path Management**: Fallback encrypted files are now automatically placed in the app's config directory if no path is provided.
    - Replaced build-time hardcoded keys with a runtime-resolved `SecretPasswordSource` (Environment, File, or Provided).
    - Implemented a **Three-Tier Security Hierarchy**:
        1. **OS Keychain**: Native persistent storage (Primary).
        2. **Encrypted File**: Argon2id + AES-256-GCM persistent storage (Fallback).
        3. **Volatile Memory**: Emergency non-persistent storage (Emergency).
    - **Sticky Fallback Mechanism**: Automatically and permanently switches to the fallback backend if the platform keychain is unavailable (e.g., in Docker/Headless), significantly improving performance by avoiding repeated platform timeouts.
    - **Security Diagnostics**: Added `is_primary_failed()` and `is_volatile_active()` getters to `CredentialManager` for app health monitoring.
    - **GUI Demo Enhancements**: Added an interactive "Security Configuration" panel to visualize resolution and fallback status in real-time.
- mobile platform support (Android/iOS) with secure credential storage via `keyring-core` and `apple-native` backends.
- **Type-Safe Setting Accessors via Derive Macro**
    - `#[derive(DeriveSettingsSchema)]` now generates typed snapshot accessors (for example `ui_theme()` and `set_ui_theme(...)`).
    - Derive now generates schema-specific manager extension traits (`<SchemaName>ManagerAccessors`) for type-safe manager interactions.
- Added `with_encrypted_fallback` and `with_credentials_source` builder methods for easier configuration.
- **Feature-Gated Hot Reload (MVP)**
    - New optional `hot-reload` feature flag with watcher runtime support based on `notify`.
    - Added `HotReloadConfig` and `HotReloadBackend` (`Auto` / `Poll`).
    - Added `HotReloadRuntime` and `HotReloadEvent` exports.

## [v0.1.6] - 2026-03-08

### Changed

- `strip_nulls` utility added and applied to settings loading to prevent legacy null values from clobbering defaults.
- Some performance improvements.

## [v0.1.5] - 2026-03-04

### Added

- YAML storage backend added.

### Changed

- `SubSettings` store creation is centralized to reduce duplication and keep profile switching logic consistent.
- `SingleFileStore::set()` now skips file writes when data is unchanged.
- `SettingsManager` now caches schema metadata and reuses it in metadata/get/save/reset paths.
- API docs and README now document callback emission semantics across `save_setting`, `reset_setting`, `reset_all`, and profile switches.
- Event watcher/validator examples now consistently use full setting keys (for example `ui.theme`, `network.port`) across docs and unit tests.
- README examples were refreshed to match current APIs (`SettingsManager`, `get_all`, `metadata`, `SubSettingsConfig::singlefile`, non-generic `save_setting`, and current env-source patterns).
- Module docs were aligned to current typed API terminology (`get_all()` wording in config builder docs).
- Added explicit deprecation comments for backup manifest external fields with a planned v0.2.0 breaking rename (`external_config_files` -> `external_configs`) after removing legacy ID-list format.
- New UI tests added in derive.
- Minimum Rust version updated to 1.88

### Fixed

- `set_field()` now only treats `SubSettingsEntryNotFound` as missing; other read/parse errors are propagated.
- `exists()` now follows `get_value()` semantics, including secret-backed entries.
- `delete()` no longer emits a `Deleted` callback for missing entries.
- Secret reset/removal now respects active profile scope for main settings with credentials.
- Removed panic path in manager settings-path resolution; lock errors now propagate as regular `Result` errors.
- Removed panic-style unwrap in merged cache retrieval; returns a regular error on unexpected initialization failure.
- Removed remaining runtime unwraps in credential fallback logging and profiled backup manifest single-item conversion.
- `CredentialManager::clear()` is now profile-scoped when a profile context is active, with regression tests.
- `ProfileManager` manifest access/update paths now return explicit `NotInitialized` errors instead of relying on unwrap assumptions.
- `SubSettings` single-file and multi-file stores now use recovered lock handling to avoid panic on poisoned locks.
- Docs generation formatting paths were updated to avoid panic-style unwraps for consistency.
- `SettingsManager` operations now log lock-recovery fallback paths in sub-settings/provider/cache-invalidation helpers, and stale panic notes were removed from related docs.
- Main settings callbacks are now consistent across save/reset flows: secret saves emit change events when values actually change, and `reset_all()` emits per-key default-reset events only for changed values.
- Main-profile switches now emit main-setting change callbacks for effective value diffs between profiles, and emit nothing for unchanged values.
- `EventManager` now logs lock-recovery fallback paths for listener/validator registration and notification operations, with regression coverage for poisoned-lock handling.
- `ProfileManager` callback and manifest-invalidation paths now use recovered locks with debug diagnostics, plus poisoned-lock regression coverage for callback flows.
- Main manager profile propagation now emits explicit diagnostics for non-profiled sub-settings skips and unexpected sub-settings profile-manager access failures.
- External config restore no longer depends on sub-settings restore filters; external configs are restored independently when present in backup.
- Backup manifests now include external config id→archive filename mapping to make external restore robust across differing source/target paths.
- `get_external_config_from_backup()` now resolves by external config id with filename fallbacks for compatibility.
- Backup now exports credential-only main secrets when `SecretBackupPolicy` allows inclusion, even if the settings file does not contain those keys.
- Profile backups now also export credential-only main secrets when allowed by `SecretBackupPolicy`, even if a profile settings file is otherwise absent.
- Restore now rehydrates included main-secret values back into credential storage (when enabled) and redacts those values in restored settings files.
- Backup manifest metadata now records the secret export policy used for backup creation.

### Tests

- Added focused sub-settings regressions for `set_field` error propagation, callback action semantics, delete-missing behavior, and secret-only existence handling.
- Added `single_file` unit tests to verify no-op writes are skipped.
- Added profile integration coverage for profile-scoped secret reset behavior.
- Added encrypted-file backup regressions for secret-policy export behavior and restore credential rehydration.
- Added encrypted-file profile backup regression covering profile-scoped secret rehydration from restore.

## [v0.1.3] - 2026-02-01

### Added

- **Pattern Constraint Support in Derive Macro**
    - `#[setting(pattern = "regex")]` attribute for compile-time regex validation
    - Automatic pattern constraint generation from derive macro
    - Full parity with manual schema builder (min, max, step, pattern, options, secret)
- Encrypted settings export support. Default is disabled.
- Windows file and directory security support (With ACL).
- Added reserved list for settings metadata.

### Changed

- **API Simplification - Removed Non-Validating Constructors**
    - REMOVED: `password()`, `color()`, `path()`, `file()`, `textarea()` constructors from `SettingMetadata`
    - These constructors provided no backend validation - use `text()` with `.meta_str("input_type", ...)` for UI hints
    - Updated constructor documentation to clarify validation behavior
- **SettingType Enum Cleanup**
    - REMOVED: `Password`, `Color`, `Path`, `File`, `Textarea` variants from `SettingType` enum
    - Simplified validation logic - removed dead pattern matches
    - Only kept types with actual backend validation: `Toggle`, `Text`, `Number`, `Select`, `Info`, `List`
- Some imports were changed to make the code more readable.

### Fixed

- Multiple Storage backends support fixed.

## [v0.1.2] - 2026-01-11

### Added

- Toml support for settings files
- New `TomlStorage` backend alongside existing `JsonStorage`

- **Lock Poisoning Recovery System**
    - sync.rs module with `RwLockExt` and `MutexExt` traits
    - Graceful handling of poisoned locks with `read_recovered()`, `write_recovered()`, `lock_recovered()`
    - Comprehensive tests for poison recovery scenarios

- **Atomic Cache Generation Counters**
    - `AtomicU64` generation counters in `SettingsManager` for race-free cache invalidation
    - Lock-free concurrent cache invalidation detection

- **Secure File Permissions (Unix)**
    - security.rs module with permission enforcement
    - `set_secure_file_permissions()` - 0o600 (owner read/write only)
    - `set_secure_dir_permissions()` - 0o700 (owner rwx only)
    - Applied in storage.rs, sub_settings.rs, and profile managers

- **Profile Support** (new `profiles` feature)
    - profiles module with `ProfileManager`, `ProfileMigrator`
    - Profile CRUD operations (create, switch, delete, rename, duplicate)
    - Auto-migration from flat structure to `profiles/default/`
    - Profile-scoped sub-settings and main settings
    - Profile event system with callbacks
    - profiles_usage.rs demonstrating profile workflows

- **Tests**
    - profile_backup_restore.rs - Profile backup/restore integration tests
    - profiles_test.rs - Comprehensive profile CRUD and switching tests
    - sync.rs unit tests for poison recovery

### Changed

- **Deadlock Prevention in Profile Switching**
    - Refactored `SettingsManager::switch_profile()` to release locks before next acquisition
    - No nested lock holdings across manager, settings_dir, and sub_settings

- **Performance Optimization in SubSettings**
    - Optimized `single_file_path()` and `entry_path()` with inline path construction
    - Eliminated intermediate `get_base_dir()` allocations
    - Direct lock access + path join in single operation

- **Enhanced Error Handling**
    - `SubSettings::new()` fails fast on migration errors with clear messages
    - Profile migrator properly propagates serialization errors (removed `unwrap()`)
    - Added `MigrationFn` type alias for cleaner signatures

- **Other Improvements**
    - Minimum Rust version updated to 1.85 and clippy.toml adjusted

### Fixed

- **File permissions security** - All configuration files/directories created with secure permissions (Unix)
- **Clippy warnings** - Fixed `type_complexity`, `derivable_impls`, unused variables
- **Edge case test** - Updated readonly directory test to properly verify permission enforcement

## [v0.1.1] - 2026-01-2

### Added

- **Efficient Settings Access API**
    - `get<T>(key)` - Single value access by key path (e.g., `manager.get::<bool>("general.restrict")`)
    - `get_value(key)` - Raw JSON value access by key path
    - `settings<T>()` - Merged settings struct with caching (replaces `load_startup`)
    - `merged_settings_cache` - Internal cache for merged settings to avoid repeated merge operations
- **Cache Efficiency Improvements**
    - In-place cache updates: `save_setting()` now updates merged cache in-place instead of invalidating
    - Lazy defaults cache: Only populated on first access, not overwritten on every `load_settings()` call
- **Sub-Settings Performance**
    - **SingleFile Mode**: Loads entire file into memory once. `get`, `list`, `exists` are now in-memory operations (instant).
    - **MultiFile Mode**: Lazily caches entries on access/write. Subsequent reads are instant.
    - Optimized `set` and `delete` to update cache immediately, avoiding read-after-write.
- **Documentation Improvements**
    - Enhanced `backup/archive.rs` module with comprehensive docs and format explanation
- **Testing Improvements**
    - Added derive macro integration tests (`tests/derive_macro_test.rs`) with 7 test cases
- **Lazy Migration System** for transparent schema upgrades
    - `with_migrator()` on `SettingsConfig` for main settings migration
    - `with_migrator()` on `SubSettingsConfig` for sub-settings migration
    - Automatic detection and persistence of migrated data
    - Supports both single-file and multi-file sub-settings modes
    - Example: Rename fields, add version numbers, restructure data transparently
- **Enhanced External Config System** for flexible backup/restore
    - `ExportSource` enum: Export from `File`, `Command` output, or `Content` (in-memory)
    - `ImportTarget` enum: Restore to `File`, pipe to `Command`, use custom `Handler`, or `ReadOnly`
    - `from_command()` and `from_content()` constructors for `ExternalConfig`
    - Command-based exports (e.g., `rclone config dump`)
    - Custom restore handlers for complex logic
    - Read-only configs for diagnostics and logs
- **Polymorphic Backup Manifest** for sub-settings
    - `SubSettingsManifestEntry` enum: `SingleFile(String)` or `MultiFile(Vec<String>)`
    - Proper handling of single-file vs multi-file sub-settings in backups
    - `sub_settings_list()` helper method on `BackupContents`
- **Custom Backup Filenames**
    - `filename_suffix` option in `BackupOptions` for custom naming
    - Smart inference: single sub-setting exports use category name
    - Format: `{app}_{timestamp}_{suffix}.rcman`
- `File` setting type for file path selection (distinct from `Path`)
- `List` setting type for managing arrays of strings (`Vec<String>`)
    - Constructor: `SettingMetadata::list(label, default)` for creating list settings
    - Automatic support in derive macro for `Vec<String>` fields
    - Example usage in `examples/list_settings.rs`, `examples/basic_usage.rs`, and `examples/derive_usage.rs`
- Edge case testing for type validation, concurrent operations, and special values

**Development Infrastructure**

- GitHub Actions CI/CD pipeline enforcing fmt, clippy -D warnings, tests, and cargo-deny
- MSRV 1.70 declared with `rust-toolchain.toml` for consistent toolchain
- `clippy.toml` with MSRV-aware linting configuration
- `cargo-deny` setup for license compatibility, security advisories, and dependency auditing
- `justfile` with common development tasks (fmt, clippy, test, docs, deny)
- `.editorconfig` for consistent code formatting across editors
- Optional pre-commit git hook for automatic clippy checks
- Comprehensive `CONTRIBUTING.md` with development workflow guide

**Documentation**

- Comprehensive doctests for `JsonStorage`, `SettingMetadata`, and `SettingsManager`
- Module-level documentation improvements

### Changed

- **BREAKING**: Removed `load_startup<T>()` method - use `settings<T>()` instead
- `save_setting` now enforces strict schema validation (rejects undefined keys)
- Event system now recovers from poisoned locks (`unwrap_or_else(|e| e.into_inner())`) to avoid panics in multi-threaded environments
- All clippy warnings resolved across library, examples, and tests

### Fixed

- `reset_all` now correctly clears credentials from the secure backend
- Empty line formatting after `#[cfg]` attributes in examples
- Clippy warnings in test code (derivable impls, blocks in conditions)

## [0.1.0] - 2025-12-26

### Added

**Core Features**

- Settings management with JSON storage and in-memory caching
- Schema-based configuration with rich metadata for UI rendering
    - Type-specific constructors: `text()`, `number()`, `toggle()`, `select()`, `password()`, `color()`, `path()`, `info()`
    - Chainable setters: `description()`, `min()`, `max()`, `step()`, `category()`, `order()`, `advanced()`, `disabled()`, `secret()`
    - Pattern validation with regex and `pattern_error()` for custom messages
- Sub-settings for per-entity configuration files
    - Multi-file mode: `remotes/gdrive.json`, `remotes/s3.json`
    - Single-file mode: `backends.json` with all entities as keys
- Event system for change notifications and validation hooks

**Backup & Restore**

- Encrypted backups with ZIP format (AES-256)
- Granular backup selection: `include_sub_settings_items()`, `include_external()`
- `ExportCategory` and `ExportCategoryType` for UI category discovery
- `get_export_categories()` on `SettingsManager`
- Backup manifest with checksums, `analyze()` for pre-restore inspection
- External configuration registration via `with_external_config()`

**Credential Management**

- OS keychain integration (macOS Keychain, Windows Credential Manager, Linux Secret Service)
- Encrypted file fallback with Argon2id
- Mark settings with `.secret()` for automatic keychain storage

**Environment Variable Overrides**

- `with_env_prefix()` to enable env var overrides
- `env_overrides_secrets(true)` for Docker/CI environments
- Format: `{PREFIX}_{CATEGORY}_{KEY}` (e.g., `MYAPP_UI_THEME=dark`)
- Priority: Env Var > Stored Value > Default
- `env_override` flag in `SettingMetadata` for UI display

### Security

- Argon2id key derivation - State-of-the-art protection against GPU brute-force
- Atomic file writes (temp file + rename) to prevent corruption
- Mutex locks on save operations to prevent race conditions
- No secret values logged in any log statements
- Secrets removed from storage when set to default value
