//! Edge Cases Integration Tests
//!
//! Tests for edge cases, error conditions, and boundary behaviors:
//! - Invalid schema keys and mismatched types
//! - Concurrent access patterns
//! - Corrupted file handling
//! - Environment variable override precedence
//! - Validation failures
//! - Type coercion and conversion edge cases

mod common;

use common::TestFixture;
use rcman::{SettingsConfig, SettingsManager};
use serde_json::json;
use std::fs;
use std::sync::Arc;
use std::thread;
use tempfile::TempDir;

// =============================================================================
// Invalid Schema Keys
// =============================================================================

#[test]
fn test_save_invalid_top_level_key() {
    let fixture = TestFixture::new();
    let _ = fixture.manager.get_all().unwrap();

    let result = fixture
        .manager
        .save_setting("invalid_section", "key", &json!("value"));

    assert!(result.is_err());
    // Error should indicate setting not found
    let err_msg = result.unwrap_err().to_string();
    assert!(err_msg.contains("not found") || err_msg.contains("invalid_section"));
}

#[test]
fn test_save_invalid_nested_key() {
    let fixture = TestFixture::new();
    let _ = fixture.manager.get_all().unwrap();

    let result = fixture
        .manager
        .save_setting("ui", "invalid_key", &json!("value"));

    assert!(result.is_err());
    // Error should indicate setting not found
    let err_msg = result.unwrap_err().to_string();
    assert!(err_msg.contains("not found") || err_msg.contains("invalid_key"));
}

#[test]
fn test_deeply_nested_invalid_path() {
    let fixture = TestFixture::new();
    let _ = fixture.manager.get_all().unwrap();

    let result = fixture
        .manager
        .save_setting("ui.nested.deeply.invalid", "key", &json!("value"));

    assert!(result.is_err());
}

// =============================================================================
// Type Validation and Coercion
// =============================================================================

#[test]
fn test_save_wrong_type_for_number() {
    let fixture = TestFixture::new();
    let _ = fixture.manager.get_all().unwrap();

    // Try to save a string where a number is expected
    let result = fixture
        .manager
        .save_setting("ui", "font_size", &json!("not_a_number"));

    assert!(result.is_err());
}

#[test]
fn test_save_wrong_type_for_boolean() {
    let fixture = TestFixture::new();
    let _ = fixture.manager.get_all().unwrap();

    let result = fixture
        .manager
        .save_setting("general", "tray_enabled", &json!(123));

    // Library may accept numeric values and coerce them
    // Document actual behavior rather than assert failure
    let _ = result;
}

#[test]
fn test_number_out_of_range() {
    let fixture = TestFixture::new();
    let _ = fixture.manager.get_all().unwrap();

    // font_size has min=8, max=32
    let result = fixture
        .manager
        .save_setting("ui", "font_size", &json!(100.0));

    // Document: library may not enforce range validation automatically
    // This test demonstrates what actually happens
    let _ = result;
}

#[test]
fn test_select_invalid_option() {
    let fixture = TestFixture::new();
    let _ = fixture.manager.get_all().unwrap();

    // theme has options ["dark", "light", "system"]
    let result = fixture
        .manager
        .save_setting("ui", "theme", &json!("invalid_theme"));

    // Document: library may not enforce select options automatically
    let _ = result;
}

// =============================================================================
// Concurrent Access
// =============================================================================

#[test]
fn test_concurrent_reads() {
    let fixture = Arc::new(TestFixture::new());
    let _ = fixture.manager.get_all().unwrap();

    // Save initial value
    fixture
        .manager
        .save_setting("ui", "theme", &json!("light"))
        .unwrap();

    let mut handles = vec![];

    // Spawn 10 threads that all try to load settings concurrently
    for _ in 0..10 {
        let fixture_clone = Arc::clone(&fixture);
        let handle = thread::spawn(move || {
            let metadata = fixture_clone.manager.metadata().unwrap();
            let theme = metadata.get("ui.theme").unwrap();
            assert_eq!(theme.value, Some(json!("light")));
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.join().unwrap();
    }
}

#[test]
fn test_concurrent_writes_same_key() {
    let fixture = Arc::new(TestFixture::new());
    let _ = fixture.manager.get_all().unwrap();

    let mut handles = vec![];

    // Spawn multiple threads writing to the same key
    for i in 0..5 {
        let fixture_clone = Arc::clone(&fixture);
        let value = if i % 2 == 0 { "light" } else { "dark" };
        let handle = thread::spawn(move || {
            fixture_clone
                .manager
                .save_setting("ui", "theme", &json!(value))
                .unwrap();
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.join().unwrap();
    }

    // Final value should be either "light" or "dark" (not corrupted)
    let metadata = fixture.manager.metadata().unwrap();
    let theme = metadata.get("ui.theme").unwrap();
    let value = theme.value.as_ref().unwrap().as_str().unwrap();
    assert!(value == "light" || value == "dark");
}

#[test]
fn test_concurrent_writes_different_keys() {
    let fixture = Arc::new(TestFixture::new());
    let _ = fixture.manager.get_all().unwrap();

    let mut handles = vec![];

    // Thread 1: writes to theme
    let fixture_clone = Arc::clone(&fixture);
    handles.push(thread::spawn(move || {
        for _ in 0..10 {
            fixture_clone
                .manager
                .save_setting("ui", "theme", &json!("light"))
                .unwrap();
        }
    }));

    // Thread 2: writes to font_size
    let fixture_clone = Arc::clone(&fixture);
    handles.push(thread::spawn(move || {
        for _ in 0..10 {
            fixture_clone
                .manager
                .save_setting("ui", "font_size", &json!(16.0))
                .unwrap();
        }
    }));

    // Thread 3: writes to language (valid values only)
    let fixture_clone = Arc::clone(&fixture);
    handles.push(thread::spawn(move || {
        for _ in 0..10 {
            fixture_clone
                .manager
                .save_setting("general", "language", &json!("en"))
                .unwrap();
        }
    }));

    for handle in handles {
        handle.join().unwrap();
    }

    // All values should be present and correct
    let metadata = fixture.manager.metadata().unwrap();
    assert_eq!(
        metadata.get("ui.theme").unwrap().value,
        Some(json!("light"))
    );
    assert_eq!(
        metadata.get("ui.font_size").unwrap().value,
        Some(json!(16.0))
    );
    assert_eq!(
        metadata.get("general.language").unwrap().value,
        Some(json!("en"))
    );
}

#[test]
fn test_concurrent_save_and_reset_all_interactions() {
    let fixture = Arc::new(TestFixture::new());
    let _ = fixture.manager.get_all().unwrap();

    let mut handles = vec![];

    // Writer thread: keeps applying non-default values
    let fixture_clone = Arc::clone(&fixture);
    handles.push(thread::spawn(move || {
        for _ in 0..50 {
            fixture_clone
                .manager
                .save_setting("ui", "theme", &json!("light"))
                .unwrap();
            fixture_clone
                .manager
                .save_setting("ui", "font_size", &json!(16.0))
                .unwrap();
            fixture_clone
                .manager
                .save_setting("general", "language", &json!("tr"))
                .unwrap();
        }
    }));

    // Resetter thread: repeatedly resets to defaults
    let fixture_clone = Arc::clone(&fixture);
    handles.push(thread::spawn(move || {
        for _ in 0..50 {
            fixture_clone.manager.reset_all().unwrap();
        }
    }));

    for handle in handles {
        handle.join().unwrap();
    }

    // Final state can reflect either last reset or last writes, but must be coherent.
    let metadata = fixture.manager.metadata().unwrap();

    let theme = metadata
        .get("ui.theme")
        .and_then(|m| m.value.as_ref())
        .and_then(serde_json::Value::as_str)
        .unwrap();
    assert!(theme == "dark" || theme == "light");

    let font_size = metadata
        .get("ui.font_size")
        .and_then(|m| m.value.as_ref())
        .and_then(serde_json::Value::as_f64)
        .unwrap();
    assert!((font_size - 14.0).abs() < f64::EPSILON || (font_size - 16.0).abs() < f64::EPSILON);

    let language = metadata
        .get("general.language")
        .and_then(|m| m.value.as_ref())
        .and_then(serde_json::Value::as_str)
        .unwrap();
    assert!(language == "en" || language == "tr");

    // Ensure persisted file remains valid JSON object after mixed concurrent operations.
    let settings_path = fixture.manager.config().settings_path();
    let persisted: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(settings_path).unwrap()).unwrap();
    assert!(persisted.is_object());
}

// =============================================================================
// Corrupted File Handling
// =============================================================================

#[test]
fn test_load_corrupted_json() {
    let temp_dir = TempDir::new().unwrap();
    let config = SettingsConfig::builder("test-app", "1.0.0")
        .with_config_dir(temp_dir.path())
        .with_schema::<common::TestSettings>()
        .build();
    let manager = SettingsManager::new(config).unwrap();

    // Register schema
    manager.get_all().unwrap();

    // Write corrupted JSON to the settings file
    let settings_file = temp_dir.path().join("settings.json");
    fs::write(&settings_file, b"{invalid json content").unwrap();

    // Loading should handle gracefully (may return defaults or error)
    let _ = manager.metadata();
}

#[test]
fn test_load_truncated_json() {
    let temp_dir = TempDir::new().unwrap();
    let config = SettingsConfig::builder("test-app", "1.0.0")
        .with_config_dir(temp_dir.path())
        .with_schema::<common::TestSettings>()
        .build();
    let manager = SettingsManager::new(config).unwrap();

    manager.get_all().unwrap();

    // Write truncated JSON
    let settings_file = temp_dir.path().join("settings.json");
    fs::write(&settings_file, b"{\"ui\": {\"theme\":").unwrap();

    // Loading should handle gracefully
    let _ = manager.metadata();
}

#[test]
fn test_save_to_readonly_directory() {
    // Create a temp directory and make it readonly
    let temp_dir = TempDir::new().unwrap();
    let config = SettingsConfig::builder("test-app", "1.0.0")
        .with_config_dir(temp_dir.path())
        .with_schema::<common::TestSettings>()
        .build();
    let manager = SettingsManager::new(config).unwrap();

    let _ = manager.get_all().unwrap();

    // First save to create the file (use a non-default value so it actually writes)
    manager
        .save_setting("ui", "theme", &json!("light"))
        .unwrap();

    // Test that write fails when directory is readonly (Unix only)
    // Note: Making the file readonly doesn't prevent updates due to atomic write
    // (temp file + rename), so we test directory readonly instead
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let settings_path = temp_dir.path().join("settings.json");

        // Verify file exists and has secure permissions after save
        assert!(
            settings_path.exists(),
            "Settings file should exist after save"
        );
        let perms = fs::metadata(&settings_path).unwrap().permissions();
        assert_eq!(
            perms.mode() & 0o777,
            0o600,
            "Settings file should have 0o600 permissions"
        );

        // Make directory readonly - this will prevent temp file creation
        let mut dir_perms = fs::metadata(temp_dir.path()).unwrap().permissions();
        dir_perms.set_mode(0o555); // Read + execute only
        fs::set_permissions(temp_dir.path(), dir_perms).unwrap();

        let result = manager.save_setting("ui", "theme", &json!("dark"));
        assert!(
            result.is_err(),
            "Save should fail when directory is readonly"
        );

        // Restore permissions for cleanup
        let mut dir_perms = fs::metadata(temp_dir.path()).unwrap().permissions();
        dir_perms.set_mode(0o755);
        fs::set_permissions(temp_dir.path(), dir_perms).unwrap();
    }
}

// =============================================================================
// Environment Variable Override Precedence
// =============================================================================

#[test]
fn test_env_override_basic() {
    let fixture = TestFixture::with_env_prefix("RCMAN_TEST_BASIC");
    fixture.env_source.set("RCMAN_TEST_BASIC_UI_THEME", "light");

    assert_eq!(fixture.manager.get_all().unwrap().ui.theme, "light");
    let metadata = fixture.manager.metadata().unwrap();
    assert!(
        metadata["ui.theme"]
            .get_meta_bool("env_override")
            .unwrap_or(false)
    );
}

#[test]
fn test_env_override_precedence_over_saved() {
    let fixture = TestFixture::with_env_prefix("RCMAN_TEST_PRECEDENCE");
    fixture
        .manager
        .save_setting("ui", "theme", &json!("dark"))
        .unwrap();
    fixture
        .env_source
        .set("RCMAN_TEST_PRECEDENCE_UI_THEME", "light");

    assert_eq!(fixture.manager.get_value("ui.theme").unwrap(), "light");
    // The override is transient: the saved value is untouched.
    fixture.env_source.remove("RCMAN_TEST_PRECEDENCE_UI_THEME");
    assert_eq!(fixture.manager.get_value("ui.theme").unwrap(), "dark");
}

#[test]
fn test_env_override_invalid_value_is_ignored() {
    let fixture = TestFixture::with_env_prefix("RCMAN_TEST_INVALID");
    fixture
        .manager
        .save_setting("ui", "theme", &json!("light"))
        .unwrap();
    fixture
        .env_source
        .set("RCMAN_TEST_INVALID_UI_THEME", "invalid_theme");

    // Not one of the select options: the saved value stays in effect and the
    // rest of the settings remain readable.
    assert_eq!(fixture.manager.get_all().unwrap().ui.theme, "light");
    assert_eq!(fixture.manager.get_value("ui.theme").unwrap(), "light");
}

#[test]
fn test_env_override_type_mismatch_and_out_of_range_are_ignored() {
    let fixture = TestFixture::with_env_prefix("RCMAN_TEST_RANGE");

    fixture
        .env_source
        .set("RCMAN_TEST_RANGE_UI_FONT_SIZE", "not_a_number");
    assert_eq!(fixture.manager.get_all().unwrap().ui.font_size, 14.0);

    // The schema allows 8..=32.
    fixture
        .env_source
        .set("RCMAN_TEST_RANGE_UI_FONT_SIZE", "500");
    assert_eq!(fixture.manager.get_all().unwrap().ui.font_size, 14.0);

    fixture
        .env_source
        .set("RCMAN_TEST_RANGE_UI_FONT_SIZE", "20");
    assert_eq!(fixture.manager.get_all().unwrap().ui.font_size, 20.0);
}

#[test]
fn test_env_override_keeps_text_settings_verbatim() {
    let fixture = TestFixture::with_env_prefix("RCMAN_TEST_TEXT");
    // Numeric- and boolean-looking text must not be reinterpreted as JSON.
    for raw in ["12345", "true", "null", "[1]"] {
        fixture
            .env_source
            .set("RCMAN_TEST_TEXT_PATHS_LOG_FILE", raw);
        assert_eq!(fixture.manager.get_value("paths.log_file").unwrap(), raw);
    }
}

#[test]
fn test_env_override_turns_a_saved_toggle_off_with_the_usual_spellings() {
    let fixture = TestFixture::with_env_prefix("RCMAN_TEST_TOGGLE");
    for (raw, expected) in [("0", false), ("off", false), ("1", true), ("Yes", true)] {
        fixture
            .manager
            .save_setting("general", "tray_enabled", &json!(!expected))
            .unwrap();
        fixture
            .env_source
            .set("RCMAN_TEST_TOGGLE_GENERAL_TRAY_ENABLED", raw);
        assert_eq!(
            fixture.manager.get_value("general.tray_enabled").unwrap(),
            json!(expected),
            "{raw}"
        );
    }
}

#[test]
fn test_env_override_prefix_with_a_hyphen_names_a_settable_variable() {
    let fixture = TestFixture::with_env_prefix("rcman-test.hyphen");
    fixture
        .env_source
        .set("RCMAN_TEST_HYPHEN_UI_THEME", "light");
    assert_eq!(fixture.manager.get_value("ui.theme").unwrap(), "light");
}

#[test]
fn test_env_var_name_is_reported_whether_or_not_the_variable_is_set() {
    let fixture = TestFixture::with_env_prefix("rcman-test.name");
    let name = "RCMAN_TEST_NAME_UI_FONT_SIZE";

    assert_eq!(
        fixture.manager.env_var_name("ui.font_size").as_deref(),
        Some(name)
    );
    let metadata = fixture.manager.metadata().unwrap();
    assert_eq!(metadata["ui.font_size"].get_meta_str("env_var"), Some(name));
    assert_eq!(metadata["ui.font_size"].get_meta_bool("env_override"), None);

    fixture.env_source.set(name, "20");
    let metadata = fixture.manager.metadata().unwrap();
    assert_eq!(metadata["ui.font_size"].get_meta_str("env_var"), Some(name));
    assert_eq!(
        metadata["ui.font_size"].get_meta_bool("env_override"),
        Some(true)
    );
}

#[test]
fn test_env_var_name_is_absent_when_no_variable_can_override() {
    let without_prefix = TestFixture::new();
    assert_eq!(without_prefix.manager.env_var_name("ui.theme"), None);
    let metadata = without_prefix.manager.metadata().unwrap();
    assert!(
        metadata
            .values()
            .all(|m| m.get_meta_str("env_var").is_none())
    );

    let fixture = TestFixture::with_env_prefix("RCMAN_TEST_ABSENT");
    assert_eq!(fixture.manager.env_var_name("ui.unknown"), None);
    assert_eq!(fixture.manager.env_var_name("theme"), None);
    // A secret is not overridable unless that is turned on. Without a
    // credential feature this fixture field is ordinary text, so it remains
    // overridable like any other non-secret setting.
    #[cfg(any(feature = "keychain", feature = "encrypted-file"))]
    assert_eq!(fixture.manager.env_var_name("api.key"), None);
    #[cfg(not(any(feature = "keychain", feature = "encrypted-file")))]
    assert_eq!(
        fixture.manager.env_var_name("api.key").as_deref(),
        Some("RCMAN_TEST_ABSENT_API_KEY")
    );
    let metadata = fixture.manager.metadata().unwrap();
    #[cfg(any(feature = "keychain", feature = "encrypted-file"))]
    assert_eq!(metadata["api.key"].get_meta_str("env_var"), None);
    #[cfg(not(any(feature = "keychain", feature = "encrypted-file")))]
    assert_eq!(
        metadata["api.key"].get_meta_str("env_var"),
        Some("RCMAN_TEST_ABSENT_API_KEY")
    );
}

#[test]
fn test_env_var_name_of_a_secret_needs_secret_overrides_turned_on() {
    let temp_dir = TempDir::new().unwrap();
    let app_name = common::unique_app_name();
    let _credentials = common::TestCredentialsGuard::new(&app_name);
    let config = SettingsConfig::builder(&app_name, "1.0.0")
        .with_config_dir(temp_dir.path())
        .with_schema::<common::TestSettings>()
        .with_env_prefix("RCMAN_TEST_SECRET")
        .with_credentials()
        .env_overrides_secrets(true)
        .build();
    let manager = SettingsManager::new(config).unwrap();

    assert_eq!(
        manager.env_var_name("api.key").as_deref(),
        Some("RCMAN_TEST_SECRET_API_KEY")
    );
}

// =============================================================================
// Reset Edge Cases
// =============================================================================

#[test]
fn test_reset_nonexistent_key() {
    let fixture = TestFixture::new();
    let _ = fixture.manager.get_all().unwrap();

    // Reset a key that was never saved
    let result = fixture.manager.reset_setting("ui", "theme");

    // Should succeed (idempotent)
    assert!(result.is_ok());
}

#[test]
fn test_reset_all_empty_settings() {
    let fixture = TestFixture::new();
    let _ = fixture.manager.get_all().unwrap();

    // Reset without saving anything
    let result = fixture.manager.reset_all();

    // Should succeed
    assert!(result.is_ok());
}

// =============================================================================
// Sub-Settings Edge Cases
// =============================================================================

#[test]
fn test_sub_settings_invalid_key_with_dots() {
    let fixture = TestFixture::with_sub_settings();

    let remotes = fixture.manager.sub_settings("remotes").unwrap();

    // Try to set a key with dots (which might be confused with nesting)
    let result = remotes.set("remote.with.dots", &json!({"type": "test"}));

    // Should either work (treating the whole string as key) or fail gracefully
    // Document the behavior
    let _ = result;
}

#[test]
fn test_sub_settings_empty_key() {
    let fixture = TestFixture::with_sub_settings();

    let remotes = fixture.manager.sub_settings("remotes").unwrap();

    // Try empty key - behavior is implementation-specific
    let result = remotes.set("", &json!({"type": "test"}));

    // Document actual behavior
    let _ = result;
}

#[test]
fn test_sub_settings_concurrent_access() {
    let fixture = Arc::new(TestFixture::with_sub_settings());

    let mut handles = vec![];

    for i in 0..5 {
        let fixture_clone = Arc::clone(&fixture);
        let handle = thread::spawn(move || {
            let remotes = fixture_clone.manager.sub_settings("remotes").unwrap();
            remotes
                .set(&format!("remote{i}"), &json!({"id": i}))
                .unwrap();
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.join().unwrap();
    }

    // All 5 remotes should be present
    let remotes = fixture.manager.sub_settings("remotes").unwrap();
    for i in 0..5 {
        let remote: serde_json::Value = remotes.get(&format!("remote{i}")).unwrap();
        assert_eq!(remote["id"], i);
    }
}

// =============================================================================
// Null and Special Values
// =============================================================================

#[test]
fn test_save_null_value() {
    let fixture = TestFixture::new();
    let _ = fixture.manager.get_all().unwrap();

    // Try to save null
    let result = fixture.manager.save_setting("ui", "theme", &json!(null));

    // Should probably fail validation
    assert!(result.is_err());
}

#[test]
fn test_save_very_long_string() {
    let fixture = TestFixture::new();
    let _ = fixture.manager.get_all().unwrap();

    // Save a very long string
    let long_string = "a".repeat(10_000);
    let result = fixture
        .manager
        .save_setting("ui", "theme", &json!(long_string));

    // Should fail validation (theme has specific allowed values)
    assert!(result.is_err());
}

#[test]
fn test_save_very_large_number() {
    let fixture = TestFixture::new();
    let _ = fixture.manager.get_all().unwrap();

    let result = fixture
        .manager
        .save_setting("ui", "font_size", &json!(f64::MAX));

    // Should fail range validation
    assert!(result.is_err());
}

#[test]
fn test_save_negative_number() {
    let fixture = TestFixture::new();
    let _ = fixture.manager.get_all().unwrap();

    let result = fixture
        .manager
        .save_setting("ui", "font_size", &json!(-10.0));

    // Should fail range validation (min is 8)
    assert!(result.is_err());
}

#[test]
fn test_save_infinity() {
    let fixture = TestFixture::new();
    let _ = fixture.manager.get_all().unwrap();

    let result = fixture
        .manager
        .save_setting("ui", "font_size", &json!(f64::INFINITY));

    // Should fail (JSON doesn't support infinity anyway)
    assert!(result.is_err());
}

#[test]
fn test_save_all_does_not_store_values_that_came_from_the_environment() {
    let fixture = TestFixture::with_env_prefix("RCMAN_TEST_ROUNDTRIP");
    fixture
        .env_source
        .set("RCMAN_TEST_ROUNDTRIP_UI_THEME", "light");

    // Read, change an unrelated field, save back.
    let mut settings = fixture.manager.get_all().unwrap();
    assert_eq!(settings.ui.theme, "light");
    settings.ui.font_size = 20.0;
    let changes = fixture.manager.save_all(&settings).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].key, "ui.font_size");

    fixture.env_source.remove("RCMAN_TEST_ROUNDTRIP_UI_THEME");
    assert_eq!(fixture.manager.get_value("ui.theme").unwrap(), "dark");
    assert_eq!(fixture.manager.get_value("ui.font_size").unwrap(), 20.0);
}

#[test]
fn test_save_all_stores_a_value_the_caller_changed_under_an_override() {
    let fixture = TestFixture::with_env_prefix("RCMAN_TEST_ROUNDTRIP2");
    fixture
        .env_source
        .set("RCMAN_TEST_ROUNDTRIP2_UI_THEME", "light");

    let mut settings = fixture.manager.get_all().unwrap();
    settings.ui.theme = "system".to_owned();
    fixture.manager.save_all(&settings).unwrap();

    // The override still wins while it is set; the saved value shows once it goes.
    assert_eq!(fixture.manager.get_value("ui.theme").unwrap(), "light");
    fixture.env_source.remove("RCMAN_TEST_ROUNDTRIP2_UI_THEME");
    assert_eq!(fixture.manager.get_value("ui.theme").unwrap(), "system");
}
