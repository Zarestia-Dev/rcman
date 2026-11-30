//! Environment variable handling for settings
//!
//! Helper struct to encapsulate logic for overriding settings via env vars.

use crate::config::{EnvSource, SettingMetadata, SettingType};
use serde_json::Value;

/// Handles environment variable lookups and parsing
pub struct EnvironmentHandler {
    prefix: Option<String>,
    source: std::sync::Arc<dyn EnvSource>,
    /// Invalid overrides already reported, so that a variable read on every
    /// access is logged once and not once per read.
    reported: std::sync::Mutex<std::collections::HashSet<String>>,
}

impl EnvironmentHandler {
    pub fn new(prefix: Option<String>, source: std::sync::Arc<dyn EnvSource>) -> Self {
        Self {
            prefix,
            source,
            reported: std::sync::Mutex::default(),
        }
    }

    /// Log that the override of `key` was ignored, the first time it is seen with
    /// this value. A changed value is a new problem and is logged again.
    pub fn report_invalid(&self, key: &str, value: &Value, reason: &dyn std::fmt::Display) {
        let first = self
            .reported
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(format!("{key}={value}"));
        if first {
            log::warn!("Ignoring invalid environment override for '{key}': {reason}");
        }
    }

    /// Get the environment variable name for a setting key
    ///
    /// Returns None if env var overrides are disabled.
    /// Format: {PREFIX}_{CATEGORY}_{KEY} (all uppercase). Dots and hyphens become
    /// underscores, as for the credential variables, because a shell cannot set a
    /// variable whose name has either.
    pub fn get_env_var_name(&self, key: &str) -> Option<String> {
        let name = |part: &str| part.to_uppercase().replace(['-', '.'], "_");
        self.prefix
            .as_ref()
            .map(|prefix| format!("{}_{}", name(prefix), name(key)))
    }

    /// Parse the environment variable overriding `key`, if one is set.
    ///
    /// Text settings take the variable verbatim, so `PORT_LABEL=8080` stays the
    /// string `"8080"`, and so does a select whose option is that string. A toggle
    /// accepts `true`/`false`, `yes`/`no`, `on`/`off` and `1`/`0`. Other types
    /// accept JSON, then `true`/`false`, then numbers.
    pub fn get_env_override(&self, key: &str, metadata: &SettingMetadata) -> Option<Value> {
        let env_var_name = self.get_env_var_name(key)?;
        let env_value = self.source.var(&env_var_name).ok()?;
        Some(parse(env_value, metadata))
    }
}

fn parse(env_value: String, metadata: &SettingMetadata) -> Value {
    match metadata.setting_type {
        SettingType::Text => return Value::String(env_value),
        SettingType::Toggle => {
            let spelling = env_value.trim().to_ascii_lowercase();
            match spelling.as_str() {
                "true" | "yes" | "on" | "1" => return Value::Bool(true),
                "false" | "no" | "off" | "0" => return Value::Bool(false),
                _ => {}
            }
        }
        SettingType::Select
            if metadata
                .constraints
                .options
                .iter()
                .flatten()
                .any(|option| option.value.as_str() == Some(env_value.as_str())) =>
        {
            return Value::String(env_value);
        }
        _ => {}
    }
    serde_json::from_str(&env_value).unwrap_or_else(|_| {
        if env_value.eq_ignore_ascii_case("true") {
            Value::Bool(true)
        } else if env_value.eq_ignore_ascii_case("false") {
            Value::Bool(false)
        } else if let Ok(n) = env_value.parse::<i64>() {
            Value::Number(n.into())
        } else if let Ok(n) = env_value.parse::<f64>() {
            serde_json::Number::from_f64(n)
                .map_or_else(|| Value::String(env_value.clone()), Value::Number)
        } else {
            Value::String(env_value)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SettingOption;
    use serde_json::json;
    use std::collections::HashMap;

    struct Vars(HashMap<&'static str, &'static str>);

    impl EnvSource for Vars {
        fn var(&self, key: &str) -> Result<String, std::env::VarError> {
            self.0
                .get(key)
                .map(|value| (*value).to_owned())
                .ok_or(std::env::VarError::NotPresent)
        }
    }

    fn handler(prefix: &str, vars: &[(&'static str, &'static str)]) -> EnvironmentHandler {
        EnvironmentHandler::new(
            Some(prefix.to_owned()),
            std::sync::Arc::new(Vars(vars.iter().copied().collect())),
        )
    }

    #[test]
    fn variable_names_use_only_letters_digits_and_underscores() {
        let handler = handler("my-app.v2", &[]);
        assert_eq!(
            handler.get_env_var_name("ui.font-size").as_deref(),
            Some("MY_APP_V2_UI_FONT_SIZE")
        );
        assert_eq!(
            EnvironmentHandler::new(None, std::sync::Arc::new(Vars(HashMap::new())))
                .get_env_var_name("ui.theme"),
            None
        );
    }

    #[test]
    fn a_toggle_accepts_the_usual_spellings_of_on_and_off() {
        let toggle = SettingMetadata::toggle(true);
        for (raw, expected) in [
            ("true", true),
            ("TRUE", true),
            (" yes ", true),
            ("On", true),
            ("1", true),
            ("false", false),
            ("No", false),
            ("OFF", false),
            ("0", false),
        ] {
            let handler = handler("A", &[("A_X", raw)]);
            assert_eq!(
                handler.get_env_override("x", &toggle),
                Some(json!(expected)),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn a_toggle_keeps_an_unknown_spelling_for_validation_to_reject() {
        let toggle = SettingMetadata::toggle(true);
        for raw in ["maybe", "2", ""] {
            let handler = handler("A", &[("A_X", raw)]);
            let value = handler.get_env_override("x", &toggle).unwrap();
            assert!(toggle.validate(&value).is_err(), "{raw:?} -> {value}");
        }
    }

    #[test]
    fn a_select_option_that_looks_like_a_number_stays_a_string() {
        let select = SettingMetadata::select(
            "1",
            vec![
                SettingOption::new("1", "One"),
                SettingOption::new("true", "Yes"),
            ],
        );
        for raw in ["1", "true"] {
            let handler = handler("A", &[("A_X", raw)]);
            let value = handler.get_env_override("x", &select).unwrap();
            assert_eq!(value, json!(raw));
            assert!(select.validate(&value).is_ok());
        }
    }

    #[test]
    fn a_select_of_numbers_still_reads_the_variable_as_a_number() {
        let select = SettingMetadata::select(
            2,
            vec![SettingOption::new(1, "One"), SettingOption::new(2, "Two")],
        );
        let handler = handler("A", &[("A_X", "1")]);
        assert_eq!(handler.get_env_override("x", &select), Some(json!(1)));
    }

    #[test]
    fn numbers_lists_and_objects_are_read_as_json() {
        let number = SettingMetadata::number(1.0);
        let list = SettingMetadata::list(&[]);
        let handler = handler(
            "A",
            &[("A_N", "20"), ("A_F", "2.5"), ("A_L", r#"["a","b"]"#)],
        );
        assert_eq!(handler.get_env_override("n", &number), Some(json!(20)));
        assert_eq!(handler.get_env_override("f", &number), Some(json!(2.5)));
        assert_eq!(
            handler.get_env_override("l", &list),
            Some(json!(["a", "b"]))
        );
    }
}
