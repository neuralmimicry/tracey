//! Secret redaction for configuration logging.
//!
//! Configuration structs that hold credentials implement `Debug` through
//! [`redacted_json`], so `?config` in a log line, a panic message or a test
//! failure never prints a key or token. Redaction is by field name, so a new
//! secret field is covered as soon as its name follows the usual conventions
//! (`*_key`, `*token*`, `*secret*`, `*password*`, `*credential*`, `*bearer*`).
//!
//! Only non-empty string values are replaced. Numbers, booleans, `null` and
//! empty strings stay visible, so the log still shows whether a secret is set.
//! Credentials embedded in URLs (`scheme://user:pass@host`) are stripped from
//! every string value, whatever the field is called.

use serde::Serialize;
use serde_json::Value;

/// Replacement text for a redacted value.
pub const REDACTED: &str = "<redacted>";

/// Returns true when a field with this name holds a secret.
pub fn is_secret_field(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name == "key"
        || name.ends_with("_key")
        || name.contains("token")
        || name.contains("secret")
        || name.contains("password")
        || name.contains("passwd")
        || name.contains("credential")
        || name.contains("bearer")
        || name == "authorization"
}

/// Redacts secrets in a JSON value in place.
pub fn redact_value(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (name, child) in map.iter_mut() {
                if is_secret_field(name) {
                    redact_secret(child);
                } else {
                    redact_value(child);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(redact_value),
        Value::String(text) => {
            if let Some(stripped) = strip_url_credentials(text) {
                *text = stripped;
            }
        }
        _ => {}
    }
}

/// Serialises `value` to compact JSON with every secret redacted.
pub fn redacted_json<T: Serialize + ?Sized>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(mut json) => {
            redact_value(&mut json);
            json.to_string()
        }
        Err(_) => format!("\"{REDACTED}: unserialisable\""),
    }
}

fn redact_secret(value: &mut Value) {
    match value {
        Value::String(text) if !text.is_empty() => *text = REDACTED.to_string(),
        Value::Array(items) => items.iter_mut().for_each(redact_secret),
        Value::Object(_) => redact_value(value),
        _ => {}
    }
}

/// Removes `user:password@` from a URL, returning `None` when there is none.
fn strip_url_credentials(text: &str) -> Option<String> {
    let scheme_end = text.find("://")? + 3;
    let rest = &text[scheme_end..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let at = rest[..authority_end].rfind('@')?;
    Some(format!(
        "{}{}@{}",
        &text[..scheme_end],
        REDACTED,
        &rest[at + 1..]
    ))
}

/// Implements `Debug` for serialisable types by printing [`redacted_json`].
#[macro_export]
#[doc(hidden)]
macro_rules! impl_redacted_debug {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl ::std::fmt::Debug for $ty {
                fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                    f.write_str(&$crate::redact::redacted_json(self))
                }
            }
        )+
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_field_names_are_recognised() {
        for name in [
            "shared_key",
            "static_token",
            "bearer_token",
            "recruit_token",
            "lab_token",
            "client_secret",
            "password",
            "key",
            "Authorization",
        ] {
            assert!(is_secret_field(name), "{name} should be secret");
        }
        for name in [
            "summary_top_keys",
            "event_ip_keys",
            "ssh_key_path",
            "agent_id",
            "listen_addr",
        ] {
            assert!(!is_secret_field(name), "{name} should not be secret");
        }
    }

    #[test]
    fn redaction_replaces_nested_secrets_and_keeps_shape() {
        let mut value = serde_json::json!({
            "agent_id": "node-a",
            "discovery": {"shared_key": "sentinel-discovery", "ttl_ms": 10},
            "auth": {"token": {"static_token": "sentinel-token", "cache_ttl_ms": 5}},
            "unset_token": null,
            "empty_key": "",
            "list": [{"bearer_token": "sentinel-bearer"}],
            "url": "https://user:sentinel-pass@example.com/path?x=1"
        });
        redact_value(&mut value);
        let text = value.to_string();
        for sentinel in [
            "sentinel-discovery",
            "sentinel-token",
            "sentinel-bearer",
            "sentinel-pass",
        ] {
            assert!(!text.contains(sentinel), "{sentinel} leaked: {text}");
        }
        assert_eq!(value["agent_id"], "node-a");
        assert_eq!(value["discovery"]["ttl_ms"], 10);
        assert_eq!(value["auth"]["token"]["cache_ttl_ms"], 5);
        assert_eq!(value["auth"]["token"]["static_token"], REDACTED);
        assert_eq!(value["unset_token"], Value::Null);
        assert_eq!(value["empty_key"], "");
        assert_eq!(value["url"], "https://<redacted>@example.com/path?x=1");
    }

    #[test]
    fn urls_without_credentials_are_untouched() {
        assert_eq!(strip_url_credentials("http://127.0.0.1:48000/status"), None);
        assert_eq!(strip_url_credentials("not a url"), None);
        assert_eq!(strip_url_credentials("http://host/path@not-userinfo"), None);
    }
}
