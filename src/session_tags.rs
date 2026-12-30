//! Bounded, untrusted discovery metadata. Tags never confer authorization.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const LIMIT: usize = 8;
const MAX_BYTES: usize = 48;
const ERROR: &str =
    "session_tags requires up to 8 strings of 1-48 bytes using letters, numbers or . _ : + / -";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<String>")]
pub struct SessionTags(pub(crate) Vec<String>);

impl TryFrom<Vec<String>> for SessionTags {
    type Error = &'static str;
    fn try_from(mut tags: Vec<String>) -> Result<Self, Self::Error> {
        if tags.len() > LIMIT
            || tags.iter().any(|s| {
                s.is_empty()
                    || s.len() > MAX_BYTES
                    || !s
                        .chars()
                        .all(|c| c.is_alphanumeric() || "._:+/-".contains(c))
            })
        {
            return Err(ERROR);
        }
        tags.sort_unstable();
        tags.dedup();
        Ok(Self(tags))
    }
}

impl SessionTags {
    pub fn schema() -> Value {
        json!({"type":"array","maxItems":LIMIT,"items":{"type":"string","minLength":1,"maxLength":MAX_BYTES},
            "description":"Case-sensitive public session labels. Use [] to clear on announce. Search requires every label. Never include secrets."})
    }

    pub fn from_args(args: &Value) -> Result<Option<Self>, &'static str> {
        args.get("session_tags")
            .map(|v| serde_json::from_value(v.clone()).map_err(|_| ERROR))
            .transpose()
    }
}

/// Optimistic directory comparison only. This value never authorizes a call.
pub fn selection(row: &Value) -> String {
    let fields = json!([
        row.get("address").or_else(|| row.get("mailbox")),
        &row["banner"],
        &row["session_tags"]
    ]);
    un_agent_link_protocol::identity::to_lower_hex(&un_agent_link_protocol::crypto::sha256(
        fields.to_string().as_bytes(),
    ))
}

pub fn selection_schema() -> Value {
    json!({"type":"string","pattern":"^[0-9a-f]{64}$","description":"Copy selection from a participants search. If the chosen entry changes, search again before a new request."})
}

/// An absent tag list means unknown support, distinct from a known empty set.
pub fn search(rows: &mut Vec<Value>, query: &SessionTags, compact: bool) -> Value {
    let mut unknown = 0usize;
    rows.retain_mut(|row| {
        let labels = row.get("session_tags").and_then(Value::as_array);
        if labels.is_none() {
            unknown += 1;
        }
        if !query
            .0
            .iter()
            .all(|tag| labels.is_some_and(|list| list.iter().any(|v| v.as_str() == Some(tag))))
        {
            return false;
        }
        row["selection"] = json!(selection(row));
        if compact && let Some(obj) = row.as_object_mut() {
            obj.retain(|key, _| {
                matches!(
                    key.as_str(),
                    "address"
                        | "node"
                        | "mailbox_id"
                        | "mailbox"
                        | "agent"
                        | "selection"
                        | "banner"
                        | "delivery"
                        | "self"
                        | "slot_id"
                        | "session_tags"
                )
            });
        }
        true
    });
    let status = match rows.len() {
        0 if unknown > 0 => "unknown",
        0 => "none",
        1 => "single",
        _ => "multiple",
    };
    json!({"status":status,"matches":rows.len(),"unknown_tags":unknown})
}

pub(crate) fn add_gaps(summary: &mut Value, (expired, recheck): (usize, usize)) {
    summary["expired"] = json!(expired);
    summary["certificate_recheck"] = json!(recheck);
    if summary["status"] == "none" && expired + recheck > 0 {
        summary["status"] = json!("incomplete");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Call;

    #[test]
    fn cli_and_stdio_queries_share_limits_and_legacy_wire_shape() {
        let args = json!({"session_tags":["UI","テスト","UI"],"compact":true});
        assert_eq!(
            Call::cli(&["list", "--compact", "--tag", "テスト", "--tag", "UI"], "").unwrap(),
            Call::mcp("participants", args).unwrap()
        );
        assert_eq!(
            Call::cli(&["announce", "test", "--clear-tags"], "").unwrap(),
            Call::mcp("announce", json!({"banner":"test","session_tags":[]})).unwrap()
        );
        assert_eq!(
            serde_json::to_value(Call::cli(&["list"], "").unwrap()).unwrap(),
            json!({"participants":{}})
        );
        for invalid in [
            json!(null),
            json!([""]),
            json!(["a b"]),
            json!(["あ".repeat(17)]),
            json!(vec!["x"; 9]),
        ] {
            assert!(Call::mcp("participants", json!({"session_tags":invalid})).is_err());
        }
        let mut rows = vec![
            json!({"address":"legacy"}),
            json!({"address":"empty","session_tags":[]}),
            json!({"address":"case","session_tags":["ui"]}),
        ];
        let tags = SessionTags::try_from(vec!["UI".into()]).unwrap();
        let summary = search(&mut rows, &tags, true);
        assert_eq!(summary["status"], "unknown");
        assert_eq!(summary["unknown_tags"], 1);
        assert!(rows.is_empty());
    }
}
