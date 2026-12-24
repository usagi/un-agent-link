//! Local preference for the responder, never supplied by a remote message.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(try_from = "String")]
pub struct ReplyLanguage(String);

impl TryFrom<String> for ReplyLanguage {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let mut parts = value.split('-');
        let first = parts.next().unwrap_or_default();
        if !((2..=3).contains(&first.len())
            && first.bytes().all(|b| b.is_ascii_lowercase())
            && value.len() <= 32
            && parts.all(|v| {
                (1..=8).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric())
            }))
        {
            return Err("invalid reply language tag");
        }
        Ok(Self(value))
    }
}

impl ReplyLanguage {
    pub fn hint(value: Option<&Self>) -> String {
        value.map_or_else(String::new, |v| {
            format!(" Preferred reply language: {}.", v.0)
        })
    }
}
