//! Consultation rules. Callers must supply authenticated session IDs.

pub mod install;
pub mod language;
pub mod protocol;
pub mod session_tags;
pub mod sqlite;
pub mod v2;

use std::collections::HashSet;
use std::sync::Mutex;
use std::time::Duration;

const LIFETIME: Duration = Duration::from_secs(30 * 60);

/// Local to one relay. Requests are append-only, so indices are never reused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestId(usize);

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    UnknownSession,
    SelfAddressed,
    InvalidBody,
    InvalidDeadline,
    /// Missing, expired and inaccessible requests are indistinguishable.
    Unavailable,
    AlreadyAnswered,
    Poisoned,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Question {
    pub id: RequestId,
    pub sender: String,
    pub body: String,
    pub expires_at: Duration,
}

struct Request {
    question: Question,
    recipient: String,
    answer: Option<String>,
}

pub struct Relay<F> {
    sessions: HashSet<String>,
    clock: F,
    requests: Mutex<Vec<Request>>,
}

fn body(text: &str) -> Result<&str, Error> {
    let text = text.trim();
    if text.is_empty() || text.chars().nth(4096).is_some() {
        return Err(Error::InvalidBody);
    }
    Ok(text)
}

impl<F: Fn() -> Duration> Relay<F> {
    /// The clock must be monotonic and must not call back into the relay.
    pub fn new<'a>(sessions: impl IntoIterator<Item = &'a str>, clock: F) -> Self {
        Self {
            sessions: sessions.into_iter().map(String::from).collect(),
            clock,
            requests: Mutex::new(Vec::new()),
        }
    }

    // Sample time after acquiring the lock so waiting cannot extend a deadline.
    fn access<T>(
        &self,
        actor: &str,
        operation: impl FnOnce(&mut Vec<Request>, Duration) -> Result<T, Error>,
    ) -> Result<T, Error> {
        if !self.sessions.contains(actor) {
            return Err(Error::UnknownSession);
        }
        let mut requests = self.requests.lock().map_err(|_| Error::Poisoned)?;
        operation(&mut requests, (self.clock)())
    }

    pub fn ask(&self, sender: &str, recipient: &str, text: &str) -> Result<RequestId, Error> {
        let text = body(text)?;
        self.access(sender, |requests, now| {
            if sender == recipient {
                return Err(Error::SelfAddressed);
            }
            if !self.sessions.contains(recipient) {
                return Err(Error::UnknownSession);
            }
            let id = RequestId(requests.len());
            let expires_at = now.checked_add(LIFETIME).ok_or(Error::InvalidDeadline)?;
            requests.push(Request {
                question: Question {
                    id,
                    sender: sender.into(),
                    body: text.into(),
                    expires_at,
                },
                recipient: recipient.into(),
                answer: None,
            });
            Ok(id)
        })
    }

    pub fn inbox(&self, recipient: &str) -> Result<Vec<Question>, Error> {
        self.access(recipient, |requests, now| {
            Ok(requests
                .iter()
                .filter(|r| {
                    r.recipient == recipient && r.answer.is_none() && now < r.question.expires_at
                })
                .map(|r| r.question.clone())
                .collect())
        })
    }

    pub fn reply(&self, recipient: &str, id: RequestId, text: &str) -> Result<(), Error> {
        let text = body(text)?;
        self.access(recipient, |requests, now| {
            let request = requests
                .get_mut(id.0)
                .filter(|r| r.recipient == recipient && now < r.question.expires_at)
                .ok_or(Error::Unavailable)?;
            if request.answer.is_some() {
                return Err(Error::AlreadyAnswered);
            }
            request.answer = Some(text.into());
            Ok(())
        })
    }

    /// Only the original sender can poll. None means the request is pending.
    pub fn result(&self, sender: &str, id: RequestId) -> Result<Option<String>, Error> {
        self.access(sender, |requests, now| {
            let request = requests
                .get(id.0)
                .filter(|r| r.question.sender == sender && now < r.question.expires_at)
                .ok_or(Error::Unavailable)?;
            Ok(request.answer.clone())
        })
    }
}
