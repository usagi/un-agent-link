use super::*;
pub(super) fn advertise(caps: &mut ServerCapabilities) {
    caps.experimental = Some([("claude/channel".into(), Default::default())].into());
}
pub(super) enum Sink {
    Claude(rmcp::Peer<RoleServer>),
    Resource(rmcp::Peer<RoleServer>),
    Stream(rmcp::service::SubscriptionSink),
}
pub(super) async fn start(server: &Server, sink: Sink, closed: CancellationToken) -> bool {
    let mut slot = server.subscription.lock().await;
    if slot.as_ref().is_some_and(|s| !s.is_cancelled()) {
        return false;
    }
    *slot = Some(closed.clone());
    let hint = un_agent_link::language::ReplyLanguage::hint(server.language.as_ref());
    let backend = server.backend.clone();

    tokio::spawn(async move {
        let _stop = closed.clone().drop_guard();
        loop {
            tokio::select! {
                _=closed.cancelled()=>return,
                _=tokio::time::sleep(std::time::Duration::from_millis(300))=>{}
            }
            let target = backend.clone();
            let next = tokio::task::spawn_blocking(move || match target {
                SessionBackend::Static { actor, db } => {
                    let mut guard = db.blocking_lock();
                    match &mut *guard {
                        Backend::Direct(store) => store
                            .claim_for(&actor)
                            .map_err(|e| crate::message(e).to_string()),
                        #[cfg(any(unix, windows))]
                        Backend::Socket(path, key) => {
                            let (data, _) = crate::daemon::request(
                                path,
                                key,
                                &actor,
                                &crate::daemon::auth::Channel::Claim {},
                                std::time::Duration::ZERO,
                            )?;
                            serde_json::from_value(data)
                                .map_err(|_| "invalid channel response".to_owned())
                        }
                    }
                }
                #[cfg(any(unix, windows))]
                SessionBackend::Dynamic(pool) => {
                    let (data, _) = pool
                        .default_slot()?
                        .channel_request(&crate::daemon::auth::Channel::Claim {})?;
                    serde_json::from_value(data).map_err(|_| "invalid channel response".to_owned())
                }
            })
            .await;
            let notice = match next {
                Ok(Ok(value)) => value,
                Ok(Err(e)) if e == "daemon unavailable" || e.starts_with("IPC ") => {
                    // Reconnect by looking for the next pending item. A lost
                    // claim response is never grounds to replay its notice.
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    continue;
                }
                _ => {
                    eprintln!("channel reservation failed");
                    return;
                }
            };
            let Some(n) = notice else { continue };
            // Never replay a reservation if the client disappears during a write.
            if closed.is_cancelled() {
                return;
            }
            let sent = match &sink {
                Sink::Claude(peer) => {
                    let preference = if n.kind == "ask" { hint.as_str() } else { "" };
                    let frame = CustomNotification::new(
                        "notifications/claude/channel",
                        Some(
                            json!({"content":format!("{}{}",crate::adapters::content(&n),preference)}),
                        ),
                    );
                    peer.send_notification(ServerNotification::CustomNotification(frame))
                        .await
                        .is_ok()
                }
                Sink::Resource(peer) => peer
                    .notify_resource_updated(ResourceUpdatedNotificationParam::new(URI))
                    .await
                    .is_ok(),
                Sink::Stream(stream) => stream.notify_resource_updated(URI).await.is_ok(),
            };
            if !sent {
                return;
            }
            let target = backend.clone();
            let saved = tokio::task::spawn_blocking(move || match target {
                SessionBackend::Static { actor, db } => {
                    let mut guard = db.blocking_lock();
                    match &mut *guard {
                        Backend::Direct(store) => store
                            .mark_queued(&n)
                            .map_err(|e| crate::message(e).to_string()),
                        #[cfg(any(unix, windows))]
                        Backend::Socket(path, key) => {
                            let op = crate::daemon::auth::Channel::Confirm {
                                request_id: n.request_id,
                                kind: n.kind,
                            };
                            let (data, _) = crate::daemon::request(
                                path,
                                key,
                                &actor,
                                &op,
                                std::time::Duration::ZERO,
                            )?;
                            data.as_bool()
                                .ok_or_else(|| "invalid channel confirmation".to_owned())
                        }
                    }
                }
                #[cfg(any(unix, windows))]
                SessionBackend::Dynamic(pool) => {
                    let op = crate::daemon::auth::Channel::Confirm {
                        request_id: n.request_id,
                        kind: n.kind,
                    };
                    let (data, _) = pool.default_slot()?.channel_request(&op)?;
                    data.as_bool()
                        .ok_or_else(|| "invalid channel confirmation".to_owned())
                }
            })
            .await;
            if !matches!(saved, Ok(Ok(_))) {
                eprintln!("channel completion unknown");
            }
        }
    });
    true
}
