//! Incoming offers as desktop notifications with Accept and Decline.
//!
//! On Linux `fileshared` shows them itself (org.freedesktop.Notifications),
//! so they arrive, and their buttons work, with no app window open; an app
//! connected to it leaves them to it. Elsewhere the app shows them, with
//! the same words ([`offer_text`]).

use fileshare_core::engine::TransferSummary;

/// Title and body of an offer's notification.
pub fn offer_text(t: &TransferSummary) -> (String, String) {
    let sender = match t
        .peer_name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
    {
        Some(name) => name.to_string(),
        None if t.peer_fingerprint.starts_with("blip://") => "A Blip device".to_string(),
        None if t.peer_fingerprint.starts_with("bluetooth://") => "A Bluetooth device".to_string(),
        None => format!(
            "Device {}",
            t.peer_fingerprint.get(..6).unwrap_or(&t.peer_fingerprint)
        ),
    };
    let what = match t.files.as_slice() {
        [one] => one
            .path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&one.path)
            .to_string(),
        files => format!("{} files", files.len()),
    };
    (
        format!("{sender} wants to send you files"),
        format!("{what} · {}", human_bytes(t.bytes_total)),
    )
}

fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(target_os = "linux")]
pub use linux::run;

#[cfg(target_os = "linux")]
mod linux {
    use fileshare_core::{
        engine::{Event, TransferSummary},
        manifest::TransferId,
        store::Status,
        wire::Role,
    };
    use fileshare_ipc::Backend;
    use futures::StreamExt;
    use std::{collections::HashMap, sync::Arc};
    use tokio::sync::{broadcast::error::RecvError, watch};
    use zbus::zvariant::Value;

    // The buttons' keys carry the offer, so an answer can't reach another
    // one, whatever became of notification numbers meanwhile.
    const ACCEPT: &str = "accept:";
    const DECLINE: &str = "decline:";
    /// The key of a click on the notification itself.
    const OPEN: &str = "default";

    // `no_autostart`: at login, calling before the desktop is up must not
    // make D-Bus start some other notification server in its place.
    #[zbus::proxy(
        interface = "org.freedesktop.Notifications",
        default_service = "org.freedesktop.Notifications",
        default_path = "/org/freedesktop/Notifications"
    )]
    trait Notifications {
        #[zbus(no_autostart)]
        #[allow(clippy::too_many_arguments)]
        fn notify(
            &self,
            app_name: &str,
            replaces_id: u32,
            app_icon: &str,
            summary: &str,
            body: &str,
            actions: &[&str],
            hints: HashMap<&str, Value<'_>>,
            expire_timeout: i32,
        ) -> zbus::Result<u32>;
        #[zbus(no_autostart)]
        fn close_notification(&self, id: u32) -> zbus::Result<()>;
        #[zbus(no_autostart)]
        fn get_capabilities(&self) -> zbus::Result<Vec<String>>;
        #[zbus(signal)]
        fn action_invoked(&self, id: u32, action_key: String) -> zbus::Result<()>;
    }

    /// Show offers on `bus` while `enabled`, and act on their buttons, until
    /// `shut` fires.
    pub async fn run(
        bus: zbus::Connection,
        backend: Arc<dyn Backend>,
        enabled: impl Fn() -> bool + Send + 'static,
        mut shut: watch::Receiver<bool>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let server = NotificationsProxy::new(&bus).await?;
        let mut pressed = server.receive_action_invoked().await?;
        let mut servers = server.inner().receive_owner_changed().await?;
        let mut events = backend.subscribe().await?;
        let mut shown = Shown {
            server: server.clone(),
            ids: HashMap::new(),
        };
        if enabled() {
            shown.pending(backend.as_ref()).await;
        }
        loop {
            tokio::select! {
                _ = shut.changed() => break,
                // At login the daemon is up before the desktop; and a
                // restarted notification server forgot what it showed.
                Some(owner) = servers.next() => {
                    if owner.is_some() && enabled() {
                        shown.pending(backend.as_ref()).await;
                    }
                }
                Some(signal) = pressed.next() => {
                    if let Ok(args) = signal.args() {
                        shown.answer(&backend, args.id, &args.action_key);
                    }
                }
                event = events.recv() => match event {
                    Ok(Event::OfferReceived { transfer }) if enabled() => {
                        shown.offer(&transfer).await;
                    }
                    Ok(Event::TransferUpdated { transfer })
                        if transfer.status != Status::AwaitingDecision =>
                    {
                        shown.close(&transfer.id).await;
                    }
                    Ok(_) | Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => break,
                },
            }
        }
        // Nobody would answer the buttons any more.
        for n in shown.ids.into_values() {
            let _ = shown.server.close_notification(n).await;
        }
        Ok(())
    }

    /// The offers on screen, and their notification numbers.
    struct Shown {
        server: NotificationsProxy<'static>,
        ids: HashMap<TransferId, u32>,
    }

    impl Shown {
        async fn pending(&mut self, backend: &dyn Backend) {
            for t in backend.transfers_list().await.unwrap_or_default() {
                self.offer(&t).await;
            }
        }

        async fn offer(&mut self, t: &TransferSummary) {
            if t.status != Status::AwaitingDecision || t.role != Role::Receiver {
                return;
            }
            let (title, body) = super::offer_text(t);
            let accept = format!("{ACCEPT}{}", t.id);
            let decline = format!("{DECLINE}{}", t.id);
            let actions = [&accept, "Accept", &decline, "Decline", OPEN, "Open"];
            let replaces = self.ids.get(&t.id).copied().unwrap_or(0);
            match show(&self.server, replaces, &title, &body, &actions).await {
                Ok(id) => {
                    self.ids.insert(t.id, id);
                }
                // Shown when a notification server comes up.
                Err(e) => tracing::info!(id = %t.id, "cannot show the offer notification: {e}"),
            }
        }

        async fn close(&mut self, id: &TransferId) {
            if let Some(n) = self.ids.remove(id) {
                let _ = self.server.close_notification(n).await;
            }
        }

        /// Act on a button. Every application's presses arrive here; ours
        /// have our keys, or our number for a click on the notification.
        fn answer(&self, backend: &Arc<dyn Backend>, number: u32, key: &str) {
            if key == OPEN {
                if let Some((id, _)) = self.ids.iter().find(|(_, n)| **n == number) {
                    tokio::spawn(open_app(*id));
                }
                return;
            }
            let (accept, id) = match (key.strip_prefix(ACCEPT), key.strip_prefix(DECLINE)) {
                (Some(id), _) => (true, id),
                (_, Some(id)) => (false, id),
                _ => return,
            };
            // The sender's daemon, if it's on this desktop too, knows the
            // transfer as well: only answer what is shown here.
            let Some(id) = id.parse().ok().filter(|id| self.ids.contains_key(id)) else {
                return;
            };
            let (backend, server) = (backend.clone(), self.server.clone());
            tokio::spawn(async move {
                let (done, failed) = if accept {
                    let done = backend.accept(id, None, None).await;
                    (done, "The files can't be received")
                } else {
                    let done = backend.reject(id, None).await;
                    (done, "The files can't be declined")
                };
                if let Err(e) = done {
                    tracing::warn!(%id, accept, "answering from the notification failed: {e}");
                    let _ = show(&server, 0, failed, &e.to_string(), &[]).await;
                }
            });
        }
    }

    async fn show(
        server: &NotificationsProxy<'_>,
        replaces: u32,
        title: &str,
        body: &str,
        actions: &[&str],
    ) -> zbus::Result<u32> {
        // File names come from the other device: where bodies may hold
        // markup, theirs must not count as any.
        let markup = server
            .get_capabilities()
            .await
            .is_ok_and(|c| c.iter().any(|c| c == "body-markup"));
        let body = if markup {
            body.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
        } else {
            body.to_string()
        };
        let hints = HashMap::from([("category", Value::from("transfer"))]);
        // 0: an offer stays until it is answered.
        let expire = if actions.is_empty() { -1 } else { 0 };
        let icon = "fileshare-desktop";
        server
            .notify(
                "FileShare",
                replaces,
                icon,
                title,
                &body,
                actions,
                hints,
                expire,
            )
            .await
    }

    /// Open an offer in the app, outside this service: the app must neither
    /// stop with it nor share its sandbox.
    async fn open_app(id: TransferId) {
        let link = format!("fileshare://offer/{id}");
        let started = tokio::process::Command::new("systemd-run")
            .args(["--user", "--quiet", "--collect", "xdg-open", &link])
            .status()
            .await;
        if !started.is_ok_and(|s| s.success()) {
            if let Err(e) = tokio::process::Command::new("xdg-open").arg(&link).spawn() {
                tracing::warn!("cannot open the app: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_read_like_the_app() {
        assert_eq!(human_bytes(681), "681 B");
        assert_eq!(human_bytes(681_000), "681.0 KB");
        assert_eq!(human_bytes(25_400_000_000), "25.4 GB");
    }
}
