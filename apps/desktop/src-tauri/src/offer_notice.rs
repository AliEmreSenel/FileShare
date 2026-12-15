//! Incoming offers as notifications with Accept and Decline buttons, on
//! every platform. A notification's ID is derived from its transfer's ID,
//! so an answer finds its offer without state kept in between: on iOS the
//! app may have been suspended or relaunched before the user answers.
//!
//! Desktop and Android answer through the notification plugin; iOS through
//! the app's own notification delegate (`OfferNotifications` in
//! FileShareApp.swift), which calls [`fileshare_offer_action`].

use crate::commands::BackendService;
use fileshare_core::{engine::TransferSummary, manifest::TransferId, store::Status};
use std::sync::{Arc, OnceLock};
use tauri::{AppHandle, Emitter};
use tauri_plugin_notification::{Action, ActionType, NotificationExt};

/// The notification category of offers; FileShareApp.swift uses it too.
pub const ACTION_TYPE: &str = "fileshare-offer";
/// Tells the page to open an offer (a tap on its notification).
pub const OPEN_EVENT: &str = "fileshare://open-offer";

static TARGET: OnceLock<(AppHandle, Arc<BackendService>)> = OnceLock::new();

pub fn notification_id(id: &TransferId) -> i32 {
    i32::from_be_bytes([id.0[0], id.0[1], id.0[2], id.0[3]]) & i32::MAX
}

pub fn install(app: &AppHandle, service: Arc<BackendService>) {
    let _ = TARGET.set((app.clone(), service));
    let notifications = app.notification();
    let offer = ActionType::builder(ACTION_TYPE)
        .actions(vec![
            Action::builder("accept", "Accept").build(),
            Action::builder("decline", "Decline")
                .destructive(true)
                .build(),
        ])
        .build();
    if let Err(e) = notifications.register_action_types(vec![offer]) {
        tracing::warn!("offer notifications get no buttons: {e}");
    }
    #[cfg(not(target_os = "ios"))]
    {
        let reported = notifications.on_action(|performed| {
            let id = performed.notification().map(|n| n.id());
            answer(id, performed.action_id());
        });
        if let Err(e) = reported {
            tracing::warn!("offer notification buttons won't answer: {e}");
        }
    }
}

pub fn show(app: &AppHandle, t: &TransferSummary) {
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
    let shown = app
        .notification()
        .builder()
        .id(notification_id(&t.id))
        .title(format!("{sender} wants to send you files"))
        .body(format!("{what} · {}", human_bytes(t.bytes_total)))
        .action_type_id(ACTION_TYPE)
        .extra("transfer", t.id.to_string())
        .show();
    if let Err(e) = shown {
        tracing::warn!("cannot show the offer notification: {e}");
    }
}

/// The offer was answered (here or in the app): its notification goes.
pub fn clear(app: &AppHandle, id: &TransferId) {
    let _ = app.notification().remove_active(vec![notification_id(id)]);
}

/// A button or tap on a notification. `notification` is its ID, when the
/// platform reports it.
pub fn answer(notification: Option<i32>, action: &str) {
    let Some((app, service)) = TARGET.get().cloned() else {
        return;
    };
    let action = action.to_owned();
    tauri::async_runtime::spawn(async move {
        let offer = match notification {
            Some(nid) => service.list_transfers().await.ok().and_then(|all| {
                all.into_iter()
                    .find(|t| t.status == Status::AwaitingDecision && notification_id(&t.id) == nid)
            }),
            None => None,
        };
        match (action.as_str(), offer) {
            ("accept", Some(t)) => {
                if let Err(e) = service.accept_transfer(t.id.to_string(), None, None).await {
                    tracing::warn!(id = %t.id, "accepting from the notification failed: {e}");
                }
            }
            ("decline", Some(t)) => {
                if let Err(e) = service.reject_transfer(t.id.to_string(), None).await {
                    tracing::warn!(id = %t.id, "declining from the notification failed: {e}");
                }
            }
            ("dismiss", _) => {}
            // A tap, or a button on an offer that's gone: show the app.
            (_, offer) => {
                crate::focus_main_window(&app);
                if let Some(t) = offer {
                    let _ = app.emit(OPEN_EVENT, t.id.to_string());
                }
            }
        }
    });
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

/// iOS: the app's notification delegate hands over a button or tap.
///
/// # Safety
/// `action` must be a NUL-terminated string.
#[cfg(target_os = "ios")]
#[no_mangle]
pub unsafe extern "C" fn fileshare_offer_action(id: i32, action: *const std::ffi::c_char) {
    if action.is_null() {
        return;
    }
    let action = unsafe { std::ffi::CStr::from_ptr(action) }.to_string_lossy();
    answer((id >= 0).then_some(id), &action);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notification_ids_are_stable_and_positive() {
        let id = TransferId([0xff; 16]);
        assert_eq!(notification_id(&id), i32::MAX);
        let mut other = [0u8; 16];
        other[3] = 7;
        assert_eq!(notification_id(&TransferId(other)), 7);
    }

    #[test]
    fn sizes_read_like_the_app() {
        assert_eq!(human_bytes(681), "681 B");
        assert_eq!(human_bytes(681_000), "681.0 KB");
        assert_eq!(human_bytes(25_400_000_000), "25.4 GB");
    }
}
