//! Incoming offers as notifications with Accept and Decline buttons, on
//! every platform. Each says which transfer it's about, so an answer finds it
//! also if the app was started anew before the user answers.
//!
//! On Linux a separate `fileshared` shows them instead, with or without the
//! app (`fileshare_daemon::notify`); here only when the daemon runs in the app.
//!
//! Desktop and Android answer through the notification plugin; iOS through
//! the app's own notification delegate (`OfferNotifications` in
//! FileShareApp.swift), which calls [`fileshare_offer_action`].

use crate::commands::BackendService;
use fileshare_core::{
    engine::{Status, TransferSummary},
    manifest::TransferId,
};
use fileshare_daemon::notify::{group_text, Note};
use fileshare_ipc::Group;
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex, OnceLock},
};
use tauri::AppHandle;
use tauri_plugin_notification::{Action, ActionType, NotificationExt};

/// The notification category of offers; FileShareApp.swift uses it too.
pub const ACTION_TYPE: &str = "fileshare-offer";
/// Under this name a notification says what it's about: the transfer's ID, or
/// what stands for an invitation ([`Group::id`]). FileShareApp.swift too.
const ABOUT: &str = "transfer";

static TARGET: OnceLock<(AppHandle, Arc<BackendService>)> = OnceLock::new();
/// What was pressed before that: the app was started by it.
static EARLY: Mutex<Vec<(Option<TransferId>, String)>> = Mutex::new(Vec::new());

pub fn notification_id(id: &TransferId) -> i32 {
    i32::from_be_bytes([id.0[0], id.0[1], id.0[2], id.0[3]]) & i32::MAX
}

/// Which offer, invitation or result was last shown under a number, since the
/// app started. Senders choose the IDs, so two can have the same number.
static SHOWN: LazyLock<Mutex<HashMap<i32, TransferId>>> = LazyLock::new(Default::default);

pub fn install(app: &AppHandle, service: Arc<BackendService>) {
    let _ = TARGET.set((app.clone(), service));
    let early = std::mem::take(&mut *EARLY.lock().unwrap());
    for (about, action) in early {
        answer(about, &action);
    }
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
            let about = performed.notification().and_then(|n| {
                let id = n.extra().get(ABOUT)?.as_str()?;
                id.parse().ok()
            });
            answer(about, performed.action_id());
        });
        if let Err(e) = reported {
            tracing::warn!("offer notification buttons won't answer: {e}");
        }
    }
}

pub fn show(app: &AppHandle, t: &TransferSummary) {
    let number = notification_id(&t.id);
    SHOWN.lock().unwrap().insert(number, t.id);
    let (title, body) = fileshare_daemon::notify::offer_text(t);
    let shown = app
        .notification()
        .builder()
        .id(number)
        .title(title)
        .body(body)
        .action_type_id(ACTION_TYPE)
        .extra(ABOUT, t.id.to_string())
        .show();
    if let Err(e) = shown {
        tracing::warn!("cannot show the offer notification: {e}");
    }
}

/// A notification without buttons, in the place of what was last shown under
/// its id. A tap opens what it's about.
pub fn tell(app: &AppHandle, Note { id, title, body }: Note) {
    let number = notification_id(&id);
    SHOWN.lock().unwrap().insert(number, id);
    let show = app.notification().builder().id(number);
    let show = show.title(title).body(body).extra(ABOUT, id.to_string());
    if let Err(e) = show.show() {
        tracing::warn!("cannot show a notification: {e}");
    }
}

/// The user is asked to be in a group, until that's answered: see [`clear`].
pub fn invite(app: &AppHandle, g: &Group) {
    if let Some(id) = g.id() {
        let (title, body) = group_text(g);
        tell(app, Note { id, title, body });
    }
}

/// The offer was answered (here or in the app): its notification goes.
pub fn clear(app: &AppHandle, id: &TransferId) {
    let number = notification_id(id);
    if SHOWN
        .lock()
        .unwrap()
        .get(&number)
        .is_none_or(|shown| shown == id)
    {
        let _ = app.notification().remove_active(vec![number]);
    }
}

/// A button or tap on the notification about this transfer or invitation,
/// where the system says which it is.
pub fn answer(about: Option<TransferId>, action: &str) {
    let action = action.to_owned();
    let mut early = EARLY.lock().unwrap();
    let Some((app, service)) = TARGET.get().cloned() else {
        early.push((about, action));
        return;
    };
    drop(early);
    tauri::async_runtime::spawn(async move {
        let offer = match about {
            Some(id) if matches!(&*action, "accept" | "decline") => {
                let all = service.list_transfers().await.unwrap_or_default();
                let mut waiting = all.iter().filter(|t| t.status == Status::AwaitingDecision);
                waiting.any(|t| t.id == id).then_some(id)
            }
            _ => None,
        };
        let failed = |id, title: &str, why: Result<_, String>| {
            if let Err(body) = why {
                tracing::warn!(%id, "{title}: {body}");
                let title = title.into();
                tell(&app, Note { id, title, body });
            }
        };
        match (action.as_str(), offer) {
            ("accept", Some(id)) => {
                let done = service.accept_transfer(id.to_string(), None, None).await;
                failed(id, "The files can't be received", done.map(drop));
            }
            ("decline", Some(id)) => {
                let done = service.reject_transfer(id.to_string()).await;
                failed(id, "The files can't be declined", done.map(drop));
            }
            ("dismiss", _) => {}
            // A tap, or a button on an offer that's gone: show the app.
            _ => {
                crate::focus_main_window(&app);
                if let Some(id) = about {
                    crate::show_link(&app, &service, format!("fileshare://offer/{id}"));
                }
            }
        }
    });
}

/// iOS: the app's notification delegate hands over a button or tap, and what
/// the notification is [`ABOUT`] (empty if it doesn't say).
///
/// # Safety
/// Both must be NUL-terminated strings.
#[cfg(target_os = "ios")]
#[no_mangle]
pub unsafe extern "C" fn fileshare_offer_action(
    about: *const std::ffi::c_char,
    action: *const std::ffi::c_char,
) {
    let text = |s| unsafe { std::ffi::CStr::from_ptr(s) }.to_string_lossy();
    answer(text(about).parse().ok(), &text(action));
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
}
