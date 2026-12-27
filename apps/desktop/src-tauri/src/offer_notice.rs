//! Incoming offers as notifications with Accept and Decline buttons, on
//! every platform. A notification's number is derived from its transfer's ID,
//! so an answer finds its offer also if the app was relaunched before the user
//! answers (on iOS). Its sender chose that ID, so another offer can have the
//! same number: the answer is only for the one that was shown under it.
//!
//! On Linux a separate `fileshared` shows them instead, with or without the
//! app (`fileshare_daemon::notify`); here only when the daemon runs in the app.
//!
//! Desktop and Android answer through the notification plugin; iOS through
//! the app's own notification delegate (`OfferNotifications` in
//! FileShareApp.swift), which calls [`fileshare_offer_action`].

use crate::commands::BackendService;
use fileshare_core::{engine::TransferSummary, manifest::TransferId, store::Status};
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

static TARGET: OnceLock<(AppHandle, Arc<BackendService>)> = OnceLock::new();
/// What was pressed before that: the app was started by it.
static EARLY: Mutex<Vec<(Option<i32>, String)>> = Mutex::new(Vec::new());

pub fn notification_id(id: &TransferId) -> i32 {
    i32::from_be_bytes([id.0[0], id.0[1], id.0[2], id.0[3]]) & i32::MAX
}

/// Which offer, invitation or result was last shown under a number, since the
/// app started.
static SHOWN: LazyLock<Mutex<HashMap<i32, TransferId>>> = LazyLock::new(Default::default);

/// Which of those `waiting` for an answer the notification with this number
/// showed. None if that can't be told.
fn offer_of(
    number: i32,
    shown: Option<TransferId>,
    waiting: impl Iterator<Item = TransferId>,
) -> Option<TransferId> {
    let mut fits = waiting.filter(|id| match shown {
        Some(shown) => *id == shown,
        None => notification_id(id) == number,
    });
    fits.next().filter(|_| fits.next().is_none())
}

pub fn install(app: &AppHandle, service: Arc<BackendService>) {
    let _ = TARGET.set((app.clone(), service));
    let early = std::mem::take(&mut *EARLY.lock().unwrap());
    for (notification, action) in early {
        answer(notification, &action);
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
            let id = performed.notification().map(|n| n.id());
            answer(id, performed.action_id());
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
        .extra("transfer", t.id.to_string())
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
    if let Err(e) = show.title(title).body(body).show() {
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

/// A button or tap on a notification. `notification` is its ID, when the
/// platform reports it.
pub fn answer(notification: Option<i32>, action: &str) {
    let action = action.to_owned();
    let mut early = EARLY.lock().unwrap();
    let Some((app, service)) = TARGET.get().cloned() else {
        early.push((notification, action));
        return;
    };
    drop(early);
    tauri::async_runtime::spawn(async move {
        let (offer, shown) = match notification {
            Some(number) => {
                let all = service.list_transfers().await.unwrap_or_default();
                let waiting = all.iter().filter(|t| t.status == Status::AwaitingDecision);
                let shown = SHOWN.lock().unwrap().get(&number).copied();
                (offer_of(number, shown, waiting.map(|t| t.id)), shown)
            }
            None => (None, None),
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
                let done = service.reject_transfer(id.to_string(), None).await;
                failed(id, "The files can't be declined", done.map(drop));
            }
            ("dismiss", _) => {}
            // A tap, or a button on an offer that's gone: show the app.
            (_, offer) => {
                crate::focus_main_window(&app);
                if let Some(id) = offer.or(shown) {
                    crate::show_link(&app, &service, format!("fileshare://offer/{id}"));
                }
            }
        }
    });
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
    fn an_answer_is_for_the_offer_that_was_shown() {
        let [shown, same, other] = [
            [1; 16],
            [1, 1, 1, 1, 2, 2, 2, 2].repeat(2).try_into().unwrap(),
            [3; 16],
        ]
        .map(TransferId);
        let number = notification_id(&shown);
        assert_eq!(number, notification_id(&same));
        let all = [same, shown, other];
        // Whichever are waiting, and in whatever order.
        for which in 0..8 {
            let waiting = |n: &usize| which & (1 << n) != 0;
            let ids = || (0..3).filter(waiting).map(|n| all[n]);
            for ids in [ids().collect::<Vec<_>>(), ids().rev().collect()] {
                let known = offer_of(number, Some(shown), ids.iter().copied());
                assert_eq!(known, ids.contains(&shown).then_some(shown));
                // After a restart: only if there's no doubt.
                let guessed = offer_of(number, None, ids.iter().copied());
                let fits: Vec<_> = ids.iter().filter(|id| **id != other).collect();
                assert_eq!(guessed, (fits.len() == 1).then(|| *fits[0]));
            }
        }
    }
}
