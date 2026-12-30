//! Bluetooth as FileShare's apps show it: devices to send to, looking for
//! more, and the switches.

use crate::{
    opp::{Bluetooth, Switch},
    Device,
};
use async_trait::async_trait;
use fileshare_core::{manifest::shown_name, transport::interface_signature};
use fileshare_ipc::{
    module::{Act, Action, Guest, ModuleSettings, Person, View},
    IpcError, Result,
};
use std::time::{Duration, Instant};

/// How long looking for devices takes.
const LOOK: Duration = Duration::from_secs(8);
/// Devices found this long ago may have left.
const FOUND_FOR: Duration = Duration::from_secs(300);
/// Sending here hands the files to Android's own Bluetooth sharing, which
/// asks for a device.
#[cfg(target_os = "android")]
pub(crate) const SYSTEM_SHARE: &str = "bluetooth://share";

/// The last look for devices.
#[derive(Default)]
pub(crate) struct Looked {
    busy: bool,
    found: Option<(Instant, Vec<Device>)>,
    problem: Option<String>,
}

fn detail(d: &Device) -> String {
    let kind = match d.kind.as_deref() {
        Some("phone") => "Phone",
        Some("computer") => "Computer",
        _ => "Device",
    };
    format!("{kind}{}", if d.paired { " · paired" } else { "" })
}

impl Bluetooth {
    /// Paired devices that take files, and those found lately.
    async fn people(&self, radio: &dyn crate::Radio) -> Vec<Person> {
        let mut devices = radio.devices(None).await.unwrap_or_default();
        if let Some((_, found)) = &self.looked.lock().unwrap().found {
            let new = |d: &&Device| !devices.iter().any(|k| k.address == d.address);
            let new: Vec<_> = found.iter().filter(new).cloned().collect();
            devices.extend(new);
        }
        self.learn_names(&devices);
        // One that runs FileShare is reached as such, faster over a network;
        // without one, Bluetooth's all there is.
        let network = !interface_signature().is_empty();
        let known =
            |d: &Device| (self.ble.as_ref()).is_some_and(|b| b.peer_at(&d.address).is_some());
        let person = |d: Device| Person {
            to: format!("{}{}", crate::opp::SCHEME, d.address),
            detail: detail(&d),
            name: (d.name.and_then(|n| shown_name(&n))).unwrap_or(d.address),
            ..Person::default()
        };
        devices.retain(|d| !network || !known(d));
        devices.into_iter().map(person).collect()
    }

    async fn look(&self) {
        let Some(radio) = &self.radio else { return };
        let found = radio.devices(Some(LOOK)).await;
        let mut looked = self.looked.lock().unwrap();
        looked.busy = false;
        looked.problem = match &found {
            Ok(d) if d.is_empty() => Some(
                "No devices that take files over Bluetooth were found. Is the other one visible?"
                    .into(),
            ),
            Ok(_) => None,
            Err(e) => Some(e.to_string()),
        };
        looked.found = found.ok().map(|d| (Instant::now(), d));
    }

    #[cfg(target_os = "android")]
    pub(crate) async fn share(
        &self,
        paths: Vec<std::path::PathBuf>,
    ) -> Result<fileshare_core::manifest::TransferId> {
        let files = crate::opp::listed(&paths)?.files;
        let shared = paths.clone();
        tokio::task::spawn_blocking(move || crate::android::share(&shared))
            .await
            .map_err(|e| IpcError::Protocol(e.to_string()))?
            .map_err(|e| IpcError::Protocol(e.to_string()))?;
        // How it goes from there, only Android knows.
        let id = fileshare_core::manifest::TransferId::random();
        let to = Some("Android's Bluetooth sharing");
        let again = (SYSTEM_SHARE.to_string(), paths);
        let _ = self.ledger.sending(id, "share", to, files, again);
        (self.ledger).finish(id, fileshare_core::engine::Status::Completed);
        Ok(id)
    }
}

#[async_trait]
impl Guest for Bluetooth {
    // It reads the daemon's own configuration instead.
    fn configure(&self, _: ModuleSettings) {}

    async fn view(&self) -> View {
        let mut view = View::default();
        let settings = (self.settings)();
        let or = |problem: Option<String>, detail: &str| problem.unwrap_or(detail.into());
        #[cfg(target_os = "android")]
        view.people.push(Person {
            to: SYSTEM_SHARE.into(),
            name: "Bluetooth device".into(),
            detail: "Android asks which one".into(),
            ..Person::default()
        });
        if let Some(radio) = &self.radio {
            match radio.adapter().await {
                Err(_) => view.problem = Some("This computer has no Bluetooth.".into()),
                Ok(a) if !a.powered => view.problem = Some("Bluetooth is off.".into()),
                Ok(_) => {
                    let busy = {
                        let mut looked = self.looked.lock().unwrap();
                        looked.found.take_if(|(at, _)| at.elapsed() > FOUND_FOR);
                        view.note = looked.problem.clone();
                        looked.busy
                    };
                    view.people = self.people(&**radio).await;
                    view.actions.push(Action {
                        id: "look".into(),
                        title: if busy {
                            "Looking for devices…"
                        } else {
                            "Look for devices"
                        }
                        .into(),
                        detail: "Phones and computers nearby that take files over Bluetooth".into(),
                        busy,
                        ..Action::default()
                    });
                }
            }
            view.actions.push(Action {
                id: "receive".into(),
                title: "Take files sent over Bluetooth".into(),
                detail: or(
                    self.receiving().1,
                    "Any phone or computer can \"Send via Bluetooth\" to this one. \
                     You're asked before anything is saved.",
                ),
                settings: true,
                on: Some(settings.receive),
                ..Action::default()
            });
        }
        if let Some(ble) = &self.ble {
            view.actions.push(Action {
                id: "discover".into(),
                title: "Find FileShare devices over Bluetooth".into(),
                detail: or(
                    ble.state().1,
                    "Finds them nearby even without Wi-Fi. \
                     Anyone nearby can see this device's name.",
                ),
                settings: true,
                on: Some(settings.discover),
                ..Action::default()
            });
        }
        view
    }

    async fn act(&self, act: Act) -> Result<()> {
        match (act.action.as_str(), act.on) {
            ("look", _) if self.radio.is_some() => {
                let mut looked = self.looked.lock().unwrap();
                if !looked.busy {
                    looked.busy = true;
                    looked.problem = None;
                    let me = self.me()?;
                    tokio::spawn(async move { me.look().await });
                }
                Ok(())
            }
            ("receive", Some(on)) => (self.set)(Switch::Receive, on),
            ("discover", Some(on)) => (self.set)(Switch::Discover, on),
            (other, _) => {
                let no = format!("Bluetooth has no {other:?}");
                Err(IpcError::InvalidParams(no))
            }
        }
    }
}
