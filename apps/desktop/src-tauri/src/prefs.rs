//! Local GUI preferences persisted alongside the FileShare state directory.

use fileshare_core::store::write_atomic;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct GuiPrefs {
    /// Contacts removed from the GUI list (awaiting `peers.remove` in `fileshare-ipc`).
    pub hidden_peers: Vec<String>,
    /// Local persistence for mailbox opt-in if the connected daemon lacks `discovery.mailbox`.
    pub mailbox_opt_in: bool,
    /// Show OS notification on incoming transfer offers.
    pub notify_offers: bool,
    /// Show OS notification when a transfer finishes.
    pub notify_completions: bool,
    /// Blip accounts kept as contacts, whether or not the Blip server lists
    /// them as contacts of ours.
    pub blip_contacts: Vec<SavedBlipContact>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedBlipContact {
    pub user_id: String,
    pub name: String,
}

impl Default for GuiPrefs {
    fn default() -> Self {
        Self {
            hidden_peers: Vec::new(),
            mailbox_opt_in: false,
            notify_offers: true,
            notify_completions: true,
            blip_contacts: Vec::new(),
        }
    }
}

impl GuiPrefs {
    pub fn load_or_default(path: &Path) -> Self {
        match std::fs::read_to_string(path) {
            Ok(raw) => toml::from_str(&raw).unwrap_or_default(),
            Err(_) => Self::default(),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let raw = toml::to_string_pretty(self).map_err(|e| e.to_string())?;
        write_atomic(path, raw.as_bytes()).map_err(|e| e.to_string())
    }

    pub fn hide_peer(&mut self, peer: &str) -> bool {
        if !self.hidden_peers.iter().any(|p| p == peer) {
            self.hidden_peers.push(peer.to_string());
            true
        } else {
            false
        }
    }

    pub fn unhide_peer(&mut self, peer: &str) -> bool {
        let before = self.hidden_peers.len();
        self.hidden_peers.retain(|p| p != peer);
        self.hidden_peers.len() != before
    }

    pub fn is_hidden(&self, peer: &str) -> bool {
        self.hidden_peers.iter().any(|p| p == peer)
    }
}
