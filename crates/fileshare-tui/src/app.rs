//! TUI application state, key handling, speed/ETA tracking, and backend actions.

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use fileshare_core::{
    discovery::PeerRecord,
    engine::{Event, TransferSummary},
    id::PeerId,
    manifest::{safe_join, TransferId},
    store::{PeerEntry, Status},
};
use fileshare_ipc::{Group, GroupPerson, StatusResult};
use qrcode::{render::unicode, QrCode};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    time::Instant,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pane {
    Devices,
    Transfers,
}

#[derive(Clone, Debug, Default)]
pub struct SpeedStats {
    pub last_bytes: u64,
    pub last_at: Option<Instant>,
    pub bytes_per_sec: f64,
}

impl SpeedStats {
    pub fn update(&mut self, bytes_done: u64, now: Instant) {
        match self.last_at {
            None => {
                self.last_bytes = bytes_done;
                self.last_at = Some(now);
            }
            Some(prev_at) => {
                let dt = now.duration_since(prev_at).as_secs_f64();
                if dt >= 0.25 {
                    let delta = bytes_done.saturating_sub(self.last_bytes) as f64;
                    let inst = delta / dt;
                    self.bytes_per_sec = if self.bytes_per_sec == 0.0 {
                        inst
                    } else {
                        self.bytes_per_sec * 0.6 + inst * 0.4
                    };
                    self.last_bytes = bytes_done;
                    self.last_at = Some(now);
                }
            }
        }
    }

    pub fn eta_secs(&self, remaining: u64) -> Option<u64> {
        if remaining == 0 {
            return Some(0);
        }
        if self.bytes_per_sec >= 1.0 {
            Some((remaining as f64 / self.bytes_per_sec).ceil() as u64)
        } else {
            None
        }
    }
}

#[derive(Clone, Debug)]
pub struct OfferModalState {
    pub transfer: TransferSummary,
    pub selected: Vec<bool>,
    pub cursor: usize,
    pub dest_dir: String,
    pub editing_dest: bool,
}

impl OfferModalState {
    pub fn from_transfer(t: TransferSummary, default_dir: &Path) -> Self {
        let dest = t
            .dest_dir
            .clone()
            .unwrap_or_else(|| default_dir.to_path_buf())
            .display()
            .to_string();
        let selected = t.files.iter().map(|f| f.accepted).collect();
        Self {
            transfer: t,
            selected,
            cursor: 0,
            dest_dir: dest,
            editing_dest: false,
        }
    }

    pub fn selected_indices(&self) -> Vec<u32> {
        self.transfer
            .files
            .iter()
            .zip(self.selected.iter())
            .filter_map(|(f, &on)| on.then_some(f.index))
            .collect()
    }

    pub fn selected_bytes(&self) -> u64 {
        self.transfer
            .files
            .iter()
            .zip(self.selected.iter())
            .filter_map(|(f, &on)| on.then_some(f.size))
            .sum()
    }

    pub fn resolved_dest_for(&self, rel: &str) -> String {
        let base = Path::new(self.dest_dir.trim());
        safe_join(base, rel)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| format!("{}/{rel}", self.dest_dir))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendStep {
    PickFiles,
    PickPeer,
}

#[derive(Clone, Debug)]
pub struct DirItem {
    pub name: String,
    pub path: PathBuf,
    pub is_dir: bool,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub struct SendFlowState {
    pub step: SendStep,
    pub cwd: PathBuf,
    pub entries: Vec<DirItem>,
    pub file_cursor: usize,
    pub selected_paths: Vec<PathBuf>,
    pub peer_cursor: usize,
    pub manual_target: String,
    pub editing_target: bool,
    pub message: String,
    pub editing_message: bool,
}

impl SendFlowState {
    pub fn new(start_dir: PathBuf) -> Self {
        let mut s = Self {
            step: SendStep::PickFiles,
            cwd: start_dir,
            entries: Vec::new(),
            file_cursor: 0,
            selected_paths: Vec::new(),
            peer_cursor: 0,
            manual_target: String::new(),
            editing_target: false,
            message: String::new(),
            editing_message: false,
        };
        s.reload_dir();
        s
    }

    pub fn reload_dir(&mut self) {
        let mut items = Vec::new();
        if let Some(parent) = self.cwd.parent() {
            items.push(DirItem {
                name: "..".to_string(),
                path: parent.to_path_buf(),
                is_dir: true,
                size: 0,
            });
        }
        if let Ok(rd) = std::fs::read_dir(&self.cwd) {
            let mut dirs = Vec::new();
            let mut files = Vec::new();
            for entry in rd.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                let Ok(meta) = entry.metadata() else { continue };
                if meta.is_dir() {
                    dirs.push(DirItem {
                        name,
                        path,
                        is_dir: true,
                        size: 0,
                    });
                } else if meta.is_file() {
                    files.push(DirItem {
                        name,
                        path,
                        is_dir: false,
                        size: meta.len(),
                    });
                }
            }
            dirs.sort_by_key(|a| a.name.to_lowercase());
            files.sort_by_key(|a| a.name.to_lowercase());
            items.extend(dirs);
            items.extend(files);
        }
        self.entries = items;
        self.file_cursor = 0;
    }

    pub fn toggle_current_path(&mut self) {
        let Some(item) = self.entries.get(self.file_cursor) else {
            return;
        };
        if item.name == ".." {
            return;
        }
        if let Some(pos) = self.selected_paths.iter().position(|p| p == &item.path) {
            self.selected_paths.remove(pos);
        } else {
            self.selected_paths.push(item.path.clone());
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum CodeTab {
    #[default]
    CreateCode,
    PairInput,
    MyQr,
}

#[derive(Clone, Debug, Default)]
pub struct CodePairState {
    pub tab: CodeTab,
    pub generated_code: Option<String>,
    pub generated_qr_uri: Option<String>,
    pub my_qr_uri: Option<String>,
    pub pair_input: String,
    pub status_line: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct RelaysModalState {
    pub relays: Vec<serde_json::Value>,
    pub groups: Vec<String>,
    pub cursor: usize,
    pub loading: bool,
    pub status_line: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct IdentitiesModalState {
    pub identities: Vec<serde_json::Value>,
    pub default_slug: String,
    pub cursor: usize,
    pub creating: bool,
    pub input: String,
    pub status_line: Option<String>,
    /// The one that `y` deletes.
    pub deleting: Option<String>,
}

#[derive(Clone, Debug)]
pub enum Modal {
    Offer(OfferModalState),
    Send(SendFlowState),
    CodePair(CodePairState),
    Relays(RelaysModalState),
    Identities(IdentitiesModalState),
    Help,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceRowKind {
    Contact,
    Nearby,
    /// `asks`: the user hasn't said yet whether to be in it.
    Group {
        asks: bool,
    },
}

#[derive(Clone, Debug)]
pub struct DeviceRow {
    /// What `send` takes, and the device, if it's one.
    pub to: String,
    pub peer: Option<PeerId>,
    pub blocked: bool,
    pub name: Option<String>,
    pub handle: Option<String>,
    pub fingerprint: String,
    pub verified: bool,
    pub auto_accept: bool,
    pub addresses: Vec<String>,
    pub kind: DeviceRowKind,
}

/// Asynchronous commands emitted by key handling for the main loop to execute via `Backend`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    None,
    Quit,
    Refresh,
    /// Show this offer, with all its files.
    Look(TransferId),
    Accept {
        id: TransferId,
        files: Option<Vec<u32>>,
        dest_dir: Option<PathBuf>,
    },
    Reject {
        id: TransferId,
    },
    Pause {
        id: TransferId,
    },
    Resume {
        id: TransferId,
    },
    Cancel {
        id: TransferId,
    },
    Retry {
        id: TransferId,
    },
    Remove {
        id: TransferId,
    },
    Send {
        to: String,
        paths: Vec<PathBuf>,
        message: Option<String>,
    },
    ToggleVerify {
        peer: PeerId,
        verified: bool,
    },
    ToggleAutoAccept {
        peer: PeerId,
        auto_accept: bool,
    },
    CreateCode,
    PairCode {
        code: String,
    },
    AnswerGroup {
        group: String,
        yes: bool,
    },
    LoadMyQr,
    LoadRelays,
    DiscoverRelays,
    StarRelay {
        url: String,
        starred: bool,
    },
    LoadIdentities,
    CreateIdentity {
        label: String,
    },
    SetDefaultIdentity {
        slug: String,
    },
    DeleteIdentity {
        slug: String,
    },
}

pub struct App {
    pub status: Option<StatusResult>,
    pub embedded_mode: bool,
    pub default_download_dir: PathBuf,
    pub focus: Pane,
    pub peers: Vec<PeerEntry>,
    pub nearby: Vec<PeerRecord>,
    pub groups: Vec<Group>,
    pub transfers: Vec<TransferSummary>,
    pub speeds: HashMap<TransferId, SpeedStats>,
    pub device_idx: usize,
    pub transfer_idx: usize,
    pub modal: Option<Modal>,
    pub toast: Option<(String, bool)>, // (message, is_error)
}

impl App {
    pub fn new(embedded_mode: bool, default_download_dir: PathBuf) -> Self {
        Self {
            status: None,
            embedded_mode,
            default_download_dir,
            focus: Pane::Transfers,
            peers: Vec::new(),
            nearby: Vec::new(),
            groups: Vec::new(),
            transfers: Vec::new(),
            speeds: HashMap::new(),
            device_idx: 0,
            transfer_idx: 0,
            modal: None,
            toast: None,
        }
    }

    pub fn devices(&self) -> Vec<DeviceRow> {
        let mut rows = Vec::new();
        let mut seen = HashSet::new();
        let near: HashSet<_> = self.nearby.iter().map(|r| r.peer).collect();
        for p in &self.peers {
            let Some(peer) = p.peer else { continue };
            if p.is_stranger() && !near.contains(&peer) {
                continue;
            }
            seen.insert(peer);
            rows.push(DeviceRow {
                to: peer.to_string(),
                peer: Some(peer),
                name: p.name.clone(),
                handle: p.handle.clone(),
                fingerprint: peer.fingerprint(),
                verified: p.verified,
                blocked: p.blocked,
                auto_accept: p.auto_accept,
                addresses: p.addresses.iter().map(|a| a.to_string()).collect(),
                kind: match p.is_stranger() {
                    true => DeviceRowKind::Nearby,
                    false => DeviceRowKind::Contact,
                },
            });
        }
        for r in &self.nearby {
            if seen.insert(r.peer) {
                rows.push(DeviceRow {
                    to: r.peer.to_string(),
                    peer: Some(r.peer),
                    name: r.name.clone(),
                    handle: r.handle.clone(),
                    fingerprint: r.peer.fingerprint(),
                    verified: false,
                    blocked: false,
                    auto_accept: false,
                    addresses: r.addresses.iter().map(|a| a.to_string()).collect(),
                    kind: DeviceRowKind::Nearby,
                });
            }
        }
        rows.extend(self.groups.iter().map(|g| {
            let named = |p: &GroupPerson| p.name.clone().unwrap_or_else(|| "?".into());
            let people: Vec<_> = g.owner.iter().chain(&g.people).map(named).collect();
            DeviceRow {
                to: g.to.clone(),
                peer: None,
                name: Some(g.name.clone()),
                handle: None,
                fingerprint: people.join(", "),
                verified: false,
                blocked: false,
                auto_accept: false,
                addresses: Vec::new(),
                kind: DeviceRowKind::Group { asks: g.asks },
            }
        }));
        rows
    }

    /// Those who can be sent something.
    pub fn targets(&self) -> Vec<DeviceRow> {
        let mut all = self.devices();
        all.retain(|d| !d.blocked && d.kind != DeviceRowKind::Group { asks: true });
        all
    }

    /// The latest first.
    pub fn offers(&self) -> impl Iterator<Item = &TransferSummary> {
        let asks = |t: &&TransferSummary| t.status == Status::AwaitingDecision;
        self.transfers.iter().filter(asks)
    }

    pub fn look_at(&mut self, offer: TransferSummary) {
        let offer = OfferModalState::from_transfer(offer, &self.default_download_dir);
        self.modal = Some(Modal::Offer(offer));
    }

    pub fn update_transfers(&mut self, list: Vec<TransferSummary>) {
        let now = Instant::now();
        for t in &list {
            self.speeds
                .entry(t.id)
                .or_default()
                .update(t.bytes_done, now);
        }
        self.change(|all| *all = list);
    }

    /// Whatever comes and goes, the same one stays selected.
    fn change(&mut self, how: impl FnOnce(&mut Vec<TransferSummary>)) {
        let selected = self.selected_transfer().map(|t| t.id);
        how(&mut self.transfers);
        let at = self.transfers.iter().position(|t| Some(t.id) == selected);
        let last = self.transfers.len().saturating_sub(1);
        self.transfer_idx = at.unwrap_or(self.transfer_idx.min(last));
    }

    /// The latest is on top.
    fn put(&mut self, transfer: TransferSummary) {
        match self.transfers.iter_mut().find(|t| t.id == transfer.id) {
            Some(known) => *known = transfer,
            None => self.change(|all| all.insert(0, transfer)),
        }
    }

    /// Time passes: what stands still gets slower.
    pub fn tick(&mut self) {
        let now = Instant::now();
        for t in &self.transfers {
            let speed = self.speeds.entry(t.id).or_default();
            speed.update(t.bytes_done, now);
        }
    }

    pub fn on_event(&mut self, ev: Event) {
        let now = Instant::now();
        match ev {
            Event::OfferReceived { transfer } => {
                // It doesn't open by itself: a key that's just being pressed
                // would answer it.
                let who = transfer.peer_name.as_deref();
                let who = who.unwrap_or(&transfer.peer_fingerprint);
                self.set_toast(format!("{who} offers you files: [o] to look"), false);
                self.put(transfer);
            }
            Event::TransferUpdated { transfer } => {
                self.speeds
                    .entry(transfer.id)
                    .or_default()
                    .update(transfer.bytes_done, now);
                self.put(transfer);
            }
            Event::Progress {
                id,
                bytes_done,
                bytes_total,
            } => {
                self.speeds.entry(id).or_default().update(bytes_done, now);
                if let Some(t) = self.transfers.iter_mut().find(|t| t.id == id) {
                    t.bytes_done = bytes_done;
                    t.bytes_total = bytes_total;
                }
            }
            Event::Hashing { id, hashing } => {
                if let Some(t) = self.transfers.iter_mut().find(|t| t.id == id) {
                    t.hashed(hashing);
                }
            }
            Event::FileCompleted { path, .. } => {
                self.set_toast(format!("Completed file: {}", path.display()), false);
            }
            Event::SessionUp { peer, info, .. } => {
                self.set_toast(
                    format!("Connected {} via {}", peer.fingerprint(), info.transport),
                    false,
                );
            }
            Event::SessionDown { peer, reason } => {
                self.set_toast(
                    format!("Session {} closed: {reason}", peer.fingerprint()),
                    false,
                );
            }
            Event::Warning { message, .. } => {
                self.set_toast(message, true);
            }
            Event::CodeUsed { peer, .. } => {
                self.set_toast(format!("Paired with {}", peer.fingerprint()), false);
            }
            Event::TransferRemoved { id, .. } => self.change(|all| all.retain(|t| t.id != id)),
            // Who runs this asks for all of it then.
            Event::Missed
            | Event::PeerUpdated { .. }
            | Event::CodeBurned { .. }
            | Event::GroupsChanged => {}
        }
    }

    /// What went wrong stays until a key is pressed.
    pub fn set_toast(&mut self, msg: impl Into<String>, is_error: bool) {
        if is_error || !self.toast.as_ref().is_some_and(|(_, wrong)| *wrong) {
            self.toast = Some((msg.into(), is_error));
        }
    }

    pub fn selected_transfer(&self) -> Option<&TransferSummary> {
        self.transfers.get(self.transfer_idx)
    }

    pub fn selected_device(&self) -> Option<DeviceRow> {
        self.devices().get(self.device_idx).cloned()
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> Action {
        // Windows tells of letting go as well.
        if key.kind == KeyEventKind::Release {
            return Action::None;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Action::Quit;
        }
        self.toast.take_if(|(_, wrong)| *wrong);
        if self.modal.is_some() {
            return self.handle_modal_key(key);
        }

        match key.code {
            KeyCode::Char('q') => Action::Quit,
            KeyCode::Tab => {
                self.focus = match self.focus {
                    Pane::Devices => Pane::Transfers,
                    Pane::Transfers => Pane::Devices,
                };
                Action::None
            }
            KeyCode::Char('?') => {
                self.modal = Some(Modal::Help);
                Action::None
            }
            KeyCode::Char('s') => {
                let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                let mut flow = SendFlowState::new(cwd);
                if self.focus == Pane::Devices {
                    if let Some(d) = self.selected_device().filter(|d| !d.blocked) {
                        flow.manual_target = d.to;
                    }
                }
                self.modal = Some(Modal::Send(flow));
                Action::None
            }
            KeyCode::Char('c') => {
                self.modal = Some(Modal::CodePair(CodePairState::default()));
                Action::CreateCode
            }
            KeyCode::Char('L') => {
                self.modal = Some(Modal::Relays(RelaysModalState {
                    loading: true,
                    ..Default::default()
                }));
                Action::LoadRelays
            }
            KeyCode::Char('I') => {
                self.modal = Some(Modal::Identities(IdentitiesModalState {
                    status_line: Some("Loading identities...".into()),
                    ..Default::default()
                }));
                Action::LoadIdentities
            }
            KeyCode::Up | KeyCode::Char('k') => {
                match self.focus {
                    Pane::Devices => self.device_idx = self.device_idx.saturating_sub(1),
                    Pane::Transfers => self.transfer_idx = self.transfer_idx.saturating_sub(1),
                }
                Action::None
            }
            KeyCode::Down | KeyCode::Char('j') => {
                match self.focus {
                    Pane::Devices => {
                        let len = self.devices().len();
                        if len > 0 {
                            self.device_idx = (self.device_idx + 1).min(len - 1);
                        }
                    }
                    Pane::Transfers => {
                        let len = self.transfers.len();
                        if len > 0 {
                            self.transfer_idx = (self.transfer_idx + 1).min(len - 1);
                        }
                    }
                }
                Action::None
            }
            // Device actions
            KeyCode::Char('v') if self.focus == Pane::Devices => {
                let Some(d) = self.selected_device() else {
                    return Action::None;
                };
                match (d.peer, d.kind) {
                    (Some(peer), _) => Action::ToggleVerify {
                        peer,
                        verified: !d.verified,
                    },
                    (_, DeviceRowKind::Group { asks: true }) => Action::AnswerGroup {
                        group: d.to,
                        yes: true,
                    },
                    _ => Action::None,
                }
            }
            KeyCode::Char('A') if self.focus == Pane::Devices => {
                let d = self.selected_device();
                match d.and_then(|d| Some((d.peer?, !d.auto_accept))) {
                    Some((peer, auto_accept)) => Action::ToggleAutoAccept { peer, auto_accept },
                    None => Action::None,
                }
            }
            KeyCode::Char('x') if self.focus == Pane::Devices => {
                let asks = |d: &DeviceRow| d.kind == DeviceRowKind::Group { asks: true };
                match self.selected_device().filter(asks) {
                    Some(d) => Action::AnswerGroup {
                        group: d.to,
                        yes: false,
                    },
                    None => Action::None,
                }
            }
            // Transfer actions
            KeyCode::Char('a') | KeyCode::Enter if self.focus == Pane::Transfers => {
                if let Some(t) = self.selected_transfer() {
                    if t.status == Status::AwaitingDecision {
                        return Action::Look(t.id);
                    }
                }
                Action::None
            }
            KeyCode::Char('o') => {
                let newest = self.offers().next().map(|t| t.id);
                newest.map_or(Action::None, Action::Look)
            }
            KeyCode::Char('x') if self.focus == Pane::Transfers => {
                if let Some(t) = self.selected_transfer() {
                    if t.status == Status::AwaitingDecision {
                        return Action::Reject { id: t.id };
                    }
                }
                Action::None
            }
            KeyCode::Char('p') if self.focus == Pane::Transfers => self
                .selected_transfer()
                .map(|t| Action::Pause { id: t.id })
                .unwrap_or(Action::None),
            KeyCode::Char('u') if self.focus == Pane::Transfers => self
                .selected_transfer()
                .map(|t| Action::Resume { id: t.id })
                .unwrap_or(Action::None),
            KeyCode::Char('r') if self.focus == Pane::Transfers => self
                .selected_transfer()
                .map(|t| Action::Retry { id: t.id })
                .unwrap_or(Action::None),
            KeyCode::Char('K') | KeyCode::Delete if self.focus == Pane::Transfers => self
                .selected_transfer()
                .map(|t| Action::Cancel { id: t.id })
                .unwrap_or(Action::None),
            KeyCode::Char('d') if self.focus == Pane::Transfers => self
                .selected_transfer()
                .map(|t| Action::Remove { id: t.id })
                .unwrap_or(Action::None),
            KeyCode::Char('R') => Action::Refresh,
            _ => Action::None,
        }
    }

    fn handle_modal_key(&mut self, key: KeyEvent) -> Action {
        let Some(modal) = self.modal.take() else {
            return Action::None;
        };
        match modal {
            Modal::Help => {
                if !matches!(
                    key.code,
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char('?') | KeyCode::Char('q')
                ) {
                    self.modal = Some(Modal::Help);
                }
                Action::None
            }
            Modal::Offer(mut m) => {
                if m.editing_dest {
                    match key.code {
                        KeyCode::Enter | KeyCode::Esc => m.editing_dest = false,
                        KeyCode::Backspace => {
                            m.dest_dir.pop();
                        }
                        KeyCode::Char(ch) => m.dest_dir.push(ch),
                        _ => {}
                    }
                    self.modal = Some(Modal::Offer(m));
                    return Action::None;
                }

                match key.code {
                    KeyCode::Esc => return Action::None,
                    KeyCode::Up | KeyCode::Char('k') => {
                        m.cursor = m.cursor.saturating_sub(1);
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        if !m.transfer.files.is_empty() {
                            m.cursor = (m.cursor + 1).min(m.transfer.files.len() - 1);
                        }
                    }
                    KeyCode::Char(' ') => {
                        if let Some(flag) = m.selected.get_mut(m.cursor) {
                            *flag = !*flag;
                        }
                    }
                    KeyCode::Char('A') => m.selected.fill(true),
                    KeyCode::Char('N') => m.selected.fill(false),
                    KeyCode::Char('d') => m.editing_dest = true,
                    KeyCode::Enter | KeyCode::Char('y') => {
                        let files = m.selected_indices();
                        if files.is_empty() {
                            self.set_toast("Select at least one file to accept", true);
                            self.modal = Some(Modal::Offer(m));
                            return Action::None;
                        }
                        let dest_dir = PathBuf::from(m.dest_dir.trim());
                        return Action::Accept {
                            id: m.transfer.id,
                            files: Some(files),
                            dest_dir: Some(dest_dir),
                        };
                    }
                    KeyCode::Char('x') | KeyCode::Char('n') => {
                        return Action::Reject { id: m.transfer.id };
                    }
                    _ => {}
                }
                self.modal = Some(Modal::Offer(m));
                Action::None
            }
            Modal::Send(mut s) => {
                if s.editing_target {
                    match key.code {
                        KeyCode::Enter | KeyCode::Esc => s.editing_target = false,
                        KeyCode::Backspace => {
                            s.manual_target.pop();
                        }
                        KeyCode::Char(c) => s.manual_target.push(c),
                        _ => {}
                    }
                    self.modal = Some(Modal::Send(s));
                    return Action::None;
                }
                if s.editing_message {
                    match key.code {
                        KeyCode::Enter | KeyCode::Esc => s.editing_message = false,
                        KeyCode::Backspace => {
                            s.message.pop();
                        }
                        KeyCode::Char(c) => s.message.push(c),
                        _ => {}
                    }
                    self.modal = Some(Modal::Send(s));
                    return Action::None;
                }

                match key.code {
                    KeyCode::Esc => return Action::None,
                    KeyCode::Tab => {
                        s.step = match s.step {
                            SendStep::PickFiles => SendStep::PickPeer,
                            SendStep::PickPeer => SendStep::PickFiles,
                        };
                    }
                    KeyCode::Char('m') => s.editing_message = true,
                    KeyCode::Up | KeyCode::Char('k') => match s.step {
                        SendStep::PickFiles => s.file_cursor = s.file_cursor.saturating_sub(1),
                        SendStep::PickPeer => s.peer_cursor = s.peer_cursor.saturating_sub(1),
                    },
                    KeyCode::Down | KeyCode::Char('j') => match s.step {
                        SendStep::PickFiles => {
                            if !s.entries.is_empty() {
                                s.file_cursor = (s.file_cursor + 1).min(s.entries.len() - 1);
                            }
                        }
                        SendStep::PickPeer => {
                            let len = self.targets().len();
                            if len > 0 {
                                s.peer_cursor = (s.peer_cursor + 1).min(len - 1);
                            }
                        }
                    },
                    KeyCode::Char(' ') if s.step == SendStep::PickFiles => {
                        s.toggle_current_path();
                    }
                    KeyCode::Backspace if s.step == SendStep::PickFiles => {
                        if let Some(p) = s.cwd.parent() {
                            s.cwd = p.to_path_buf();
                            s.reload_dir();
                        }
                    }
                    KeyCode::Enter if s.step == SendStep::PickFiles => {
                        if let Some(item) = s.entries.get(s.file_cursor).cloned() {
                            if item.is_dir {
                                s.cwd = item.path;
                                s.reload_dir();
                            } else {
                                if !s.selected_paths.contains(&item.path) {
                                    s.selected_paths.push(item.path);
                                }
                                s.step = SendStep::PickPeer;
                            }
                        }
                    }
                    KeyCode::Char('i') if s.step == SendStep::PickPeer => {
                        s.editing_target = true;
                    }
                    KeyCode::Enter if s.step == SendStep::PickPeer => {
                        if s.selected_paths.is_empty() {
                            self.set_toast("Pick at least one file first", true);
                            s.step = SendStep::PickFiles;
                            self.modal = Some(Modal::Send(s));
                            return Action::None;
                        }
                        let target = if !s.manual_target.trim().is_empty() {
                            s.manual_target.trim().to_string()
                        } else if let Some(d) = self.targets().get(s.peer_cursor) {
                            d.to.clone()
                        } else {
                            self.set_toast("Select a peer or press 'i' to enter a target", true);
                            self.modal = Some(Modal::Send(s));
                            return Action::None;
                        };
                        let msg =
                            (!s.message.trim().is_empty()).then(|| s.message.trim().to_string());
                        return Action::Send {
                            to: target,
                            paths: s.selected_paths,
                            message: msg,
                        };
                    }
                    _ => {}
                }
                self.modal = Some(Modal::Send(s));
                Action::None
            }
            Modal::CodePair(mut c) => {
                match key.code {
                    KeyCode::Esc => return Action::None,
                    KeyCode::Tab => {
                        c.tab = match c.tab {
                            CodeTab::CreateCode => CodeTab::PairInput,
                            CodeTab::PairInput => CodeTab::MyQr,
                            CodeTab::MyQr => CodeTab::CreateCode,
                        };
                        let action = match c.tab {
                            CodeTab::CreateCode if c.generated_code.is_none() => Action::CreateCode,
                            CodeTab::MyQr if c.my_qr_uri.is_none() => Action::LoadMyQr,
                            _ => Action::None,
                        };
                        self.modal = Some(Modal::CodePair(c));
                        return action;
                    }
                    KeyCode::Char('n') if c.tab == CodeTab::CreateCode => {
                        self.modal = Some(Modal::CodePair(c));
                        return Action::CreateCode;
                    }
                    KeyCode::Backspace if c.tab == CodeTab::PairInput => {
                        c.pair_input.pop();
                    }
                    KeyCode::Enter if c.tab == CodeTab::PairInput => {
                        let code = c.pair_input.trim().to_string();
                        if !code.is_empty() {
                            c.status_line = Some(format!("Pairing with {code}..."));
                            self.modal = Some(Modal::CodePair(c));
                            return Action::PairCode { code };
                        }
                    }
                    KeyCode::Char(ch) if c.tab == CodeTab::PairInput => {
                        c.pair_input.push(ch);
                    }
                    _ => {}
                }
                self.modal = Some(Modal::CodePair(c));
                Action::None
            }
            Modal::Relays(mut r) => {
                match key.code {
                    KeyCode::Esc | KeyCode::Char('q') => return Action::None,
                    KeyCode::Up | KeyCode::Char('k') => {
                        r.cursor = r.cursor.saturating_sub(1);
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        if !r.relays.is_empty() {
                            r.cursor = (r.cursor + 1).min(r.relays.len() - 1);
                        }
                    }
                    KeyCode::Char('s') => {
                        if let Some(item) = r.relays.get(r.cursor) {
                            if let Some(url) = item["url"].as_str() {
                                let url = url.to_string();
                                let starred = item["starred"].as_bool().unwrap_or(false);
                                r.loading = true;
                                self.modal = Some(Modal::Relays(r));
                                return Action::StarRelay {
                                    url,
                                    starred: !starred,
                                };
                            }
                        }
                    }
                    KeyCode::Char('d') => {
                        r.loading = true;
                        r.status_line = Some("Discovering relays...".into());
                        self.modal = Some(Modal::Relays(r));
                        return Action::DiscoverRelays;
                    }
                    KeyCode::Char('r') => {
                        r.loading = true;
                        self.modal = Some(Modal::Relays(r));
                        return Action::LoadRelays;
                    }
                    _ => {}
                }
                self.modal = Some(Modal::Relays(r));
                Action::None
            }
            Modal::Identities(mut id_state) => {
                if id_state.creating {
                    match key.code {
                        KeyCode::Esc => {
                            id_state.creating = false;
                            id_state.input.clear();
                        }
                        KeyCode::Backspace => {
                            id_state.input.pop();
                        }
                        KeyCode::Enter => {
                            let label = id_state.input.trim().to_string();
                            id_state.creating = false;
                            id_state.input.clear();
                            if !label.is_empty() {
                                self.modal = Some(Modal::Identities(id_state));
                                return Action::CreateIdentity { label };
                            }
                        }
                        KeyCode::Char(ch) => id_state.input.push(ch),
                        _ => {}
                    }
                    self.modal = Some(Modal::Identities(id_state));
                    return Action::None;
                }
                if let Some(slug) = id_state.deleting.take() {
                    id_state.status_line = None;
                    self.modal = Some(Modal::Identities(id_state));
                    return match key.code {
                        KeyCode::Char('y') => Action::DeleteIdentity { slug },
                        _ => Action::None,
                    };
                }
                match key.code {
                    KeyCode::Esc | KeyCode::Char('q') => return Action::None,
                    KeyCode::Up | KeyCode::Char('k') => {
                        id_state.cursor = id_state.cursor.saturating_sub(1);
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        if !id_state.identities.is_empty() {
                            id_state.cursor =
                                (id_state.cursor + 1).min(id_state.identities.len() - 1);
                        }
                    }
                    KeyCode::Char('c') => {
                        id_state.creating = true;
                        id_state.input.clear();
                    }
                    KeyCode::Char('d') => {
                        if let Some(item) = id_state.identities.get(id_state.cursor) {
                            if let Some(slug) = item["slug"].as_str() {
                                let slug = slug.to_string();
                                self.modal = Some(Modal::Identities(id_state));
                                return Action::SetDefaultIdentity { slug };
                            }
                        }
                    }
                    KeyCode::Char('x') => {
                        if let Some(item) = id_state.identities.get(id_state.cursor) {
                            if let Some(slug) = item["slug"].as_str() {
                                let label = item["label"].as_str().unwrap_or(slug);
                                id_state.status_line = Some(format!(
                                    "Delete {label}? Its key is erased for good. [y]: yes, any other key: no"
                                ));
                                id_state.deleting = Some(slug.to_string());
                            }
                        }
                    }
                    _ => {}
                }
                self.modal = Some(Modal::Identities(id_state));
                Action::None
            }
        }
    }

    pub fn update_peers(
        &mut self,
        peers: Vec<PeerEntry>,
        nearby: Vec<PeerRecord>,
        groups: Vec<Group>,
    ) {
        let at = |rows: Vec<DeviceRow>, nth: usize| rows.into_iter().nth(nth).map(|d| d.to);
        let device = at(self.devices(), self.device_idx);
        let target = match &self.modal {
            Some(Modal::Send(s)) => at(self.targets(), s.peer_cursor),
            _ => None,
        };
        self.groups = groups;
        self.peers = peers;
        self.nearby = nearby;
        // Whoever comes and goes, the same one stays marked, or nobody.
        let find = |rows: Vec<DeviceRow>, was: Option<String>, nth: usize| match was {
            Some(to) => rows.iter().position(|d| d.to == to).unwrap_or(rows.len()),
            None => nth.min(rows.len().saturating_sub(1)),
        };
        self.device_idx = find(self.devices(), device, self.device_idx);
        let targets = self.targets();
        if let Some(Modal::Send(s)) = &mut self.modal {
            s.peer_cursor = find(targets, target, s.peer_cursor);
        }
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i + 1 < UNITS.len() {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1} {}", UNITS[i])
}

pub fn format_speed(bps: f64) -> String {
    if bps < 1.0 {
        "—".to_string()
    } else {
        format!("{}/s", format_bytes(bps as u64))
    }
}

pub fn format_eta(secs: Option<u64>) -> String {
    match secs {
        None => "—".to_string(),
        Some(0) => "0s".to_string(),
        Some(s) if s < 60 => format!("{s}s"),
        Some(s) if s < 3600 => format!("{}m{:02}s", s / 60, s % 60),
        Some(s) => format!("{}h{:02}m", s / 3600, (s % 3600) / 60),
    }
}

pub fn qr_lines(uri: &str) -> Vec<String> {
    let Ok(code) = QrCode::new(uri.as_bytes()) else {
        return vec!["<QR unavailable>".to_string()];
    };
    code.render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build()
        .lines()
        .map(str::to_string)
        .collect()
}
