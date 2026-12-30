//! Transfers as desktop notifications: incoming offers with Accept and
//! Decline, how a running transfer is getting on, and how it ended.
//!
//! On Linux `fileshared` shows them itself (org.freedesktop.Notifications),
//! so they arrive, and their buttons work, with no app window open; an app
//! connected to it leaves them to it. Elsewhere the app shows offers and
//! results, with the same words ([`offer_text`], [`News`]).

use fileshare_core::{
    engine::{Event, Status, TransferSummary},
    manifest::TransferId,
    wire::Role,
};
use fileshare_ipc::Group;
use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

/// Title and body of an offer's notification.
pub fn offer_text(t: &TransferSummary) -> (String, String) {
    (
        match t.stranger {
            false => format!("{} wants to send you files", capital(who(t), t)),
            true => format!(
                "{}, not a contact, wants to send you files",
                capital(who(t), t)
            ),
        },
        format!("{} · {}", what(t), human_bytes(t.bytes_total)),
    )
}

/// Title and body of the question whether to be in a group.
pub fn group_text(g: &Group) -> (String, String) {
    let who = g.owner.as_ref().and_then(|p| p.name.as_deref());
    (
        format!(
            "{} invites you to {}",
            who.map_or("Someone".into(), apart),
            apart(&g.name)
        ),
        "What's sent to the group arrives faster: everyone in it passes it on.".into(),
    )
}

/// Title and body saying how a finished transfer went; `None` when that is
/// no news, because it was ended here.
pub fn outcome_text(t: &TransferSummary) -> Option<(String, String)> {
    let (who, what) = (who(t), what(t));
    let receiving = t.role == Role::Receiver;
    Some(match &t.status {
        Status::Completed => {
            let title = match receiving {
                true => format!("Received from {who}"),
                false => format!("Sent to {who}"),
            };
            let missed = match t.counts.without {
                0 => String::new(),
                1 => " · 1 file couldn't be sent".into(),
                n => format!(" · {n} files couldn't be sent"),
            };
            let size = human_bytes(t.bytes_total);
            (title, format!("{what} · {size}{missed}"))
        }
        Status::Cancelled { reason, .. } if !reason.is_empty() => {
            let title = match receiving {
                true => format!("Couldn't receive files from {who}"),
                false => format!("Couldn't send files to {who}"),
            };
            (title, format!("{what} · {reason}"))
        }
        Status::Rejected { .. } if !receiving => {
            (format!("{} declined your files", capital(who, t)), what)
        }
        Status::Cancelled {
            by_local: false, ..
        } => (format!("{} cancelled the transfer", capital(who, t)), what),
        _ => return None,
    })
}

/// A notification to show, in the place of the last one with this id.
#[derive(Clone, Debug, PartialEq)]
pub struct Note {
    pub id: TransferId,
    pub title: String,
    pub body: String,
}

impl Note {
    /// Something to know of someone, apart from any transfer.
    pub fn about_someone(event: &Event) -> Option<Self> {
        let Event::Warning {
            id: None,
            peer: Some(peer),
            message,
        } = event
        else {
            return None;
        };
        let (id, _) = peer.0.split_first_chunk()?;
        Some(Self {
            id: TransferId(*id),
            title: "FileShare".into(),
            body: message.clone(),
        })
    }
}

/// What's sent to a group is a transfer for each in it, and told as one.
fn to_group(t: &TransferSummary) -> Option<TransferId> {
    let share = t.shared.as_ref().filter(|_| t.role == Role::Sender);
    share.map(|s| s.id)
}

/// How everyone in a group is getting on with what's sent to it.
#[derive(Default)]
struct Groups(HashMap<TransferId, HashMap<TransferId, One>>);

/// Who it is, how that's going, and whether it's still listed.
type One = (String, How, bool);

#[derive(PartialEq)]
enum How {
    Going,
    Waits(String),
    Got,
    Not,
}

impl Groups {
    fn see(&mut self, t: &TransferSummary) {
        let Some(group) = to_group(t) else { return };
        let how = match (&t.status, t.problem()) {
            (Status::Completed, _) => How::Got,
            (status, _) if status.is_final() => How::Not,
            (_, Some(why)) => How::Waits(why.into()),
            _ => How::Going,
        };
        let all = self.0.entry(group).or_default();
        all.insert(t.id, (who(t), how, true));
    }

    /// They still count as long as any other one is listed.
    fn forget(&mut self, id: &TransferId) {
        self.0.retain(|_, all| {
            all.entry(*id).and_modify(|one| one.2 = false);
            all.values().any(|one| one.2)
        });
    }

    fn others(&self, t: &TransferSummary) -> impl Iterator<Item = (&TransferId, &How)> {
        let (all, me) = (to_group(t).and_then(|g| self.0.get(&g)), t.id);
        let all = all.into_iter().flatten().map(|(id, (_, how, _))| (id, how));
        all.filter(move |(id, _)| **id != me)
    }

    /// Something like a missing file holds up all of them. It's told once.
    fn told(&self, t: &TransferSummary) -> bool {
        let why = t.problem().map(|why| How::Waits(why.into()));
        self.others(t).any(|(_, how)| Some(how) == why.as_ref())
    }

    /// [`outcome_text`], and how it went for the others so far.
    fn outcome(&self, t: &TransferSummary) -> Option<(String, String)> {
        let one = outcome_text(t)?;
        let all = to_group(t).and_then(|g| self.0.get(&g));
        let Some(all) = all.filter(|all| all.len() > 1) else {
            return Some(one);
        };
        let got = all.values().filter(|one| one.1 == How::Got).count();
        if got == 0 {
            return Some(one);
        }
        let title = match got == all.len() {
            true => format!("Sent to all {got} people"),
            false => format!("Sent to {got} of {} people", all.len()),
        };
        let not = all.values().filter(|one| one.1 == How::Not);
        let mut not: Vec<_> = not.map(|one| one.0.as_str()).collect();
        not.sort_unstable();
        let not = match not.is_empty() {
            true => String::new(),
            false => format!(" · not to {}", not.join(", ")),
        };
        let size = human_bytes(t.bytes_total);
        Some((title, format!("{} · {size}{not}", what(t))))
    }
}

/// Title and body saying why a transfer waits.
pub fn waits_text(t: &TransferSummary, why: &str) -> (String, String) {
    let who = who(t);
    let title = match t.role {
        Role::Receiver => format!("Files from {who} are waiting"),
        Role::Sender => format!("Files to {who} are waiting"),
    };
    (title, format!("{} · {why}", what(t)))
}

/// So many offers a minute show up from each verified device, and from all
/// others together: who can offer files and take them back mustn't be able to
/// fill the screen with words of their own. The rest is there in the app.
const OFTEN: u8 = 5;

/// Since when offers are counted, and how many showed up.
#[derive(Default)]
struct Rings(HashMap<Option<String>, (Option<Instant>, u8)>);

impl Rings {
    fn may(&mut self, t: &TransferSummary, now: Instant) -> bool {
        let who = t.peer_verified.then(|| t.peer_fingerprint.clone());
        let (since, times) = self.0.entry(who).or_default();
        if since.is_none_or(|since| now - since >= Duration::from_secs(60)) {
            (*since, *times) = (Some(now), 0);
        }
        *times += u8::from(*times <= OFTEN);
        *times <= OFTEN
    }
}

/// What there is to say of transfers, once each: how they ended, and why they
/// wait.
#[derive(Default)]
pub struct News {
    seen: HashMap<TransferId, Seen>,
    rings: Rings,
    /// Offers that were shown.
    offers: HashSet<TransferId>,
    sent: Groups,
    begun: bool,
    /// Groups the user was asked about, and as whom, once that's known.
    asked: Option<HashSet<TransferId>>,
}

#[derive(Clone, Copy, PartialEq)]
enum Is {
    /// The user is asked whether to take it.
    Asking,
    Going,
    Waiting,
    Over,
}

/// How it was, and when.
type Seen = (Is, u64);

impl News {
    /// Something may not have been heard, and this is how it is: what's to be
    /// taken as if it happened now. The first time nothing is.
    pub fn missed(&mut self, all: Vec<TransferSummary>) -> Vec<Event> {
        if !std::mem::replace(&mut self.begun, true) {
            all.iter().for_each(|t| _ = self.of(t));
            return Vec::new();
        }
        let there: HashSet<_> = all.iter().map(|t| t.id).collect();
        for (id, _) in self.seen.extract_if(|id, _| !there.contains(id)) {
            self.sent.forget(&id);
        }
        let new = all.into_iter().filter_map(|transfer| {
            let was = self.seen.get_mut(&transfer.id).map(|(is, at)| {
                // One that was started anew counts from the beginning.
                *at = transfer.as_of;
                *is
            });
            if transfer.status.is_final() && was.is_none_or(|is| is == Is::Over) {
                return None;
            }
            Some(match was {
                None if transfer.status == Status::AwaitingDecision => {
                    Event::OfferReceived { transfer }
                }
                _ => Event::TransferUpdated { transfer },
            })
        });
        new.collect()
    }

    /// Whether to show this offer. [`Self::settled`] says when it can go.
    pub fn offered(&mut self, t: &TransferSummary) -> bool {
        self.of(t);
        self.rings.may(t, Instant::now()) && (self.offers.insert(t.id), true).1
    }

    /// Offers that were shown and that the user is no longer asked about.
    pub fn settled(&mut self) -> Vec<TransferId> {
        let seen = &self.seen;
        let asks = |id: &TransferId| matches!(seen.get(id), Some((Is::Asking, _)));
        self.offers.extract_if(|id| !asks(id)).collect()
    }

    /// It's no longer listed.
    pub fn removed(&mut self, id: &TransferId) {
        self.seen.remove(id);
        self.sent.forget(id);
    }

    /// Which of these the user hasn't been told yet that they're asked about, and
    /// which they no longer are.
    pub fn asked<'a>(&mut self, all: &'a [Group]) -> (Vec<&'a Group>, Vec<TransferId>) {
        let asks = all.iter().filter(|g| g.asks);
        let asks: HashMap<_, _> = asks.filter_map(|g| Some((g.id()?, g))).collect();
        let now: HashSet<_> = asks.keys().copied().collect();
        let Some(was) = self.asked.replace(now) else {
            return Default::default();
        };
        let new = asks.iter().filter(|(id, _)| !was.contains(id));
        let over = was.iter().copied().filter(|id| !asks.contains_key(id));
        (new.map(|(_, g)| *g).collect(), over.collect())
    }

    /// If there's something new.
    pub fn of(&mut self, t: &TransferSummary) -> Option<Note> {
        let was = self.seen.get(&t.id).copied();
        // An event from before what `missed` was told.
        if was.is_some_and(|(_, at)| at > t.as_of) {
            return None;
        }
        let was = was.map(|(is, _)| is);
        let is = match t.problem() {
            _ if t.status.is_final() => Is::Over,
            _ if t.role == Role::Receiver && t.status == Status::AwaitingDecision => Is::Asking,
            Some(_) => Is::Waiting,
            None => Is::Going,
        };
        self.seen.insert(t.id, (is, t.as_of));
        self.sent.see(t);
        let text = match is {
            _ if was == Some(is) => None,
            // Taken back before there was an answer.
            Is::Over if was == Some(Is::Asking) && t.status != Status::Completed => None,
            Is::Over => was.and_then(|_| self.sent.outcome(t)),
            Is::Waiting if self.sent.told(t) => None,
            Is::Waiting => Some(waits_text(t, t.problem()?)),
            Is::Asking | Is::Going => None,
        };
        let (title, body) = text?;
        let id = to_group(t).unwrap_or(t.id);
        Some(Note { id, title, body })
    }
}

/// A name as a piece of its own: one that's written from right to left would
/// take what's beside it along.
fn apart(name: &str) -> String {
    match name.is_ascii() {
        true => name.to_string(),
        false => format!("\u{2068}{name}\u{2069}"),
    }
}

fn name(t: &TransferSummary) -> Option<&str> {
    let name = t.peer_name.as_deref().map(str::trim);
    name.filter(|n| !n.is_empty())
}

/// The other side, inside a sentence.
fn who(t: &TransferSummary) -> String {
    match name(t) {
        Some(name) => apart(name),
        None if t.peer_fingerprint.starts_with("bluetooth://") => "a Bluetooth device".to_string(),
        None if t.peer_fingerprint.contains("://") => "a device".to_string(),
        // As the app has them in the list of people.
        None => format!("device {:.6}", t.peer.to_string()),
    }
}

/// [`who`] starting a sentence. Names stay as their owners wrote them.
fn capital(who: String, t: &TransferSummary) -> String {
    match name(t) {
        Some(_) => who,
        None => who[..1].to_uppercase() + &who[1..],
    }
}

/// `photo.jpg`, `Holiday (12 files)` or `3 files`.
fn what(t: &TransferSummary) -> String {
    let root = |path: &str| path.split(['/', '\\']).next().unwrap_or(path).to_string();
    match t.files.as_slice() {
        [one] if t.counts.files == 1 => {
            let file = one.path.rsplit(['/', '\\']).next();
            apart(file.unwrap_or(&one.path))
        }
        [first, rest @ ..] if rest.iter().all(|f| root(&f.path) == root(&first.path)) => {
            format!("{} ({} files)", apart(&root(&first.path)), t.counts.files)
        }
        _ => format!("{} files", t.counts.files),
    }
}

/// As the app shows them (`formatBytes` in `format.ts`).
fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    let decimals = match (unit, value) {
        (0, _) | (_, 100.0..) => 0,
        (_, 10.0..) => 1,
        _ => 2,
    };
    format!("{value:.decimals$} {}", UNITS[unit])
}

#[cfg(target_os = "linux")]
pub use linux::{run, Show};

#[cfg(target_os = "linux")]
mod linux {
    use super::{
        group_text, human_bytes, offer_text, to_group, waits_text, what, who, Groups, Note, Rings,
    };
    use fileshare_core::{
        engine::{Event, Reason, Status, TransferSummary},
        manifest::TransferId,
        wire::Role,
    };
    use fileshare_ipc::{Backend, Group};
    use futures::StreamExt;
    use std::{
        collections::{HashMap, HashSet},
        path::{Path, PathBuf},
        sync::Arc,
        time::Duration,
    };
    use tokio::{sync::watch, time::Instant};
    use zbus::zvariant::Value;

    // The buttons' keys are one of these, a colon and the transfer, so an
    // answer can't reach another one, whatever became of notification
    // numbers meanwhile.
    const ACCEPT: &str = "accept";
    const DECLINE: &str = "decline";
    const PAUSE: &str = "pause";
    const RESUME: &str = "resume";
    const CANCEL: &str = "cancel";
    const OPEN: &str = "open";
    const REVEAL: &str = "show";
    /// These are about a group.
    const JOIN: &str = "join";
    const LEAVE: &str = "leave";
    /// The key of a click on the notification itself.
    const CLICK: &str = "default";

    /// Transfers done sooner than this only show their result.
    const PROGRESS_AFTER: Duration = Duration::from_millis(1500);
    /// Without a byte for this long, a transfer is waiting for the other side.
    const STALLED_AFTER: Duration = Duration::from_secs(5);
    /// How long a desktop may take to show something.
    const ANSWERS_WITHIN: Duration = Duration::from_secs(25);
    /// The server closed a notification because its time was up.
    const EXPIRED: u32 = 1;

    /// What to show.
    #[derive(Clone, Copy, Debug)]
    pub struct Show {
        pub offers: bool,
        /// Progress and results.
        pub transfers: bool,
    }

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
    }

    #[zbus::proxy(
        interface = "org.freedesktop.FileManager1",
        default_service = "org.freedesktop.FileManager1",
        default_path = "/org/freedesktop/FileManager1"
    )]
    trait FileManager {
        fn show_items(&self, uris: &[&str], startup_id: &str) -> zbus::Result<()>;
    }

    /// Show transfers on `bus`, as `show` says at the time, and act on their
    /// buttons, until `shut` fires.
    pub async fn run(
        bus: zbus::Connection,
        backend: Arc<dyn Backend>,
        show: impl Fn() -> Show + Send + 'static,
        mut shut: watch::Receiver<bool>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let server = NotificationsProxy::new(&bus).await?;
        // One stream for all signals: a press comes before the closing that
        // follows it.
        let mut signals = server.inner().receive_all_signals().await?;
        let mut servers = server.inner().receive_owner_changed().await?;
        let mut events = backend.subscribe().await?;
        let mut second = tokio::time::interval(Duration::from_secs(1));
        second.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut cards = Cards {
            bus,
            server: server.clone(),
            backend,
            markup: None,
            live: HashMap::new(),
            results: HashMap::new(),
            groups: HashMap::new(),
            sent: Groups::default(),
            rings: Rings::default(),
        };
        cards.catch_up(show()).await;
        cards.ask(show()).await;
        loop {
            tokio::select! {
                _ = shut.changed() => break,
                // At login the daemon is up before the desktop; and a
                // restarted notification server forgot what it showed.
                Some(owner) = servers.next() => {
                    if owner.is_some() {
                        cards.markup = None;
                        cards.rings = Rings::default();
                        cards.show_again(show()).await;
                        cards.groups.clear();
                        cards.ask(show()).await;
                    }
                }
                Some(signal) = signals.next() => {
                    let header = signal.header();
                    match header.member().map(|m| m.as_str()) {
                        Some("ActionInvoked") => {
                            if let Ok((number, key)) = signal.body().deserialize::<(u32, String)>() {
                                cards.pressed(number, &key);
                            }
                        }
                        Some("NotificationClosed") => {
                            if let Ok((number, why)) = signal.body().deserialize::<(u32, u32)>() {
                                cards.closed(number, why);
                            }
                        }
                        _ => {}
                    }
                }
                _ = second.tick(), if cards.moving() => cards.progress(show()).await,
                event = Event::next(&mut events) => match event {
                    Some(Event::OfferReceived { transfer } | Event::TransferUpdated { transfer }) => {
                        cards.update(transfer, show()).await;
                    }
                    Some(Event::Progress { id, bytes_done, bytes_total }) => {
                        cards.moved(&id, bytes_done, bytes_total);
                    }
                    Some(Event::TransferRemoved { id, .. }) => {
                        cards.sent.forget(&id);
                        cards.close(&id).await;
                    }
                    Some(Event::Missed) => {
                        cards.catch_up(show()).await;
                        cards.ask(show()).await;
                    }
                    Some(Event::GroupsChanged) => cards.ask(show()).await,
                    Some(other) if show().transfers => {
                        if let Some(note) = Note::about_someone(&other) {
                            cards.note(note).await;
                        }
                    }
                    Some(_) => {}
                    None => break,
                },
            }
        }
        // Nobody would answer the buttons any more.
        let live = cards.live.values().map(|c| c.number);
        for number in live.chain(cards.groups.into_values()).filter(|n| *n != 0) {
            let _ = cards.server.close_notification(number).await;
        }
        Ok(())
    }

    /// An unfinished transfer and its notification.
    struct Card {
        transfer: TransferSummary,
        pauses: bool,
        /// Its notification's number, 0 without one.
        number: u32,
        /// What that says.
        says: Option<Notice>,
        /// A button was just pressed, which may close it.
        pressed: bool,
        /// The user closed it: nothing more until the result.
        dismissed: bool,
        /// Since when bytes are moving, if they are.
        moving_since: Option<Instant>,
        moved_at: Instant,
        /// When the speed was last worked out, and the bytes done then.
        measured: (Instant, u64),
        speed: f64,
    }

    #[derive(Clone, Debug, PartialEq)]
    struct Notice {
        title: String,
        body: String,
        /// Keys (without the transfer) and labels.
        buttons: Vec<(&'static str, &'static str)>,
        percent: Option<i32>,
        /// Stays until it is answered or replaced.
        stay: bool,
    }

    struct Cards {
        bus: zbus::Connection,
        server: NotificationsProxy<'static>,
        backend: Arc<dyn Backend>,
        /// Whether bodies may hold markup, once asked.
        markup: Option<bool>,
        live: HashMap<TransferId, Card>,
        /// Notifications of finished transfers still around, for their
        /// buttons.
        results: HashMap<TransferId, u32>,
        /// Of groups the user is asked to be in.
        groups: HashMap<String, u32>,
        sent: Groups,
        rings: Rings,
    }

    impl Cards {
        /// Take in every transfer, at the start or after missing events.
        async fn catch_up(&mut self, on: Show) {
            let Ok(all) = self.backend.transfers_list().await else {
                return;
            };
            let there: HashSet<_> = all.iter().map(|t| t.id).collect();
            self.sent
                .0
                .values_mut()
                .for_each(|of| of.retain(|id, _| there.contains(id)));
            for t in all {
                self.update(t, on).await;
            }
            let gone: Vec<_> = self
                .live
                .keys()
                .filter(|id| !there.contains(id))
                .copied()
                .collect();
            for id in gone {
                self.close(&id).await;
            }
        }

        /// Ask about groups, once each, and no more about those that were
        /// answered.
        async fn ask(&mut self, on: Show) {
            let Ok(all) = Group::all(&*self.backend).await else {
                return;
            };
            let id = |g: &Group| Some(g.to.strip_prefix(Group::SCHEME)?.to_string());
            let asks = all.iter().filter(|g| g.asks && on.offers);
            let asks: HashMap<_, _> = asks.filter_map(|g| Some((id(g)?, g))).collect();
            for (_, number) in self.groups.extract_if(|id, _| !asks.contains_key(id)) {
                let _ = self.server.close_notification(number).await;
            }
            for (id, g) in asks {
                if self.groups.contains_key(&id) {
                    continue;
                }
                let (title, body) = group_text(g);
                let notice = Notice {
                    title,
                    body,
                    buttons: vec![(JOIN, "Join"), (LEAVE, "No, thanks")],
                    percent: None,
                    stay: true,
                };
                match self.show(0, Some(&id), &notice).await {
                    Ok(number) => _ = self.groups.insert(id, number),
                    Err(e) => tracing::debug!("cannot show a notification: {e}"),
                }
            }
        }

        async fn close(&mut self, id: &TransferId) {
            if let Some(card) = self.live.remove(id).filter(|c| c.number != 0) {
                let _ = self.server.close_notification(card.number).await;
            }
        }

        async fn show_again(&mut self, on: Show) {
            let ids: Vec<_> = self.live.keys().copied().collect();
            for id in ids {
                if let Some(card) = self.live.get_mut(&id) {
                    card.says = None;
                }
                self.offer(&id, on).await;
            }
        }

        async fn update(&mut self, t: TransferSummary, on: Show) {
            let id = t.id;
            self.sent.see(&t);
            if t.status.is_final() {
                // Only news when it was still going a moment ago.
                let Some(card) = self.live.remove(&id) else {
                    return;
                };
                let asking = card.transfer.status == Status::AwaitingDecision;
                if !asking || t.status == Status::Completed {
                    self.finish(card.number, &t, on).await;
                } else if card.number != 0 {
                    let _ = self.server.close_notification(card.number).await;
                }
                return;
            }
            let now = Instant::now();
            let pauses = self.backend.pauses(id);
            let card = self.live.entry(id).or_insert_with(|| Card {
                pauses,
                transfer: t.clone(),
                number: 0,
                says: None,
                pressed: false,
                dismissed: false,
                moving_since: None,
                moved_at: now,
                measured: (now, t.bytes_done),
                speed: 0.0,
            });
            let was = std::mem::replace(&mut card.transfer, t);
            let t = &card.transfer;
            let (waited, waits) = (was.problem().is_some(), t.problem());
            if t.status == Status::AwaitingDecision {
                self.offer(&id, on).await;
            } else if let Some(why) =
                waits.filter(|_| on.transfers && !waited && !self.sent.told(t))
            {
                let (title, body) = waits_text(t, why);
                let buttons = match card.pauses {
                    true => vec![(RESUME, "Resume"), (CANCEL, "Cancel")],
                    false => vec![(CANCEL, "Cancel")],
                };
                let notice = Notice {
                    title,
                    body,
                    buttons,
                    percent: None,
                    stay: false,
                };
                self.say(&id, notice).await;
            } else if was.status == Status::AwaitingDecision
                || waited && waits.is_none() && t.status != Status::Active
            {
                let number = std::mem::take(&mut card.number);
                (card.says, card.dismissed, card.pressed) = (None, false, false);
                if number != 0 {
                    let _ = self.server.close_notification(number).await;
                }
            }
        }

        async fn offer(&mut self, id: &TransferId, on: Show) {
            let Some(card) = self.live.get(id) else {
                return;
            };
            let t = &card.transfer;
            let wanted = on.offers && t.role == Role::Receiver;
            if !wanted || t.status != Status::AwaitingDecision || card.says.is_some() {
                return;
            }
            if !self.rings.may(t, std::time::Instant::now()) {
                return;
            }
            let (title, body) = offer_text(t);
            let notice = Notice {
                title,
                body,
                buttons: vec![(ACCEPT, "Accept"), (DECLINE, "Decline")],
                percent: None,
                stay: true,
            };
            self.say(id, notice).await;
        }

        /// Show `notice` as the card's notification.
        async fn say(&mut self, id: &TransferId, notice: Notice) {
            let number = self.live.get(id).map_or(0, |c| c.number);
            match self.show(number, Some(id), &notice).await {
                Ok(number) => {
                    if let Some(card) = self.live.get_mut(id) {
                        (card.number, card.says) = (number, Some(notice));
                        card.pressed = false;
                    }
                }
                // Shown when a notification server comes up.
                Err(e) => tracing::debug!(%id, "cannot show a notification: {e}"),
            }
        }

        async fn note(&mut self, Note { title, body, .. }: Note) {
            let notice = Notice {
                title,
                body,
                buttons: vec![],
                percent: None,
                stay: false,
            };
            if let Err(e) = self.show(0, None, &notice).await {
                tracing::debug!("cannot show a notification: {e}");
            }
        }

        async fn finish(&mut self, number: u32, t: &TransferSummary, on: Show) {
            let text = self.sent.outcome(t).filter(|_| on.transfers);
            let Some((title, body)) = text else {
                if number != 0 {
                    let _ = self.server.close_notification(number).await;
                }
                return;
            };
            let got = t.status == Status::Completed && t.role == Role::Receiver;
            let buttons = match received(t).filter(|_| got) {
                Some((_, true)) => vec![(OPEN, "Open"), (REVEAL, "Show in folder")],
                Some((_, false)) => vec![(OPEN, "Open folder")],
                None => vec![],
            };
            let notice = Notice {
                title,
                body,
                buttons,
                percent: None,
                stay: false,
            };
            // What was said of the others in a group is part of this.
            let other = {
                let mut others = self.sent.others(t);
                others.find_map(|(id, _)| self.results.remove(id))
            };
            let number = match other {
                Some(other) if number == 0 => other,
                Some(other) => {
                    let _ = self.server.close_notification(other).await;
                    number
                }
                None => number,
            };
            match self.show(number, Some(&t.id), &notice).await {
                Ok(number) => {
                    self.results.insert(t.id, number);
                }
                Err(e) => tracing::debug!(id = %t.id, "cannot show a notification: {e}"),
            }
        }

        fn moved(&mut self, id: &TransferId, done: u64, total: u64) {
            let Some(card) = self.live.get_mut(id) else {
                return;
            };
            let now = Instant::now();
            if card.moving_since.is_none() {
                card.moving_since = Some(now);
                card.measured = (now, card.transfer.bytes_done);
                card.speed = 0.0;
            }
            card.moved_at = now;
            card.transfer.bytes_done = done;
            card.transfer.bytes_total = total;
        }

        /// Whether any progress needs showing or keeping up to date.
        fn moving(&self) -> bool {
            self.live.values().any(Card::moving)
        }

        /// Once a second.
        async fn progress(&mut self, on: Show) {
            let now = Instant::now();
            let ids: Vec<_> = self.live.keys().copied().collect();
            for id in ids {
                let Some(card) = self.live.get_mut(&id).filter(|c| c.moving()) else {
                    continue;
                };
                if !on.transfers {
                    let number = std::mem::take(&mut card.number);
                    (card.says, card.moving_since) = (None, None);
                    if number != 0 {
                        let _ = self.server.close_notification(number).await;
                    }
                    continue;
                }
                card.measure(now);
                let notice = card.progress(now);
                if !notice.stay && card.number == 0 && !card.pressed {
                    // Shown once it goes on.
                    card.moving_since = None;
                    continue;
                }
                let short = |since| now.duration_since(since) < PROGRESS_AFTER;
                let too_soon = card.number == 0 && card.moving_since.is_none_or(short);
                if !too_soon && card.says.as_ref() != Some(&notice) {
                    self.say(&id, notice).await;
                }
            }
        }

        fn closed(&mut self, number: u32, why: u32) {
            self.results.retain(|_, n| *n != number);
            let Some(card) = self.live.values_mut().find(|c| c.number == number) else {
                return;
            };
            if card.transfer.status == Status::AwaitingDecision {
                return;
            }
            card.number = 0;
            let waiting = card.says.take().is_some_and(|n| !n.stay);
            if !card.pressed {
                // One that was waiting went away by itself, and comes back
                // when it goes on.
                card.dismissed = !(waiting && why == EXPIRED);
                card.moving_since = None;
            }
        }

        /// Act on a button. Every application's presses arrive here, and
        /// those of another `fileshared` on this desktop, which may well know
        /// the same transfer: only what this one shows is answered.
        fn pressed(&mut self, number: u32, key: &str) {
            if key == CLICK {
                let shown = self.live.iter().map(|(id, c)| (id, c.number));
                let mut shown = shown.chain(self.results.iter().map(|(id, n)| (id, *n)));
                let transfer = shown.find(|(_, n)| *n == number);
                let mut groups = self.groups.iter();
                let group = || {
                    groups
                        .find(|(_, n)| **n == number)
                        .map(|(id, _)| id.clone())
                };
                if let Some(id) = transfer.map(|(id, _)| id.to_string()).or_else(group) {
                    tokio::spawn(launch(format!("fileshare://offer/{id}").into()));
                }
                return;
            }
            let Some((verb, id)) = key.split_once(':') else {
                return;
            };
            let backend = self.backend.clone();
            if self.groups.get(id) == Some(&number) && (verb == JOIN || verb == LEAVE) {
                let answer = serde_json::json!({
                    "group": format!("{}{id}", Group::SCHEME),
                    "yes": verb == JOIN,
                });
                self.act("The group can't be answered", async move {
                    let done = backend.call_ext("groups.answer", answer).await;
                    done.map(drop).map_err(|e| e.to_string())
                });
                return;
            }
            let Ok(id) = id.parse::<TransferId>() else {
                return;
            };
            if self.results.get(&id) == Some(&number) {
                let bus = self.bus.clone();
                let reveal = verb == REVEAL;
                self.act("The files can't be opened", async move {
                    let t = backend.transfers_get(id).await.map_err(|e| e.to_string())?;
                    open_received(&bus, &t, reveal).await
                });
                return;
            }
            let Some(card) = self.live.get_mut(&id).filter(|c| c.number != 0) else {
                return;
            };
            let answering = verb == ACCEPT || verb == DECLINE;
            let awaiting = card.transfer.status == Status::AwaitingDecision;
            if answering != awaiting || (!answering && card.number != number) {
                return;
            }
            card.pressed = true;
            let verb = verb.to_string();
            let failed = match verb.as_str() {
                ACCEPT => "The files can't be received",
                DECLINE => "The files can't be declined",
                PAUSE => "The transfer can't be paused",
                RESUME => "The transfer can't go on",
                CANCEL => "The transfer can't be cancelled",
                _ => return,
            };
            self.act(failed, async move {
                match verb.as_str() {
                    ACCEPT => backend.accept(id, None, None).await,
                    DECLINE => backend.reject(id).await,
                    PAUSE => backend.pause(id).await,
                    RESUME => backend.resume(id).await,
                    _ => backend.cancel(id, false).await,
                }
                .map_err(|e| e.to_string())
            });
        }

        /// Run `work` for a button, and say so when it doesn't work.
        fn act(
            &self,
            failed: &'static str,
            work: impl std::future::Future<Output = Result<(), String>> + Send + 'static,
        ) {
            let (server, markup) = (self.server.clone(), self.markup.unwrap_or(true));
            tokio::spawn(async move {
                let Err(e) = work.await else { return };
                tracing::warn!("a notification's button: {failed}: {e}");
                let notice = Notice {
                    title: failed.into(),
                    body: e,
                    buttons: vec![],
                    percent: None,
                    stay: false,
                };
                let _ = show(&server, markup, 0, None, &notice).await;
            });
        }

        async fn show(
            &mut self,
            replaces: u32,
            id: Option<&(dyn std::fmt::Display + Sync)>,
            notice: &Notice,
        ) -> zbus::Result<u32> {
            let shown = async {
                let markup = match self.markup {
                    Some(m) => m,
                    None => {
                        let can = self.server.get_capabilities().await?;
                        *self.markup.insert(can.iter().any(|c| c == "body-markup"))
                    }
                };
                show(&self.server, markup, replaces, id, notice).await
            };
            // One that never answers doesn't keep the next ones from being shown.
            let shown = tokio::time::timeout(ANSWERS_WITHIN, shown).await;
            shown.unwrap_or_else(|_| Err(zbus::Error::Failure("no answer".into())))
        }
    }

    impl Card {
        fn moving(&self) -> bool {
            self.transfer.status == Status::Active
                && to_group(&self.transfer).is_none()
                && self.transfer.problem().is_none()
                && !self.dismissed
                && (self.number != 0 || self.moving_since.is_some())
        }

        fn measure(&mut self, now: Instant) {
            let (then, before) = self.measured;
            let secs = now.duration_since(then).as_secs_f64();
            if secs < 0.5 {
                return;
            }
            let done = self.transfer.bytes_done;
            let speed = done.saturating_sub(before) as f64 / secs;
            self.speed = match self.speed {
                0.0 => speed,
                old => old * 0.6 + speed * 0.4,
            };
            self.measured = (now, done);
        }

        fn progress(&self, now: Instant) -> Notice {
            let t = &self.transfer;
            let (who, what) = (who(t), what(t));
            let stalls = now.duration_since(self.moved_at) > STALLED_AFTER;
            let paused = match t.waits.first() {
                Some(w) => Some(match (w.reason, w.mine) {
                    (Reason::Paused, true) => "paused".into(),
                    (Reason::Paused, false) => format!("paused by {who}"),
                    (Reason::Metered, true) => "waiting for Wi-Fi".into(),
                    _ => w.text.clone(),
                }),
                None => stalls.then(|| format!("waiting for {who}")),
            };
            let (done, total) = (t.bytes_done.min(t.bytes_total), t.bytes_total);
            let state = paused.clone().unwrap_or_else(|| {
                let mut s = format!("{} of {}", human_bytes(done), human_bytes(total));
                if self.speed >= 1.0 {
                    let left = ((total - done) as f64 / self.speed).ceil() as u64;
                    s += &format!(" · {}/s", human_bytes(self.speed as u64));
                    s += &format!(" · {}", time_left(left));
                }
                s
            });
            let mut buttons = vec![(CANCEL, "Cancel")];
            if self.pauses {
                let pause = match t.is_paused() {
                    true => (RESUME, "Resume"),
                    false => (PAUSE, "Pause"),
                };
                buttons.insert(0, pause);
            }
            Notice {
                title: match t.role {
                    Role::Receiver => format!("Receiving from {who}"),
                    Role::Sender => format!("Sending to {who}"),
                },
                body: format!("{what} · {state}"),
                buttons,
                percent: Some((done * 100).checked_div(total).unwrap_or(100) as i32),
                stay: paused.is_none(),
            }
        }
    }

    fn time_left(secs: u64) -> String {
        match secs {
            0..60 => format!("{secs} s left"),
            60..3600 => format!("{} min left", secs.div_ceil(60)),
            _ => format!("{} h {} min left", secs / 3600, secs % 3600 / 60),
        }
    }

    async fn show(
        server: &NotificationsProxy<'_>,
        markup: bool,
        replaces: u32,
        id: Option<&(dyn std::fmt::Display + Sync)>,
        notice: &Notice,
    ) -> zbus::Result<u32> {
        // File names come from the other device: where bodies may hold
        // markup, theirs must not count as any.
        let body = if markup {
            (notice.body.replace('&', "&amp;"))
                .replace('<', "&lt;")
                .replace('>', "&gt;")
        } else {
            notice.body.clone()
        };
        let mut actions = Vec::new();
        if let Some(id) = id {
            for (key, label) in &notice.buttons {
                actions.extend([format!("{key}:{id}"), label.to_string()]);
            }
            actions.extend([CLICK.to_string(), "Open FileShare".to_string()]);
        }
        let actions: Vec<&str> = actions.iter().map(String::as_str).collect();
        let mut hints = HashMap::from([("category", Value::from("transfer"))]);
        if let Some(percent) = notice.percent {
            hints.extend([
                // A progress bar, where notifications have one.
                ("value", Value::from(percent)),
                // Not for the history; that gets the result.
                ("transient", Value::from(true)),
                // Pausing must not close it.
                ("resident", Value::from(true)),
                ("suppress-sound", Value::from(true)),
            ]);
        }
        // 0: until it is closed. -1: as long as the desktop likes.
        let expire = if notice.stay { 0 } else { -1 };
        let icon = "fileshare-desktop";
        server
            .notify(
                "FileShare",
                replaces,
                icon,
                &notice.title,
                &body,
                &actions,
                hints,
                expire,
            )
            .await
    }

    /// Where a finished transfer's files are: the one file or folder it
    /// brought, or (`false`) the folder that holds them.
    fn received(t: &TransferSummary) -> Option<(PathBuf, bool)> {
        let root = |file: &Path| match &t.dest_dir {
            Some(dir) => {
                let top = file.strip_prefix(dir).ok()?.components().next()?;
                Some(dir.join(top))
            }
            None => Some(file.to_path_buf()),
        };
        let files = t.files.iter().filter(|f| f.complete);
        let mut roots = files.filter_map(|f| root(f.destination.as_deref()?));
        match roots.next() {
            Some(first) if roots.all(|r| r == first) => Some((first, true)),
            Some(first) => Some((first.parent()?.to_path_buf(), false)),
            // What came is further down in a long list.
            None => Some((t.dest_dir.clone()?, false)),
        }
    }

    async fn open_received(
        bus: &zbus::Connection,
        t: &TransferSummary,
        reveal: bool,
    ) -> Result<(), String> {
        let (path, _) = received(t).ok_or("There is nothing to open.")?;
        if !path.exists() {
            return Err(format!("{} was moved or deleted.", path.display()));
        }
        if reveal {
            let uri = url::Url::from_file_path(&path).map_err(|_| "Its path is not absolute.")?;
            // Files, Dolphin, Nemo, Thunar... select it. Without one of
            // those, open the folder.
            let shown = match FileManagerProxy::new(bus).await {
                Ok(files) => files.show_items(&[uri.as_str()], "").await,
                Err(e) => Err(e),
            };
            if shown.is_ok() {
                return Ok(());
            }
        }
        let target = match path.parent() {
            Some(folder) if reveal => folder,
            _ => &path,
        };
        launch(target.into()).await;
        Ok(())
    }

    /// Open a link or a file, outside this service: the app must neither
    /// stop with it nor share its sandbox.
    async fn launch(what: std::ffi::OsString) {
        let started = tokio::process::Command::new("systemd-run")
            .args(["--user", "--quiet", "--collect", "--expand-environment=no"])
            .arg("xdg-open")
            .arg(&what)
            .status()
            .await;
        if !started.is_ok_and(|s| s.success()) {
            if let Err(e) = tokio::process::Command::new("xdg-open").arg(&what).spawn() {
                tracing::warn!("cannot open {what:?}: {e}");
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn times_read_like_people_say_them() {
            assert_eq!(time_left(9), "9 s left");
            assert_eq!(time_left(61), "2 min left");
            assert_eq!(time_left(3 * 3600 + 125), "3 h 2 min left");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fileshare_core::{
        engine::{Reason, Wait},
        PeerId,
    };

    #[test]
    fn sizes_read_like_the_app() {
        assert_eq!(human_bytes(681), "681 B");
        assert_eq!(human_bytes(1536), "1.50 KB");
        assert_eq!(human_bytes(12 << 20), "12.0 MB");
        assert_eq!(human_bytes(681_000), "665 KB");
        assert_eq!(human_bytes(5 << 29), "2.50 GB");
    }

    fn to_ann() -> TransferSummary {
        TransferSummary {
            unheard: false,
            refused: None,
            version: None,
            stranger: false,
            shared: None,
            id: TransferId([1; 16]),
            as_of: 0,
            role: Role::Sender,
            peer: PeerId([7; 32]),
            peer_fingerprint: String::new(),
            peer_name: Some("Ann".into()),
            peer_verified: true,
            sas: String::new(),
            status: Status::Offered,
            waits: vec![],
            message: None,
            files: vec![],
            counts: Default::default(),
            bytes_total: 0,
            bytes_done: 0,
            dest_dir: None,
            paths: vec![],
            created_at: 0,
            allow_metered: false,
            rate_limit: None,
            listing: None,
        }
    }

    fn wrong(text: &str) -> Vec<Wait> {
        let (mine, reason) = (true, Reason::Files);
        vec![Wait {
            mine,
            reason,
            text: text.into(),
        }]
    }

    #[test]
    fn news_is_told_once() {
        let mut t = to_ann();
        let mut news = News::default();
        assert_eq!(news.of(&t), None);
        t.waits = wrong("a.txt was moved");
        let Note { title, body, .. } = news.of(&t).unwrap();
        assert_eq!(title, "Files to Ann are waiting");
        assert!(body.ends_with("a.txt was moved"), "{body}");
        assert_eq!(news.of(&t), None);
        t.waits = vec![];
        assert_eq!(news.of(&t), None);
        t.waits = wrong("again");
        assert!(news.of(&t).is_some());
        t.status = Status::Rejected {
            reason: "no".into(),
        };
        assert_eq!(news.of(&t).unwrap().title, "Ann declined your files");
        assert_eq!(news.of(&t), None);
    }

    /// Anyone can call themselves what a contact is called.
    #[test]
    fn an_offer_says_if_its_from_a_stranger() {
        let mut t = to_ann();
        t.role = Role::Receiver;
        assert_eq!(offer_text(&t).0, "Ann wants to send you files");
        t.stranger = true;
        let says = "Ann, not a contact, wants to send you files";
        assert_eq!(offer_text(&t).0, says);
    }

    /// Whoever offers something and takes it back, again and again, can't fill
    /// the screen, and leaves nothing on it.
    #[test]
    fn offers_that_come_and_go_are_no_news() {
        let mut news = News::default();
        let mut shows = |n: u8, sure: bool| {
            let mut t = TransferSummary {
                id: TransferId([n; 16]),
                role: Role::Receiver,
                peer_verified: sure,
                peer_fingerprint: n.to_string(),
                status: Status::AwaitingDecision,
                ..to_ann()
            };
            let shows = news.offered(&t);
            assert!(news.settled().is_empty());
            t.status = Status::Cancelled {
                by_local: false,
                reason: String::new(),
            };
            assert_eq!(news.of(&t), None);
            assert_eq!(news.settled(), Vec::from_iter(shows.then_some(t.id)));
            shows
        };
        let shown = (0..100).filter(|n| shows(*n, false)).count();
        assert_eq!(shown, usize::from(OFTEN));
        // Someone the user is sure of still gets through.
        assert!(shows(200, true));
        // It was taken, so how that went is news.
        let mut t = TransferSummary {
            role: Role::Receiver,
            status: Status::AwaitingDecision,
            ..to_ann()
        };
        assert!(news.offered(&t));
        t.status = Status::Active;
        assert_eq!((news.of(&t), news.settled()), (None, vec![t.id]));
        t.status = Status::Cancelled {
            by_local: false,
            reason: String::new(),
        };
        assert!(news.of(&t).is_some());
    }

    #[test]
    fn a_group_is_told_of_as_one() {
        let share = TransferId([9; 16]);
        let one = |n: u8| TransferSummary {
            id: TransferId([n; 16]),
            peer_name: Some(["Ann", "Bob", "Eve"][n as usize].into()),
            shared: Some(fileshare_core::engine::Shared {
                id: share,
                others: 2,
                here: 0,
            }),
            ..to_ann()
        };
        let mut all = [0, 1, 2].map(one);
        let mut news = News::default();
        assert!(all.iter().all(|t| news.of(t).is_none()));
        for (t, says) in all.iter_mut().zip([true, false, false]) {
            t.waits = wrong("a.txt was moved");
            assert_eq!(news.of(t).is_some(), says);
        }
        let ends = [
            (Status::Completed, "Sent to 1 of 3 people", "0 files · 0 B"),
            (
                Status::Rejected { reason: "".into() },
                "Sent to 1 of 3 people",
                "0 files · 0 B · not to Bob",
            ),
            (
                Status::Completed,
                "Sent to 2 of 3 people",
                "0 files · 0 B · not to Bob",
            ),
        ];
        for (t, (how, title, body)) in all.iter_mut().zip(ends) {
            (t.status, t.waits) = (how, vec![]);
            let note = news.of(t).map(|n| (n.id, n.title, n.body));
            assert_eq!(note, Some((share, title.into(), body.into())));
            // Those off the list count, as long as there are others.
            news.removed(&t.id);
        }
        assert!(news.sent.0.is_empty());
    }

    #[test]
    fn a_failure_says_which_way_it_was_and_why() {
        let mut t = to_ann();
        let mut said = |role, status| {
            (t.role, t.status) = (role, status);
            outcome_text(&t).map(|(title, body)| (title, body.contains("the disk broke")))
        };
        let failed = || Status::Cancelled {
            by_local: false,
            reason: "the disk broke".into(),
        };
        let to = Some(("Couldn't send files to Ann".into(), true));
        assert_eq!(said(Role::Sender, failed()), to);
        let from = Some(("Couldn't receive files from Ann".into(), true));
        assert_eq!(said(Role::Receiver, failed()), from);
        let here = Status::Cancelled {
            by_local: true,
            reason: String::new(),
        };
        assert_eq!(said(Role::Sender, here), None);
    }

    /// The user is told once that they're asked, and it's known when they no
    /// longer are.
    #[test]
    fn whoever_is_asked_into_a_group_is_told_once() {
        let ids = [5, 6].map(|n| TransferId([n; 16]));
        let [one, other] = ids.map(|id| Group {
            to: format!("group://{id}"),
            name: "Film".into(),
            owner: None,
            asks: true,
            people: Vec::new(),
        });
        let mut news = News::default();
        let mut asked = |all: &[Group]| {
            let (new, over) = news.asked(all);
            (new.iter().filter_map(|g| g.id()).collect::<Vec<_>>(), over)
        };
        assert_eq!(asked(&[]), (vec![], vec![]));
        assert_eq!(asked(std::slice::from_ref(&one)), (vec![ids[0]], vec![]));
        assert_eq!(asked(&[one.clone(), other]), (vec![ids[1]], vec![]));
        assert_eq!(asked(&[one]), (vec![], vec![ids[1]]));
        assert_eq!(asked(&[]), (vec![], vec![ids[0]]));
    }

    /// Nothing is told of what was so when the app started, and all of what
    /// happened while it couldn't hear.
    #[test]
    fn what_was_missed_is_told() {
        let mut all: Vec<_> = (0..4).map(|_| to_ann()).collect();
        for (i, t) in all.iter_mut().enumerate() {
            t.id = TransferId([i as u8; 16]);
        }
        all[0].waits = wrong("a.txt was moved");
        let mut news = News::default();
        let new = all.pop().unwrap();
        assert!(news.missed(all.clone()).is_empty());
        assert!(all.iter().all(|t| news.of(t).is_none()));

        all[1].status = Status::Completed;
        all[2].waits = wrong("a.txt was moved");
        all.push(TransferSummary {
            status: Status::AwaitingDecision,
            role: Role::Receiver,
            ..new
        });
        let before = all[1].clone();
        all.iter_mut().for_each(|t| t.as_of = 2);
        let mut told = Vec::new();
        for event in news.missed(all.clone()) {
            match event {
                Event::OfferReceived { transfer: t } => {
                    assert_eq!((t.id, news.of(&t)), (all[3].id, None));
                }
                Event::TransferUpdated { transfer } => told.extend(news.of(&transfer)),
                other => panic!("{other:?}"),
            }
        }
        let titles: Vec<_> = told.iter().map(|n| n.title.as_str()).collect();
        assert_eq!(titles, ["Sent to Ann", "Files to Ann are waiting"]);
        // What was still on its way is from before that.
        let going = TransferSummary {
            status: Status::Active,
            as_of: 1,
            ..before.clone()
        };
        for t in [going, before] {
            assert_eq!(news.of(&t), None);
        }
        assert!(!news.missed(all.clone()).iter().any(
            |e| matches!(e, Event::TransferUpdated { transfer } if transfer.status.is_final())
        ));
    }

    /// A service that began anew counts its events from the start again.
    #[test]
    fn a_new_start_doesnt_silence_it() {
        let mut news = News::default();
        let at = |status, as_of| TransferSummary {
            status,
            as_of,
            ..to_ann()
        };
        news.missed(vec![at(Status::Active, 8000)]);
        news.missed(vec![at(Status::Active, 3)]);
        let told = news.of(&at(Status::Completed, 9)).unwrap();
        assert_eq!(told.title, "Sent to Ann");
    }
}
