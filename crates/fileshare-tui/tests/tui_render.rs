use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use fileshare_core::{
    discovery::PeerRecord,
    engine::{Event, FileSummary, TransferSummary},
    id::PeerId,
    manifest::TransferId,
    store::{PeerEntry, Status},
    transport::{Address, LinkInfo},
    wire::Role,
    Identity,
};
use fileshare_ipc::{Group, StatusResult};
use fileshare_tui::{
    app::{
        Action, App, CodePairState, CodeTab, Modal, OfferModalState, Pane, SendFlowState, SendStep,
        SpeedStats,
    },
    ui::render,
};
use ratatui::{backend::TestBackend, Terminal};
use std::{path::PathBuf, time::Instant};

fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn sample_transfer(peer: PeerId, me: PeerId, status: Status, relayed: bool) -> TransferSummary {
    TransferSummary {
        unheard: false,
        stranger: false,
        shared: None,
        as_of: 0,
        id: TransferId([0x42; 16]),
        role: Role::Receiver,
        peer,
        peer_name: Some("Alice Laptop".into()),
        peer_fingerprint: peer.fingerprint(),
        peer_verified: status == Status::Active,
        sas: PeerId::sas(&peer, &me),
        status,
        paused_local: false,
        paused_remote: false,
        remote_pause: None,
        message: Some("Project archive".into()),
        files: vec![
            FileSummary {
                index: 0,
                path: "docs/spec.pdf".into(),
                size: 1024 * 1024,
                root: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789".into(),
                mime: None,
                mtime: None,
                accepted: true,
                bytes_done: 512 * 1024,
                destination: Some(PathBuf::from("/tmp/dl/docs/spec.pdf")),
                complete: false,
                failed: None,
                waits: None,
                priority: Default::default(),
            },
            FileSummary {
                index: 1,
                path: "notes.txt".into(),
                size: 2048,
                root: "1122334455667788112233445566778811223344556677881122334455667788".into(),
                mime: None,
                mtime: None,
                accepted: true,
                bytes_done: 0,
                destination: Some(PathBuf::from("/tmp/dl/notes.txt")),
                complete: false,
                failed: None,
                waits: None,
                priority: Default::default(),
            },
        ],
        short: None,
        parts: None,
        bytes_total: 1024 * 1024 + 2048,
        bytes_done: 512 * 1024,
        dest_dir: Some(PathBuf::from("/tmp/dl")),
        paths: vec![LinkInfo {
            transport: if relayed {
                "relay-ws".into()
            } else {
                "quic".into()
            },
            remote: "quic://1.2.3.4:4433".into(),
            relayed,
            via: None,
        }],
        created_at: 100,
        paused_reason: None,
        waiting_for_unmetered: false,
        allow_metered: false,
        rate_limit: None,
        checking: false,
        checking_progress: None,
        preparing: None,
    }
}

#[test]
fn renders_dashboard_with_devices_transfers_speed_eta_and_paths() {
    let me = Identity::generate().peer_id();
    let alice = Identity::generate().peer_id();
    let bob = Identity::generate().peer_id();

    let mut app = App::new(false, PathBuf::from("/tmp/dl"));
    app.status = Some(StatusResult {
        connected: vec![],
        servers: None,
        restart: false,
        peer_id: me,
        fingerprint: me.fingerprint(),
        name: Some("MyDesktop".into()),
        listen: vec![Address::new("tcp://0.0.0.0:7000").unwrap()],
        discovery: vec!["lan".into(), "rendezvous".into()],
        version: "0.2.0".into(),
        folder: None,
        metered: false,
        pause_on_metered: false,
        limits: Default::default(),
    });
    app.update_peers(
        vec![PeerEntry {
            peer: Some(alice),
            name: Some("Alice Laptop".into()),
            verified: true,
            auto_accept: true,
            ..PeerEntry::default()
        }],
        vec![PeerRecord {
            peer: bob,
            seq: 1,
            expires_at: u64::MAX,
            name: Some("Bob Phone".into()),
            handle: None,
            addresses: vec![Address::new("tcp://10.0.0.9:7000").unwrap()],
        }],
        vec![],
    );

    let mut t1 = sample_transfer(alice, me, Status::Active, false);
    t1.id = TransferId([0x11; 16]);
    let mut t2 = sample_transfer(bob, me, Status::Active, true);
    t2.id = TransferId([0x22; 16]);
    t2.peer_name = Some("Bob Phone".into());
    app.update_transfers(vec![t1.clone(), t2]);
    app.speeds.insert(
        t1.id,
        SpeedStats {
            last_bytes: 512 * 1024,
            last_at: Some(Instant::now()),
            bytes_per_sec: 256.0 * 1024.0,
        },
    );

    let backend = TestBackend::new(130, 36);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| render(f, &app)).unwrap();
    let text = buffer_text(&terminal);

    assert!(text.contains("FileShare v2"));
    assert!(text.contains("MyDesktop"));
    assert!(text.contains("Daemon IPC"));
    assert!(text.contains("Alice Laptop"));
    assert!(text.contains("✓ Verified"));
    assert!(text.contains("[Auto]"));
    assert!(text.contains("Bob Phone"));
    assert!(text.contains("[Nearby]"));
    assert!(text.contains("Direct (quic)"));
    assert!(text.contains("Relayed (relay-ws)"));
    assert!(text.contains("256.00 KiB/s"));
    assert!(text.contains("ETA 3s"));
}

#[test]
fn renders_offer_modal_with_checkboxes_sas_and_destination_picker() {
    let me = Identity::generate().peer_id();
    let alice = Identity::generate().peer_id();
    let offer = sample_transfer(alice, me, Status::AwaitingDecision, false);
    let sas = offer.sas.clone();

    let mut app = App::new(true, PathBuf::from("/tmp/dl"));
    let mut modal = OfferModalState::from_transfer(offer, &PathBuf::from("/tmp/dl"));
    modal.dest_dir = "/tmp/custom-dest".to_string();
    app.modal = Some(Modal::Offer(modal));

    let backend = TestBackend::new(120, 36);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| render(f, &app)).unwrap();
    let text = buffer_text(&terminal);

    assert!(text.contains("Incoming Transfer Offer"));
    assert!(text.contains("Alice Laptop"));
    assert!(text.contains(&sas));
    assert!(text.contains("UNVERIFIED"));
    let expected_dest = PathBuf::from("/tmp/custom-dest")
        .join("docs")
        .join("spec.pdf")
        .display()
        .to_string();
    assert!(
        text.contains(&expected_dest),
        "missing {expected_dest} in:\n{text}"
    );
    assert!(text.contains("[x] docs/spec.pdf"));
    assert!(text.contains("blake3:abcdef012345"));

    // Toggle file 0 off via Space, then accept via Enter.
    let act1 = app.handle_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
    assert_eq!(act1, Action::None);
    let act2 = app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(
        act2,
        Action::Accept {
            id: TransferId([0x42; 16]),
            files: Some(vec![1]),
            dest_dir: Some(PathBuf::from("/tmp/custom-dest")),
        }
    );
}

#[test]
fn renders_send_flow_and_code_pair_modals() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("report.pdf"), b"pdf-bytes").unwrap();
    let alice = Identity::generate().peer_id();

    let mut app = App::new(false, PathBuf::from("/tmp/dl"));
    app.focus = Pane::Devices;
    app.update_peers(
        vec![PeerEntry {
            peer: Some(alice),
            name: Some("Alice".into()),
            verified: true,
            ..PeerEntry::default()
        }],
        vec![],
        vec![Group {
            to: "group://g".into(),
            name: "Trip".into(),
            me: alice,
            owner: None,
            asks: true,
            people: vec![],
        }],
    );

    // A group is one of them: it can be joined, and sent to.
    let press = |app: &mut App, key| app.handle_key(KeyEvent::new(key, KeyModifiers::NONE));
    press(&mut app, KeyCode::Down);
    let joins = Action::AnswerGroup {
        group: "group://g".into(),
        yes: true,
    };
    assert_eq!(press(&mut app, KeyCode::Char('v')), joins);
    press(&mut app, KeyCode::Char('s'));
    let to = match &app.modal {
        Some(Modal::Send(flow)) => flow.manual_target.clone(),
        _ => panic!("nothing's sent"),
    };
    assert_eq!(to, "group://g");
    press(&mut app, KeyCode::Esc);
    press(&mut app, KeyCode::Up);

    // Open Send flow with `s` while focused on Devices pane.
    app.handle_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE));
    if let Some(Modal::Send(ref mut flow)) = app.modal {
        flow.cwd = dir.path().to_path_buf();
        flow.reload_dir();
    }

    let backend = TestBackend::new(120, 36);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| render(f, &app)).unwrap();
    let text = buffer_text(&terminal);
    assert!(text.contains("Send Files"));
    assert!(text.contains("1. File Picker"));
    assert!(text.contains("2. Peer Picker"));
    assert!(text.contains("report.pdf"));
    assert!(text.contains("Alice"));

    // Close send modal and open Code Pairing modal.
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    app.modal = Some(Modal::CodePair(CodePairState {
        tab: CodeTab::CreateCode,
        generated_code: Some("4721-violet-otter-tango".into()),
        generated_qr_uri: Some("fileshare://code/4721-violet-otter-tango".into()),
        my_qr_uri: None,
        pair_input: String::new(),
        status_line: None,
    }));

    terminal.draw(|f| render(f, &app)).unwrap();
    let code_text = buffer_text(&terminal);
    assert!(code_text.contains("Code Pairing & QR"));
    assert!(code_text.contains("4721-violet-otter-tango"));
}

#[test]
fn renders_relays_modal_and_emits_actions() {
    let mut app = App::new(false, PathBuf::from("/tmp/dl"));
    let act = app.handle_key(KeyEvent::new(KeyCode::Char('L'), KeyModifiers::NONE));
    assert_eq!(act, Action::LoadRelays);

    if let Some(Modal::Relays(ref mut r)) = app.modal {
        r.loading = false;
        r.groups = vec!["crew".into()];
        r.relays = vec![serde_json::json!({
            "url": "wss://fs.myc.li/v2/ws",
            "connected": true,
            "quarantined": false,
            "starred": false,
            "ewma_rtt_ms": 24,
            "access": "open",
            "groups": ["crew"]
        })];
    }

    let backend = TestBackend::new(120, 36);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| render(f, &app)).unwrap();
    let text = buffer_text(&terminal);
    assert!(text.contains("Relays & Operator Groups"));
    assert!(text.contains("wss://fs.myc.li/v2/ws"));
    assert!(text.contains("24ms"));
    assert!(text.contains("[crew]"));

    assert_eq!(
        app.handle_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE)),
        Action::StarRelay {
            url: "wss://fs.myc.li/v2/ws".into(),
            starred: true
        }
    );
    assert_eq!(
        app.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE)),
        Action::DiscoverRelays
    );
    assert_eq!(
        app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
        Action::None
    );
    assert!(app.modal.is_none());
}

#[test]
fn renders_identities_modal_and_emits_actions() {
    let mut app = App::new(false, PathBuf::from("/tmp/dl"));
    assert_eq!(
        app.handle_key(KeyEvent::new(KeyCode::Char('I'), KeyModifiers::NONE)),
        Action::LoadIdentities
    );
    if let Some(Modal::Identities(ref mut id)) = app.modal {
        id.default_slug = "default".into();
        id.identities = vec![
            serde_json::json!({ "slug": "default", "label": "Default", "fingerprint": "AAAABBBB", "is_default": true }),
            serde_json::json!({ "slug": "work", "label": "Work", "fingerprint": "CCCCDDDD", "is_default": false }),
        ];
    }

    let backend = TestBackend::new(120, 36);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| render(f, &app)).unwrap();
    let text = buffer_text(&terminal);
    assert!(text.contains("Device Identities"));
    assert!(text.contains("Default"));
    assert!(text.contains("Work"));

    assert_eq!(
        app.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE)),
        Action::None
    );
    assert_eq!(
        app.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE)),
        Action::SetDefaultIdentity {
            slug: "work".into()
        }
    );
    assert_eq!(
        app.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE)),
        Action::None
    );
    // It can't be undone, so it's asked about, and only `y` does it.
    assert!(shown(&app, (120, 36)).contains("Delete Work?"));
    assert_eq!(
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
        Action::None
    );
    let y = KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE);
    assert_eq!(app.handle_key(y), Action::None);
    app.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE));
    assert_eq!(
        app.handle_key(y),
        Action::DeleteIdentity {
            slug: "work".into()
        }
    );
    assert_eq!(
        app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
        Action::None
    );
    assert!(app.modal.is_none());
}

/// Windows tells of letting go of a key as well.
#[test]
fn the_one_that_is_selected_stays_so_and_says_why_it_waits() {
    let [me, alice] = [(); 2].map(|()| Identity::generate().peer_id());
    let transfer = |n: u8| TransferSummary {
        id: TransferId([n; 16]),
        paused_local: true,
        paused_reason: Some(format!("drive {n} isn't there")),
        ..sample_transfer(alice, me, Status::Active, false)
    };
    let mut app = App::new(false, PathBuf::from("/tmp/dl"));
    app.focus = Pane::Transfers;
    app.update_transfers(vec![transfer(1), transfer(2), transfer(3)]);
    let press = |app: &mut App, key| app.handle_key(KeyEvent::new(key, KeyModifiers::NONE));
    press(&mut app, KeyCode::Down);
    let cancels = |n| Action::Cancel {
        id: TransferId([n; 16]),
    };
    // One comes in above it, and another one goes.
    app.on_event(Event::TransferUpdated {
        transfer: transfer(4),
    });
    app.on_event(Event::TransferRemoved {
        id: TransferId([1; 16]),
        as_of: 1,
    });
    assert_eq!(press(&mut app, KeyCode::Char('K')), cancels(2));
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal.draw(|f| render(f, &app)).unwrap();
    assert!(buffer_text(&terminal).contains("drive 2 isn't there"));
    // Once it's gone, it's the one that was next to it.
    app.on_event(Event::TransferRemoved {
        id: TransferId([2; 16]),
        as_of: 2,
    });
    assert_eq!(press(&mut app, KeyCode::Char('K')), cancels(3));
}

#[test]
fn letting_go_of_a_key_does_nothing() {
    let mut app = App::new(false, PathBuf::from("/tmp"));
    let mut key = KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE);
    let before = app.focus;
    app.handle_key(key);
    assert_ne!(app.focus, before);
    key.kind = KeyEventKind::Release;
    app.handle_key(key);
    assert_ne!(app.focus, before);
}

fn shown(app: &App, (width, height): (u16, u16)) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|f| render(f, app)).unwrap();
    buffer_text(&terminal)
}

/// What the keys act on is on the screen, however long the list is.
#[test]
fn lists_follow_the_cursor() {
    let [me, peer] = [1, 2].map(|n| Identity::from_seed([n; 32]).peer_id());
    let mut app = App::new(false, PathBuf::from("/tmp"));
    let all = (0..50).map(|n| TransferSummary {
        id: TransferId([n; 16]),
        peer_name: Some(format!("person-{n:02}")),
        ..sample_transfer(peer, me, Status::Active, false)
    });
    app.update_transfers(all.collect());
    app.focus = Pane::Transfers;
    let press = |app: &mut App, key| app.handle_key(KeyEvent::new(key, KeyModifiers::NONE));
    assert!(!shown(&app, (120, 24)).contains("person-40"));
    (0..40).for_each(|_| _ = press(&mut app, KeyCode::Down));
    assert!(shown(&app, (120, 24)).contains("person-40"));

    let mut offer = sample_transfer(peer, me, Status::AwaitingDecision, false);
    let file = offer.files[0].clone();
    offer.files = (0..50)
        .map(|n| FileSummary {
            index: n,
            path: format!("file-{n:02}"),
            ..file.clone()
        })
        .collect();
    let mut offer = OfferModalState::from_transfer(offer, &PathBuf::from("/tmp/dl"));
    offer.cursor = 40;
    app.modal = Some(Modal::Offer(offer));
    assert!(shown(&app, (120, 40)).contains("file-40"));
}

/// Keys do what they did for what's on the screen, whatever arrives.
#[test]
fn nobody_accepts_what_they_have_not_seen() {
    let [me, peer] = [1, 2].map(|n| Identity::from_seed([n; 32]).peer_id());
    let mut app = App::new(false, PathBuf::from("/tmp"));
    app.focus = Pane::Transfers;
    let press = |app: &mut App, key| app.handle_key(KeyEvent::new(key, KeyModifiers::NONE));
    app.on_event(Event::TransferUpdated {
        transfer: TransferSummary {
            id: TransferId([1; 16]),
            ..sample_transfer(peer, me, Status::Active, false)
        },
    });
    let offer = sample_transfer(peer, me, Status::AwaitingDecision, false);
    let id = offer.id;
    app.on_event(Event::OfferReceived { transfer: offer });
    for key in [KeyCode::Enter, KeyCode::Char('x'), KeyCode::Char('n')] {
        assert_eq!(press(&mut app, key), Action::None);
        assert!(app.modal.is_none());
    }
    assert!(shown(&app, (160, 30)).contains("1 to answer: [o]"));
    assert_eq!(press(&mut app, KeyCode::Char('o')), Action::Look(id));
    app.look_at(sample_transfer(peer, me, Status::AwaitingDecision, false));
    let accepts = press(&mut app, KeyCode::Enter);
    assert!(matches!(accepts, Action::Accept { id: it, .. } if it == id));
}

#[test]
fn what_went_wrong_stays_until_a_key_is_pressed() {
    let mut app = App::new(false, PathBuf::from("/tmp"));
    app.set_toast("Send failed: no such file", true);
    app.set_toast("Completed file: a.txt", false);
    assert!(shown(&app, (120, 24)).contains("Send failed"));
    app.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
    app.set_toast("Completed file: a.txt", false);
    assert!(shown(&app, (120, 24)).contains("Completed file"));
}

#[test]
fn nothing_is_sent_to_who_is_blocked() {
    let peer = Identity::from_seed([2; 32]).peer_id();
    let mut app = App::new(false, PathBuf::from("/tmp"));
    app.focus = Pane::Devices;
    let known = PeerEntry {
        peer: Some(peer),
        name: Some("Mallory".into()),
        blocked: true,
        ..PeerEntry::default()
    };
    app.update_peers(vec![known], Vec::new(), Vec::new());
    assert!(app.targets().is_empty());
    assert!(shown(&app, (160, 30)).contains("[Blocked]"));
}

/// Whoever comes and goes meanwhile, files go to the one that's marked.
#[test]
fn whoever_is_marked_stays_so() {
    let [ann, bob, zoe] = [1, 2, 3].map(|n| Identity::from_seed([n; 32]).peer_id());
    let contact = |peer: PeerId, name: &str| PeerEntry {
        peer: Some(peer),
        name: Some(name.into()),
        added: Some(true),
        ..PeerEntry::default()
    };
    let press = |app: &mut App, key| app.handle_key(KeyEvent::new(key, KeyModifiers::NONE));
    let mut app = App::new(false, PathBuf::from("/tmp/dl"));
    app.update_peers(
        vec![contact(bob, "Bob"), contact(zoe, "Zoe")],
        vec![],
        vec![],
    );
    app.focus = Pane::Devices;
    press(&mut app, KeyCode::Down);
    let verifies = |app: &mut App| match press(app, KeyCode::Char('v')) {
        Action::ToggleVerify { peer, .. } => Some(peer),
        _ => None,
    };
    assert_eq!(verifies(&mut app), Some(zoe));
    let all = ["Ann", "Bob", "Zoe"];
    let all: Vec<_> = [ann, bob, zoe].into_iter().zip(all).collect();
    let all: Vec<_> = all.into_iter().map(|(p, name)| contact(p, name)).collect();
    app.update_peers(all.clone(), vec![], vec![]);
    assert_eq!(verifies(&mut app), Some(zoe));

    let mut sends = SendFlowState::new(PathBuf::from("/tmp"));
    sends.step = SendStep::PickPeer;
    sends.selected_paths = vec!["/tmp/file".into()];
    app.modal = Some(Modal::Send(sends));
    press(&mut app, KeyCode::Down);
    app.update_peers(all[1..].to_vec(), vec![], vec![]);
    let bobs = app.modal.clone();
    let sent = press(&mut app, KeyCode::Enter);
    assert!(matches!(sent, Action::Send { to, .. } if to == bob.to_string()));
    // He's gone: then it's nobody until someone is chosen.
    app.modal = bobs;
    app.update_peers(all[2..].to_vec(), vec![], vec![]);
    assert_eq!(press(&mut app, KeyCode::Enter), Action::None);
    press(&mut app, KeyCode::Up);
    let sent = press(&mut app, KeyCode::Enter);
    assert!(matches!(sent, Action::Send { to, .. } if to == zoe.to_string()));
}
