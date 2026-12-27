//! Pure ratatui rendering for `fileshare-tui`.

use crate::app::{
    format_eta, format_speed, qr_lines, App, CodePairState, CodeTab, DeviceRowKind,
    IdentitiesModalState, Modal, OfferModalState, Pane, RelaysModalState, SendFlowState, SendStep,
};
use fileshare_cli::format::{human_bytes, transfer_state};
use fileshare_core::{store::Status, wire::Role};
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Gauge, List, ListItem, ListState, Paragraph, Wrap},
    Frame,
};

pub fn render(frame: &mut Frame, app: &App) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(2),
        ])
        .split(frame.area());

    render_header(frame, app, root[0]);
    render_body(frame, app, root[1]);
    render_footer(frame, app, root[2]);

    if let Some(ref modal) = app.modal {
        match modal {
            Modal::Offer(m) => render_offer_modal(frame, m),
            Modal::Send(s) => render_send_modal(frame, app, s),
            Modal::CodePair(c) => render_code_modal(frame, c),
            Modal::Relays(r) => render_relays_modal(frame, r),
            Modal::Identities(id) => render_identities_modal(frame, id),
            Modal::Help => render_help_modal(frame),
        }
    }
}

fn render_header(frame: &mut Frame, app: &App, area: Rect) {
    let (name, fp, listen, disc, mode) = match &app.status {
        Some(st) => (
            st.name.clone().unwrap_or_else(|| "unnamed".into()),
            st.fingerprint.clone(),
            if st.listen.is_empty() {
                "none".into()
            } else {
                st.listen
                    .iter()
                    .map(|a| a.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            },
            if st.discovery.is_empty() {
                "none".into()
            } else {
                st.discovery.join(",")
            },
            if app.embedded_mode {
                "Embedded"
            } else {
                "Daemon IPC"
            },
        ),
        None => (
            "connecting...".into(),
            "----".into(),
            "—".into(),
            "—".into(),
            if app.embedded_mode {
                "Embedded"
            } else {
                "Daemon IPC"
            },
        ),
    };

    let text = Line::from(vec![
        Span::styled(
            " FileShare v2 ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!("  {name} [{fp}]  ")),
        Span::styled(format!("[{mode}]"), Style::default().fg(Color::Green)),
        Span::raw(format!("  Listen: {listen}  Discovery: {disc}")),
    ]);

    let block = Block::default().borders(Borders::ALL).title("Node");
    frame.render_widget(Paragraph::new(text).block(block), area);
}

fn render_body(frame: &mut Frame, app: &App, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(36), Constraint::Percentage(64)])
        .split(area);

    render_devices(frame, app, cols[0]);
    render_transfers(frame, app, cols[1]);
}

/// The row with the cursor is always there to see.
fn render_list(frame: &mut Frame, items: Vec<ListItem>, block: Block, at: usize, area: Rect) {
    let mut at = ListState::default().with_selected(Some(at));
    frame.render_stateful_widget(List::new(items).block(block), area, &mut at);
}

fn render_devices(frame: &mut Frame, app: &App, area: Rect) {
    let focused = app.focus == Pane::Devices;
    let border_style = if focused {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let devices = app.devices();
    let items: Vec<ListItem> = if devices.is_empty() {
        vec![ListItem::new(Span::styled(
            "No devices yet. Press [c] to pair or [s] to send.",
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        devices
            .iter()
            .enumerate()
            .map(|(i, d)| {
                let selected = i == app.device_idx;
                let badge = if let DeviceRowKind::Group { asks } = d.kind {
                    match asks {
                        false => Span::raw(""),
                        true => Span::styled(
                            "Join? [v] yes  [x] no",
                            Style::default().fg(Color::Yellow),
                        ),
                    }
                } else if d.verified {
                    Span::styled(
                        "✓ Verified",
                        Style::default()
                            .fg(Color::Green)
                            .add_modifier(Modifier::BOLD),
                    )
                } else {
                    Span::styled("? Unverified", Style::default().fg(Color::Yellow))
                };
                let auto = if d.auto_accept {
                    Span::styled(" [Auto]", Style::default().fg(Color::Magenta))
                } else {
                    Span::raw("")
                };
                let kind = match d.kind {
                    _ if d.blocked => " [Blocked]",
                    DeviceRowKind::Nearby => " [Nearby]",
                    DeviceRowKind::Group { .. } => " [Group]",
                    DeviceRowKind::Contact => "",
                };
                let kind = Span::styled(kind, Style::default().fg(Color::Blue));
                let label = d.name.as_deref().unwrap_or("<unnamed>");
                let line1 = Line::from(vec![
                    Span::styled(
                        if selected && focused { "▸ " } else { "  " },
                        Style::default().fg(Color::Cyan),
                    ),
                    Span::styled(label, Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw("  "),
                    badge,
                    auto,
                    kind,
                ]);
                let line2 = Line::from(vec![
                    Span::raw("    "),
                    Span::styled(&d.fingerprint, Style::default().fg(Color::Gray)),
                    Span::raw(if d.addresses.is_empty() {
                        "".to_string()
                    } else {
                        format!("  ({})", d.addresses[0])
                    }),
                ]);
                let mut item = ListItem::new(vec![line1, line2]);
                if selected {
                    item = item.style(Style::default().bg(Color::Rgb(30, 38, 48)));
                }
                item
            })
            .collect()
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(border_style)
        .title(format!("Devices / Contacts ({})", devices.len()));
    render_list(frame, items, block, app.device_idx, area);
}

fn render_transfers(frame: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(6), Constraint::Length(8)])
        .split(area);

    let focused = app.focus == Pane::Transfers;
    let border_style = if focused {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };

    let items: Vec<ListItem> = if app.transfers.is_empty() {
        vec![ListItem::new(Span::styled(
            "No transfers. Press [s] to send files or [c] to receive with a code.",
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        app.transfers
            .iter()
            .enumerate()
            .map(|(i, t)| {
                let selected = i == app.transfer_idx;
                let dir = match t.role {
                    Role::Sender => "↑ Send",
                    Role::Receiver => "↓ Recv",
                };
                let peer = t.peer_name.as_deref().unwrap_or(&t.peer_fingerprint);
                let pct = if t.bytes_total == 0 {
                    if t.status == Status::Completed {
                        100.0
                    } else {
                        0.0
                    }
                } else {
                    (t.bytes_done as f64 / t.bytes_total as f64) * 100.0
                };
                let stats = app.speeds.get(&t.id);
                let speed = stats
                    .map(|s| format_speed(s.bytes_per_sec))
                    .unwrap_or_else(|| "—".into());
                let eta = if t.status == Status::Active && !t.paused_local && !t.paused_remote {
                    let rem = t.bytes_total.saturating_sub(t.bytes_done);
                    format_eta(stats.and_then(|s| s.eta_secs(rem)))
                } else {
                    "—".into()
                };
                let path_str = format_path_summary(t);
                let (mut st_label, st_color) =
                    status_badge(&t.status, t.paused_local, t.paused_remote);
                let reads = t.preparing.as_ref().filter(|_| !t.paused_local);
                if let Some(h) = reads.or(t.checking_progress.as_ref()) {
                    st_label = format!(
                        "{} {}%",
                        if t.preparing.is_some() {
                            "Hashing"
                        } else {
                            "Checking"
                        },
                        h.percent()
                    );
                }
                if t.paused_remote && !t.paused_local && !t.status.is_terminal() {
                    match t.remote_pause {
                        Some(fileshare_core::wire::PauseWhy::Metered) => {
                            st_label = "Peer waits for Wi-Fi".into()
                        }
                        Some(fileshare_core::wire::PauseWhy::CantSave) => {
                            st_label = match t.role {
                                Role::Sender => "Peer can't save".into(),
                                Role::Receiver => "Peer can't read".into(),
                            }
                        }
                        Some(fileshare_core::wire::PauseWhy::Failed) => {
                            st_label = "Failed on peer".into()
                        }
                        _ => {}
                    }
                }

                let line1 = Line::from(vec![
                    Span::styled(
                        if selected && focused { "▸ " } else { "  " },
                        Style::default().fg(Color::Cyan),
                    ),
                    Span::styled(dir, Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw(format!("  {peer}  ")),
                    Span::styled(
                        st_label,
                        Style::default().fg(st_color).add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(format!("  [{path_str}]")),
                ]);
                let bar = ascii_bar(pct, 16);
                let line2 = Line::from(vec![Span::raw(format!(
                    "    [{bar}] {:>5.1}%  {}/{}  {}  ETA {}",
                    pct,
                    human_bytes(t.bytes_done),
                    human_bytes(t.bytes_total),
                    speed,
                    eta
                ))]);
                let mut item = ListItem::new(vec![line1, line2]);
                if selected {
                    item = item.style(Style::default().bg(Color::Rgb(30, 38, 48)));
                }
                item
            })
            .collect()
    };

    let asks = match app.offers().count() {
        0 => String::new(),
        n => format!(" · {n} to answer: [o]"),
    };
    let list_block = Block::default()
        .borders(Borders::ALL)
        .border_style(border_style)
        .title(format!("Transfers ({}){asks}", app.transfers.len()));
    render_list(frame, items, list_block, app.transfer_idx, chunks[0]);

    // Selected transfer inspector
    let detail_block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray))
        .title("Transfer Details");
    if let Some(t) = app.selected_transfer() {
        let ratio = if t.bytes_total == 0 {
            if t.status == Status::Completed {
                1.0
            } else {
                0.0
            }
        } else {
            (t.bytes_done as f64 / t.bytes_total as f64).clamp(0.0, 1.0)
        };
        let inner = detail_block.inner(chunks[1]);
        frame.render_widget(detail_block, chunks[1]);
        let dchunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);

        let gauge = Gauge::default()
            .gauge_style(Style::default().fg(Color::Cyan).bg(Color::DarkGray))
            .ratio(ratio)
            .label(format!(
                "{} / {} ({:.1}%)",
                human_bytes(t.bytes_done),
                human_bytes(t.bytes_total),
                ratio * 100.0
            ));
        frame.render_widget(gauge, dchunks[0]);

        let verified = if t.peer_verified {
            "Verified"
        } else if t.stranger {
            "Not a contact"
        } else {
            "Unverified"
        };
        let dest = t
            .dest_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "—".into());
        let mut lines = vec![
            Line::from(transfer_state(t)),
            Line::from(format!(
                "ID: {}  |  Peer: {} ({})  |  SAS: {}",
                t.id, t.peer_fingerprint, verified, t.sas
            )),
            Line::from(format!(
                "Files: {}  |  Path: {}  |  Dest: {}",
                t.file_count(),
                format_path_summary(t),
                dest
            )),
        ];
        if let Some(ref msg) = t.message {
            lines.push(Line::from(format!("Message: {msg}")));
        }
        frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), dchunks[1]);
    } else {
        frame.render_widget(
            Paragraph::new("Select a transfer to inspect progress, paths, and SAS.")
                .block(detail_block),
            chunks[1],
        );
    }
}

fn render_footer(frame: &mut Frame, app: &App, area: Rect) {
    let lines = if let Some((ref msg, is_err)) = app.toast {
        let style = if is_err {
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::Green)
        };
        vec![
            Line::from(Span::styled(msg.as_str(), style)),
            Line::from(footer_keys()),
        ]
    } else {
        vec![Line::from(footer_keys()), Line::from("")]
    };
    frame.render_widget(Paragraph::new(lines), area);
}

fn footer_keys() -> &'static str {
    "[Tab] Switch pane  [s] Send  [c] Code/QR  [L] Relays  [I] Identities  [o] Look at an offer  [x] Reject  [p] Pause  [u] Resume  [r] Retry  [K] Cancel  [?] Help  [q] Quit"
}

fn render_offer_modal(frame: &mut Frame, m: &OfferModalState) {
    let area = centered_rect(86, 84, frame.area());
    frame.render_widget(Clear, area);

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Yellow))
        .title(" Incoming Transfer Offer — Review Before Accepting ");
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let parts = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(6),
            Constraint::Length(3),
            Constraint::Min(6),
            Constraint::Length(2),
        ])
        .split(inner);

    let verified_span = if m.transfer.peer_verified {
        Span::styled(
            "✓ VERIFIED CONTACT",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            match m.transfer.stranger {
                true => "⚠ NOT A CONTACT — compare SAS words with sender!",
                false => "⚠ UNVERIFIED — compare SAS words with sender!",
            },
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
    };

    let info_lines = vec![
        Line::from(vec![
            Span::raw("Sender:      "),
            Span::styled(
                m.transfer.peer_name.as_deref().unwrap_or("<unnamed>"),
                Style::default().add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!("  ({})", m.transfer.peer)),
        ]),
        Line::from(vec![
            Span::raw(format!(
                "Fingerprint: {}    Status: ",
                m.transfer.peer_fingerprint
            )),
            verified_span,
        ]),
        Line::from(vec![
            Span::raw("SAS words:   "),
            Span::styled(
                &m.transfer.sas,
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(format!(
            "Message:     {}",
            m.transfer.message.as_deref().unwrap_or("—")
        )),
        Line::from(format!(
            "Selected:    {} / {} files ({} / {})",
            m.selected_indices().len(),
            m.transfer.file_count(),
            human_bytes(m.selected_bytes()),
            human_bytes(m.transfer.bytes_total),
        )),
    ];
    frame.render_widget(Paragraph::new(info_lines), parts[0]);

    // Destination picker
    let dest_title = if m.editing_dest {
        "Destination Directory (editing — Enter to confirm)"
    } else {
        "Destination Directory (press [d] to change)"
    };
    let dest_block = Block::default()
        .borders(Borders::ALL)
        .border_style(if m.editing_dest {
            Style::default().fg(Color::Cyan)
        } else {
            Style::default().fg(Color::Gray)
        })
        .title(dest_title);
    frame.render_widget(
        Paragraph::new(m.dest_dir.as_str()).block(dest_block),
        parts[1],
    );

    // Per-file checkboxes + exact destination paths
    let items: Vec<ListItem> = m
        .transfer
        .files
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let checked = m.selected.get(i).copied().unwrap_or(false);
            let box_str = if checked { "[x]" } else { "[ ]" };
            let cursor = if i == m.cursor { "▸" } else { " " };
            let hash_pfx = &f.root[..f.root.len().min(12)];
            let dest = m.resolved_dest_for(&f.path);
            let l1 = Line::from(format!(
                "{cursor} {box_str} {}  ({})  blake3:{hash_pfx}…",
                f.path,
                human_bytes(f.size)
            ));
            let l2 = Line::from(Span::styled(
                format!("      -> {dest}"),
                Style::default().fg(Color::DarkGray),
            ));
            let mut item = ListItem::new(vec![l1, l2]);
            if i == m.cursor {
                item = item.style(Style::default().bg(Color::Rgb(35, 42, 54)));
            }
            item
        })
        .collect();
    let files_block = Block::default()
        .borders(Borders::ALL)
        .title("Files to Receive");
    render_list(frame, items, files_block, m.cursor, parts[2]);

    frame.render_widget(
        Paragraph::new("[Space] Toggle file  [A] All  [N] None  [d] Edit destination  [Enter/y] Accept  [x/n] Reject  [Esc] Close")
            .style(Style::default().fg(Color::Gray)),
        parts[3],
    );
}

fn render_send_modal(frame: &mut Frame, app: &App, s: &SendFlowState) {
    let area = centered_rect(86, 82, frame.area());
    frame.render_widget(Clear, area);

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .title(" Send Files ");
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let parts = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(3),
            Constraint::Length(2),
        ])
        .split(inner);

    let step_hdr = Line::from(vec![
        Span::styled(
            " 1. File Picker ",
            if s.step == SendStep::PickFiles {
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Gray)
            },
        ),
        Span::raw("   "),
        Span::styled(
            " 2. Peer Picker ",
            if s.step == SendStep::PickPeer {
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Gray)
            },
        ),
        Span::raw(format!(
            "   Selected paths: {}   CWD: {}",
            s.selected_paths.len(),
            s.cwd.display()
        )),
    ]);
    frame.render_widget(
        Paragraph::new(step_hdr).block(Block::default().borders(Borders::ALL)),
        parts[0],
    );

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(parts[1]);

    // Left: File browser
    let file_items: Vec<ListItem> = s
        .entries
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let picked = s.selected_paths.contains(&e.path);
            let mark = if e.name == ".." {
                "   "
            } else if picked {
                "[x]"
            } else {
                "[ ]"
            };
            let kind = if e.is_dir { "/" } else { "" };
            let sz = if e.is_dir {
                "".into()
            } else {
                format!(" ({})", human_bytes(e.size))
            };
            let cursor = if i == s.file_cursor && s.step == SendStep::PickFiles {
                "▸"
            } else {
                " "
            };
            let mut item = ListItem::new(format!("{cursor} {mark} {}{kind}{sz}", e.name));
            if i == s.file_cursor && s.step == SendStep::PickFiles {
                item = item.style(Style::default().bg(Color::Rgb(35, 42, 54)));
            }
            item
        })
        .collect();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(if s.step == SendStep::PickFiles {
            Style::default().fg(Color::Cyan)
        } else {
            Style::default().fg(Color::DarkGray)
        })
        .title("Browse Files ([Space] toggle, [Enter] open/next)");
    render_list(frame, file_items, block, s.file_cursor, cols[0]);

    // Right: Peer picker + manual target
    let right_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(4), Constraint::Length(3)])
        .split(cols[1]);

    let devs = app.targets();
    let peer_items: Vec<ListItem> = if devs.is_empty() {
        vec![ListItem::new(
            "No contacts yet — press [i] below to enter Peer ID / handle / code",
        )]
    } else {
        devs.iter()
            .enumerate()
            .map(|(i, d)| {
                let cursor = if i == s.peer_cursor && s.step == SendStep::PickPeer {
                    "▸ "
                } else {
                    "  "
                };
                let badge = match d.kind {
                    DeviceRowKind::Group { .. } => "group",
                    _ if d.verified => "✓",
                    _ => "?",
                };
                let label = d.name.as_deref().unwrap_or("<unnamed>");
                let mut item =
                    ListItem::new(format!("{cursor}[{badge}] {label} ({})", d.fingerprint));
                if i == s.peer_cursor && s.step == SendStep::PickPeer {
                    item = item.style(Style::default().bg(Color::Rgb(35, 42, 54)));
                }
                item
            })
            .collect()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(if s.step == SendStep::PickPeer {
            Style::default().fg(Color::Cyan)
        } else {
            Style::default().fg(Color::DarkGray)
        })
        .title("Pick Recipient");
    render_list(frame, peer_items, block, s.peer_cursor, right_chunks[0]);

    frame.render_widget(
        Paragraph::new(if s.manual_target.is_empty() {
            "<press [i] to type Peer ID, handle, or code>"
        } else {
            s.manual_target.as_str()
        })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(if s.editing_target {
                    Style::default().fg(Color::Cyan)
                } else {
                    Style::default().fg(Color::DarkGray)
                })
                .title("Manual Target ([i])"),
        ),
        right_chunks[1],
    );

    frame.render_widget(
        Paragraph::new(if s.message.is_empty() {
            "<optional message — press [m] to edit>"
        } else {
            s.message.as_str()
        })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(if s.editing_message {
                    Style::default().fg(Color::Cyan)
                } else {
                    Style::default().fg(Color::DarkGray)
                })
                .title("Note ([m])"),
        ),
        parts[2],
    );

    frame.render_widget(
        Paragraph::new("[Tab] Switch File/Peer  [Space] Toggle path  [i] Target input  [m] Message  [Enter] Send  [Esc] Cancel")
            .style(Style::default().fg(Color::Gray)),
        parts[3],
    );
}

fn render_code_modal(frame: &mut Frame, c: &CodePairState) {
    let area = centered_rect(76, 80, frame.area());
    frame.render_widget(Clear, area);

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Magenta))
        .title(" Code Pairing & QR ");
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let parts = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(2),
        ])
        .split(inner);

    let tabs = Line::from(vec![
        tab_span(" 1. Receive Code ", c.tab == CodeTab::CreateCode),
        Span::raw("  "),
        tab_span(" 2. Pair with Code / URI ", c.tab == CodeTab::PairInput),
        Span::raw("  "),
        tab_span(" 3. My QR ", c.tab == CodeTab::MyQr),
    ]);
    frame.render_widget(
        Paragraph::new(tabs).block(Block::default().borders(Borders::ALL)),
        parts[0],
    );

    match c.tab {
        CodeTab::CreateCode => {
            let mut lines = vec![
                Line::from(vec![
                    Span::raw("Transfer Code: "),
                    Span::styled(
                        c.generated_code.as_deref().unwrap_or("generating..."),
                        Style::default()
                            .fg(Color::Green)
                            .add_modifier(Modifier::BOLD),
                    ),
                ]),
                Line::from(format!(
                    "QR URI: {}",
                    c.generated_qr_uri.as_deref().unwrap_or("—")
                )),
                Line::from(""),
            ];
            if let Some(ref uri) = c.generated_qr_uri {
                for l in qr_lines(uri) {
                    lines.push(Line::from(l));
                }
            }
            frame.render_widget(Paragraph::new(lines), parts[1]);
        }
        CodeTab::PairInput => {
            let mut lines = vec![
                Line::from(
                    "Enter a peer's transfer code (e.g. 4721-word-word-word) or fileshare:// URI:",
                ),
                Line::from(""),
                Line::from(Span::styled(
                    format!("> {}", c.pair_input),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
            ];
            if let Some(ref st) = c.status_line {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    st.as_str(),
                    Style::default().fg(Color::Yellow),
                )));
            }
            frame.render_widget(Paragraph::new(lines), parts[1]);
        }
        CodeTab::MyQr => {
            let mut lines = vec![
                Line::from(format!(
                    "URI: {}",
                    c.my_qr_uri.as_deref().unwrap_or("loading...")
                )),
                Line::from(""),
            ];
            if let Some(ref uri) = c.my_qr_uri {
                for l in qr_lines(uri) {
                    lines.push(Line::from(l));
                }
            }
            frame.render_widget(Paragraph::new(lines), parts[1]);
        }
    }

    frame.render_widget(
        Paragraph::new("[Tab] Switch tab  [n] New code  [Enter] Pair  [Esc] Close")
            .style(Style::default().fg(Color::Gray)),
        parts[2],
    );
}

fn render_relays_modal(frame: &mut Frame, r: &RelaysModalState) {
    let area = centered_rect(82, 78, frame.area());
    frame.render_widget(Clear, area);

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .title(" Relays & Operator Groups ");
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let parts = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(6),
            Constraint::Length(2),
        ])
        .split(inner);

    let group_str = if r.groups.is_empty() {
        "(none)".to_string()
    } else {
        r.groups.join(", ")
    };
    let status_note = if r.loading {
        r.status_line.as_deref().unwrap_or("Loading...")
    } else {
        r.status_line.as_deref().unwrap_or("Ready")
    };
    let hdr = Paragraph::new(vec![
        Line::from(format!("Subscribed groups: {group_str}")),
        Line::from(Span::styled(status_note, Style::default().fg(Color::Gray))),
    ])
    .block(Block::default().borders(Borders::BOTTOM));
    frame.render_widget(hdr, parts[0]);

    let items: Vec<ListItem> = if r.relays.is_empty() {
        vec![ListItem::new(Span::styled(
            if r.loading {
                "Loading relays..."
            } else {
                "No relays found. Press [d] to discover."
            },
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        r.relays
            .iter()
            .enumerate()
            .map(|(i, rel)| {
                let selected = i == r.cursor;
                let starred = rel["starred"].as_bool().unwrap_or(false);
                let connected = rel["connected"].as_bool().unwrap_or(false);
                let quarantined = rel["quarantined"].as_bool().unwrap_or(false);
                let (state_str, state_color) = if quarantined {
                    ("quarantined", Color::Red)
                } else if connected {
                    ("up", Color::Green)
                } else {
                    ("down", Color::Yellow)
                };
                let rtt = rel["ewma_rtt_ms"]
                    .as_u64()
                    .map(|ms| format!("{ms}ms"))
                    .unwrap_or_else(|| "—".into());
                let access = rel["access"].as_str().unwrap_or("open");
                let groups: Vec<&str> = rel["groups"]
                    .as_array()
                    .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
                    .unwrap_or_default();
                let group_badge = if groups.is_empty() {
                    "".into()
                } else {
                    format!("  [{}]", groups.join(","))
                };
                let url = rel["url"].as_str().unwrap_or("?");
                let line = Line::from(vec![
                    Span::styled(
                        if selected { "▸ " } else { "  " },
                        Style::default().fg(Color::Cyan),
                    ),
                    Span::styled(
                        if starred { "★ " } else { "  " },
                        Style::default().fg(Color::Yellow),
                    ),
                    Span::styled(url, Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw("  "),
                    Span::styled(state_str, Style::default().fg(state_color)),
                    Span::raw(format!("  rtt:{rtt}  {access}{group_badge}")),
                ]);
                let mut item = ListItem::new(line);
                if selected {
                    item = item.style(Style::default().bg(Color::Rgb(30, 38, 48)));
                }
                item
            })
            .collect()
    };
    let block = Block::default().borders(Borders::ALL).title("Relays");
    render_list(frame, items, block, r.cursor, parts[1]);

    frame.render_widget(
        Paragraph::new("[j/k] Navigate  [s] Star/Unstar  [d] Discover  [r] Refresh  [Esc/q] Close")
            .style(Style::default().fg(Color::Gray)),
        parts[2],
    );
}

fn render_identities_modal(frame: &mut Frame, st: &IdentitiesModalState) {
    let area = centered_rect(76, 72, frame.area());
    frame.render_widget(Clear, area);

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .title(" Device Identities ");
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let parts = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(6),
            Constraint::Length(2),
        ])
        .split(inner);

    let top = if st.creating {
        vec![
            Line::from(Span::styled(
                format!("New identity label: {}_", st.input),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from("Press Enter to create or Esc to cancel."),
        ]
    } else {
        vec![
            Line::from(format!("Active default slug: {}", st.default_slug)),
            Line::from(Span::styled(
                st.status_line.as_deref().unwrap_or("Ready"),
                Style::default().fg(Color::Gray),
            )),
        ]
    };
    frame.render_widget(
        Paragraph::new(top).block(Block::default().borders(Borders::BOTTOM)),
        parts[0],
    );

    let items: Vec<ListItem> = if st.identities.is_empty() {
        vec![ListItem::new(Span::styled(
            "No identities loaded.",
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        st.identities
            .iter()
            .enumerate()
            .map(|(i, id)| {
                let selected = i == st.cursor;
                let slug = id["slug"].as_str().unwrap_or("?");
                let label = id["label"].as_str().unwrap_or("");
                let fp = id["fingerprint"].as_str().unwrap_or("");
                let is_def = id["is_default"].as_bool().unwrap_or(false) || slug == st.default_slug;
                let line = Line::from(vec![
                    Span::styled(
                        if selected { "▸ " } else { "  " },
                        Style::default().fg(Color::Cyan),
                    ),
                    Span::styled(
                        if is_def { "* " } else { "  " },
                        Style::default()
                            .fg(Color::Green)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(label, Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw(format!("  ({slug})  [{fp}]")),
                ]);
                let mut item = ListItem::new(line);
                if selected {
                    item = item.style(Style::default().bg(Color::Rgb(30, 38, 48)));
                }
                item
            })
            .collect()
    };
    let block = Block::default().borders(Borders::ALL).title("Identities");
    render_list(frame, items, block, st.cursor, parts[1]);

    frame.render_widget(
        Paragraph::new("[j/k] Navigate  [c] Create  [d] Set Default  [x] Delete  [Esc/q] Close")
            .style(Style::default().fg(Color::Gray)),
        parts[2],
    );
}

fn render_help_modal(frame: &mut Frame) {
    let area = centered_rect(70, 70, frame.area());
    frame.render_widget(Clear, area);
    let lines = vec![
        Line::from(Span::styled("FileShare TUI Keybindings", Style::default().add_modifier(Modifier::BOLD))),
        Line::from(""),
        Line::from("Global:   Tab switch pane | s Send | c Code/QR | L Relays | I Identities | o Newest offer | R Refresh | ? Help | q Quit"),
        Line::from("Devices:  j/k Navigate | v Verify/Unverify | A Toggle auto-accept | s Send | v/x Join a group or not"),
        Line::from("Transfer: j/k Navigate | a Open Offer | x Reject | p Pause | u Resume | r Retry | K Cancel | d Remove"),
        Line::from("Offer:    Space Toggle file | A/N All/None | d Edit dest | Enter/y Accept | x/n Reject"),
        Line::from("Relays:   j/k Navigate | s Star/Unstar | d Discover | r Refresh | Esc Close"),
        Line::from("Identity: j/k Navigate | c Create | d Set Default | x Delete | Esc Close"),
        Line::from(""),
        Line::from("Press Esc or Enter to close."),
    ];
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .title(" Help ");
    frame.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

fn tab_span(label: &str, active: bool) -> Span<'_> {
    if active {
        Span::styled(
            label,
            Style::default()
                .fg(Color::Black)
                .bg(Color::Magenta)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(label, Style::default().fg(Color::Gray))
    }
}

fn format_path_summary(t: &fileshare_core::engine::TransferSummary) -> String {
    if t.paths.is_empty() {
        return "offline".to_string();
    }
    t.paths
        .iter()
        .map(|p| {
            let kind = if p.relayed { "Relayed" } else { "Direct" };
            format!("{kind} ({})", p.transport)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn status_badge(s: &Status, paused_local: bool, paused_remote: bool) -> (String, Color) {
    if paused_local || paused_remote {
        let who = match (paused_local, paused_remote) {
            (true, true) => "Paused (both)",
            (true, false) => "Paused (local)",
            (false, true) => "Paused (remote)",
            _ => unreachable!(),
        };
        return (who.to_string(), Color::Yellow);
    }
    match s {
        Status::Offered => ("Offered".into(), Color::Blue),
        Status::AwaitingDecision => ("Awaiting Decision".into(), Color::Yellow),
        Status::Active | Status::PartDone => ("Active".into(), Color::Cyan),
        Status::Completed => ("Completed".into(), Color::Green),
        Status::Rejected { .. } => ("Rejected".into(), Color::Red),
        Status::Cancelled { .. } => ("Cancelled".into(), Color::Red),
        Status::Failed { .. } => ("Failed".into(), Color::Red),
    }
}

fn ascii_bar(pct: f64, width: usize) -> String {
    let filled = ((pct / 100.0) * width as f64).round() as usize;
    let filled = filled.min(width);
    format!("{}{}", "█".repeat(filled), "░".repeat(width - filled))
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vert[1])[1]
}
