use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;
use std::time::Instant;

use crate::app::{AppState, BannerKind, NarrowPane, WorkspacePane, WorkspaceState};
use crate::crypto::generator::{evaluate_strength, StrengthLevel};
use crate::crypto::totp::generate_totp;
use crate::domain::format_timestamp_utc;
use crate::domain::sanitize::{sanitize_multiline, sanitize_single_line, truncate_graphemes};
use crate::ui::theme::{render_bar, Glyphs, Palette};

pub fn render(
    frame: &mut Frame,
    area: Rect,
    app: &AppState,
    ws: &WorkspaceState,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let has_banner = app.banner.is_some();
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),                       // top status bar
            Constraint::Length(3),                       // search bar
            Constraint::Length(if has_banner { 1 } else { 0 }), // status banner
            Constraint::Min(5),                          // main content
            Constraint::Length(1),                       // contextual footer
        ])
        .split(area);

    render_top_bar(frame, rows[0], app, ws, palette, glyphs);
    render_search_bar(frame, rows[1], ws, palette, glyphs);
    if has_banner {
        render_banner(frame, rows[2], app, palette, glyphs);
    }

    if app.is_narrow() {
        match ws.narrow_pane {
            NarrowPane::List => render_list_pane(frame, rows[3], ws, true, palette, glyphs),
            NarrowPane::Detail => {
                render_detail_pane(frame, rows[3], app, ws, true, true, palette, glyphs)
            }
        }
    } else {
        let list_pct = if area.width >= 100 { 38 } else { 44 };
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(list_pct),
                Constraint::Percentage(100 - list_pct),
            ])
            .split(rows[3]);

        let list_focused = !ws.search_focused && ws.active_pane == WorkspacePane::List;
        let detail_focused = !ws.search_focused && ws.active_pane == WorkspacePane::Detail;
        render_list_pane(frame, cols[0], ws, list_focused, palette, glyphs);
        render_detail_pane(frame, cols[1], app, ws, detail_focused, false, palette, glyphs);
    }

    render_footer(frame, rows[4], app, ws, palette);
}

fn render_top_bar(
    frame: &mut Frame,
    rect: Rect,
    app: &AppState,
    ws: &WorkspaceState,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let mut left = vec![
        Span::styled(format!(" {} BLOCKPASS ", glyphs.lock), palette.title_active()),
        Span::styled(format!("{} Desbloqueado ", glyphs.dot_active), palette.success()),
        Span::styled(
            format!("· {} ", sanitize_single_line(ws.active_username.as_str())),
            palette.muted(),
        ),
        Span::styled(format!("({} entradas)", ws.payload.entries.len()), palette.muted()),
    ];

    if ws.favorites_only {
        left.push(Span::styled(
            format!("  [{} Solo favoritos]", glyphs.favorite),
            palette.warning(),
        ));
    }

    // Right status: clipboard timer, self-destruct status, or auto-lock countdown.
    let mut right_str = String::new();
    if let Some(ct) = &app.clipboard_timer {
        if let Some(clear_at) = ct.clear_at {
            let now = Instant::now();
            if clear_at > now {
                let rem = (clear_at - now).as_secs() + 1;
                right_str = format!("{} {} ({rem}s) ", glyphs.check, ct.label);
            }
        }
    }
    if right_str.is_empty() && ws.header.max_failed_attempts > 0 {
        right_str = format!(
            "{} Límite:{} ",
            glyphs.warn, ws.header.max_failed_attempts
        );
    }
    if ws.payload.settings.auto_lock_minutes > 0 {
        let total = u64::from(ws.payload.settings.auto_lock_minutes) * 60;
        let elapsed = Instant::now().duration_since(ws.last_activity).as_secs();
        let rem = total.saturating_sub(elapsed);
        right_str.push_str(&format!("Auto-lock {:02}:{:02} ", rem / 60, rem % 60));
    }

    let split = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(10), Constraint::Length(right_str.chars().count() as u16 + 1)])
        .split(rect);

    frame.render_widget(Paragraph::new(Line::from(left)), split[0]);
    if !right_str.is_empty() {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(right_str, palette.muted()))),
            split[1],
        );
    }
}

fn render_search_bar(
    frame: &mut Frame,
    rect: Rect,
    ws: &WorkspaceState,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let matched = ws.filtered_ids().len();
    let total = ws.payload.entries.len();
    let title = if ws.search.is_empty() && !ws.favorites_only {
        " Buscar (/ · #etiqueta) ".to_string()
    } else {
        format!(" Filtro ({matched}/{total}) · Esc limpiar ")
    };

    let (text, caret) = ws.search.display_and_caret(true, glyphs.ascii);
    crate::ui::render_input_line(
        frame,
        rect,
        &title,
        &text,
        caret,
        "Pulsa '/' para filtrar por título, usuario, sitio o #etiqueta…",
        ws.search_focused && ws.modal.is_none(),
        palette,
        glyphs,
    );
}

fn render_banner(
    frame: &mut Frame,
    rect: Rect,
    app: &AppState,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let Some(banner) = &app.banner else {
        return;
    };
    let (prefix, style) = match banner.kind {
        BannerKind::Info => (glyphs.dot_active, palette.title_active()),
        BannerKind::Success => (glyphs.check, palette.success()),
        BannerKind::Warning => (glyphs.warn, palette.warning()),
        BannerKind::Error => (glyphs.cross, palette.error()),
    };
    let text = truncate_graphemes(
        &banner.message,
        rect.width.saturating_sub(4) as usize,
        glyphs.ascii,
    );
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(format!(" {prefix} "), style),
            Span::styled(text, style),
        ])),
        rect,
    );
}

fn render_list_pane(
    frame: &mut Frame,
    rect: Rect,
    ws: &WorkspaceState,
    focused: bool,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let ids = ws.filtered_ids();
    let title = format!(" Credenciales ({}) ", ids.len());
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(if focused {
            glyphs.border_active()
        } else {
            glyphs.border_inactive()
        })
        .border_style(if focused {
            palette.border_active()
        } else {
            palette.border_inactive()
        })
        .style(palette.surface())
        .title(Span::styled(
            title,
            if focused {
                palette.title_active()
            } else {
                palette.title_inactive()
            },
        ));

    let inner = block.inner(rect);
    if ids.is_empty() {
        let empty_msg = if ws.payload.entries.is_empty() {
            vec![
                Line::from(""),
                Line::from(Span::styled(" Tu bóveda está vacía.", palette.title_active())),
                Line::from(""),
                Line::from(" Pulsa 'n' para guardar tu primera"),
                Line::from(" contraseña, o 'i' para importar."),
            ]
        } else {
            vec![
                Line::from(""),
                Line::from(Span::styled(" Sin coincidencias.", palette.warning())),
                Line::from(" Pulsa Esc para limpiar el filtro."),
            ]
        };
        frame.render_widget(
            Paragraph::new(empty_msg).wrap(Wrap { trim: true }).block(block),
            rect,
        );
        return;
    }

    let max_text_w = inner.width.saturating_sub(6) as usize;
    let selected_idx = ws
        .selected_id
        .and_then(|sel| ids.iter().position(|id| *id == sel));

    let items: Vec<ListItem> = ids
        .iter()
        .enumerate()
        .filter_map(|(i, id)| {
            let entry = ws.payload.find_by_id(*id)?;
            let is_sel = selected_idx == Some(i);
            let marker = if is_sel { glyphs.pointer } else { " " };
            let fav = if entry.favorite {
                format!("{} ", glyphs.favorite)
            } else {
                String::new()
            };
            let totp_badge = if entry.totp.is_some() { " [2FA]" } else { "" };
            let title_budget = max_text_w.saturating_sub(fav.chars().count() + totp_badge.len());
            let title_clean = truncate_graphemes(&entry.title, title_budget, glyphs.ascii);
            let sub_clean = truncate_graphemes(&entry.subtitle(), max_text_w, glyphs.ascii);

            let line1 = Line::from(vec![
                Span::raw(format!("{marker} ")),
                Span::styled(fav, if is_sel { palette.selected_row() } else { palette.warning() }),
                Span::raw(title_clean),
                Span::styled(
                    totp_badge,
                    if is_sel { palette.selected_row() } else { palette.accent_secondary() },
                ),
            ]);
            let line2 = Line::from(Span::styled(
                format!("   {sub_clean}"),
                if is_sel { palette.selected_row() } else { palette.muted() },
            ));
            Some(ListItem::new(vec![line1, line2]))
        })
        .collect();

    let list = List::new(items)
        .block(block)
        .highlight_style(palette.selected_row());

    let mut state = ListState::default();
    state.select(selected_idx);
    frame.render_stateful_widget(list, rect, &mut state);
}

#[allow(clippy::too_many_arguments)]
fn render_detail_pane(
    frame: &mut Frame,
    rect: Rect,
    app: &AppState,
    ws: &WorkspaceState,
    focused: bool,
    narrow: bool,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let title = if narrow {
        " Detalle (Esc: volver a lista) "
    } else {
        " Detalle "
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(if focused {
            glyphs.border_active()
        } else {
            glyphs.border_inactive()
        })
        .border_style(if focused {
            palette.border_active()
        } else {
            palette.border_inactive()
        })
        .style(palette.surface())
        .title(Span::styled(
            title,
            if focused {
                palette.title_active()
            } else {
                palette.title_inactive()
            },
        ));

    let Some(entry) = ws.selected_entry() else {
        let p = Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                " Selecciona una credencial para ver sus detalles.",
                palette.muted(),
            )),
        ])
        .block(block);
        frame.render_widget(p, rect);
        return;
    };

    let mut lines: Vec<Line> = Vec::new();
    let title_text = sanitize_single_line(&entry.title);
    let mut header_spans = vec![Span::styled(title_text, palette.title_active())];
    if entry.favorite {
        header_spans.push(Span::styled(
            format!("  {} Favorito", glyphs.favorite),
            palette.warning(),
        ));
    }
    lines.push(Line::from(header_spans));
    lines.push(Line::from(Span::styled(
        glyphs.sep_h.repeat(rect.width.saturating_sub(4) as usize),
        palette.muted(),
    )));

    // Username (optional)
    let user_val = entry
        .username
        .as_deref()
        .map(sanitize_single_line)
        .unwrap_or_else(|| "— (opcional)".into());
    lines.push(Line::from(vec![
        Span::styled("Usuario    ", palette.muted()),
        Span::styled(
            user_val,
            if entry.username.is_some() {
                palette.surface()
            } else {
                palette.muted()
            },
        ),
        if entry.username.is_some() {
            Span::styled("   [u copiar]", palette.key_hint())
        } else {
            Span::raw("")
        },
    ]));

    // Website (optional)
    let site_val = entry
        .website
        .as_deref()
        .map(sanitize_single_line)
        .unwrap_or_else(|| "— (opcional)".into());
    lines.push(Line::from(vec![
        Span::styled("Sitio web  ", palette.muted()),
        Span::styled(
            site_val,
            if entry.website.is_some() {
                palette.surface()
            } else {
                palette.muted()
            },
        ),
        if entry.website.is_some() {
            Span::styled("   [w copiar]", palette.key_hint())
        } else {
            Span::raw("")
        },
    ]));

    // Password (masked by default)
    let mask_ch = if glyphs.ascii { '*' } else { '•' };
    let pwd_display = if ws.reveal_password {
        sanitize_single_line(&entry.password)
    } else {
        std::iter::repeat_n(mask_ch, entry.password.chars().count().clamp(8, 24)).collect()
    };
    lines.push(Line::from(vec![
        Span::styled("Contraseña ", palette.muted()),
        Span::styled(
            pwd_display,
            if ws.reveal_password {
                palette.warning()
            } else {
                palette.surface()
            },
        ),
        Span::styled(
            if ws.reveal_password {
                "   [c copiar · v ocultar]"
            } else {
                "   [c copiar · v ver]"
            },
            palette.key_hint(),
        ),
    ]));

    // Strength meter
    let strength = evaluate_strength(&entry.password);
    let s_style = match strength.score {
        StrengthLevel::MuyDebil | StrengthLevel::Debil => palette.error(),
        StrengthLevel::Aceptable => palette.warning(),
        StrengthLevel::Fuerte | StrengthLevel::MuyFuerte => palette.success(),
    };
    lines.push(Line::from(vec![
        Span::styled("Fortaleza  ", palette.muted()),
        Span::styled(
            format!(
                "{} {} ({:.0} bits)",
                render_bar(strength.ratio, 12, glyphs),
                strength.label,
                strength.bits
            ),
            s_style,
        ),
    ]));

    // 2FA TOTP block (if configured)
    if let Some(totp_cfg) = &entry.totp {
        lines.push(Line::from(""));
        match generate_totp(totp_cfg, app.now_unix.max(0) as u64) {
            Ok(code) => {
                let ratio = (code.remaining_secs as f64) / (code.period as f64);
                let totp_style = if code.remaining_secs <= 5 {
                    palette.error()
                } else {
                    palette.success()
                };
                lines.push(Line::from(vec![
                    Span::styled("2FA (TOTP) ", palette.muted()),
                    Span::styled(code.formatted(), totp_style),
                    Span::raw("  "),
                    Span::styled(
                        format!("{} {:02}s", render_bar(ratio, 10, glyphs), code.remaining_secs),
                        totp_style,
                    ),
                    Span::styled("   [t copiar]", palette.key_hint()),
                ]));
            }
            Err(_) => {
                lines.push(Line::from(vec![
                    Span::styled("2FA (TOTP) ", palette.muted()),
                    Span::styled(format!("{} Secreto inválido", glyphs.cross), palette.error()),
                ]));
            }
        }
    }

    // Tags
    if !entry.tags.is_empty() {
        lines.push(Line::from(""));
        let tag_str = entry
            .tags
            .iter()
            .map(|t| format!("#{}", sanitize_single_line(t)))
            .collect::<Vec<_>>()
            .join("  ");
        lines.push(Line::from(vec![
            Span::styled("Etiquetas  ", palette.muted()),
            Span::styled(tag_str, palette.accent_secondary()),
        ]));
    }

    // Password history indicator
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("Historial  ", palette.muted()),
        Span::raw(format!(
            "{} contraseña(s) anterior(es)",
            entry.password_history.len()
        )),
        Span::styled("   [h abrir]", palette.key_hint()),
    ]));

    // Notes
    if let Some(notes) = &entry.notes {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled("Notas:", palette.muted())));
        for nl in sanitize_multiline(notes).lines() {
            lines.push(Line::from(format!("  {nl}")));
        }
    }

    // Timestamps
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!(
            "Creada: {}  ·  Actualizada: {}",
            format_timestamp_utc(entry.created_at),
            format_timestamp_utc(entry.updated_at)
        ),
        palette.muted(),
    )));

    let p = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false })
        .scroll((ws.detail_scroll as u16, 0));
    frame.render_widget(p, rect);
}

fn render_footer(
    frame: &mut Frame,
    rect: Rect,
    app: &AppState,
    ws: &WorkspaceState,
    palette: &Palette,
) {
    let spans: Vec<Span> = if ws.search_focused {
        vec![
            Span::styled(" Enter ", palette.key_hint()),
            Span::raw("Aplicar filtro  "),
            Span::styled("Esc ", palette.key_hint()),
            Span::raw("Limpiar y salir de búsqueda"),
        ]
    } else if app.is_narrow() {
        vec![
            Span::styled(" Enter/Esc ", palette.key_hint()),
            Span::raw("Vista "),
            Span::styled("n ", palette.key_hint()),
            Span::raw("Nueva "),
            Span::styled("c ", palette.key_hint()),
            Span::raw("Copiar "),
            Span::styled("x ", palette.key_hint()),
            Span::raw("Exp "),
            Span::styled("i ", palette.key_hint()),
            Span::raw("Imp "),
            Span::styled("s ", palette.key_hint()),
            Span::raw("Ajustes "),
            Span::styled("L ", palette.key_hint()),
            Span::raw("Bloq "),
            Span::styled("? ", palette.key_hint()),
            Span::raw("Ayuda"),
        ]
    } else {
        vec![
            Span::styled(" ↑↓ ", palette.key_hint()),
            Span::raw("Nav "),
            Span::styled("/ ", palette.key_hint()),
            Span::raw("Buscar "),
            Span::styled("n ", palette.key_hint()),
            Span::raw("Nueva "),
            Span::styled("e ", palette.key_hint()),
            Span::raw("Editar "),
            Span::styled("d ", palette.key_hint()),
            Span::raw("Borrar "),
            Span::styled("c ", palette.key_hint()),
            Span::raw("Copiar "),
            Span::styled("g ", palette.key_hint()),
            Span::raw("Gen "),
            Span::styled("x ", palette.key_hint()),
            Span::raw("Exportar "),
            Span::styled("i ", palette.key_hint()),
            Span::raw("Importar "),
            Span::styled("s ", palette.key_hint()),
            Span::raw("Ajustes "),
            Span::styled("L ", palette.key_hint()),
            Span::raw("Bloquear "),
            Span::styled("? ", palette.key_hint()),
            Span::raw("Ayuda "),
            Span::styled("q ", palette.key_hint()),
            Span::raw("Salir"),
        ]
    };

    frame.render_widget(Paragraph::new(Line::from(spans)), rect);
}
