use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::{
    AppState, EntryFormField, EntryFormModal, ExportField, ExportModal, GeneratorModal,
    HistoryModal, ImportField, ImportModal, ImportStep, ModalState, SettingsModal, SettingsTab,
    WorkspaceState,
};
use crate::crypto::generator::{evaluate_strength, PasswordGenMode, StrengthLevel};
use crate::crypto::totp::parse_totp_input;
use crate::domain::format_timestamp_utc;
use crate::domain::sanitize::{sanitize_single_line, truncate_graphemes};
use crate::ui::theme::{render_bar, Glyphs, Palette};
use crate::ui::{centered_rect_fixed, render_input_line};

pub fn render_modal(
    frame: &mut Frame,
    area: Rect,
    app: &AppState,
    ws: &WorkspaceState,
    modal: &ModalState,
    palette: &Palette,
    glyphs: Glyphs,
) {
    match modal {
        ModalState::EntryForm(f) => render_entry_form(frame, area, f, palette, glyphs),
        ModalState::Generator(g) => render_generator(frame, area, g, palette, glyphs),
        ModalState::DeleteConfirm { title, .. } => {
            render_delete_confirm(frame, area, title, palette, glyphs)
        }
        ModalState::History(h) => render_history(frame, area, ws, h, palette, glyphs),
        ModalState::Export(ex) => render_export(frame, area, ws, ex, palette, glyphs),
        ModalState::Import(im) => render_import(frame, area, im, palette, glyphs),
        ModalState::Settings(st) => render_settings(frame, area, app, ws, st, palette, glyphs),
        ModalState::Help { scroll } => render_help(frame, area, app, *scroll, palette, glyphs),
    }
}

fn render_entry_form(
    frame: &mut Frame,
    area: Rect,
    f: &EntryFormModal,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let w = area.width.saturating_sub(4).clamp(36, 76);
    let h = area.height.saturating_sub(2).clamp(18, 34);
    let popup = centered_rect_fixed(w, h, area);
    frame.render_widget(Clear, popup);

    let title = if f.editing_id.is_some() {
        " Editar Credencial "
    } else {
        " Nueva Credencial "
    };
    let outer = Block::default()
        .borders(Borders::ALL)
        .border_type(glyphs.border_active())
        .border_style(palette.border_active())
        .style(palette.surface())
        .title(Span::styled(title, palette.title_active()));

    let inner = outer.inner(popup);
    frame.render_widget(outer, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([
            Constraint::Length(3), // Title
            Constraint::Length(3), // Username (opt)
            Constraint::Length(3), // Password (req)
            Constraint::Length(1), // Strength + Ctrl+G hint
            Constraint::Length(3), // Website (opt)
            Constraint::Length(3), // Tags (opt)
            Constraint::Length(3), // TOTP (opt)
            Constraint::Length(1), // Favorite toggle + TOTP validation
            Constraint::Min(3),    // Notes (opt)
            Constraint::Length(1), // Error / Footer
        ])
        .split(inner);

    let (t_txt, t_c) = f.title.display_and_caret(true, glyphs.ascii);
    render_input_line(
        frame,
        chunks[0],
        "Título (opcional si hay sitio o usuario)",
        &t_txt,
        t_c,
        "Ej. GitHub, Banco, Servidor VPS",
        f.focus == EntryFormField::Title,
        palette,
        glyphs,
    );

    let (u_txt, u_c) = f.username.display_and_caret(true, glyphs.ascii);
    render_input_line(
        frame,
        chunks[1],
        "Nombre de usuario / correo (opcional)",
        &u_txt,
        u_c,
        "Ej. usuario@dominio.com",
        f.focus == EntryFormField::Username,
        palette,
        glyphs,
    );

    let (p_txt, p_c) = f.password.display_and_caret(f.reveal_password, glyphs.ascii);
    render_input_line(
        frame,
        chunks[2],
        if f.reveal_password {
            "Contraseña * (visible · Ctrl+G generador · Ctrl+R ocultar)"
        } else {
            "Contraseña * (Ctrl+G generador · Ctrl+R ver)"
        },
        &p_txt,
        p_c,
        "Obligatoria",
        f.focus == EntryFormField::Password,
        palette,
        glyphs,
    );

    let strength = evaluate_strength(f.password.as_str());
    let s_style = match strength.score {
        StrengthLevel::MuyDebil | StrengthLevel::Debil => palette.error(),
        StrengthLevel::Aceptable => palette.warning(),
        StrengthLevel::Fuerte | StrengthLevel::MuyFuerte => palette.success(),
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" Fortaleza: ", palette.muted()),
            Span::styled(
                format!(
                    "{} {} ({:.0} bits)",
                    render_bar(strength.ratio, 12, glyphs),
                    strength.label,
                    strength.bits
                ),
                s_style,
            ),
        ])),
        chunks[3],
    );

    let (w_txt, w_c) = f.website.display_and_caret(true, glyphs.ascii);
    render_input_line(
        frame,
        chunks[4],
        "Sitio web / URL (opcional)",
        &w_txt,
        w_c,
        "Ej. https://github.com",
        f.focus == EntryFormField::Website,
        palette,
        glyphs,
    );

    let (tg_txt, tg_c) = f.tags.display_and_caret(true, glyphs.ascii);
    render_input_line(
        frame,
        chunks[5],
        "Etiquetas separadas por coma (opcional)",
        &tg_txt,
        tg_c,
        "Ej. trabajo, dev, personal",
        f.focus == EntryFormField::Tags,
        palette,
        glyphs,
    );

    let (totp_txt, totp_c) = f.totp_secret.display_and_caret(true, glyphs.ascii);
    render_input_line(
        frame,
        chunks[6],
        "2FA TOTP: secreto Base32 o URI otpauth:// (opcional)",
        &totp_txt,
        totp_c,
        "Ej. JBSWY3DPEHPK3PXP o otpauth://totp/...",
        f.focus == EntryFormField::TotpSecret,
        palette,
        glyphs,
    );

    // Favorite toggle + live TOTP validation badge
    let fav_box = if f.favorite { "[X]" } else { "[ ]" };
    let fav_style = if f.focus == EntryFormField::Favorite {
        palette.selected_row()
    } else {
        palette.surface()
    };
    let mut row7 = vec![
        Span::styled(
            format!(" {fav_box} Favorito (Espacio) "),
            fav_style,
        ),
        Span::raw("   "),
    ];
    if !f.totp_secret.as_str().trim().is_empty() {
        match parse_totp_input(f.totp_secret.as_str()) {
            Ok(cfg) => row7.push(Span::styled(
                format!(
                    "{} TOTP válido ({} dígitos · {}s · {})",
                    glyphs.check,
                    cfg.digits,
                    cfg.period,
                    cfg.algorithm.label()
                ),
                palette.success(),
            )),
            Err(e) => row7.push(Span::styled(
                format!("{} {}", glyphs.cross, e),
                palette.error(),
            )),
        }
    }
    frame.render_widget(Paragraph::new(Line::from(row7)), chunks[7]);

    // Multiline notes
    let notes_focused = f.focus == EntryFormField::Notes;
    let notes_block = Block::default()
        .borders(Borders::ALL)
        .border_type(if notes_focused {
            glyphs.border_active()
        } else {
            glyphs.border_inactive()
        })
        .border_style(if notes_focused {
            palette.border_active()
        } else {
            palette.border_inactive()
        })
        .title(Span::styled(
            " Notas (opcional · Enter nueva línea · Ctrl+S guardar) ",
            if notes_focused {
                palette.title_active()
            } else {
                palette.title_inactive()
            },
        ));
    let notes_inner = notes_block.inner(chunks[8]);
    let notes_text = if f.notes.is_empty() && !notes_focused {
        Paragraph::new(Span::styled("Notas adicionales opcionales…", palette.muted()))
            .block(notes_block)
    } else {
        Paragraph::new(f.notes.as_str())
            .wrap(Wrap { trim: false })
            .block(notes_block)
    };
    frame.render_widget(notes_text, chunks[8]);
    if notes_focused && notes_inner.width > 0 && notes_inner.height > 0 {
        let (ln, col) = f.notes.multiline_caret_pos();
        let cy = notes_inner.y + (ln as u16).min(notes_inner.height.saturating_sub(1));
        let cx = notes_inner.x + (col as u16).min(notes_inner.width.saturating_sub(1));
        frame.set_cursor_position((cx, cy));
    }

    if let Some(err) = &f.error {
        frame.render_widget(
            Paragraph::new(Span::styled(
                format!(" {} {err}", glyphs.cross),
                palette.error(),
            )),
            chunks[9],
        );
    } else {
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(" Tab/↑↓ ", palette.key_hint()),
                Span::raw("Campo  "),
                Span::styled("Ctrl+G ", palette.key_hint()),
                Span::raw("Generar  "),
                Span::styled("Ctrl+S ", palette.key_hint()),
                Span::raw("Guardar  "),
                Span::styled("Esc ", palette.key_hint()),
                Span::raw("Cancelar"),
            ])),
            chunks[9],
        );
    }
}

fn render_generator(
    frame: &mut Frame,
    area: Rect,
    g: &GeneratorModal,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let w = area.width.saturating_sub(6).clamp(36, 66);
    let h = 19u16.min(area.height.saturating_sub(2));
    let popup = centered_rect_fixed(w, h, area);
    frame.render_widget(Clear, popup);

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_type(glyphs.border_active())
        .border_style(palette.border_active())
        .style(palette.surface())
        .title(Span::styled(
            " Generador de Contraseñas CSPRNG ",
            palette.title_active(),
        ));
    let inner = outer.inner(popup);
    frame.render_widget(outer, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([
            Constraint::Length(3), // Preview
            Constraint::Length(1), // Strength
            Constraint::Min(7),    // Options
            Constraint::Length(1), // Footer
        ])
        .split(inner);

    let preview_block = Block::default()
        .borders(Borders::ALL)
        .border_type(glyphs.border_inactive())
        .border_style(palette.border_inactive())
        .title(Span::styled(" Vista previa ", palette.muted()));
    frame.render_widget(
        Paragraph::new(Span::styled(g.preview.as_str(), palette.title_active()))
            .alignment(Alignment::Center)
            .block(preview_block),
        chunks[0],
    );

    let strength = evaluate_strength(&g.preview);
    let s_style = match strength.score {
        StrengthLevel::MuyDebil | StrengthLevel::Debil => palette.error(),
        StrengthLevel::Aceptable => palette.warning(),
        StrengthLevel::Fuerte | StrengthLevel::MuyFuerte => palette.success(),
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" Fortaleza: ", palette.muted()),
            Span::styled(
                format!(
                    "{} {} ({:.0} bits)",
                    render_bar(strength.ratio, 14, glyphs),
                    strength.label,
                    strength.bits
                ),
                s_style,
            ),
        ])),
        chunks[1],
    );

    let rows: Vec<String> = match g.options.mode {
        PasswordGenMode::Random => vec![
            "Modo               < Aleatoria >".into(),
            format!("Longitud           < {} caracteres >", g.options.length),
            format!("Minúsculas (a-z)   [{}]", bool_mark(g.options.lowercase)),
            format!("Mayúsculas (A-Z)   [{}]", bool_mark(g.options.uppercase)),
            format!("Números (0-9)      [{}]", bool_mark(g.options.digits)),
            format!("Símbolos (!@#...)  [{}]", bool_mark(g.options.symbols)),
            format!(
                "Evitar ambiguos    [{}]",
                bool_mark(g.options.exclude_ambiguous)
            ),
        ],
        PasswordGenMode::Passphrase => vec![
            "Modo               < Frase (Passphrase) >".into(),
            format!("Palabras           < {} palabras >", g.options.words),
            format!("Capitalizar        [{}]", bool_mark(g.options.capitalize)),
            format!("Incluir número     [{}]", bool_mark(g.options.include_number)),
        ],
    };

    let opt_lines: Vec<Line> = rows
        .into_iter()
        .enumerate()
        .map(|(i, text)| {
            let sel = i == g.selected_row;
            let prefix = if sel { glyphs.pointer } else { " " };
            Line::from(Span::styled(
                format!(" {prefix} {text} "),
                if sel {
                    palette.selected_row()
                } else {
                    palette.surface()
                },
            ))
        })
        .collect();
    frame.render_widget(Paragraph::new(opt_lines), chunks[2]);

    let enter_label = if g.return_to_entry_form.is_some() {
        "Usar en entrada"
    } else {
        "Copiar"
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" ↑↓ ", palette.key_hint()),
            Span::raw("Opción  "),
            Span::styled("←→/Espacio ", palette.key_hint()),
            Span::raw("Ajustar  "),
            Span::styled("r ", palette.key_hint()),
            Span::raw("Nueva  "),
            Span::styled("Enter ", palette.key_hint()),
            Span::raw(format!("{enter_label}  ")),
            Span::styled("Esc ", palette.key_hint()),
            Span::raw("Volver"),
        ])),
        chunks[3],
    );
}

fn render_delete_confirm(
    frame: &mut Frame,
    area: Rect,
    entry_title: &str,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let w = area.width.saturating_sub(6).clamp(36, 62);
    let h = 10u16.min(area.height.saturating_sub(2));
    let popup = centered_rect_fixed(w, h, area);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(glyphs.border_active())
        .border_style(palette.error())
        .style(palette.surface())
        .title(Span::styled(
            format!(" {} Confirmar Eliminación ", glyphs.warn),
            palette.error(),
        ));

    let clean = truncate_graphemes(entry_title, w.saturating_sub(14) as usize, glyphs.ascii);
    let lines = vec![
        Line::from(""),
        Line::from(vec![
            Span::raw(" ¿Eliminar permanentemente "),
            Span::styled(format!("'{clean}'"), palette.title_active()),
            Span::raw("?"),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            " Se guardará un respaldo cifrado local automático antes de borrar.",
            palette.muted(),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(" [Enter / y] Eliminar ", palette.error()),
            Span::raw("    "),
            Span::styled(" [Esc / n] Cancelar ", palette.key_hint()),
        ]),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .alignment(Alignment::Center)
            .wrap(Wrap { trim: true })
            .block(block),
        popup,
    );
}

fn render_history(
    frame: &mut Frame,
    area: Rect,
    ws: &WorkspaceState,
    h: &HistoryModal,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let w = area.width.saturating_sub(6).clamp(36, 68);
    let ht = area.height.saturating_sub(4).clamp(12, 22);
    let popup = centered_rect_fixed(w, ht, area);
    frame.render_widget(Clear, popup);

    let title = format!(
        " Historial de Contraseñas · {} ",
        truncate_graphemes(&h.entry_title, 28, glyphs.ascii)
    );
    let outer = Block::default()
        .borders(Borders::ALL)
        .border_type(glyphs.border_active())
        .border_style(palette.border_active())
        .style(palette.surface())
        .title(Span::styled(title, palette.title_active()));
    let inner = outer.inner(popup);
    frame.render_widget(outer, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([Constraint::Min(4), Constraint::Length(2)])
        .split(inner);

    let items = ws
        .payload
        .find_by_id(h.entry_id)
        .map(|e| e.password_history.as_slice())
        .unwrap_or(&[]);

    if items.is_empty() {
        frame.render_widget(
            Paragraph::new(Span::styled(
                " No hay contraseñas anteriores registradas para esta entrada.",
                palette.muted(),
            )),
            chunks[0],
        );
    } else {
        let mask_ch = if glyphs.ascii { '*' } else { '•' };
        let lines: Vec<Line> = items
            .iter()
            .enumerate()
            .map(|(i, item)| {
                let sel = i == h.selected_idx;
                let prefix = if sel { glyphs.pointer } else { " " };
                let pwd = if h.reveal {
                    sanitize_single_line(&item.password)
                } else {
                    std::iter::repeat_n(mask_ch, item.password.chars().count().clamp(8, 20))
                        .collect()
                };
                let date = format_timestamp_utc(item.changed_at);
                Line::from(Span::styled(
                    format!(" {prefix} {date}   {pwd} "),
                    if sel {
                        palette.selected_row()
                    } else {
                        palette.surface()
                    },
                ))
            })
            .collect();
        frame.render_widget(Paragraph::new(lines), chunks[0]);
    }

    let footer = if h.confirm_purge {
        Line::from(vec![
            Span::styled(
                format!(" {} ¿Purgar todo el historial? ", glyphs.warn),
                palette.error(),
            ),
            Span::styled("[Enter/y] Sí  ", palette.error()),
            Span::styled("[Esc/n] No", palette.key_hint()),
        ])
    } else {
        Line::from(vec![
            Span::styled(" ↑↓ ", palette.key_hint()),
            Span::raw("Nav  "),
            Span::styled("v ", palette.key_hint()),
            Span::raw("Ver/Ocultar  "),
            Span::styled("c ", palette.key_hint()),
            Span::raw("Copiar  "),
            Span::styled("D ", palette.key_hint()),
            Span::raw("Purgar  "),
            Span::styled("Esc ", palette.key_hint()),
            Span::raw("Cerrar"),
        ])
    };
    frame.render_widget(Paragraph::new(footer), chunks[1]);
}

fn render_export(
    frame: &mut Frame,
    area: Rect,
    ws: &WorkspaceState,
    ex: &ExportModal,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let w = area.width.saturating_sub(6).clamp(38, 70);
    let h = 16u16.min(area.height.saturating_sub(2));
    let popup = centered_rect_fixed(w, h, area);
    frame.render_widget(Clear, popup);

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_type(glyphs.border_active())
        .border_style(palette.border_active())
        .style(palette.surface())
        .title(Span::styled(
            " Exportar Bóveda Cifrada (.bpe) ",
            palette.title_active(),
        ));
    let inner = outer.inner(popup);
    frame.render_widget(outer, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([
            Constraint::Length(3), // explanation
            Constraint::Length(3), // path
            Constraint::Length(3), // confirm password
            Constraint::Min(1),    // error
            Constraint::Length(1), // footer
        ])
        .split(inner);

    frame.render_widget(
        Paragraph::new(vec![
            Line::from(format!(
                "Se exportarán {} entrada(s) en formato cifrado y autenticado.",
                ws.payload.entries.len()
            )),
            Line::from(Span::styled(
                format!(
                    "Al importar se exigirá usuario '{}' y tu contraseña maestra actual.",
                    sanitize_single_line(ws.active_username.as_str())
                ),
                palette.muted(),
            )),
        ])
        .wrap(Wrap { trim: true }),
        chunks[0],
    );

    let (p_txt, p_c) = ex.path.display_and_caret(true, glyphs.ascii);
    render_input_line(
        frame,
        chunks[1],
        "Ruta de archivo destino (.bpe)",
        &p_txt,
        p_c,
        "Ej. ~/respaldo-blockpass.bpe",
        ex.focus == ExportField::Path,
        palette,
        glyphs,
    );

    let (pw_txt, pw_c) = ex.confirm_password.display_and_caret(false, glyphs.ascii);
    render_input_line(
        frame,
        chunks[2],
        "Confirmar contraseña maestra actual",
        &pw_txt,
        pw_c,
        "Reingresa tu contraseña maestra",
        ex.focus == ExportField::ConfirmPassword,
        palette,
        glyphs,
    );

    if let Some(err) = &ex.error {
        frame.render_widget(
            Paragraph::new(Span::styled(
                format!("{} {err}", glyphs.cross),
                palette.error(),
            )),
            chunks[3],
        );
    }

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" Tab/↑↓ ", palette.key_hint()),
            Span::raw("Campo  "),
            Span::styled("Enter ", palette.key_hint()),
            Span::raw("Exportar cifrado  "),
            Span::styled("Esc ", palette.key_hint()),
            Span::raw("Cancelar"),
        ])),
        chunks[4],
    );
}

fn render_import(
    frame: &mut Frame,
    area: Rect,
    im: &ImportModal,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let w = area.width.saturating_sub(6).clamp(38, 70);
    let h = 19u16.min(area.height.saturating_sub(2));
    let popup = centered_rect_fixed(w, h, area);
    frame.render_widget(Clear, popup);

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_type(glyphs.border_active())
        .border_style(palette.border_active())
        .style(palette.surface())
        .title(Span::styled(
            " Importar Datos Cifrados (.bpe) ",
            palette.title_active(),
        ));
    let inner = outer.inner(popup);
    frame.render_widget(outer, popup);

    match &im.step {
        ImportStep::Credentials {
            path,
            username,
            password,
            focus,
        } => {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .margin(1)
                .constraints([
                    Constraint::Length(2), // hint
                    Constraint::Length(3), // path
                    Constraint::Length(3), // exported user
                    Constraint::Length(3), // exported pass
                    Constraint::Min(1),    // error
                    Constraint::Length(1), // footer
                ])
                .split(inner);

            frame.render_widget(
                Paragraph::new(Span::styled(
                    "Ingresa las credenciales de inicio de sesión relacionadas al archivo exportado.",
                    palette.muted(),
                ))
                .wrap(Wrap { trim: true }),
                chunks[0],
            );

            let (pt, pc) = path.display_and_caret(true, glyphs.ascii);
            render_input_line(
                frame,
                chunks[1],
                "Ruta del archivo exportado (.bpe)",
                &pt,
                pc,
                "Ej. ./blockpass-export.bpe",
                *focus == ImportField::Path,
                palette,
                glyphs,
            );

            let (ut, uc) = username.display_and_caret(true, glyphs.ascii);
            render_input_line(
                frame,
                chunks[2],
                "Usuario de los datos exportados",
                &ut,
                uc,
                "Usuario con el que se exportó el archivo",
                *focus == ImportField::Username,
                palette,
                glyphs,
            );

            let (pwt, pwc) = password.display_and_caret(false, glyphs.ascii);
            render_input_line(
                frame,
                chunks[3],
                "Contraseña de los datos exportados",
                &pwt,
                pwc,
                "Contraseña maestra del archivo exportado",
                *focus == ImportField::Password,
                palette,
                glyphs,
            );

            if let Some(err) = &im.error {
                frame.render_widget(
                    Paragraph::new(Span::styled(
                        format!("{} {err}", glyphs.cross),
                        palette.error(),
                    )),
                    chunks[4],
                );
            }

            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(" Tab/↑↓ ", palette.key_hint()),
                    Span::raw("Campo  "),
                    Span::styled("Enter ", palette.key_hint()),
                    Span::raw("Verificar y descifrar  "),
                    Span::styled("Esc ", palette.key_hint()),
                    Span::raw("Cancelar"),
                ])),
                chunks[5],
            );
        }

        ImportStep::Preview {
            preview, strategy, ..
        } => {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .margin(1)
                .constraints([
                    Constraint::Min(7),    // summary
                    Constraint::Length(1), // footer
                ])
                .split(inner);

            let lines = vec![
                Line::from(Span::styled(
                    format!(
                        "{} Archivo .bpe verificado y autenticado correctamente.",
                        glyphs.check
                    ),
                    palette.success(),
                )),
                Line::from(""),
                Line::from(format!("  Entradas en el archivo : {}", preview.total_in_file)),
                Line::from(format!("  Entradas nuevas        : {}", preview.new_entries)),
                Line::from(format!(
                    "  Posibles duplicados    : {}",
                    preview.duplicate_entries
                )),
                Line::from(""),
                Line::from(vec![
                    Span::styled("  Estrategia duplicados  : ", palette.muted()),
                    Span::styled(format!(" < {} > ", strategy.label()), palette.selected_row()),
                ]),
                Line::from(""),
                Line::from(Span::styled(
                    "  Se creará un respaldo cifrado local antes de fusionar.",
                    palette.muted(),
                )),
            ];
            frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), chunks[0]);

            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(" ←→/Espacio ", palette.key_hint()),
                    Span::raw("Estrategia  "),
                    Span::styled("Enter ", palette.key_hint()),
                    Span::raw("Confirmar importación  "),
                    Span::styled("Esc ", palette.key_hint()),
                    Span::raw("Cancelar"),
                ])),
                chunks[1],
            );
        }
    }
}

fn render_settings(
    frame: &mut Frame,
    area: Rect,
    app: &AppState,
    ws: &WorkspaceState,
    st: &SettingsModal,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let w = area.width.saturating_sub(4).clamp(40, 74);
    let h = area.height.saturating_sub(2).clamp(20, 26);
    let popup = centered_rect_fixed(w, h, area);
    frame.render_widget(Clear, popup);

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_type(glyphs.border_active())
        .border_style(palette.border_active())
        .style(palette.surface())
        .title(Span::styled(
            " Ajustes, Seguridad y Respaldos ",
            palette.title_active(),
        ));
    let inner = outer.inner(popup);
    frame.render_widget(outer, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([
            Constraint::Length(2), // Tabs
            Constraint::Min(10),   // Content
            Constraint::Length(1), // Error
            Constraint::Length(1), // Footer
        ])
        .split(inner);

    let tab_style = |active: bool| {
        if active {
            palette.selected_row()
        } else {
            palette.muted()
        }
    };
    let tabs = Line::from(vec![
        Span::styled(" [Ctrl+1] Seguridad ", tab_style(st.tab == SettingsTab::Security)),
        Span::raw("  "),
        Span::styled(
            " [Ctrl+2] Credenciales ",
            tab_style(st.tab == SettingsTab::Credentials),
        ),
        Span::raw("  "),
        Span::styled(
            format!(" [Ctrl+3] Respaldos ({}) ", ws.backups.len()),
            tab_style(st.tab == SettingsTab::Backups),
        ),
    ]);
    frame.render_widget(Paragraph::new(tabs), chunks[0]);

    match st.tab {
        SettingsTab::Security => {
            let rows = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3), // max attempts
                    Constraint::Length(3), // auto lock
                    Constraint::Length(3), // clipboard clear
                    Constraint::Length(2), // theme selector
                    Constraint::Min(2),    // warning note
                ])
                .split(chunks[1]);

            let (m_t, m_c) = st.max_attempts_input.display_and_caret(true, glyphs.ascii);
            render_input_line(
                frame,
                rows[0],
                "Autodestrucción: máx. intentos fallidos (0 = desactivado, 3..100)",
                &m_t,
                m_c,
                "0",
                st.security_focus == 0,
                palette,
                glyphs,
            );

            let (a_t, a_c) = st.auto_lock_input.display_and_caret(true, glyphs.ascii);
            render_input_line(
                frame,
                rows[1],
                "Auto-bloqueo por inactividad en minutos (0 = desactivado)",
                &a_t,
                a_c,
                "5",
                st.security_focus == 1,
                palette,
                glyphs,
            );

            let (c_t, c_c) = st.clip_clear_input.display_and_caret(true, glyphs.ascii);
            render_input_line(
                frame,
                rows[2],
                "Limpieza automática del portapapeles en segundos (0 = desactivado)",
                &c_t,
                c_c,
                "20",
                st.security_focus == 2,
                palette,
                glyphs,
            );

            let theme_style = if st.security_focus == 3 {
                palette.selected_row()
            } else {
                palette.surface()
            };
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(" Tema visual (←→/Espacio): ", palette.muted()),
                    Span::styled(format!(" < {} > ", app.theme_mode.label()), theme_style),
                ])),
                rows[3],
            );

            frame.render_widget(
                Paragraph::new(Span::styled(
                    format!(
                        "{} Con autodestrucción activa, superar el límite elimina vault.bpv y todos los backups .bak.",
                        glyphs.warn
                    ),
                    palette.warning(),
                ))
                .wrap(Wrap { trim: true }),
                rows[4],
            );
        }

        SettingsTab::Credentials => {
            let rows = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Length(3),
                    Constraint::Length(3),
                    Constraint::Length(1),
                    Constraint::Length(3),
                ])
                .split(chunks[1]);

            let (t0, c0) = st.current_password.display_and_caret(false, glyphs.ascii);
            render_input_line(
                frame,
                rows[0],
                "Contraseña maestra actual",
                &t0,
                c0,
                "Confirma tu contraseña actual",
                st.cred_focus == 0,
                palette,
                glyphs,
            );

            let (t1, c1) = st.new_username.display_and_caret(true, glyphs.ascii);
            render_input_line(
                frame,
                rows[1],
                "Nuevo usuario",
                &t1,
                c1,
                "Usuario",
                st.cred_focus == 1,
                palette,
                glyphs,
            );

            let (t2, c2) = st.new_password.display_and_caret(false, glyphs.ascii);
            render_input_line(
                frame,
                rows[2],
                "Nueva contraseña maestra (mín. 8 caracteres)",
                &t2,
                c2,
                "Nueva contraseña",
                st.cred_focus == 2,
                palette,
                glyphs,
            );

            let strength = evaluate_strength(st.new_password.as_str());
            let s_style = match strength.score {
                StrengthLevel::MuyDebil | StrengthLevel::Debil => palette.error(),
                StrengthLevel::Aceptable => palette.warning(),
                StrengthLevel::Fuerte | StrengthLevel::MuyFuerte => palette.success(),
            };
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(" Fortaleza: ", palette.muted()),
                    Span::styled(
                        format!(
                            "{} {} ({:.0} bits)",
                            render_bar(strength.ratio, 12, glyphs),
                            strength.label,
                            strength.bits
                        ),
                        s_style,
                    ),
                ])),
                rows[3],
            );

            let (t3, c3) = st.confirm_new_password.display_and_caret(false, glyphs.ascii);
            render_input_line(
                frame,
                rows[4],
                "Confirmar nueva contraseña maestra",
                &t3,
                c3,
                "Repite la nueva contraseña",
                st.cred_focus == 3,
                palette,
                glyphs,
            );
        }

        SettingsTab::Backups => {
            let mut lines = vec![
                Line::from(Span::styled(
                    "Respaldos automáticos cifrados (máx. 3). Se destruyen también si salta autodestrucción.",
                    palette.muted(),
                )),
                Line::from(""),
            ];
            if ws.backups.is_empty() {
                lines.push(Line::from("  Aún no hay respaldos locales. Pulsa 'b' para crear uno."));
            } else {
                for (i, b) in ws.backups.iter().enumerate() {
                    let sel = i == st.backup_selected;
                    let prefix = if sel { glyphs.pointer } else { " " };
                    lines.push(Line::from(Span::styled(
                        format!(
                            " {prefix} {}   ({} bytes) ",
                            format_timestamp_utc(b.timestamp_unix),
                            b.size_bytes
                        ),
                        if sel {
                            palette.selected_row()
                        } else {
                            palette.surface()
                        },
                    )));
                }
            }
            if st.confirm_restore {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    format!(
                        " {} Pulsa Enter otra vez para confirmar restauración (reemplaza la bóveda actual).",
                        glyphs.warn
                    ),
                    palette.warning(),
                )));
            }
            frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), chunks[1]);
        }
    }

    if let Some(err) = &st.error {
        frame.render_widget(
            Paragraph::new(Span::styled(
                format!(" {} {err}", glyphs.cross),
                palette.error(),
            )),
            chunks[2],
        );
    }

    let footer = match st.tab {
        SettingsTab::Security => Line::from(vec![
            Span::styled(" Ctrl+1/2/3 ", palette.key_hint()),
            Span::raw("Pestaña  "),
            Span::styled("Tab/↑↓ ", palette.key_hint()),
            Span::raw("Campo  "),
            Span::styled("Enter ", palette.key_hint()),
            Span::raw("Guardar  "),
            Span::styled("Esc ", palette.key_hint()),
            Span::raw("Cerrar"),
        ]),
        SettingsTab::Credentials => Line::from(vec![
            Span::styled(" Ctrl+1/2/3 ", palette.key_hint()),
            Span::raw("Pestaña  "),
            Span::styled("Tab/↑↓ ", palette.key_hint()),
            Span::raw("Campo  "),
            Span::styled("Enter ", palette.key_hint()),
            Span::raw("Rotar credenciales  "),
            Span::styled("Esc ", palette.key_hint()),
            Span::raw("Cerrar"),
        ]),
        SettingsTab::Backups => Line::from(vec![
            Span::styled(" Ctrl+1/2/3 ", palette.key_hint()),
            Span::raw("Pestaña  "),
            Span::styled("b ", palette.key_hint()),
            Span::raw("Crear respaldo  "),
            Span::styled("Enter ", palette.key_hint()),
            Span::raw("Restaurar  "),
            Span::styled("Esc ", palette.key_hint()),
            Span::raw("Cerrar"),
        ]),
    };
    frame.render_widget(Paragraph::new(footer), chunks[3]);
}

fn render_help(
    frame: &mut Frame,
    area: Rect,
    app: &AppState,
    scroll: usize,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let w = area.width.saturating_sub(4).clamp(40, 78);
    let h = area.height.saturating_sub(2).clamp(16, 30);
    let popup = centered_rect_fixed(w, h, area);
    frame.render_widget(Clear, popup);

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_type(glyphs.border_active())
        .border_style(palette.border_active())
        .style(palette.surface())
        .title(Span::styled(
            " Ayuda, Diagnóstico de Seguridad y Registro ",
            palette.title_active(),
        ));
    let inner = outer.inner(popup);
    frame.render_widget(outer, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([Constraint::Min(6), Constraint::Length(1)])
        .split(inner);

    let ok_flag = |b: bool| {
        if b {
            format!("{} Activo", glyphs.check)
        } else {
            format!("{} Limitado por el SO", glyphs.warn)
        }
    };

    let mut lines = vec![
        Line::from(Span::styled("Atajos del Workspace", palette.title_active())),
        Line::from("  ↑/↓ o j/k   Navegar entradas o desplazar detalle"),
        Line::from("  Tab / Enter Cambiar panel (o abrir detalle en terminal estrecho)"),
        Line::from("  /           Buscar por título, usuario, sitio, notas o #etiqueta"),
        Line::from("  f / *       Filtrar solo favoritos / marcar o desmarcar favorito"),
        Line::from("  n / e / d   Nueva credencial / Editar / Eliminar (con respaldo)"),
        Line::from("  c / u / w   Copiar contraseña / usuario / sitio web"),
        Line::from("  t / v / h   Copiar 2FA TOTP / Ver u ocultar contraseña / Historial"),
        Line::from("  g           Abrir generador CSPRNG de contraseñas"),
        Line::from("  x / i       Exportar bóveda (.bpe) / Importar .bpe con credenciales"),
        Line::from("  s           Ajustes (autodestrucción, rotar credenciales, respaldos)"),
        Line::from("  L / q       Bloquear sesión (zeroize RAM) / Salir de forma segura"),
        Line::from(""),
        Line::from(Span::styled("Hardening Activo en Linux", palette.title_active())),
        Line::from("  Criptografía    Argon2id + BLAKE3 + XChaCha20-Poly1305 (AAD)"),
        Line::from(format!(
            "  PR_SET_DUMPABLE {} (bloquea core dumps y ptrace no-root)",
            ok_flag(app.hardening.dumpable_disabled)
        )),
        Line::from(format!(
            "  RLIMIT_CORE=0   {}",
            ok_flag(app.hardening.core_limit_zero)
        )),
        Line::from(format!(
            "  mlock (RAM)     {}",
            ok_flag(app.hardening.mlock_supported)
        )),
        Line::from(format!("  Portapapeles    {}", app.clipboard_backend.label())),
        Line::from(format!("  Ruta bóveda     {}", app.vault_path.display())),
        Line::from(""),
        Line::from(Span::styled(
            format!("Registro durable de alertas y errores ({})", app.error_log.len()),
            palette.title_active(),
        )),
    ];

    if app.error_log.is_empty() {
        lines.push(Line::from(Span::styled("  Sin alertas registradas.", palette.muted())));
    } else {
        for item in &app.error_log {
            lines.push(Line::from(format!("  · {}", sanitize_single_line(item))));
        }
    }

    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((scroll as u16, 0)),
        chunks[0],
    );

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" ↑↓ ", palette.key_hint()),
            Span::raw("Desplazar  "),
            Span::styled("Esc / ? ", palette.key_hint()),
            Span::raw("Cerrar"),
        ])),
        chunks[1],
    );
}

fn bool_mark(b: bool) -> &'static str {
    if b { "X" } else { " " }
}
