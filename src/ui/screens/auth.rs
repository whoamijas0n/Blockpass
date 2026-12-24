use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::Frame;
use std::time::Instant;

use crate::app::{AppState, AuthField, AuthMode, AuthState};
use crate::crypto::generator::{evaluate_strength, StrengthLevel};
use crate::domain::sanitize::truncate_graphemes;
use crate::ui::theme::{render_bar, Glyphs, Palette};
use crate::ui::{centered_rect_fixed, render_input_line};

pub fn render(
    frame: &mut Frame,
    area: Rect,
    app: &AppState,
    auth: &AuthState,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(10), Constraint::Length(1)])
        .split(area);

    let card_w = area.width.saturating_sub(4).clamp(34, 68);
    let desired_h = match auth.mode {
        AuthMode::Unlock => 19,
        AuthMode::CreateVault => 28,
    };
    let card_h = desired_h.min(layout[0].height);
    let card = centered_rect_fixed(card_w, card_h, layout[0]);

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_type(glyphs.border_active())
        .border_style(palette.border_active())
        .style(palette.surface())
        .title(Span::styled(
            match auth.mode {
                AuthMode::Unlock => format!(" {} BLOCKPASS · Desbloquear Bóveda ", glyphs.lock),
                AuthMode::CreateVault => format!(" {} BLOCKPASS · Nueva Bóveda Local ", glyphs.lock),
            },
            palette.title_active(),
        ));

    let inner = outer.inner(card);
    frame.render_widget(outer, card);

    let vault_label = truncate_graphemes(
        &app.vault_path.display().to_string(),
        inner.width.saturating_sub(10) as usize,
        glyphs.ascii,
    );

    match auth.mode {
        AuthMode::Unlock => {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .margin(1)
                .constraints([
                    Constraint::Length(2), // subtitle + path
                    Constraint::Length(3), // username
                    Constraint::Length(3), // password
                    Constraint::Length(2), // submit button
                    Constraint::Min(2),    // error / notice / self-destruct status
                ])
                .split(inner);

            let header_lines = vec![
                Line::from(Span::styled(
                    "Argon2id + XChaCha20-Poly1305 · 100% Local Offline",
                    palette.muted(),
                )),
                Line::from(vec![
                    Span::styled("Bóveda: ", palette.muted()),
                    Span::raw(vault_label),
                ]),
            ];
            frame.render_widget(Paragraph::new(header_lines), chunks[0]);

            let (u_text, u_caret) = auth.username.display_and_caret(true, glyphs.ascii);
            render_input_line(
                frame,
                chunks[1],
                "Usuario",
                &u_text,
                u_caret,
                "Ingresa tu nombre de usuario",
                auth.focus == AuthField::Username,
                palette,
                glyphs,
            );

            let (p_text, p_caret) = auth
                .password
                .display_and_caret(auth.reveal_password, glyphs.ascii);
            render_input_line(
                frame,
                chunks[2],
                if auth.reveal_password {
                    "Contraseña maestra (visible)"
                } else {
                    "Contraseña maestra"
                },
                &p_text,
                p_caret,
                "Ingresa tu contraseña maestra",
                auth.focus == AuthField::Password,
                palette,
                glyphs,
            );

            let btn_style = if auth.focus == AuthField::Submit {
                palette.selected_row()
            } else {
                palette.title_active()
            };
            let btn = Paragraph::new(Line::from(Span::styled(
                " [ Desbloquear Bóveda (Enter) ] ",
                btn_style,
            )))
            .alignment(Alignment::Center);
            frame.render_widget(btn, chunks[3]);

            render_auth_feedback(frame, chunks[4], auth, palette, glyphs);
        }

        AuthMode::CreateVault => {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .margin(1)
                .constraints([
                    Constraint::Length(2), // intro
                    Constraint::Length(3), // username
                    Constraint::Length(3), // password
                    Constraint::Length(1), // strength meter
                    Constraint::Length(3), // confirm password
                    Constraint::Length(3), // max attempts
                    Constraint::Length(2), // self-destruct hint
                    Constraint::Length(2), // submit button
                    Constraint::Min(2),    // error/notice
                ])
                .split(inner);

            let intro = vec![
                Line::from(Span::styled(
                    "Crea tus credenciales maestras (ambas derivan la clave de cifrado).",
                    palette.muted(),
                )),
                Line::from(vec![
                    Span::styled("Archivo: ", palette.muted()),
                    Span::raw(vault_label),
                ]),
            ];
            frame.render_widget(Paragraph::new(intro), chunks[0]);

            let (u_text, u_caret) = auth.username.display_and_caret(true, glyphs.ascii);
            render_input_line(
                frame,
                chunks[1],
                "Usuario",
                &u_text,
                u_caret,
                "Ej. tu_usuario (no se guarda en claro)",
                auth.focus == AuthField::Username,
                palette,
                glyphs,
            );

            let (p_text, p_caret) = auth
                .password
                .display_and_caret(auth.reveal_password, glyphs.ascii);
            render_input_line(
                frame,
                chunks[2],
                if auth.reveal_password {
                    "Contraseña maestra (visible)"
                } else {
                    "Contraseña maestra (mín. 8 caracteres)"
                },
                &p_text,
                p_caret,
                "Elige una frase o contraseña fuerte",
                auth.focus == AuthField::Password,
                palette,
                glyphs,
            );

            // Live strength bar
            let strength = evaluate_strength(auth.password.as_str());
            let bar = render_bar(strength.ratio, 14, glyphs);
            let s_style = match strength.score {
                StrengthLevel::MuyDebil | StrengthLevel::Debil => palette.error(),
                StrengthLevel::Aceptable => palette.warning(),
                StrengthLevel::Fuerte | StrengthLevel::MuyFuerte => palette.success(),
            };
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(" Fortaleza: ", palette.muted()),
                    Span::styled(
                        format!("{bar} {} ({:.0} bits)", strength.label, strength.bits),
                        s_style,
                    ),
                ])),
                chunks[3],
            );

            let (c_text, c_caret) = auth
                .confirm_password
                .display_and_caret(auth.reveal_password, glyphs.ascii);
            render_input_line(
                frame,
                chunks[4],
                "Confirmar contraseña maestra",
                &c_text,
                c_caret,
                "Repite tu contraseña maestra",
                auth.focus == AuthField::ConfirmPassword,
                palette,
                glyphs,
            );

            let (m_text, m_caret) = auth.max_attempts_input.display_and_caret(true, glyphs.ascii);
            render_input_line(
                frame,
                chunks[5],
                "Autodestrucción: máx. intentos fallidos (0 = desactivado, >= 3)",
                &m_text,
                m_caret,
                "Ej. 5",
                auth.focus == AuthField::MaxAttempts,
                palette,
                glyphs,
            );

            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    format!(
                        "{} Si se alcanza el límite, se borrarán la bóveda y sus backups locales.",
                        glyphs.warn
                    ),
                    palette.warning(),
                )))
                .wrap(Wrap { trim: true }),
                chunks[6],
            );

            let btn_style = if auth.focus == AuthField::Submit {
                palette.selected_row()
            } else {
                palette.title_active()
            };
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    " [ Crear Bóveda Cifrada (Enter) ] ",
                    btn_style,
                )))
                .alignment(Alignment::Center),
                chunks[7],
            );

            render_auth_feedback(frame, chunks[8], auth, palette, glyphs);
        }
    }

    // Bottom footer hints
    let footer = Line::from(vec![
        Span::styled(" Tab/↑↓ ", palette.key_hint()),
        Span::raw("Campo  "),
        Span::styled("Enter ", palette.key_hint()),
        Span::raw("Continuar  "),
        Span::styled("Ctrl+R ", palette.key_hint()),
        Span::raw("Ver/Ocultar  "),
        Span::styled("Esc ", palette.key_hint()),
        Span::raw("Salir"),
    ]);
    frame.render_widget(Paragraph::new(footer), layout[1]);
}

fn render_auth_feedback(
    frame: &mut Frame,
    rect: Rect,
    auth: &AuthState,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let mut lines: Vec<Line> = Vec::new();

    if let Some(until) = auth.backoff_until {
        let now = Instant::now();
        if until > now {
            let secs = (until - now).as_secs() + 1;
            lines.push(Line::from(Span::styled(
                format!("{} Pausa de seguridad activa: espera {secs}s…", glyphs.warn),
                palette.warning(),
            )));
        }
    }

    if let Some(err) = &auth.error {
        lines.push(Line::from(Span::styled(
            format!("{} {err}", glyphs.cross),
            palette.error(),
        )));
    } else if let Some(notice) = &auth.notice {
        lines.push(Line::from(Span::styled(
            format!("{} {notice}", glyphs.warn),
            palette.warning(),
        )));
    } else if auth.mode == AuthMode::Unlock && auth.vault_max_attempts > 0 {
        let left = u32::from(auth.vault_max_attempts).saturating_sub(auth.failed_attempts);
        lines.push(Line::from(Span::styled(
            format!(
                "{} Autodestrucción activa: límite de {} intentos ({left} restantes).",
                glyphs.warn, auth.vault_max_attempts
            ),
            palette.muted(),
        )));
    }

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), rect);
}
