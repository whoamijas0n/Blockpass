pub mod modals;
pub mod screens;
pub mod theme;

use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::{AppState, Screen};
use crate::ui::theme::{Glyphs, Palette};

pub fn render(frame: &mut Frame, app: &AppState) {
    render_with_color_override(frame, app, false);
}

pub fn render_with_color_override(frame: &mut Frame, app: &AppState, force_no_color: bool) {
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }

    let palette = Palette::resolve(app.theme_mode, force_no_color);
    let glyphs = Glyphs::new(app.ascii_mode);

    // Paint base background when dark/light theme sets explicit bg.
    if !matches!(palette.bg, ratatui::style::Color::Reset) {
        frame.render_widget(Block::default().style(palette.base()), area);
    }

    // Minimal graceful recovery screen on extreme tiny terminal sizes.
    if area.width < 32 || area.height < 10 {
        let msg = Paragraph::new(vec![
            Line::from(Span::styled("Blockpass", palette.title_active())),
            Line::from("Terminal muy pequeño."),
            Line::from("Amplía la ventana o Ctrl+C."),
        ])
        .alignment(Alignment::Center)
        .wrap(Wrap { trim: true });
        frame.render_widget(msg, area);
        return;
    }

    match &app.screen {
        Screen::Auth(auth) => screens::auth::render(frame, area, app, auth, &palette, glyphs),
        Screen::Workspace(ws) => {
            screens::workspace::render(frame, area, app, ws, &palette, glyphs);
            if let Some(modal) = &ws.modal {
                modals::render_modal(frame, area, app, ws, modal, &palette, glyphs);
            }
        }
    }

    // Non-blocking pending operation overlay (e.g. during Argon2id key derivation).
    if let Some(op) = &app.pending_op {
        render_pending_overlay(frame, area, &op.label, &palette, glyphs);
    }
}

fn render_pending_overlay(
    frame: &mut Frame,
    area: Rect,
    label: &str,
    palette: &Palette,
    glyphs: Glyphs,
) {
    let box_w = (label.chars().count() as u16 + 10).clamp(30, area.width.saturating_sub(4));
    let box_h = 5u16.min(area.height.saturating_sub(2));
    let popup = centered_rect_fixed(box_w, box_h, area);

    frame.render_widget(Clear, popup);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(glyphs.border_active())
        .border_style(palette.border_active())
        .style(palette.surface())
        .title(Span::styled(" Procesando ", palette.title_active()));

    let p = Paragraph::new(vec![
        Line::from(""),
        Line::from(vec![
            Span::styled(format!("{} ", glyphs.dot_active), palette.title_active()),
            Span::raw(label),
        ]),
    ])
    .alignment(Alignment::Center)
    .block(block);
    frame.render_widget(p, popup);
}

pub fn centered_rect_fixed(width: u16, height: u16, area: Rect) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    let x = area.x + (area.width.saturating_sub(w)) / 2;
    let y = area.y + (area.height.saturating_sub(h)) / 2;
    Rect::new(x, y, w, h)
}

pub fn centered_rect_percent(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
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

/// Renders a single-line input field with horizontal windowing and returns cursor coordinates if focused.
#[allow(clippy::too_many_arguments)]
pub fn render_input_line(
    frame: &mut Frame,
    rect: Rect,
    label: &str,
    display_text: &str,
    caret_cells: usize,
    placeholder: &str,
    focused: bool,
    palette: &Palette,
    glyphs: Glyphs,
) {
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
            format!(" {label} "),
            if focused {
                palette.title_active()
            } else {
                palette.title_inactive()
            },
        ));

    let inner = block.inner(rect);
    let avail = inner.width as usize;

    let (shown, scroll_cells) = if display_text.is_empty() && !focused {
        (placeholder.to_string(), 0usize)
    } else if avail == 0 {
        (String::new(), 0usize)
    } else {
        let scroll = if caret_cells >= avail {
            caret_cells + 1 - avail
        } else {
            0
        };
        let sliced = slice_by_cells(display_text, scroll, avail);
        (sliced, scroll)
    };

    let style = if display_text.is_empty() && !focused {
        palette.muted()
    } else if focused {
        palette.input_focused()
    } else {
        palette.surface()
    };

    let p = Paragraph::new(Span::styled(shown, style)).block(block);
    frame.render_widget(p, rect);

    if focused && inner.width > 0 && inner.height > 0 {
        let rel_x = caret_cells.saturating_sub(scroll_cells).min(avail.saturating_sub(1));
        frame.set_cursor_position((inner.x + rel_x as u16, inner.y));
    }
}

fn slice_by_cells(s: &str, skip_cells: usize, take_cells: usize) -> String {
    use unicode_segmentation::UnicodeSegmentation;
    use unicode_width::UnicodeWidthStr;

    let mut out = String::new();
    let mut seen = 0usize;
    let mut taken = 0usize;
    for g in s.graphemes(true) {
        let w = UnicodeWidthStr::width(g);
        if seen + w <= skip_cells {
            seen += w;
            continue;
        }
        if taken + w > take_cells {
            break;
        }
        out.push_str(g);
        taken += w;
        seen += w;
    }
    out
}
