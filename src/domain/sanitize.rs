use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
    )
}

/// Strips ANSI CSI/OSC escape sequences and dangerous control/BiDi characters.
fn strip_ansi_and_controls(input: &str, allow_newlines: bool) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                // CSI sequence: ESC [ ... final byte 0x40..=0x7E
                Some('[') => {
                    chars.next();
                    for nc in chars.by_ref() {
                        if ('@'..='~').contains(&nc) {
                            break;
                        }
                    }
                }
                // OSC sequence: ESC ] ... BEL or ST (ESC \)
                Some(']') => {
                    chars.next();
                    while let Some(nc) = chars.next() {
                        if nc == '\x07' {
                            break;
                        }
                        if nc == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                // DCS / APC / PM / SOS: ESC P/_/^/X ... ST
                Some('P' | '_' | '^' | 'X') => {
                    chars.next();
                    while let Some(nc) = chars.next() {
                        if nc == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                // Other 2-byte ESC sequence
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }

        if is_bidi_control(c) {
            continue;
        }

        if c == '\r' {
            if allow_newlines {
                if chars.peek() != Some(&'\n') {
                    out.push('\n');
                }
            } else {
                out.push(' ');
            }
            continue;
        }

        if c == '\n' {
            if allow_newlines {
                out.push('\n');
            } else {
                out.push(' ');
            }
            continue;
        }

        if c == '\t' {
            out.push(' ');
            continue;
        }

        if c.is_control() {
            continue;
        }

        out.push(c);
    }

    out
}

/// Sanitizes untrusted display strings into safe single-line terminal text.
pub fn sanitize_single_line(input: &str) -> String {
    strip_ansi_and_controls(input, false)
}

/// Sanitizes untrusted multiline text (such as notes) preserving safe line breaks only.
pub fn sanitize_multiline(input: &str) -> String {
    strip_ansi_and_controls(input, true)
}

/// Truncates text strictly at Unicode grapheme boundaries to fit within `max_cells` columns.
pub fn truncate_graphemes(input: &str, max_cells: usize, ascii_mode: bool) -> String {
    if max_cells == 0 {
        return String::new();
    }
    let clean = sanitize_single_line(input);
    let total_width = UnicodeWidthStr::width(clean.as_str());
    if total_width <= max_cells {
        return clean;
    }

    let ellipsis = if ascii_mode { "..." } else { "…" };
    let ellipsis_width = UnicodeWidthStr::width(ellipsis);
    if max_cells <= ellipsis_width {
        return ellipsis.chars().take(max_cells).collect();
    }

    let budget = max_cells - ellipsis_width;
    let mut out = String::new();
    let mut used = 0usize;
    for g in clean.graphemes(true) {
        let gw = UnicodeWidthStr::width(g);
        if used + gw > budget {
            break;
        }
        out.push_str(g);
        used += gw;
    }
    out.push_str(ellipsis);
    out
}
