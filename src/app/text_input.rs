use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::domain::sanitize::{sanitize_multiline, sanitize_single_line};

/// Grapheme-aware, Zeroize-backed text input field that safely handles UTF-8 and bracketed paste.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct TextInput {
    value: String,
    #[zeroize(skip)]
    cursor_grapheme: usize,
    #[zeroize(skip)]
    pub masked: bool,
    #[zeroize(skip)]
    pub multiline: bool,
}

impl std::fmt::Debug for TextInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TextInput")
            .field("value", &if self.masked { "[REDACTED]" } else { &self.value })
            .field("cursor_grapheme", &self.cursor_grapheme)
            .field("masked", &self.masked)
            .field("multiline", &self.multiline)
            .finish()
    }
}

impl TextInput {
    pub fn plain(initial: impl Into<String>) -> Self {
        let value = sanitize_single_line(&initial.into());
        let cursor_grapheme = value.graphemes(true).count();
        Self {
            value,
            cursor_grapheme,
            masked: false,
            multiline: false,
        }
    }

    pub fn secret(initial: impl Into<String>) -> Self {
        let value = initial.into();
        let cursor_grapheme = value.graphemes(true).count();
        Self {
            value,
            cursor_grapheme,
            masked: true,
            multiline: false,
        }
    }

    pub fn multiline(initial: impl Into<String>) -> Self {
        let value = sanitize_multiline(&initial.into());
        let cursor_grapheme = value.graphemes(true).count();
        Self {
            value,
            cursor_grapheme,
            masked: false,
            multiline: true,
        }
    }

    pub fn as_str(&self) -> &str {
        &self.value
    }

    pub fn is_empty(&self) -> bool {
        self.value.is_empty()
    }

    pub fn set_value(&mut self, new_value: impl Into<String>) {
        self.value.zeroize();
        let raw = new_value.into();
        self.value = if self.masked {
            raw.chars().filter(|c| !c.is_control()).collect()
        } else if self.multiline {
            sanitize_multiline(&raw)
        } else {
            sanitize_single_line(&raw)
        };
        self.cursor_grapheme = self.value.graphemes(true).count();
    }

    pub fn clear(&mut self) {
        self.value.zeroize();
        self.value.clear();
        self.cursor_grapheme = 0;
    }

    pub fn grapheme_len(&self) -> usize {
        self.value.graphemes(true).count()
    }

    pub fn cursor_grapheme(&self) -> usize {
        self.cursor_grapheme.min(self.grapheme_len())
    }

    fn byte_index_at_cursor(&self) -> usize {
        let target = self.cursor_grapheme();
        for (idx, (byte_idx, _)) in self.value.grapheme_indices(true).enumerate() {
            if idx == target {
                return byte_idx;
            }
        }
        self.value.len()
    }

    pub fn insert_char(&mut self, c: char) {
        if c == '\n' {
            if !self.multiline {
                return;
            }
        } else if c.is_control() {
            return;
        }

        let byte_idx = self.byte_index_at_cursor();
        self.value.insert(byte_idx, c);
        self.cursor_grapheme = self.cursor_grapheme().saturating_add(1);
    }

    /// Safely inserts pasted text (bracketed paste) without ever triggering submission.
    pub fn insert_paste(&mut self, raw: &str) {
        let cleaned = if self.multiline {
            sanitize_multiline(raw)
        } else if self.masked {
            // Strip CR/LF and control chars in password fields.
            raw.chars().filter(|c| !c.is_control()).collect()
        } else {
            sanitize_single_line(raw)
        };
        if cleaned.is_empty() {
            return;
        }
        let added = cleaned.graphemes(true).count();
        let byte_idx = self.byte_index_at_cursor();
        self.value.insert_str(byte_idx, &cleaned);
        self.cursor_grapheme = self.cursor_grapheme().saturating_add(added);
    }

    pub fn backspace(&mut self) {
        let cur = self.cursor_grapheme();
        if cur == 0 {
            return;
        }
        let prev_idx = cur - 1;
        let indices: Vec<(usize, &str)> = self.value.grapheme_indices(true).collect();
        if let Some((start, g)) = indices.get(prev_idx) {
            let end = start + g.len();
            self.value.replace_range(*start..end, "");
            self.cursor_grapheme = prev_idx;
        }
    }

    pub fn delete(&mut self) {
        let cur = self.cursor_grapheme();
        let indices: Vec<(usize, &str)> = self.value.grapheme_indices(true).collect();
        if let Some((start, g)) = indices.get(cur) {
            let end = start + g.len();
            self.value.replace_range(*start..end, "");
        }
    }

    pub fn move_left(&mut self) {
        self.cursor_grapheme = self.cursor_grapheme().saturating_sub(1);
    }

    pub fn move_right(&mut self) {
        let max = self.grapheme_len();
        if self.cursor_grapheme < max {
            self.cursor_grapheme += 1;
        }
    }

    pub fn move_home(&mut self) {
        self.cursor_grapheme = 0;
    }

    pub fn move_end(&mut self) {
        self.cursor_grapheme = self.grapheme_len();
    }

    /// Returns rendered display string and horizontal display-cell offset of the caret.
    pub fn display_and_caret(&self, reveal_secret: bool, ascii_mask: bool) -> (String, usize) {
        let cur = self.cursor_grapheme();
        if self.masked && !reveal_secret {
            let mask_ch = if ascii_mask { '*' } else { '•' };
            let count = self.grapheme_len();
            let s: String = std::iter::repeat_n(mask_ch, count).collect();
            return (s, cur);
        }

        let mut caret_cells = 0usize;
        for (i, g) in self.value.graphemes(true).enumerate() {
            if i >= cur {
                break;
            }
            caret_cells += UnicodeWidthStr::width(g);
        }
        (self.value.clone(), caret_cells)
    }

    /// For multiline fields, computes (line_index, column_cells) of the caret.
    pub fn multiline_caret_pos(&self) -> (usize, usize) {
        let cur = self.cursor_grapheme();
        let mut line = 0usize;
        let mut col = 0usize;
        for (i, g) in self.value.graphemes(true).enumerate() {
            if i >= cur {
                break;
            }
            if g == "\n" {
                line += 1;
                col = 0;
            } else {
                col += UnicodeWidthStr::width(g);
            }
        }
        (line, col)
    }
}
