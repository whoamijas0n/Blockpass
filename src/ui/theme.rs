use clap::ValueEnum;
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::BorderType;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum ThemeMode {
    #[default]
    Auto,
    Dark,
    Light,
}

impl ThemeMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Ámbar Auto (terminal)",
            Self::Dark => "Ámbar Oscuro",
            Self::Light => "Ámbar Claro",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Auto => Self::Dark,
            Self::Dark => Self::Light,
            Self::Light => Self::Auto,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ColorCapability {
    TrueColor,
    Ansi256,
    Ansi16,
}

fn detect_color_capability() -> ColorCapability {
    if let Ok(ct) = std::env::var("COLORTERM") {
        let low = ct.to_ascii_lowercase();
        if low.contains("truecolor") || low.contains("24bit") {
            return ColorCapability::TrueColor;
        }
    }
    if let Ok(term) = std::env::var("TERM") {
        let low = term.to_ascii_lowercase();
        if low.contains("256color") || low.contains("kitty") || low.contains("alacritty")
            || low.contains("foot") || low.contains("wezterm") || low.contains("ghostty")
        {
            return ColorCapability::Ansi256;
        }
    }
    ColorCapability::Ansi16
}

#[derive(Debug, Clone, Copy)]
pub struct Glyphs {
    pub ascii: bool,
    pub dot_active: &'static str,
    pub dot_inactive: &'static str,
    pub pointer: &'static str,
    pub favorite: &'static str,
    pub check: &'static str,
    pub cross: &'static str,
    pub warn: &'static str,
    pub bar_fill: &'static str,
    pub bar_empty: &'static str,
    pub sep_h: &'static str,
    pub lock: &'static str,
}

impl Glyphs {
    pub fn new(ascii: bool) -> Self {
        if ascii {
            Self {
                ascii: true,
                dot_active: "*",
                dot_inactive: "o",
                pointer: ">",
                favorite: "*",
                check: "OK",
                cross: "ERR",
                warn: "!",
                bar_fill: "#",
                bar_empty: "-",
                sep_h: "-",
                lock: "[LOCK]",
            }
        } else {
            Self {
                ascii: false,
                dot_active: "●",
                dot_inactive: "○",
                pointer: "▸",
                favorite: "◆",
                check: "✓",
                cross: "✗",
                warn: "⚠",
                bar_fill: "█",
                bar_empty: "░",
                sep_h: "─",
                lock: "◆",
            }
        }
    }

    pub fn border_inactive(self) -> BorderType {
        if self.ascii {
            BorderType::Plain
        } else {
            BorderType::Rounded
        }
    }

    pub fn border_active(self) -> BorderType {
        if self.ascii {
            BorderType::Double
        } else {
            BorderType::Thick
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub monochrome: bool,
    pub bg: Color,
    pub surface: Color,
    pub fg: Color,
    pub muted: Color,
    pub accent: Color,
    pub accent_secondary: Color,
    pub success: Color,
    pub warning: Color,
    pub error: Color,
    pub border_inactive: Color,
    pub border_active: Color,
    pub selection_bg: Color,
    pub selection_fg: Color,
}

impl Palette {
    /// Resolves warm Yellow / Orange / Amber semantic palette honoring `NO_COLOR` FIRST.
    pub fn resolve(mode: ThemeMode, force_no_color: bool) -> Self {
        let env_no_color = std::env::var("NO_COLOR").is_ok_and(|v| !v.is_empty());
        if force_no_color || env_no_color {
            return Self::monochrome();
        }

        let cap = detect_color_capability();

        match (mode, cap) {
            // Auto (transparent background, warm Amber/Orange/Yellow foregrounds)
            (ThemeMode::Auto, ColorCapability::TrueColor) => Self {
                monochrome: false,
                bg: Color::Reset,
                surface: Color::Reset,
                fg: Color::Reset,
                muted: Color::Rgb(166, 144, 114),            // warm sand
                accent: Color::Rgb(255, 196, 61),            // golden amber
                accent_secondary: Color::Rgb(255, 134, 41),  // vivid warm orange
                success: Color::Rgb(136, 219, 132),          // warm emerald (distinct from amber)
                warning: Color::Rgb(255, 220, 82),           // bright yellow
                error: Color::Rgb(252, 98, 84),              // warm coral-red
                border_inactive: Color::Rgb(128, 92, 48),    // muted bronze-amber
                border_active: Color::Rgb(245, 158, 11),     // rich amber
                selection_bg: Color::Rgb(235, 132, 24),      // deep burnt orange
                selection_fg: Color::Rgb(20, 12, 4),         // dark espresso text
            },
            (ThemeMode::Auto, ColorCapability::Ansi256) => Self {
                monochrome: false,
                bg: Color::Reset,
                surface: Color::Reset,
                fg: Color::Reset,
                muted: Color::Indexed(137),
                accent: Color::Indexed(220),                 // gold yellow
                accent_secondary: Color::Indexed(208),       // orange
                success: Color::Indexed(114),
                warning: Color::Indexed(227),                // bright yellow
                error: Color::Indexed(203),
                border_inactive: Color::Indexed(94),         // bronze
                border_active: Color::Indexed(214),          // amber
                selection_bg: Color::Indexed(172),           // burnt amber
                selection_fg: Color::Black,
            },
            (ThemeMode::Auto, ColorCapability::Ansi16) => Self {
                monochrome: false,
                bg: Color::Reset,
                surface: Color::Reset,
                fg: Color::Reset,
                muted: Color::DarkGray,
                accent: Color::LightYellow,
                accent_secondary: Color::Yellow,
                success: Color::Green,
                warning: Color::LightYellow,
                error: Color::Red,
                border_inactive: Color::DarkGray,
                border_active: Color::Yellow,
                selection_bg: Color::Yellow,
                selection_fg: Color::Black,
            },

            // Dark (Obsidian Amber: warm charcoal bg + gold/orange/amber highlights)
            (ThemeMode::Dark, ColorCapability::TrueColor) => Self {
                monochrome: false,
                bg: Color::Rgb(19, 14, 10),                  // deep warm obsidian
                surface: Color::Rgb(30, 22, 16),             // elevated espresso
                fg: Color::Rgb(252, 241, 222),               // warm cream
                muted: Color::Rgb(168, 144, 114),            // warm taupe
                accent: Color::Rgb(255, 204, 68),            // glowing gold-yellow
                accent_secondary: Color::Rgb(255, 132, 36),  // sunset orange
                success: Color::Rgb(134, 218, 136),          // warm green
                warning: Color::Rgb(255, 218, 78),           // golden yellow
                error: Color::Rgb(248, 102, 86),             // warm vermilion
                border_inactive: Color::Rgb(96, 68, 38),     // dark bronze
                border_active: Color::Rgb(245, 158, 11),     // rich amber
                selection_bg: Color::Rgb(88, 50, 14),        // deep amber glow
                selection_fg: Color::Rgb(255, 228, 132),     // bright yellow text
            },
            (ThemeMode::Dark, ColorCapability::Ansi256) => Self {
                monochrome: false,
                bg: Color::Indexed(233),
                surface: Color::Indexed(235),
                fg: Color::Indexed(230),
                muted: Color::Indexed(137),
                accent: Color::Indexed(220),
                accent_secondary: Color::Indexed(208),
                success: Color::Indexed(114),
                warning: Color::Indexed(227),
                error: Color::Indexed(203),
                border_inactive: Color::Indexed(94),
                border_active: Color::Indexed(214),
                selection_bg: Color::Indexed(130),
                selection_fg: Color::Indexed(229),
            },
            (ThemeMode::Dark, ColorCapability::Ansi16) => Self {
                monochrome: false,
                bg: Color::Black,
                surface: Color::Black,
                fg: Color::White,
                muted: Color::DarkGray,
                accent: Color::LightYellow,
                accent_secondary: Color::Yellow,
                success: Color::Green,
                warning: Color::LightYellow,
                error: Color::Red,
                border_inactive: Color::DarkGray,
                border_active: Color::Yellow,
                selection_bg: Color::Yellow,
                selection_fg: Color::Black,
            },

            // Light (Warm Parchment + Deep Burnt Amber & Orange for strong contrast)
            (ThemeMode::Light, ColorCapability::TrueColor) => Self {
                monochrome: false,
                bg: Color::Rgb(253, 248, 238),               // warm ivory
                surface: Color::Rgb(246, 236, 218),          // soft parchment
                fg: Color::Rgb(38, 24, 12),                  // deep espresso
                muted: Color::Rgb(126, 96, 62),              // warm umber
                accent: Color::Rgb(184, 88, 0),              // deep burnt amber
                accent_secondary: Color::Rgb(208, 76, 0),    // vivid burnt orange
                success: Color::Rgb(24, 126, 58),            // forest green
                warning: Color::Rgb(166, 98, 0),             // dark ochre
                error: Color::Rgb(188, 36, 36),              // crimson
                border_inactive: Color::Rgb(206, 182, 148),  // sandstone
                border_active: Color::Rgb(196, 104, 8),      // rich amber
                selection_bg: Color::Rgb(252, 216, 136),     // warm honey gold
                selection_fg: Color::Rgb(38, 22, 6),         // espresso
            },
            (ThemeMode::Light, ColorCapability::Ansi256) => Self {
                monochrome: false,
                bg: Color::Indexed(230),
                surface: Color::Indexed(223),
                fg: Color::Indexed(52),
                muted: Color::Indexed(130),
                accent: Color::Indexed(166),
                accent_secondary: Color::Indexed(202),
                success: Color::Indexed(28),
                warning: Color::Indexed(136),
                error: Color::Indexed(160),
                border_inactive: Color::Indexed(180),
                border_active: Color::Indexed(172),
                selection_bg: Color::Indexed(222),
                selection_fg: Color::Black,
            },
            (ThemeMode::Light, ColorCapability::Ansi16) => Self {
                monochrome: false,
                bg: Color::White,
                surface: Color::White,
                fg: Color::Black,
                muted: Color::DarkGray,
                accent: Color::Yellow,
                accent_secondary: Color::Red,
                success: Color::Green,
                warning: Color::Yellow,
                error: Color::Red,
                border_inactive: Color::Gray,
                border_active: Color::Yellow,
                selection_bg: Color::Yellow,
                selection_fg: Color::Black,
            },
        }
    }

    pub fn monochrome() -> Self {
        Self {
            monochrome: true,
            bg: Color::Reset,
            surface: Color::Reset,
            fg: Color::Reset,
            muted: Color::Reset,
            accent: Color::Reset,
            accent_secondary: Color::Reset,
            success: Color::Reset,
            warning: Color::Reset,
            error: Color::Reset,
            border_inactive: Color::Reset,
            border_active: Color::Reset,
            selection_bg: Color::Reset,
            selection_fg: Color::Reset,
        }
    }

    pub fn base(&self) -> Style {
        Style::default().fg(self.fg).bg(self.bg)
    }

    pub fn surface(&self) -> Style {
        Style::default().fg(self.fg).bg(self.surface)
    }

    pub fn muted(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::DIM)
        } else {
            Style::default().fg(self.muted)
        }
    }

    pub fn title_active(&self) -> Style {
        Style::default()
            .fg(self.accent)
            .add_modifier(Modifier::BOLD)
    }

    pub fn accent_secondary(&self) -> Style {
        Style::default()
            .fg(self.accent_secondary)
            .add_modifier(Modifier::BOLD)
    }

    pub fn title_inactive(&self) -> Style {
        Style::default().fg(self.muted)
    }

    pub fn border_active(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(self.border_active)
        }
    }

    pub fn border_inactive(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::DIM)
        } else {
            Style::default().fg(self.border_inactive)
        }
    }

    pub fn selected_row(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default()
                .bg(self.selection_bg)
                .fg(self.selection_fg)
                .add_modifier(Modifier::BOLD)
        }
    }

    pub fn input_focused(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
        } else {
            Style::default()
                .fg(self.fg)
                .bg(self.surface)
                .add_modifier(Modifier::BOLD)
        }
    }

    pub fn success(&self) -> Style {
        Style::default()
            .fg(self.success)
            .add_modifier(Modifier::BOLD)
    }

    pub fn warning(&self) -> Style {
        Style::default()
            .fg(self.warning)
            .add_modifier(Modifier::BOLD)
    }

    pub fn error(&self) -> Style {
        Style::default()
            .fg(self.error)
            .add_modifier(Modifier::BOLD)
    }

    pub fn key_hint(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
        } else {
            Style::default()
                .fg(self.accent_secondary)
                .add_modifier(Modifier::BOLD)
        }
    }
}

pub fn render_bar(ratio: f64, width: usize, glyphs: Glyphs) -> String {
    let clamped = ratio.clamp(0.0, 1.0);
    let filled = ((clamped * width as f64).round() as usize).min(width);
    let empty = width.saturating_sub(filled);
    format!(
        "[{}{}]",
        glyphs.bar_fill.repeat(filled),
        glyphs.bar_empty.repeat(empty)
    )
}
