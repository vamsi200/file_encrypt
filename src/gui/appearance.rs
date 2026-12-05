use super::*;
#[derive(Clone, Copy)]
pub(super) struct Palette {
    pub bg: Color,
    pub panel: Color,
    pub border: Color,
    pub ink: Color,
    pub muted: Color,
    pub enc: Color,
    pub dec: Color,
    pub selection: Color,
    pub stripe: Color,
    pub red: Color,
    pub success: Color,
}

fn rgb(v: u32) -> Color {
    Color::new((v >> 16) as u8, (v >> 8) as u8, v as u8, 255)
}

impl From<Theme> for Palette {
    fn from(t: Theme) -> Self {
        let [bg, panel, border, ink, muted, enc, dec, selection, stripe, red, success] = match t {
            Theme::Nord => [
                0x2e3440, 0x3b4252, 0x4c566a, 0xeceff4, 0xaab4c5, 0x88c0d0, 0xebcb8b, 0x46546b,
                0x363e4e, 0xbf616a, 0xa3be8c,
            ],
            Theme::WarmGraphite => [
                0x1c1b19, 0x262521, 0x45413b, 0xe8e2d8, 0xaaa399, 0xd6ad78, 0xb5a3ce, 0x3f3830,
                0x2b2925, 0xf09b91, 0xa8c59a,
            ],
            Theme::Paper => [
                0xeae7df, 0xf7f4ed, 0xbdb8ac, 0x302e29, 0x716c63, 0x365d83, 0x855c45, 0xd8e0e6,
                0xefebe3, 0xa52f2f, 0x39683e,
            ],
            Theme::Monochrome => [
                0x141414, 0x202020, 0x484848, 0xeeeeee, 0x999999, 0xdedede, 0xb0b0b0, 0x363636,
                0x252525, 0xf09b91, 0xb9d3b2,
            ],
            Theme::Gruvbox => [
                0x282828, 0x32302f, 0x504945, 0xebdbb2, 0xa89984, 0xb8bb26, 0xfabd2f, 0x454333,
                0x383432, 0xfb4934, 0xb8bb26,
            ],
        };
        Self {
            bg: rgb(bg),
            panel: rgb(panel),
            border: rgb(border),
            ink: rgb(ink),
            muted: rgb(muted),
            enc: rgb(enc),
            dec: rgb(dec),
            selection: rgb(selection),
            stripe: rgb(stripe),
            red: rgb(red),
            success: rgb(success),
        }
    }
}

thread_local! {static PALETTE: std::cell::Cell<Palette> = std::cell::Cell::new(Palette::from(Theme::WarmGraphite));}

pub(super) fn set_palette(p: Palette) {
    PALETTE.with(|c| c.set(p));
}

pub(super) fn current_palette() -> Palette {
    PALETTE.with(|c| c.get())
}

pub(super) enum SettingsAction {
    None,
    Save,
    Cancel,
}

pub(super) fn settings_draw(
    d: &mut RaylibDrawHandle,
    font: &Font,
    c: &mut Config,
    error: &str,
) -> SettingsAction {
    let p = current_palette();
    d.draw_rectangle(0, 0, 900, 600, Color::new(0, 0, 0, 180));
    d.draw_rectangle(130, 40, 640, 520, p.bg);
    d.draw_rectangle_lines(130, 40, 640, 520, p.border);
    draw_label(d, font, "Settings", 150, 55, 24, p.ink);
    d.draw_line(150, 90, 750, 90, p.border);
    draw_label(d, font, "Appearance", 150, 102, 17, p.muted);
    for (i, (name, t)) in [
        ("Nord", Theme::Nord),
        ("Graphite", Theme::WarmGraphite),
        ("Paper", Theme::Paper),
        ("Mono", Theme::Monochrome),
        ("Gruvbox", Theme::Gruvbox),
    ]
    .into_iter()
    .enumerate()
    {
        if gui_button(
            d,
            font,
            Rectangle::new(150.0 + i as f32 * 122.0, 128.0, 112.0, 34.0),
            name,
            true,
            c.appearance.theme == t,
        ) {
            c.appearance.theme = t;
        }
    }
    d.draw_line(150, 178, 750, 178, p.border);
    draw_label(d, font, "Key derivation / Argon2id", 150, 190, 19, p.ink);
    for (i, (name, k)) in [
        ("Balanced", KdfConfig::BALANCED),
        ("Strong", KdfConfig::STRONG),
        ("Hardened", KdfConfig::HARDENED),
    ]
    .into_iter()
    .enumerate()
    {
        if gui_button(
            d,
            font,
            Rectangle::new(150.0 + i as f32 * 204.0, 220.0, 192.0, 34.0),
            name,
            true,
            c.kdf == k,
        ) {
            c.kdf = k;
        }
    }
    let profile = if [KdfConfig::BALANCED, KdfConfig::STRONG, KdfConfig::HARDENED].contains(&c.kdf)
    {
        "Preset / adjust to customize"
    } else {
        "Custom"
    };
    draw_label(d, font, profile, 150, 263, 14, p.muted);
    for (i, (name, value, step, min, max, unit)) in [
        (
            "Memory",
            &mut c.kdf.memory_cost,
            65536,
            65536,
            2097152,
            "MiB",
        ),
        ("Iterations", &mut c.kdf.iterations, 1, 3, 20, ""),
        ("Parallelism", &mut c.kdf.parallelism, 1, 1, 8, "lanes"),
    ]
    .into_iter()
    .enumerate()
    {
        let y = 288.0 + i as f32 * 38.0;
        draw_label(d, font, name, 150, y as i32 + 7, 17, p.ink);
        if gui_button(
            d,
            font,
            Rectangle::new(460.0, y, 36.0, 30.0),
            "-",
            *value > min,
            false,
        ) {
            *value = value.saturating_sub(step).max(min);
        }
        let n = if i == 0 { *value / 1024 } else { *value };
        gui_center(
            d,
            font,
            &format!("{n} {unit}"),
            Rectangle::new(496.0, y, 218.0, 30.0),
            17,
            p.ink,
        );
        if gui_button(
            d,
            font,
            Rectangle::new(714.0, y, 36.0, 30.0),
            "+",
            *value < max,
            false,
        ) {
            *value = value.saturating_add(step).min(max);
        }
    }
    draw_label(
        d,
        font,
        "Key length: 32 bytes (fixed)",
        150,
        407,
        15,
        p.muted,
    );
    draw_label(
        d,
        font,
        "New files use these settings; decryption reads the header.",
        150,
        431,
        14,
        p.muted,
    );
    if !error.is_empty() {
        draw_label(
            d,
            font,
            &gui_fit(font, error, 14.0, 600.0),
            150,
            457,
            14,
            p.red,
        );
    } else if c.kdf.memory_cost >= 1048576 {
        draw_label(
            d,
            font,
            "High memory use on low-memory systems.",
            150,
            457,
            14,
            p.red,
        );
    }
    if gui_button(
        d,
        font,
        Rectangle::new(150.0, 500.0, 192.0, 36.0),
        "Reset defaults",
        true,
        false,
    ) {
        *c = Config::default();
    }
    if gui_button(
        d,
        font,
        Rectangle::new(354.0, 500.0, 192.0, 36.0),
        "Cancel",
        true,
        false,
    ) {
        return SettingsAction::Cancel;
    }
    if gui_button(
        d,
        font,
        Rectangle::new(558.0, 500.0, 192.0, 36.0),
        "Save",
        true,
        true,
    ) {
        return SettingsAction::Save;
    }
    SettingsAction::None
}
