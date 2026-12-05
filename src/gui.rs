use super::*;
use crate::config::{Config, KdfConfig, Theme};
mod appearance;
use appearance::*;
use raylib::prelude::*;
use std::collections::HashSet;
use std::sync::mpsc::{self, Receiver};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Encrypt,
    Decrypt,
}

struct QueueEntry {
    path: PathBuf,
    status: String,
    size: u64,
    modified: Option<std::time::SystemTime>,
    readonly: bool,
}

enum GuiEvent {
    Status(usize, String),
    Finished(String),
}

fn draw_label(
    d: &mut RaylibDrawHandle,
    font: &Font,
    text: &str,
    x: i32,
    y: i32,
    size: i32,
    color: Color,
) {
    d.draw_text_ex(
        font,
        text,
        Vector2::new(x as f32, y as f32),
        size as f32,
        1.0,
        color,
    );
}

fn gui_button(
    d: &mut RaylibDrawHandle,
    font: &Font,
    rect: Rectangle,
    text: &str,
    enabled: bool,
    active: bool,
) -> bool {
    let p = current_palette();
    let hover = enabled && rect.check_collision_point_rec(d.get_mouse_position());
    let pressed = hover && d.is_mouse_button_down(MouseButton::MOUSE_BUTTON_LEFT);
    let bg = if active && enabled {
        p.selection
    } else if pressed {
        p.border
    } else if hover {
        p.selection
    } else {
        p.panel
    };
    d.draw_rectangle_rec(rect, bg);
    d.draw_rectangle_lines_ex(
        rect,
        1.0,
        if active && enabled { p.muted } else { p.border },
    );
    let size = if font.measure_text(text, 17.0, 1.0).x > rect.width - 12.0 {
        15
    } else {
        17
    };
    let m = font.measure_text(text, size as f32, 1.0);
    draw_label(
        d,
        font,
        text,
        (rect.x + (rect.width - m.x) / 2.0) as i32,
        (rect.y + (rect.height - m.y) / 2.0) as i32,
        size,
        if enabled { p.ink } else { p.muted },
    );
    hover && d.is_mouse_button_pressed(MouseButton::MOUSE_BUTTON_LEFT)
}

fn gui_matches(path: &Path, operation: Operation) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| match operation {
            Operation::Encrypt => !name.ends_with(".enc"),
            Operation::Decrypt => {
                name.ends_with(".enc")
                    && !matches!(name.strip_suffix(".enc"), Some("" | "." | ".."))
            }
        })
}

// A bounded producer: at most eight batches wait for the GUI.
const SCAN_BATCH: usize = 128;
const SCAN_BUDGET: usize = 4;

enum ScanInput {
    Files(Vec<PathBuf>),
    Directory(PathBuf, usize),
}

enum ScanEvent {
    Batch(Vec<QueueEntry>),
    Finished { rejected: usize, cancelled: bool },
}

struct ScanJob {
    rx: Receiver<ScanEvent>,
    cancel: Arc<AtomicBool>,
    added: usize,
    duplicates: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GuiState {
    Idle,
    Finding,
    Scanning,
    Confirming,
    Processing,
    Settings,
}

fn gui_scan(input: ScanInput, operation: Operation) -> ScanJob {
    let (tx, rx) = mpsc::sync_channel(8);
    let cancel = Arc::new(AtomicBool::new(false));
    let stop = Arc::clone(&cancel);
    std::thread::spawn(move || {
        let mut rejected = 0usize;
        let mut walk_errors = 0usize;
        let mut batch = Vec::with_capacity(SCAN_BATCH);
        {
            let mut visit = |input: PathBuf, canonical_root: bool| -> bool {
                if stop.load(Ordering::Relaxed) {
                    return false;
                }
                if !gui_matches(&input, operation) {
                    rejected += 1;
                    return true;
                }
                // WalkDir starts at a canonical root and does not follow symlinks.
                // Explicit picker paths still need canonicalization.
                let path = if canonical_root {
                    input
                } else {
                    match input.canonicalize() {
                        Ok(p) => p,
                        Err(_) => {
                            rejected += 1;
                            return true;
                        }
                    }
                };
                if !gui_allowed(&path) || !gui_matches(&path, operation) || path.to_str().is_none()
                {
                    rejected += 1;
                    return true;
                }
                let meta = match fs::symlink_metadata(&path) {
                    Ok(m) if m.is_file() => m,
                    _ => {
                        rejected += 1;
                        return true;
                    }
                };
                batch.push(QueueEntry {
                    path,
                    status: "Ready".into(),
                    size: meta.len(),
                    modified: meta.modified().ok(),
                    readonly: meta.permissions().readonly(),
                });
                if batch.len() == SCAN_BATCH {
                    return tx
                        .send(ScanEvent::Batch(std::mem::replace(
                            &mut batch,
                            Vec::with_capacity(SCAN_BATCH),
                        )))
                        .is_ok();
                }
                true
            };
            match input {
                ScanInput::Files(paths) => {
                    for path in paths {
                        if !visit(path, false) {
                            break;
                        }
                    }
                }
                ScanInput::Directory(root, depth) => match root.canonicalize() {
                    Ok(root) if !validate_directory_access(&root) && root.is_dir() => {
                        for entry in WalkDir::new(root)
                            .follow_links(false)
                            .max_open(32)
                            .max_depth(if depth == 0 { usize::MAX } else { depth })
                        {
                            if stop.load(Ordering::Relaxed) {
                                break;
                            }
                            match entry {
                                Ok(e) if e.file_type().is_file() => {
                                    if !visit(e.into_path(), true) {
                                        break;
                                    }
                                }
                                Err(_) => walk_errors += 1,
                                _ => {}
                            }
                        }
                    }
                    _ => {
                        walk_errors += 1;
                    }
                },
            }
        }
        if !batch.is_empty() && tx.send(ScanEvent::Batch(batch)).is_err() {
            return;
        }
        let _ = tx.send(ScanEvent::Finished {
            rejected: rejected + walk_errors,
            cancelled: stop.load(Ordering::Relaxed),
        });
    });
    ScanJob {
        rx,
        cancel,
        added: 0,
        duplicates: 0,
    }
}

// The terminal is only a display/input transport. Selected paths use a private file.
const TERM_ROWS: u16 = 24;
const TERM_COLS: u16 = 88;
struct FinderJob {
    rx: Receiver<io::Result<Vec<PathBuf>>>,
    output: Receiver<Vec<u8>>,
    input: mpsc::SyncSender<Vec<u8>>,
    cancel: Arc<AtomicBool>,
    parser: vt100::Parser,
}
impl Drop for FinderJob {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}
fn finder_start(root: PathBuf, operation: Operation) -> FinderJob {
    let (tx, rx) = mpsc::sync_channel(1);
    let (out_tx, output) = mpsc::sync_channel(16);
    let (input, in_rx) = mpsc::sync_channel::<Vec<u8>>(64);
    let cancel = Arc::new(AtomicBool::new(false));
    let stop = cancel.clone();
    std::thread::spawn(move || {
        let result = (|| -> Result<Vec<PathBuf>, Box<dyn Error>> {
            use portable_pty::{native_pty_system, CommandBuilder, PtySize};
            use std::os::unix::ffi::OsStringExt;
            let root = root.canonicalize()?;
            if !root.is_dir() || validate_directory_access(&root) {
                return Err(io::Error::other("Invalid or restricted search directory").into());
            }
            let temp = tempfile::tempdir()?;
            let result_path = temp.path().join("selection");
            let pair = native_pty_system().openpty(PtySize { rows: TERM_ROWS, cols: TERM_COLS, pixel_width: 792, pixel_height: 432 })?;
            let mut reader = pair.master.try_clone_reader()?;
            let mut writer = pair.master.take_writer()?;
            // Positional arguments keep paths out of shell source. The shell runs a
            // foreground pipeline in the PTY session; output never enters the parser.
            let mut cmd = CommandBuilder::new("bash");
            cmd.arg("--noprofile"); cmd.arg("--norc"); cmd.arg("-c");
            cmd.arg(r#"
            command -v fd >/dev/null && command -v fzf >/dev/null || exit 127
            if [ "$3" = encrypt ]; then
                fd --type f --absolute-path --print0 --exclude '*.enc' . "$1" 2>/dev/null
            else
                fd --type f --absolute-path --print0 --extension enc . "$1" 2>/dev/null
            fi | fzf --multi --read0 --print0 --layout=reverse --border=none --no-mouse --prompt='Files> ' > "$2"
            "#);
            cmd.arg("file-encrypt-picker"); cmd.arg(root.as_os_str()); cmd.arg(result_path.as_os_str());
            cmd.arg(if operation == Operation::Encrypt { "encrypt" } else { "decrypt" });
            cmd.env("TERM", "xterm-256color");
            cmd.env_remove("FZF_DEFAULT_OPTS"); cmd.env_remove("FZF_DEFAULT_OPTS_FILE");
            cmd.env_remove("BASH_ENV");
            if stop.load(Ordering::Relaxed) { return Ok(Vec::new()); }
            let mut child = pair.slave.spawn_command(cmd)?;
            drop(pair.slave);
            // On Unix portable-pty starts a new session. Kill the entire process
            // group on cancel, including fd, bash and fzf.
            let pid = child.process_id();
            let kill_group = || {
                if let Some(pid) = pid {
                    if pid > 1 {
                        let _ = std::process::Command::new("kill").args(["-KILL", "--", &format!("-{pid}")]).status();
                    }
                }
            };
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                loop { match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => if out_tx.send(buf[..n].to_vec()).is_err() { break; },
                } }
            });
            std::thread::spawn(move || {
                while let Ok(bytes) = in_rx.recv() {
                    if writer.write_all(&bytes).and_then(|_| writer.flush()).is_err() { break; }
                }
            });
            let exit = loop {
                if stop.load(Ordering::Relaxed) {
                    kill_group(); let _ = child.kill(); let _ = child.wait();
                    return Ok(Vec::new());
                }
                match child.try_wait() {
                    Ok(Some(exit)) => break exit,
                    Ok(None) => std::thread::sleep(time::Duration::from_millis(15)),
                    Err(e) => { kill_group(); let _ = child.kill(); let _ = child.wait(); return Err(e.into()); }
                }
            };
            drop(pair.master);
            match exit.exit_code() {
                0 => {}, 1 | 130 => return Ok(Vec::new()),
                127 => return Err(io::Error::other("Install fd and fzf first").into()),
                n => return Err(io::Error::other(format!("fzf exited with code {n}")).into()),
            }
            Ok(fs::read(result_path)?.split(|&b| b == 0).filter(|b| !b.is_empty())
                .map(|b| PathBuf::from(std::ffi::OsString::from_vec(b.to_vec())))
                .filter(|p| gui_matches(p, operation)).collect())
        })().map_err(|e| io::Error::other(e.to_string()));
        let _ = tx.send(result);
    });
    FinderJob {
        rx,
        output,
        input,
        cancel,
        parser: vt100::Parser::new(
            std::num::NonZeroU16::new(TERM_ROWS).unwrap(),
            std::num::NonZeroU16::new(TERM_COLS).unwrap(),
            0,
        ),
    }
}

fn finder_input(rl: &mut RaylibHandle, job: &FinderJob) {
    let mut bytes = Vec::new();
    let ctrl = rl.is_key_down(KeyboardKey::KEY_LEFT_CONTROL)
        || rl.is_key_down(KeyboardKey::KEY_RIGHT_CONTROL);
    if rl.is_key_pressed(KeyboardKey::KEY_ESCAPE) || (ctrl && rl.is_key_pressed(KeyboardKey::KEY_C))
    {
        job.cancel.store(true, Ordering::Relaxed);
        return;
    }
    for (key, seq) in [
        (KeyboardKey::KEY_UP, &b"\x1b[A"[..]),
        (KeyboardKey::KEY_DOWN, &b"\x1b[B"[..]),
        (KeyboardKey::KEY_LEFT, &b"\x1b[D"[..]),
        (KeyboardKey::KEY_RIGHT, &b"\x1b[C"[..]),
        (KeyboardKey::KEY_ENTER, &b"\r"[..]),
        (KeyboardKey::KEY_TAB, &b"\t"[..]),
        (KeyboardKey::KEY_BACKSPACE, &b"\x7f"[..]),
        (KeyboardKey::KEY_DELETE, &b"\x1b[3~"[..]),
        (KeyboardKey::KEY_HOME, &b"\x1b[H"[..]),
        (KeyboardKey::KEY_END, &b"\x1b[F"[..]),
        (KeyboardKey::KEY_PAGE_UP, &b"\x1b[5~"[..]),
        (KeyboardKey::KEY_PAGE_DOWN, &b"\x1b[6~"[..]),
    ] {
        if rl.is_key_pressed(key) {
            bytes.extend_from_slice(seq);
        }
    }
    if ctrl {
        for (key, b) in [
            (KeyboardKey::KEY_U, 21),
            (KeyboardKey::KEY_W, 23),
            (KeyboardKey::KEY_A, 1),
            (KeyboardKey::KEY_E, 5),
            (KeyboardKey::KEY_N, 14),
            (KeyboardKey::KEY_P, 16),
        ] {
            if rl.is_key_pressed(key) {
                bytes.push(b);
            }
        }
    }
    while let Some(c) = rl.get_char_pressed() {
        if !ctrl && !c.is_control() {
            let mut buf = [0; 4];
            bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
    }
    if !bytes.is_empty() {
        let _ = job.input.try_send(bytes);
    }
}

fn terminal_color(c: vt100::Color, default: Color) -> Color {
    match c {
        vt100::Color::Default => default,
        vt100::Color::Rgb(r, g, b) => Color::new(r, g, b, 255),
        vt100::Color::Idx(i) => {
            const ANSI: [(u8, u8, u8); 16] = [
                (19, 20, 24),
                (220, 85, 85),
                (135, 200, 150),
                (225, 190, 100),
                (129, 176, 255),
                (194, 158, 255),
                (100, 200, 205),
                (210, 210, 220),
                (115, 117, 130),
                (255, 125, 125),
                (170, 240, 180),
                (255, 220, 130),
                (160, 200, 255),
                (220, 185, 255),
                (145, 235, 235),
                (245, 245, 250),
            ];
            let (r, g, b) = if i < 16 {
                ANSI[i as usize]
            } else if i < 232 {
                let n = i - 16;
                let levels = [0, 95, 135, 175, 215, 255];
                (
                    levels[(n / 36) as usize],
                    levels[((n / 6) % 6) as usize],
                    levels[(n % 6) as usize],
                )
            } else {
                let v = 8 + (i - 232) * 10;
                (v, v, v)
            };
            Color::new(r, g, b, 255)
        }
    }
}

fn finder_draw(d: &mut RaylibDrawHandle, font: &Font, job: &FinderJob, accent: Color) {
    let p = current_palette();
    let bg = p.bg;
    let ink = p.ink;
    d.draw_rectangle(0, 0, 900, 600, Color::new(0, 0, 0, 190));
    d.draw_rectangle(40, 40, 820, 520, bg);
    d.draw_rectangle_lines(40, 40, 820, 520, accent);
    draw_label(d, font, "Find files", 54, 52, 20, ink);
    if gui_button(
        d,
        font,
        Rectangle::new(754.0, 48.0, 92.0, 28.0),
        "Cancel",
        true,
        false,
    ) {
        job.cancel.store(true, Ordering::Relaxed);
    }
    d.draw_line(54, 84, 846, 84, accent);
    let screen = job.parser.screen();
    let cell_w = 9;
    let cell_h = 18;
    let mut sc = d.begin_scissor_mode(54, 90, 792, 432);

    for row in 0..TERM_ROWS {
        for col in 0..TERM_COLS {
            if let Some(cell) = screen.cell(row, col) {
                let x = 54 + col as i32 * cell_w;
                let y = 90 + row as i32 * cell_h;
                let mut fg = terminal_color(cell.fgcolor(), ink);
                let mut back = terminal_color(cell.bgcolor(), bg);
                if cell.inverse() {
                    std::mem::swap(&mut fg, &mut back);
                }
                if back != bg {
                    sc.draw_rectangle(x, y, cell_w, cell_h, back);
                }
                if cell.has_contents() {
                    sc.draw_text_ex(
                        font,
                        &cell.contents(),
                        Vector2::new(x as f32, y as f32),
                        16.0,
                        0.0,
                        fg,
                    );
                }
            }
        }
    }
    if !screen.hide_cursor() {
        let (r, c) = screen.cursor_position();
        sc.draw_rectangle(
            54 + c as i32 * cell_w,
            90 + r as i32 * cell_h + 16,
            cell_w,
            2,
            accent,
        );
    }
    drop(sc);
    draw_label(
        d,
        font,
        "Tab: select   Enter: add   Esc: cancel",
        54,
        536,
        15,
        ink,
    );
}

fn gui_metadata(
    d: &mut RaylibDrawHandle,
    font: &Font,
    entry: Option<&QueueEntry>,
    ink: Color,
    muted: Color,
) {
    draw_label(d, font, "File details", 626, 166, 19, ink);
    let Some(e) = entry else {
        gui_center(
            d,
            font,
            "Select a file",
            Rectangle::new(626.0, 230.0, 234.0, 24.0),
            17,
            muted,
        );
        return;
    };
    let name = e.path.file_name().unwrap_or_default().to_string_lossy();
    let parent = e.path.parent().unwrap_or(Path::new("")).to_string_lossy();
    let modified = e
        .modified
        .and_then(|t| t.elapsed().ok())
        .map(|a| {
            let secs = a.as_secs();
            if secs < 60 {
                "Just now".to_owned()
            } else if secs < 3600 {
                format!("{} min ago", secs / 60)
            } else if secs < 86400 {
                format!("{} h ago", secs / 3600)
            } else {
                format!("{} days ago", secs / 86400)
            }
        })
        .unwrap_or_else(|| "Unknown".into());
    let values = [
        ("Name", name.into_owned()),
        ("Directory", parent.into_owned()),
        ("Size", format!("{} bytes", e.size)),
        ("Modified", modified),
        (
            "Access",
            if e.readonly {
                "Read-only".into()
            } else {
                "Not read-only".into()
            },
        ),
    ];
    for (i, (label, value)) in values.iter().enumerate() {
        let y = 192 + i as i32 * 31;
        draw_label(d, font, label, 626, y, 12, muted);
        draw_label(
            d,
            font,
            &gui_fit(font, value, 15.0, 234.0),
            626,
            y + 13,
            15,
            ink,
        );
    }
}

fn gui_fit(font: &Font, text: &str, size: f32, width: f32) -> String {
    if font.measure_text(text, size, 1.0).x <= width {
        return text.to_owned();
    }
    let mut boundaries: Vec<usize> = text.char_indices().map(|(i, _)| i).collect();
    boundaries.push(text.len());
    let mut lo = 0usize;
    let mut hi = boundaries.len() - 1;
    while lo < hi {
        let mid = lo + (hi - lo + 1) / 2;
        let candidate = format!("{}...", &text[..boundaries[mid]]);
        if font.measure_text(&candidate, size, 1.0).x <= width {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    format!("{}...", &text[..boundaries[lo]])
}

fn gui_center(
    d: &mut RaylibDrawHandle,
    font: &Font,
    text: &str,
    rect: Rectangle,
    size: i32,
    color: Color,
) {
    let m = font.measure_text(text, size as f32, 1.0);
    draw_label(
        d,
        font,
        text,
        (rect.x + (rect.width - m.x) / 2.0).round() as i32,
        (rect.y + (rect.height - m.y) / 2.0).round() as i32,
        size,
        color,
    );
}

fn gui_animation(
    d: &mut RaylibDrawHandle,
    font: &Font,
    t: f64,
    busy: bool,
    operation: Operation,
    accent: Color,
) {
    if !busy {
        return;
    }
    let p = current_palette();
    let x = 695;
    let y = 178;
    let w = 96;
    let h = 122;
    let fold = 24;
    let phase = (t * 0.45).rem_euclid(1.0) as f32;
    let wave = (if operation == Operation::Encrypt {
        phase
    } else {
        1.0 - phase
    }) * 12.0
        - 2.0;
    for (cx, cy, dx, dy) in [
        (656, 166, 1, 1),
        (830, 166, -1, 1),
        (656, 312, 1, -1),
        (830, 312, -1, -1),
    ] {
        d.draw_line(cx, cy, cx + dx * 14, cy, p.border);
        d.draw_line(cx, cy, cx, cy + dy * 14, p.border);
    }
    d.draw_rectangle(x, y, w - fold, fold, p.bg);
    d.draw_rectangle(x, y + fold, w, h - fold, p.bg);
    d.draw_triangle(
        Vector2::new((x + w - fold) as f32, y as f32),
        Vector2::new((x + w - fold) as f32, (y + fold) as f32),
        Vector2::new((x + w) as f32, (y + fold) as f32),
        p.bg,
    );
    for (a, b, c, e) in [
        (x, y, x + w - fold, y),
        (x + w - fold, y, x + w, y + fold),
        (x + w, y + fold, x + w, y + h),
        (x + w, y + h, x, y + h),
        (x, y + h, x, y),
        (x + w - fold, y, x + w - fold, y + fold),
        (x + w - fold, y + fold, x + w, y + fold),
    ] {
        d.draw_line(a, b, c, e, p.muted);
    }
    let gx = x + (w - 69) / 2;
    let gy = y + fold + (h - fold - 69) / 2;
    for r in 0..8 {
        for c in 0..8 {
            let z = (1.0 - (r as f32 + c as f32 * 0.035 - wave).abs() / 2.5).clamp(0.0, 1.0);
            d.draw_rectangle(
                gx + c * 9,
                gy + r * 9,
                6,
                6,
                Color::new(accent.r, accent.g, accent.b, (35.0 + z * z * 220.0) as u8),
            );
        }
    }
    let sy = (gy as f32 + wave * 9.0 + 3.0).round() as i32;
    if sy >= y + fold + 7 && sy < y + h - 7 {
        for (height, alpha) in [(9, 12), (5, 25), (3, 65), (1, 220)] {
            d.draw_rectangle(
                x + 6,
                sy - height / 2,
                w - 12,
                height,
                Color::new(accent.r, accent.g, accent.b, alpha),
            );
        }
    }
    gui_center(
        d,
        font,
        if operation == Operation::Encrypt {
            "Encrypting files"
        } else {
            "Decrypting files"
        },
        Rectangle::new(626.0, 320.0, 234.0, 24.0),
        16,
        accent,
    );
}

fn gui_allowed(path: &Path) -> bool {
    path.parent().is_some_and(|p| !validate_directory_access(p))
}

fn gui_process_file(
    path: &Path,
    password: &str,
    operation: Operation,
    kdf: KdfConfig,
) -> io::Result<()> {
    let invalid = |msg: &str| io::Error::new(io::ErrorKind::InvalidInput, msg);
    if !gui_matches(path, operation) {
        return Err(invalid("File does not match operation"));
    }

    let path = path.canonicalize()?;

    if !gui_allowed(&path) || !path.is_file() {
        return Err(invalid("Restricted or invalid file"));
    }

    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| invalid("Non-UTF-8 filename"))?;

    let parent = path.parent().ok_or_else(|| invalid("Missing parent"))?;
    let output_name = match operation {
        Operation::Encrypt if !name.ends_with(".enc") => format!("{name}.enc"),
        Operation::Decrypt if name.ends_with(".enc") => {
            name.strip_suffix(".enc").unwrap().to_owned()
        }
        _ => return Err(invalid("File does not match operation")),
    };

    if output_name.is_empty() || output_name == "." || output_name == ".." {
        return Err(invalid("Invalid output name"));
    }

    let destination = parent.join(output_name);
    crypto::process(
        &path,
        &destination,
        password,
        if operation == Operation::Encrypt {
            Some(kdf)
        } else {
            None
        },
    )
}

fn gui_start(
    paths: Vec<(usize, PathBuf)>,
    password: String,
    operation: Operation,
    kdf: KdfConfig,
) -> Receiver<GuiEvent> {
    let (tx, rx) = mpsc::sync_channel(128);

    std::thread::spawn(move || {
        use zeroize::Zeroizing;
        let password = Zeroizing::new(password);
        let authenticate = || -> Result<bool, Box<dyn Error>> {
            if ApplicationDirectoryManager::validate_master_password_file()? {
                return Ok(validate_master_password(&password)?);
            }
            let salt = SaltString::generate(&mut OsRng);
            let hash = Argon2::default()
                .hash_password(password.as_bytes(), &salt)
                .map_err(|e| io::Error::other(e.to_string()))?
                .to_string();
            initialize_application_directory(hash.as_bytes())?;
            Ok(validate_master_password(&password)?)
        };

        match authenticate() {
            Ok(true) => {}
            Ok(false) => {
                let _ = tx.send(GuiEvent::Finished("Incorrect master password".into()));
                return;
            }
            Err(e) => {
                let _ = tx.send(GuiEvent::Finished(format!("Authentication failed: {e}")));
                return;
            }
        }
        let total = paths.len();
        let mut succeeded = 0;
        for (index, path) in paths {
            if tx
                .send(GuiEvent::Status(index, "Processing".into()))
                .is_err()
            {
                return;
            }
            let status = match gui_process_file(&path, &password, operation, kdf) {
                Ok(()) => {
                    succeeded += 1;
                    "Done".into()
                }
                Err(e) => format!("Failed: {e}"),
            };
            let _ = tx.send(GuiEvent::Status(index, status));
        }
        let _ = tx.send(GuiEvent::Finished(format!(
            "Completed: {succeeded}/{total} files successful"
        )));
    });
    rx
}

pub fn run_gui() -> Result<(), Box<dyn Error>> {
    use zeroize::Zeroize;
    let mut config = Config::load()?;
    let mut settings: Option<Config> = None;
    let mut settings_error = String::new();

    let (mut rl, thread) = raylib::init()
        .size(900, 600)
        .title("File Encryption")
        .build();

    let glyphs: String = (0x20u32..=0x7e)
        .chain(0xa0..=0x24f)
        .chain(0x2000..=0x206f)
        .chain(0x2190..=0x21ff)
        .chain(0x2500..=0x259f)
        .chain(0x25a0..=0x25ff)
        .chain(0x2800..=0x28ff)
        .filter_map(char::from_u32)
        .collect();

    let font = rl
        .load_font_ex(
            &thread,
            "src/Iosevka-Nerd-Font-Complete.ttf",
            24,
            Some(&glyphs),
        )
        .map_err(|e| io::Error::other(e.to_string()))?;

    let raw: &ffi::Font = font.as_ref();
    unsafe {
        ffi::SetTextureFilter(
            raw.texture,
            ffi::TextureFilter::TEXTURE_FILTER_BILINEAR as i32,
        );
    }

    rl.set_target_fps(60);
    rl.set_exit_key(None);
    let mut queue: Vec<QueueEntry> = Vec::new();
    let mut known = HashSet::<PathBuf>::new();
    let mut scan: Option<ScanJob> = None;
    let mut finder: Option<FinderJob> = None;
    let find_root = env::var_os("FILE_ENCRYPT_SEARCH_ROOT")
        .or_else(|| env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or(env::current_dir()?);
    let mut operation = Operation::Encrypt;
    let mut password = String::new();
    let mut focused = false;
    let mut selected: Option<usize> = None;
    let mut offset = 0usize;
    let mut depth = 0usize;
    let mut status = String::from("Ready");
    let mut worker: Option<Receiver<GuiEvent>> = None;
    let mut completed = 0usize;
    let mut total = 0usize;
    let mut confirm = false;
    let mut close_pending = false;
    const ROWS: usize = 9;

    loop {
        let theme = settings.as_ref().unwrap_or(&config).appearance.theme;
        let palette = Palette::from(theme);
        set_palette(palette);
        let Palette {
            bg,
            panel,
            ink,
            muted,
            border,
            enc: blue,
            dec: violet,
            red,
            ..
        } = palette;
        if rl.window_should_close() {
            close_pending = true;
        }
        let mut scan_finished = false;
        if let Some(job) = &mut scan {
            if close_pending {
                job.cancel.store(true, Ordering::Relaxed);
            }
            for _ in 0..SCAN_BUDGET {
                match job.rx.try_recv() {
                    Ok(ScanEvent::Batch(entries)) => {
                        for entry in entries {
                            if known.insert(entry.path.clone()) {
                                queue.push(entry);
                                job.added += 1;
                            } else {
                                job.duplicates += 1;
                            }
                        }
                        status = format!("Scanning: {} files added", job.added);
                    }
                    Ok(ScanEvent::Finished {
                        rejected,
                        cancelled,
                    }) => {
                        status = format!(
                            "{}: {} added | {} rejected | {} duplicates",
                            if cancelled {
                                "Scan cancelled"
                            } else {
                                "Scan finished"
                            },
                            job.added,
                            rejected,
                            job.duplicates
                        );
                        scan_finished = true;
                        break;
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        status = "Scan stopped unexpectedly".into();
                        scan_finished = true;
                        break;
                    }
                }
            }
        }
        if scan_finished {
            scan = None;
        }
        let mut finished = false;
        if let Some(rx) = &worker {
            for _ in 0..128 {
                match rx.try_recv() {
                    Ok(GuiEvent::Status(i, s)) => {
                        if let Some(entry) = queue.get_mut(i) {
                            if s != "Processing"
                                && matches!(entry.status.as_str(), "Queued" | "Processing")
                            {
                                completed += 1;
                            }
                            status = format!("{}: {}", entry.path.display(), s);
                            entry.status = s;
                        }
                    }
                    Ok(GuiEvent::Finished(s)) => {
                        status = s;
                        finished = true;
                        break;
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        status = "Worker stopped unexpectedly".into();
                        finished = true;
                        break;
                    }
                }
            }
        }
        if finished {
            worker = None;
            for entry in &mut queue {
                if matches!(entry.status.as_str(), "Queued" | "Processing") {
                    entry.status = "Not run".into();
                }
            }
        }
        if let Some(job) = &mut finder {
            if close_pending {
                job.cancel.store(true, Ordering::Relaxed);
            }
            for _ in 0..16 {
                match job.output.try_recv() {
                    Ok(bytes) => job.parser.process(&bytes),
                    Err(_) => break,
                }
            }
            if !close_pending {
                finder_input(&mut rl, job);
            }
        }
        let picker_result = finder.as_ref().map(|job| job.rx.try_recv());
        match picker_result {
            Some(Ok(result)) => {
                finder = None;
                match result {
                    Ok(paths) if !paths.is_empty() && !close_pending => {
                        completed = 0;
                        total = 0;
                        for entry in &mut queue {
                            entry.status = "Ready".into();
                        }
                        scan = Some(gui_scan(ScanInput::Files(paths), operation));
                        status = "Adding selected files...".into();
                    }
                    Ok(_) => {
                        status = "No files selected".into();
                    }
                    Err(e) => {
                        status = format!("File picker: {e}");
                    }
                }
            }
            Some(Err(mpsc::TryRecvError::Disconnected)) => {
                finder = None;
                status = "File picker stopped unexpectedly".into();
            }
            _ => {}
        }
        if close_pending && worker.is_none() && scan.is_none() && finder.is_none() {
            break;
        }
        let state = if worker.is_some() {
            GuiState::Processing
        } else if scan.is_some() {
            GuiState::Scanning
        } else if finder.is_some() {
            GuiState::Finding
        } else if confirm {
            GuiState::Confirming
        } else if settings.is_some() {
            GuiState::Settings
        } else {
            GuiState::Idle
        };
        let busy = state == GuiState::Processing;
        let scanning = state == GuiState::Scanning;
        let editable = state == GuiState::Idle && !close_pending;
        let accent = if operation == Operation::Encrypt {
            blue
        } else {
            violet
        };
        let pass_rect = Rectangle::new(24.0, 488.0, 570.0, 36.0);
        let mouse = rl.get_mouse_position();
        let click = rl.is_mouse_button_pressed(MouseButton::MOUSE_BUTTON_LEFT);
        if click {
            focused = editable && pass_rect.check_collision_point_rec(mouse);
        }
        if rl.is_key_pressed(KeyboardKey::KEY_ESCAPE) && finder.is_none() && !busy {
            confirm = false;
            settings = None;
            focused = false;
            if let Some(job) = &scan {
                job.cancel.store(true, Ordering::Relaxed);
            }
        }
        if focused && editable {
            while let Some(c) = rl.get_char_pressed() {
                if !c.is_control() && password.len() + c.len_utf8() <= 1024 {
                    password.push(c);
                }
            }
            if rl.is_key_pressed(KeyboardKey::KEY_BACKSPACE) {
                password.pop();
            }
        } else {
            while rl.get_char_pressed().is_some() {}
        }
        if !confirm
            && settings.is_none()
            && finder.is_none()
            && Rectangle::new(24.0, 212.0, 570.0, 228.0).check_collision_point_rec(mouse)
        {
            let wheel = rl.get_mouse_wheel_move();
            if wheel > 0.0 {
                offset = offset.saturating_sub(3);
            }
            if wheel < 0.0 {
                offset = (offset + 3).min(queue.len().saturating_sub(ROWS));
            }
        }
        offset = offset.min(queue.len().saturating_sub(ROWS));
        if selected.is_some_and(|i| i >= queue.len()) {
            selected = None;
        }
        let mut add_files = false;
        let mut select_files = false;
        let mut add_dir = false;
        let mut launch = false;
        let mut open_settings = false;
        let mut open_confirm = false;
        let mut changed = false;
        let mut next_mode = None;
        let t = rl.get_time();
        {
            let mut d = rl.begin_drawing(&thread);
            d.clear_background(bg);
            d.draw_rectangle(0, 0, 900, 4, accent);
            draw_label(&mut d, &font, "File Encryption", 24, 20, 30, ink);

            if gui_button(
                &mut d,
                &font,
                Rectangle::new(744.0, 22.0, 132.0, 36.0),
                "Settings",
                editable,
                false,
            ) {
                open_settings = true;
                focused = false;
            }
            d.draw_line(24, 80, 876, 80, border);
            for (x, label, mode) in [
                (24.0, "Encrypt", Operation::Encrypt),
                (316.0, "Decrypt", Operation::Decrypt),
            ] {
                if gui_button(
                    &mut d,
                    &font,
                    Rectangle::new(x, 94.0, 278.0, 36.0),
                    label,
                    editable,
                    operation == mode,
                ) && operation != mode
                {
                    next_mode = Some(mode);
                }
            }
            d.draw_rectangle_lines_ex(
                Rectangle::new(
                    if operation == Operation::Encrypt {
                        24.0
                    } else {
                        316.0
                    },
                    94.0,
                    278.0,
                    36.0,
                ),
                1.0,
                accent,
            );
            gui_center(
                &mut d,
                &font,
                if operation == Operation::Encrypt {
                    "Excludes .enc files"
                } else {
                    "Only .enc files"
                },
                Rectangle::new(610.0, 94.0, 266.0, 36.0),
                16,
                muted,
            );
            d.draw_rectangle(24, 146, 570, 294, panel);
            d.draw_rectangle_lines(24, 146, 570, 294, border);
            draw_label(&mut d, &font, "Files", 36, 155, 16, ink);
            let count = format!("{} files", queue.len());
            draw_label(
                &mut d,
                &font,
                &count,
                (582.0 - font.measure_text(&count, 15.0, 1.0).x) as i32,
                155,
                15,
                muted,
            );
            d.draw_line(24, 183, 594, 183, border);
            draw_label(&mut d, &font, "Name", 36, 191, 14, muted);
            draw_label(&mut d, &font, "Size", 375, 191, 14, muted);
            draw_label(&mut d, &font, "Status", 475, 191, 14, muted);
            for (i, entry) in queue.iter().enumerate().skip(offset).take(ROWS) {
                let y = 212 + ((i - offset) * 24) as i32;
                let rect = Rectangle::new(25.0, y as f32, 568.0, 24.0);
                if editable && click && rect.check_collision_point_rec(mouse) {
                    selected = Some(i);
                }
                if selected == Some(i) {
                    d.draw_rectangle_rec(rect, palette.selection);
                    d.draw_rectangle(25, y, 3, 24, accent);
                } else if i % 2 == 0 {
                    d.draw_rectangle_rec(rect, palette.stripe);
                }
                let name = gui_fit(&font, &entry.path.to_string_lossy(), 15.0, 330.0);
                draw_label(&mut d, &font, &name, 36, y + 3, 15, ink);
                draw_label(
                    &mut d,
                    &font,
                    &format!("{} KiB", entry.size.div_ceil(1024)),
                    375,
                    y + 3,
                    14,
                    muted,
                );
                let failed = entry.status.starts_with("Failed:");
                draw_label(
                    &mut d,
                    &font,
                    if failed { "Failed" } else { &entry.status },
                    475,
                    y + 3,
                    15,
                    if failed {
                        red
                    } else if entry.status == "Done" {
                        palette.success
                    } else if entry.status == "Processing" {
                        accent
                    } else {
                        muted
                    },
                );
            }
            if queue.is_empty() {
                gui_center(
                    &mut d,
                    &font,
                    if scanning {
                        "Scanning files..."
                    } else {
                        "No files selected"
                    },
                    Rectangle::new(24.0, 280.0, 570.0, 28.0),
                    21,
                    ink,
                );
                gui_center(
                    &mut d,
                    &font,
                    if scanning {
                        "Files will appear here"
                    } else {
                        "Add files or a folder"
                    },
                    Rectangle::new(24.0, 314.0, 570.0, 24.0),
                    16,
                    muted,
                );
            }
            d.draw_rectangle(610, 146, 266, 294, panel);
            d.draw_rectangle_lines(610, 146, 266, 294, border);
            if busy {
                gui_animation(&mut d, &font, t, true, operation, accent);
            } else {
                gui_metadata(
                    &mut d,
                    &font,
                    selected
                        .and_then(|i| queue.get(i))
                        .or_else(|| queue.first()),
                    ink,
                    muted,
                );
            }
            d.draw_line(626, 354, 860, 354, border);
            gui_center(
                &mut d,
                &font,
                &if scanning {
                    format!("{} files found", queue.len())
                } else if total > 0 {
                    format!("{} / {} files processed", completed, total)
                } else {
                    format!("{} files selected", queue.len())
                },
                Rectangle::new(626.0, 366.0, 234.0, 26.0),
                17,
                ink,
            );
            d.draw_rectangle(626, 408, 234, 12, bg);
            if scanning {
                d.draw_rectangle(626 + ((t * 90.0) as i32 % 174), 408, 60, 12, accent);
            } else if total > 0 {
                d.draw_rectangle(
                    626,
                    408,
                    (234.0 * (completed as f32 / total as f32).clamp(0.0, 1.0)) as i32,
                    12,
                    accent,
                );
            }
            if gui_button(
                &mut d,
                &font,
                Rectangle::new(24.0, 452.0, 106.0, 24.0),
                "Find files",
                editable,
                false,
            ) {
                add_files = true;
            }

            if gui_button(
                &mut d,
                &font,
                Rectangle::new(140.0, 452.0, 106.0, 24.0),
                "Select file",
                editable,
                false,
            ) {
                select_files = true;
            }

            if gui_button(
                &mut d,
                &font,
                Rectangle::new(256.0, 452.0, 106.0, 24.0),
                "Add folder",
                editable,
                false,
            ) {
                add_dir = true;
            }

            if gui_button(
                &mut d,
                &font,
                Rectangle::new(372.0, 452.0, 106.0, 24.0),
                "Remove",
                editable && selected.is_some(),
                false,
            ) {
                if let Some(i) = selected.take() {
                    let removed = queue.remove(i);
                    known.remove(&removed.path);
                    changed = true;
                    status = "File removed".into();
                }
            }

            if gui_button(
                &mut d,
                &font,
                Rectangle::new(488.0, 452.0, 106.0, 24.0),
                "Clear",
                editable && !queue.is_empty(),
                false,
            ) {
                queue.clear();
                known.clear();
                selected = None;
                offset = 0;
                changed = true;
                status = "Queue cleared".into();
            }

            if gui_button(
                &mut d,
                &font,
                Rectangle::new(610.0, 452.0, 32.0, 24.0),
                "-",
                editable,
                false,
            ) {
                depth = depth.saturating_sub(1);
            }

            gui_center(
                &mut d,
                &font,
                &format!(
                    "Depth: {}",
                    if depth == 0 {
                        "All".into()
                    } else {
                        depth.to_string()
                    }
                ),
                Rectangle::new(642.0, 452.0, 202.0, 24.0),
                16,
                ink,
            );

            if gui_button(
                &mut d,
                &font,
                Rectangle::new(844.0, 452.0, 32.0, 24.0),
                "+",
                editable,
                false,
            ) {
                depth = (depth + 1).min(999);
            }

            d.draw_rectangle_rec(pass_rect, panel);
            d.draw_rectangle_lines_ex(pass_rect, 1.0, if focused { accent } else { border });
            let masked = "*".repeat(password.chars().count().min(44));

            draw_label(
                &mut d,
                &font,
                if password.is_empty() {
                    "Master password"
                } else {
                    &masked
                },
                36,
                498,
                17,
                if password.is_empty() { muted } else { ink },
            );
            if scanning {
                if gui_button(
                    &mut d,
                    &font,
                    Rectangle::new(610.0, 488.0, 266.0, 36.0),
                    "Cancel scan",
                    !close_pending
                        && scan
                            .as_ref()
                            .is_some_and(|job| !job.cancel.load(Ordering::Relaxed)),
                    false,
                ) {
                    if let Some(job) = &scan {
                        job.cancel.store(true, Ordering::Relaxed);
                    }
                }
            } else if gui_button(
                &mut d,
                &font,
                Rectangle::new(610.0, 488.0, 266.0, 36.0),
                if busy {
                    "Processing..."
                } else if operation == Operation::Encrypt {
                    "Start encryption"
                } else {
                    "Start decryption"
                },
                editable && !queue.is_empty() && !password.is_empty(),
                true,
            ) {
                open_confirm = true;
                focused = false;
            }
            d.draw_line(24, 540, 876, 540, border);
            draw_label(&mut d, &font, "Status", 24, 552, 15, accent);
            let shown = if scanning
                && scan
                    .as_ref()
                    .is_some_and(|job| job.cancel.load(Ordering::Relaxed))
            {
                "Cancelling scan..."
            } else if close_pending && scanning {
                "Cancelling scan before closing"
            } else if close_pending && finder.is_some() {
                "Closing file picker..."
            } else if close_pending {
                "Finishing current batch before closing"
            } else {
                &status
            };

            draw_label(
                &mut d,
                &font,
                &gui_fit(&font, shown, 15.0, 755.0),
                112,
                552,
                15,
                ink,
            );

            draw_label(
                &mut d,
                &font,
                "Original files kept. Existing files are not overwritten.",
                24,
                578,
                14,
                muted,
            );

            if let Some(job) = &finder {
                finder_draw(&mut d, &font, job, accent);
            }

            if let Some(draft) = settings.as_mut() {
                match settings_draw(&mut d, &font, draft, &settings_error) {
                    SettingsAction::None => {}
                    SettingsAction::Cancel => {
                        settings = None;
                    }
                    SettingsAction::Save => match draft.save() {
                        Ok(()) => {
                            config = *draft;
                            settings = None;
                            status = "Settings saved".into();
                        }
                        Err(e) => settings_error = e.to_string(),
                    },
                }
            }

            if confirm {
                d.draw_rectangle(0, 0, 900, 600, Color::new(0, 0, 0, 180));
                d.draw_rectangle(220, 190, 460, 200, panel);
                d.draw_rectangle_lines(220, 190, 460, 200, accent);
                draw_label(&mut d, &font, "Confirm operation", 240, 208, 22, accent);
                draw_label(
                    &mut d,
                    &font,
                    &format!(
                        "{} {} files?",
                        if operation == Operation::Encrypt {
                            "Encrypt"
                        } else {
                            "Decrypt"
                        },
                        queue.len()
                    ),
                    240,
                    251,
                    20,
                    ink,
                );
                draw_label(
                    &mut d,
                    &font,
                    "Originals are kept. No output overwrite.",
                    240,
                    285,
                    15,
                    muted,
                );
                if gui_button(
                    &mut d,
                    &font,
                    Rectangle::new(240.0, 335.0, 204.0, 34.0),
                    "Cancel",
                    true,
                    false,
                ) {
                    confirm = false;
                }
                if gui_button(
                    &mut d,
                    &font,
                    Rectangle::new(456.0, 335.0, 204.0, 34.0),
                    "Continue",
                    true,
                    true,
                ) {
                    confirm = false;
                    launch = true;
                }
            }
        }

        if let Some(mode) = next_mode {
            operation = mode;
            let old = queue.len();
            queue.retain(|e| gui_matches(&e.path, mode));
            known.retain(|p| gui_matches(p, mode));
            status = format!("Removed {} incompatible files", old - queue.len());
            selected = None;
            offset = 0;
            password.zeroize();
            focused = false;
            changed = true;
        }
        if open_settings {
            settings = Some(config);
            settings_error.clear();
        }

        if open_confirm {
            confirm = true;
        }

        if add_files {
            finder = Some(finder_start(find_root.clone(), operation));
            focused = false;
            status = "Find files".into();
        }

        if select_files {
            focused = false;
            let dialog = rfd::FileDialog::new();
            let dialog = if operation == Operation::Decrypt {
                dialog.add_filter("Encrypted files", &["enc"])
            } else {
                dialog
            };
            if let Some(paths) = dialog.pick_files() {
                if !paths.is_empty() {
                    scan = Some(gui_scan(ScanInput::Files(paths), operation));
                    status = "Adding selected files...".into();
                    changed = true;
                }
            }
        }

        if add_dir {
            if let Some(path) = rfd::FileDialog::new().pick_folder() {
                scan = Some(gui_scan(ScanInput::Directory(path, depth), operation));
                status = "Scanning directory...".into();
                changed = true;
            }
        }

        if changed {
            completed = 0;
            total = 0;
            for e in &mut queue {
                e.status = "Ready".into();
            }
        }

        if launch && worker.is_none() && scan.is_none() && !password.is_empty() {
            if queue.is_empty() || queue.iter().any(|e| !gui_matches(&e.path, operation)) {
                status = "Queue changed or contains invalid files; review before retrying".into();
            } else {
                let paths = queue
                    .iter_mut()
                    .enumerate()
                    .map(|(i, e)| {
                        e.status = "Queued".into();
                        (i, e.path.clone())
                    })
                    .collect::<Vec<_>>();
                completed = 0;
                total = paths.len();
                focused = false;
                status = "Authenticating...".into();
                worker = Some(gui_start(
                    paths,
                    std::mem::take(&mut password),
                    operation,
                    config.kdf,
                ));
            }
        }
    }
    password.zeroize();
    Ok(())
}
