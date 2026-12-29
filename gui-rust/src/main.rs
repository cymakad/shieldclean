//! ShieldClean GUI — Rust + egui, pretty front-end over the C++ core.
//!
//! Transport: the GUI runs `shieldcore-cli` as a subprocess and parses
//! its JSON. Process isolation is deliberate: if the core ever crashes
//! on a malformed file, the GUI (and the user's session) lives. The
//! monitor page streams events live from `shieldcore-cli monitor
//! --stream`. Destructive actions (cleanup, Docker prune) need an
//! explicit confirm click; the core itself defaults to dry-run.
#![cfg_attr(windows, windows_subsystem = "windows")]

use eframe::egui;
use serde::Deserialize;
use std::collections::HashSet;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};

#[derive(Debug, Clone, Deserialize)]
struct Verdict {
    path: String,
    #[serde(default)]
    sha256: String,
    #[serde(default)]
    size: u64,
    status: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    score: i32,
    #[serde(default)]
    reasons: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct Category {
    id: String,
    label: String,
    level: String,
    bytes: u64,
    files: u64,
    #[serde(default)]
    note: String,
}

#[derive(PartialEq, Clone, Copy)]
enum Page {
    Dashboard,
    Scan,
    Cleanup,
    Engines,
    Monitor,
}

/// Results coming back from background core jobs.
enum Job {
    Scan(Result<Vec<Verdict>, String>),
    CleanupPlan(Result<Vec<Category>, String>),
    Text(String, String), // (title, body) shown in log + page output
}

struct App {
    page: Page,
    core_version: String,
    // scan
    scan_path: String,
    hash_list: String,
    use_clamav: bool,
    yara_rules: String,
    quarantine_on_scan: bool,
    scanning: bool,
    verdicts: Vec<Verdict>,
    // shared paths
    db_path: String,
    quarantine_dir: String,
    // cleanup
    categories: Vec<Category>,
    selected: HashSet<String>,
    cleanup_busy: bool,
    cleanup_attempted: bool,
    confirm_cleanup: bool,
    confirm_docker: Option<String>,
    cleanup_output: String,
    // engines
    engines_output: String,
    // monitor
    monitor_folders: String,
    monitor_child: Option<Child>,
    monitor_rx: Option<Receiver<String>>,
    monitor_events: Vec<String>,
    kill_known_bad: bool,
    // misc
    log: Vec<String>,
    rx: Option<Receiver<Job>>,
}

fn data_dir() -> PathBuf {
    if let Ok(p) = std::env::var("SHIELDCLEAN_DATA") {
        return PathBuf::from(p);
    }
    if cfg!(windows) {
        let pd = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into());
        PathBuf::from(pd).join("ShieldClean")
    } else {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        PathBuf::from(home).join("ShieldClean")
    }
}

impl Default for App {
    fn default() -> Self {
        let data = data_dir();
        let home = std::env::var(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
            .unwrap_or_default();
        App {
            page: match std::env::var("SHIELDCLEAN_GUI_PAGE").as_deref() {
                Ok("scan") => Page::Scan,
                Ok("cleanup") => Page::Cleanup,
                Ok("engines") => Page::Engines,
                Ok("monitor") => Page::Monitor,
                _ => Page::Dashboard,
            },
            core_version: core_version(),
            scan_path: String::new(),
            hash_list: String::new(),
            use_clamav: false,
            yara_rules: String::new(),
            quarantine_on_scan: false,
            scanning: false,
            verdicts: Vec::new(),
            db_path: data.join("hashes.db").display().to_string(),
            quarantine_dir: data.join("Quarantine").display().to_string(),
            categories: Vec::new(),
            selected: HashSet::new(),
            cleanup_busy: false,
            cleanup_attempted: false,
            confirm_cleanup: false,
            confirm_docker: None,
            cleanup_output: String::new(),
            engines_output: String::new(),
            monitor_folders: format!("{home}/Downloads,{home}/Desktop"),
            monitor_child: None,
            monitor_rx: None,
            monitor_events: Vec::new(),
            kill_known_bad: false,
            log: vec!["ShieldClean GUI ready. Defender stays on.".into()],
            rx: None,
        }
    }
}

/// Locate shieldcore-cli: env override, next to this exe, then PATH.
fn core_cli() -> PathBuf {
    if let Ok(p) = std::env::var("SHIELDCLEAN_CORE") {
        return PathBuf::from(p);
    }
    let exe_name = if cfg!(windows) {
        "shieldcore-cli.exe"
    } else {
        "shieldcore-cli"
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for cand in [
                dir.join(exe_name),
                dir.join("core").join(exe_name),
                dir.join("../native/core/build").join(exe_name),
            ] {
                if cand.exists() {
                    return cand;
                }
            }
        }
    }
    PathBuf::from(exe_name)
}

fn core_version() -> String {
    Command::new(core_cli())
        .arg("version")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "not found".into())
}

fn run_core(args: &[&str]) -> Result<String, String> {
    let out = Command::new(core_cli())
        .args(args)
        .output()
        .map_err(|e| format!("cannot run core: {e}"))?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Locate ShieldCleanCLI (Python app: updates/canary/downloads live there).
fn python_cli() -> PathBuf {
    if let Ok(p) = std::env::var("SHIELDCLEAN_CLI") {
        return PathBuf::from(p);
    }
    let exe_name = if cfg!(windows) { "ShieldCleanCLI.exe" } else { "ShieldCleanCLI" };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let cand = dir.join(exe_name);
            if cand.exists() {
                return cand;
            }
        }
    }
    PathBuf::from(exe_name)
}

fn run_python_cli(args: &[&str]) -> Result<String, String> {
    let out = Command::new(python_cli())
        .args(args)
        .output()
        .map_err(|e| format!("cannot run ShieldCleanCLI: {e}"))?;
    let mut s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !err.is_empty() {
        if !s.is_empty() { s.push('\n'); }
        s.push_str(&err);
    }
    Ok(s)
}

fn human(bytes: u64) -> String {
    let mut n = bytes as f64;
    for unit in ["B", "KB", "MB", "GB", "TB"] {
        if n < 1024.0 || unit == "TB" {
            return if unit == "B" {
                format!("{bytes} B")
            } else {
                format!("{n:.1} {unit}")
            };
        }
        n /= 1024.0;
    }
    unreachable!()
}

const GREEN: egui::Color32 = egui::Color32::from_rgb(39, 174, 96);
const AMBER: egui::Color32 = egui::Color32::from_rgb(243, 156, 18);
const RED: egui::Color32 = egui::Color32::from_rgb(231, 76, 60);
const CARD: egui::Color32 = egui::Color32::from_rgb(30, 34, 42);


// ---- vector icons (egui Painter; no emoji-font dependency) ----------------
#[derive(Clone, Copy, PartialEq)]
enum Icon {
    Shield,
    Home,
    Search,
    Broom,
    Gear,
    Eye,
    Play,
    Stop,
    Refresh,
    Check,
}

fn draw_icon(painter: &egui::Painter, rect: egui::Rect, icon: Icon, color: egui::Color32) {
    let c = rect.center();
    let s = rect.width().min(rect.height()) / 2.0; // half-size
    let stroke = egui::Stroke::new((s * 0.16).max(1.4), color);
    let p = |x: f32, y: f32| egui::pos2(c.x + x * s, c.y + y * s);
    match icon {
        Icon::Shield => {
            let pts = vec![
                p(0.0, -0.95), p(0.75, -0.62), p(0.75, 0.05), p(0.45, 0.62),
                p(0.0, 0.95), p(-0.45, 0.62), p(-0.75, 0.05), p(-0.75, -0.62),
            ];
            painter.add(egui::Shape::convex_polygon(pts, color, egui::Stroke::NONE));
            let check = egui::Stroke::new((s * 0.22).max(1.6), egui::Color32::WHITE);
            painter.line_segment([p(-0.34, 0.02), p(-0.08, 0.3)], check);
            painter.line_segment([p(-0.08, 0.3), p(0.4, -0.34)], check);
        }
        Icon::Home => {
            painter.line_segment([p(-0.85, -0.05), p(0.0, -0.8)], stroke);
            painter.line_segment([p(0.0, -0.8), p(0.85, -0.05)], stroke);
            painter.line_segment([p(-0.6, -0.28), p(-0.6, 0.75)], stroke);
            painter.line_segment([p(0.6, -0.28), p(0.6, 0.75)], stroke);
            painter.line_segment([p(-0.6, 0.75), p(0.6, 0.75)], stroke);
            painter.line_segment([p(-0.18, 0.75), p(-0.18, 0.2)], stroke);
            painter.line_segment([p(0.18, 0.75), p(0.18, 0.2)], stroke);
            painter.line_segment([p(-0.18, 0.2), p(0.18, 0.2)], stroke);
        }
        Icon::Search => {
            painter.circle_stroke(p(-0.18, -0.18), s * 0.55, stroke);
            painter.line_segment(
                [p(0.22, 0.22), p(0.8, 0.8)],
                egui::Stroke::new((s * 0.24).max(1.8), color),
            );
        }
        Icon::Broom => {
            // Handle
            painter.line_segment(
                [p(0.72, -0.85), p(0.05, 0.05)],
                egui::Stroke::new((s * 0.2).max(1.6), color),
            );
            // Bristle fan
            for (x0, x1) in [(-0.05, -0.75), (0.05, -0.3), (0.12, 0.15), (0.18, 0.55)] {
                painter.line_segment([p(x0, 0.12), p(x1, 0.85)], stroke);
            }
            painter.line_segment([p(-0.75, 0.85), p(0.55, 0.85)], stroke);
        }
        Icon::Gear => {
            for i in 0..8 {
                let a = i as f32 * std::f32::consts::FRAC_PI_4;
                let (sin, cos) = a.sin_cos();
                painter.line_segment(
                    [p(cos * 0.55, sin * 0.55), p(cos * 0.88, sin * 0.88)],
                    egui::Stroke::new((s * 0.26).max(2.0), color),
                );
            }
            painter.circle_stroke(c, s * 0.52, stroke);
            painter.circle_filled(c, s * 0.2, color);
        }
        Icon::Eye => {
            let pts: Vec<egui::Pos2> = (0..=20)
                .map(|i| {
                    let t = i as f32 / 20.0;
                    let x = -0.9 + 1.8 * t;
                    p(x, -0.55 * (1.0 - (2.0 * t - 1.0).powi(2)).sqrt())
                })
                .chain((0..=20).rev().map(|i| {
                    let t = i as f32 / 20.0;
                    let x = -0.9 + 1.8 * t;
                    p(x, 0.55 * (1.0 - (2.0 * t - 1.0).powi(2)).sqrt())
                }))
                .collect();
            painter.add(egui::Shape::closed_line(pts, stroke));
            painter.circle_filled(c, s * 0.3, color);
        }
        Icon::Play => {
            painter.add(egui::Shape::convex_polygon(
                vec![p(-0.45, -0.7), p(-0.45, 0.7), p(0.75, 0.0)],
                color,
                egui::Stroke::NONE,
            ));
        }
        Icon::Stop => {
            painter.rect_filled(
                egui::Rect::from_center_size(c, egui::vec2(s * 1.1, s * 1.1)),
                2.0,
                color,
            );
        }
        Icon::Refresh => {
            let pts: Vec<egui::Pos2> = (0..=24)
                .map(|i| {
                    let a = -0.6 + (i as f32 / 24.0) * std::f32::consts::TAU * 0.82;
                    p(a.cos() * 0.68, a.sin() * 0.68)
                })
                .collect();
            painter.add(egui::Shape::line(pts, stroke));
            // Arrow head at arc start (top right area)
            painter.line_segment([p(0.56, -0.62), p(0.86, -0.6)], stroke);
            painter.line_segment([p(0.56, -0.62), p(0.58, -0.3)], stroke);
        }
        Icon::Check => {
            let check = egui::Stroke::new((s * 0.26).max(1.8), color);
            painter.line_segment([p(-0.7, 0.05), p(-0.2, 0.55)], check);
            painter.line_segment([p(-0.2, 0.55), p(0.75, -0.55)], check);
        }
    }
}

/// Allocate an icon-only slot and draw into it.
fn icon_slot(ui: &mut egui::Ui, icon: Icon, size: f32, color: egui::Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    draw_icon(ui.painter(), rect, icon, color);
}

/// Button with a vector icon + label. Returns true when clicked.
fn icon_button(
    ui: &mut egui::Ui,
    icon: Icon,
    label: &str,
    size: egui::Vec2,
    fill: egui::Color32,
    text_color: egui::Color32,
    enabled: bool,
) -> bool {
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
    let fill = if !enabled {
        fill.gamma_multiply(0.45)
    } else if response.hovered() {
        fill.gamma_multiply(1.18)
    } else {
        fill
    };
    let painter = ui.painter();
    painter.rect_filled(rect, 8.0, fill);
    let icon_rect = egui::Rect::from_center_size(
        egui::pos2(rect.left() + 24.0, rect.center().y),
        egui::vec2(20.0, 20.0),
    );
    draw_icon(painter, icon_rect, icon, text_color);
    painter.text(
        egui::pos2(rect.left() + 42.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        egui::FontId::proportional(16.0),
        text_color,
    );
    enabled && response.clicked()
}

impl App {
    fn spawn_job<F>(&mut self, job: F)
    where
        F: FnOnce() -> Job + Send + 'static,
    {
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let _ = tx.send(job());
        });
        self.rx = Some(rx);
    }

    fn start_scan(&mut self) {
        if self.scan_path.trim().is_empty() {
            self.log.push("Pick a file or folder first.".into());
            return;
        }
        let mut args: Vec<String> = vec![
            "scan".into(),
            self.scan_path.trim().into(),
            "--all".into(),
        ];
        if !self.hash_list.trim().is_empty() {
            args.push("--hash-list".into());
            args.push(self.hash_list.trim().into());
        }
        if !self.db_path.trim().is_empty() {
            args.push("--db".into());
            args.push(self.db_path.trim().into());
        }
        if self.use_clamav {
            args.push("--clamav".into());
        }
        if !self.yara_rules.trim().is_empty() {
            args.push("--yara-rules".into());
            args.push(self.yara_rules.trim().into());
        }
        if self.quarantine_on_scan {
            args.push("--quarantine".into());
            args.push(self.quarantine_dir.trim().into());
        }
        self.scanning = true;
        self.log.push(format!("Scanning {} …", self.scan_path));
        self.spawn_job(move || {
            let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            // Verdict array is the first line; quarantine notes follow.
            let result = run_core(&refs).and_then(|text| {
                let first = text.lines().next().unwrap_or("[]");
                serde_json::from_str::<Vec<Verdict>>(first)
                    .map_err(|e| format!("bad core output: {e}\n{text}"))
            });
            Job::Scan(result)
        });
    }

    fn refresh_cleanup(&mut self) {
        self.cleanup_busy = true;
        self.cleanup_attempted = true;
        self.spawn_job(|| {
            let result = run_core(&["cleanup", "plan"]).and_then(|text| {
                serde_json::from_str::<Vec<Category>>(&text)
                    .map_err(|e| format!("bad core output: {e}\n{text}"))
            });
            Job::CleanupPlan(result)
        });
    }

    fn run_text_job(&mut self, title: &str, args: Vec<String>) {
        let title = title.to_string();
        self.spawn_job(move || {
            let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            let body = run_core(&refs).unwrap_or_else(|e| e);
            Job::Text(title, body)
        });
    }

    fn run_py_text_job(&mut self, title: &str, args: Vec<String>) {
        let title = title.to_string();
        self.spawn_job(move || {
            let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            let body = run_python_cli(&refs).unwrap_or_else(|e| e);
            Job::Text(title, body)
        });
    }

    fn start_monitor(&mut self) {
        if self.monitor_child.is_some() {
            return;
        }
        let mut cmd = Command::new(core_cli());
        cmd.arg("monitor")
            .arg("--folders")
            .arg(self.monitor_folders.trim())
            .arg("--interval-ms")
            .arg("2000")
            .arg("--stream")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if !self.db_path.trim().is_empty() {
            cmd.arg("--db").arg(self.db_path.trim());
        }
        if !self.quarantine_dir.trim().is_empty() {
            cmd.arg("--quarantine").arg(self.quarantine_dir.trim());
        }
        if self.kill_known_bad {
            cmd.arg("--kill-known-bad");
        }
        match cmd.spawn() {
            Ok(mut child) => {
                let (tx, rx) = channel();
                if let Some(stdout) = child.stdout.take() {
                    std::thread::spawn(move || {
                        for line in BufReader::new(stdout).lines() {
                            match line {
                                Ok(l) => {
                                    if tx.send(l).is_err() {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    });
                }
                self.monitor_rx = Some(rx);
                self.monitor_child = Some(child);
                self.monitor_events
                    .push(format!("Monitor started: {}", self.monitor_folders));
                self.log.push("Monitor started.".into());
            }
            Err(e) => self.log.push(format!("Monitor failed to start: {e}")),
        }
    }

    fn stop_monitor(&mut self) {
        if let Some(mut child) = self.monitor_child.take() {
            let _ = child.kill();
            let _ = child.wait();
            self.monitor_events.push("Monitor stopped.".into());
            self.log.push("Monitor stopped.".into());
        }
        self.monitor_rx = None;
    }

    fn poll(&mut self) {
        if let Some(rx) = &self.rx {
            if let Ok(job) = rx.try_recv() {
                self.rx = None;
                match job {
                    Job::Scan(result) => {
                        self.scanning = false;
                        match result {
                            Ok(v) => {
                                let bad =
                                    v.iter().filter(|x| x.status == "malicious").count();
                                let sus =
                                    v.iter().filter(|x| x.status == "suspicious").count();
                                self.log.push(format!(
                                    "Scan done: {} files, {bad} malicious, {sus} suspicious.",
                                    v.len()
                                ));
                                self.verdicts = v;
                            }
                            Err(e) => self.log.push(format!("Scan failed: {e}")),
                        }
                    }
                    Job::CleanupPlan(result) => {
                        self.cleanup_busy = false;
                        match result {
                            Ok(cats) => {
                                // Pre-select safe categories with content.
                                self.selected = cats
                                    .iter()
                                    .filter(|c| c.level == "safe" && c.files > 0)
                                    .map(|c| c.id.clone())
                                    .collect();
                                self.categories = cats;
                            }
                            Err(e) => self.cleanup_output = e,
                        }
                    }
                    Job::Text(title, body) => {
                        self.cleanup_busy = false;
                        self.log.push(format!("{title} done."));
                        if title.starts_with("Engines") || title.starts_with("DB") {
                            self.engines_output = body;
                        } else {
                            self.cleanup_output = body;
                        }
                    }
                }
            }
        }
        if let Some(rx) = &self.monitor_rx {
            while let Ok(line) = rx.try_recv() {
                self.log.push(line.clone());
                self.monitor_events.push(line);
            }
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll();
        if self.scanning || self.cleanup_busy || self.monitor_child.is_some() {
            ctx.request_repaint();
        }

        egui::SidePanel::left("nav")
            .resizable(false)
            .exact_width(190.0)
            .show(ctx, |ui| {
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    icon_slot(ui, Icon::Shield, 36.0, GREEN);
                    ui.vertical(|ui| {
                        ui.label(egui::RichText::new("ShieldClean").size(20.0).strong());
                        ui.label(
                            egui::RichText::new(format!("core {}", self.core_version))
                                .small()
                                .weak(),
                        );
                    });
                });
                ui.add_space(18.0);
                for (page, icon, label) in [
                    (Page::Dashboard, Icon::Home, "Dashboard"),
                    (Page::Scan, Icon::Search, "Scan"),
                    (Page::Cleanup, Icon::Broom, "Cleanup"),
                    (Page::Engines, Icon::Gear, "Engines"),
                    (Page::Monitor, Icon::Eye, "Monitor"),
                ] {
                    let selected = self.page == page;
                    if icon_button(
                        ui,
                        icon,
                        label,
                        egui::vec2(170.0, 40.0),
                        if selected { GREEN } else { CARD },
                        if selected {
                            egui::Color32::WHITE
                        } else {
                            egui::Color32::LIGHT_GRAY
                        },
                        true,
                    ) {
                        self.page = page;
                        if page == Page::Cleanup && self.categories.is_empty() {
                            self.refresh_cleanup();
                        }
                    }
                    ui.add_space(6.0);
                }
                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.label(
                        egui::RichText::new("Defender stays on.\nTrack A — not a replacement.")
                            .small()
                            .weak(),
                    );
                });
            });

        if self.page == Page::Cleanup && self.categories.is_empty()
            && !self.cleanup_busy && !self.cleanup_attempted
        {
            self.refresh_cleanup();
        }
        egui::CentralPanel::default().show(ctx, |ui| match self.page {
            Page::Dashboard => self.dashboard(ui),
            Page::Scan => self.scan_page(ui),
            Page::Cleanup => self.cleanup_page(ui, ctx),
            Page::Engines => self.engines_page(ui),
            Page::Monitor => self.monitor_page(ui),
        });
    }
}

impl App {
    fn dashboard(&mut self, ui: &mut egui::Ui) {
        ui.heading("Dashboard");
        ui.add_space(8.0);
        let (total, bad, sus) = (
            self.verdicts.len(),
            self.verdicts.iter().filter(|v| v.status == "malicious").count(),
            self.verdicts.iter().filter(|v| v.status == "suspicious").count(),
        );
        ui.horizontal(|ui| {
            for (title, value, color) in [
                ("Files scanned", total, egui::Color32::WHITE),
                ("Malicious", bad, RED),
                ("Suspicious", sus, AMBER),
                ("Clean", total - bad - sus, GREEN),
            ] {
                egui::Frame::none()
                    .fill(CARD)
                    .rounding(12.0)
                    .inner_margin(16.0)
                    .show(ui, |ui| {
                        ui.set_min_width(120.0);
                        ui.vertical(|ui| {
                            ui.label(egui::RichText::new(title).weak());
                            ui.label(
                                egui::RichText::new(value.to_string()).size(34.0).color(color),
                            );
                        });
                    });
                ui.add_space(8.0);
            }
        });
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            let mon = if self.monitor_child.is_some() {
                ("Monitor: ON", GREEN)
            } else {
                ("Monitor: off", egui::Color32::LIGHT_GRAY)
            };
            icon_slot(ui, Icon::Eye, 18.0, mon.1);
            ui.label(egui::RichText::new(mon.0).color(mon.1).strong());
            ui.label(format!("·  DB: {}", self.db_path));
        });
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if icon_button(ui, Icon::Search, "Scan a folder",
                           egui::vec2(200.0, 42.0), CARD,
                           egui::Color32::WHITE, true)
            {
                self.page = Page::Scan;
            }
            if icon_button(ui, Icon::Broom, "Cleanup",
                           egui::vec2(160.0, 42.0), CARD,
                           egui::Color32::WHITE, true)
            {
                self.page = Page::Cleanup;
                if self.categories.is_empty() {
                    self.refresh_cleanup();
                }
            }
        });
        ui.add_space(14.0);
        ui.label(egui::RichText::new("Activity").strong());
        egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
            for line in &self.log {
                ui.label(line);
            }
        });
    }

    fn scan_page(&mut self, ui: &mut egui::Ui) {
        ui.heading("Scan");
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label("Path:");
            ui.add(egui::TextEdit::singleline(&mut self.scan_path).desired_width(400.0));
            if ui.button("Browse folder…").clicked() {
                if let Some(p) = rfd::FileDialog::new().pick_folder() {
                    self.scan_path = p.display().to_string();
                }
            }
            if ui.button("Browse file…").clicked() {
                if let Some(p) = rfd::FileDialog::new().pick_file() {
                    self.scan_path = p.display().to_string();
                }
            }
        });
        ui.horizontal(|ui| {
            if ui.button("Update signatures").clicked() {
                self.run_py_text_job("Signature update",
                    vec!["update".into(), "signatures".into()]);
            }
            if ui.button("Check app update").clicked() {
                self.run_py_text_job("App update check",
                    vec!["update".into(), "check".into()]);
            }
            if ui.button("Update status").clicked() {
                self.run_py_text_job("Update status",
                    vec!["update".into(), "status".into()]);
            }
        });
        ui.horizontal(|ui| {
            ui.label("Hash DB:");
            ui.add(egui::TextEdit::singleline(&mut self.db_path).desired_width(400.0));
        });
        ui.horizontal(|ui| {
            ui.label("Hash list (optional):");
            ui.add(egui::TextEdit::singleline(&mut self.hash_list).desired_width(300.0));
            if ui.button("Browse…").clicked() {
                if let Some(p) = rfd::FileDialog::new().pick_file() {
                    self.hash_list = p.display().to_string();
                }
            }
        });
        ui.horizontal(|ui| {
            ui.checkbox(&mut self.use_clamav, "ClamAV");
            ui.label("YARA rules folder:");
            ui.add(egui::TextEdit::singleline(&mut self.yara_rules).desired_width(240.0));
            if ui.button("Browse…").clicked() {
                if let Some(p) = rfd::FileDialog::new().pick_folder() {
                    self.yara_rules = p.display().to_string();
                }
            }
        });
        ui.horizontal(|ui| {
            ui.checkbox(&mut self.quarantine_on_scan, "Quarantine malicious to:");
            ui.add(
                egui::TextEdit::singleline(&mut self.quarantine_dir).desired_width(320.0),
            );
        });
        ui.add_space(8.0);
        let label = if self.scanning { "Scanning…" } else { "Start scan" };
        if icon_button(ui, Icon::Play, label, egui::vec2(180.0, 40.0),
                       GREEN, egui::Color32::WHITE, !self.scanning)
        {
            self.start_scan();
        }
        if self.scanning {
            ui.spinner();
        }
        ui.add_space(10.0);
        egui::ScrollArea::vertical().show(ui, |ui| {
            for v in &self.verdicts {
                if v.status == "clean" {
                    continue;
                }
                let color = if v.status == "malicious" { RED } else { AMBER };
                egui::Frame::none()
                    .fill(CARD)
                    .rounding(10.0)
                    .inner_margin(10.0)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(v.status.to_uppercase())
                                    .color(color)
                                    .strong(),
                            );
                            ui.label(&v.path);
                        });
                        if !v.name.is_empty() {
                            ui.label(format!("{} ({})  score {}", v.name, v.source, v.score));
                        }
                        for r in &v.reasons {
                            ui.label(egui::RichText::new(format!("• {r}")).weak());
                        }
                        ui.label(
                            egui::RichText::new(format!(
                                "sha256 {}  ·  {}",
                                &v.sha256[..v.sha256.len().min(16)],
                                human(v.size)
                            ))
                            .small()
                            .weak(),
                        );
                    });
                ui.add_space(6.0);
            }
            if !self.verdicts.is_empty()
                && self.verdicts.iter().all(|v| v.status == "clean")
            {
                ui.horizontal(|ui| {
                    icon_slot(ui, Icon::Check, 20.0, GREEN);
                    ui.label(egui::RichText::new("All clean.").color(GREEN).size(18.0));
                });
            }
        });
    }

    fn cleanup_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("Cleanup");
        ui.label(
            egui::RichText::new(
                "Preview first. Nothing is deleted until you confirm. \
                 Temp files younger than 7 days are kept.",
            )
            .weak(),
        );
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if icon_button(ui, Icon::Refresh, "Refresh sizes",
                           egui::vec2(170.0, 32.0), CARD,
                           egui::Color32::WHITE, !self.cleanup_busy)
            {
                self.refresh_cleanup();
            }
            if self.cleanup_busy {
                ui.spinner();
            }
        });
        ui.add_space(6.0);
        let mut total_selected: u64 = 0;
        egui::ScrollArea::vertical()
            .max_height(300.0)
            .show(ui, |ui| {
                for cat in &self.categories {
                    let mut checked = self.selected.contains(&cat.id);
                    ui.horizontal(|ui| {
                        if ui.checkbox(&mut checked, "").changed() {
                            if checked {
                                self.selected.insert(cat.id.clone());
                            } else {
                                self.selected.remove(&cat.id);
                            }
                        }
                        ui.label(egui::RichText::new(&cat.label).strong());
                        let level_color = match cat.level.as_str() {
                            "safe" => GREEN,
                            "confirm" => AMBER,
                            _ => RED,
                        };
                        ui.label(
                            egui::RichText::new(&cat.level).color(level_color).small(),
                        );
                        ui.label(format!("{}  ·  {} files", human(cat.bytes), cat.files));
                    });
                    if !cat.note.is_empty() {
                        ui.label(egui::RichText::new(format!("     {}", cat.note)).weak().small());
                    }
                    if checked {
                        total_selected += cat.bytes;
                    }
                }
                if self.categories.is_empty() && !self.cleanup_busy {
                    ui.label("No plan yet — press Refresh sizes.");
                }
            });
        ui.add_space(8.0);
        if icon_button(
            ui,
            Icon::Broom,
            &format!("Clean selected ({})", human(total_selected)),
            egui::vec2(260.0, 40.0),
            GREEN,
            egui::Color32::WHITE,
            !self.selected.is_empty() && !self.cleanup_busy,
        ) {
            self.confirm_cleanup = true;
        }
        ui.add_space(14.0);
        ui.separator();
        ui.label(egui::RichText::new("Docker / WSL").strong());
        ui.horizontal(|ui| {
            if ui.button("Docker report").clicked() {
                self.cleanup_busy = true;
                self.run_text_job("Docker report", vec!["docker".into(), "report".into()]);
            }
            if ui.button("Prune safe").clicked() {
                self.confirm_docker = Some("safe".into());
            }
            if ui.button("Prune medium").clicked() {
                self.confirm_docker = Some("medium".into());
            }
            if ui.button("WSL report").clicked() {
                self.cleanup_busy = true;
                self.run_text_job("WSL report", vec!["wsl".into(), "report".into()]);
            }
        });
        ui.label(
            egui::RichText::new(
                "Safe = dangling images + build cache >7 days. Medium also removes \
                 stopped containers and unused images. Volumes are never pruned here.",
            )
            .weak()
            .small(),
        );
        if !self.cleanup_output.is_empty() {
            ui.add_space(8.0);
            egui::ScrollArea::vertical().max_height(160.0).show(ui, |ui| {
                ui.monospace(&self.cleanup_output);
            });
        }

        if self.confirm_cleanup {
            egui::Window::new("Confirm cleanup")
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.label(format!(
                        "Delete {} from {} categories? This cannot be undone.",
                        human(total_selected),
                        self.selected.len()
                    ));
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            self.confirm_cleanup = false;
                        }
                        if ui
                            .add(egui::Button::new("Delete").fill(RED))
                            .clicked()
                        {
                            self.confirm_cleanup = false;
                            self.cleanup_busy = true;
                            let cats: Vec<String> =
                                self.selected.iter().cloned().collect();
                            self.run_text_job(
                                "Cleanup",
                                vec![
                                    "cleanup".into(),
                                    "run".into(),
                                    cats.join(","),
                                    "--execute".into(),
                                ],
                            );
                            self.categories.clear();
                        }
                    });
                });
        }
        if let Some(level) = self.confirm_docker.clone() {
            egui::Window::new("Confirm Docker prune")
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.label(format!("Run Docker prune level '{level}'?"));
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            self.confirm_docker = None;
                        }
                        if ui.add(egui::Button::new("Prune").fill(RED)).clicked() {
                            self.confirm_docker = None;
                            self.cleanup_busy = true;
                            self.run_text_job(
                                "Docker prune",
                                vec![
                                    "docker".into(),
                                    "prune".into(),
                                    level.clone(),
                                    "--execute".into(),
                                ],
                            );
                        }
                    });
                });
        }
    }

    fn engines_page(&mut self, ui: &mut egui::Ui) {
        ui.heading("Engines");
        ui.label(format!("ShieldClean {} — coded by Muse", env!("CARGO_PKG_VERSION")));
        ui.label(format!("C++ core: {}", self.core_version));
        ui.label(format!("Core binary: {}", core_cli().display()));
        ui.label(
            egui::RichText::new(
                "ClamAV + YARA run as separate subprocess engines, never linked. \
                 Bundled in the installer (tools\\clamav, tools\\yara).                  Signature updates roll back automatically on failure.",
            )
            .weak(),
        );
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if icon_button(ui, Icon::Refresh, "Engine status",
                           egui::vec2(180.0, 32.0), CARD,
                           egui::Color32::WHITE, true)
            {
                self.run_text_job(
                    "Engines status",
                    vec!["engines".into(), "status".into()],
                );
            }
            if ui.button("Hash DB stats").clicked() {
                let db = self.db_path.clone();
                self.run_text_job("DB stats", vec!["db".into(), "stats".into(), db]);
            }
        });
        ui.horizontal(|ui| {
            ui.label("Hash DB:");
            ui.add(egui::TextEdit::singleline(&mut self.db_path).desired_width(400.0));
        });
        ui.horizontal(|ui| {
            ui.label("Import hash list:");
            ui.add(egui::TextEdit::singleline(&mut self.hash_list).desired_width(320.0));
            if ui.button("Browse…").clicked() {
                if let Some(p) = rfd::FileDialog::new().pick_file() {
                    self.hash_list = p.display().to_string();
                }
            }
            if ui
                .add_enabled(!self.hash_list.trim().is_empty(), egui::Button::new("Import"))
                .clicked()
            {
                let (db, list) = (self.db_path.clone(), self.hash_list.clone());
                self.run_text_job(
                    "DB import",
                    vec!["db".into(), "import".into(), db, list, "gui-import".into()],
                );
            }
        });
        ui.add_space(10.0);
        if !self.engines_output.is_empty() {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.monospace(&self.engines_output);
            });
        }
    }

    fn monitor_page(&mut self, ui: &mut egui::Ui) {
        ui.heading("Monitor");
        ui.label(
            egui::RichText::new(
                "Watches folders for new files, scans them, quarantines known-bad. \
                 Polling can miss a fast execution — Defender real-time protection \
                 must stay on.",
            )
            .weak(),
        );
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label("Folders (comma-separated):");
            ui.add(
                egui::TextEdit::singleline(&mut self.monitor_folders).desired_width(420.0),
            );
        });
        ui.horizontal(|ui| {
            ui.label("Quarantine:");
            ui.add(
                egui::TextEdit::singleline(&mut self.quarantine_dir).desired_width(420.0),
            );
        });
        ui.horizontal(|ui| {
            if ui.button("Canary status").clicked() {
                self.run_py_text_job("Canary status",
                    vec!["canary".into(), "status".into()]);
            }
            if ui.button("Plant canaries").clicked() {
                self.run_py_text_job("Canary plant",
                    vec!["canary".into(), "plant".into()]);
            }
            if ui.button("Scan-on-download status").clicked() {
                self.run_py_text_job("Downloads status",
                    vec!["downloads".into(), "status".into()]);
            }
        });
        ui.label(egui::RichText::new(
            "Ransomware canary + scan-on-download + silent signature updates              run inside the monitor service (ShieldCleanCLI service run).              Canary kill is opt-in (config canary_kill), known-bad only.").weak());
        ui.checkbox(
            &mut self.kill_known_bad,
            "Kill known-bad running processes (checked at monitor start)",
        );
        ui.add_space(8.0);
        if self.monitor_child.is_none() {
            if icon_button(ui, Icon::Play, "Start monitor",
                           egui::vec2(200.0, 40.0), GREEN,
                           egui::Color32::WHITE, true)
            {
                self.start_monitor();
            }
        } else {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(egui::RichText::new("Monitoring…").color(GREEN).strong());
                if icon_button(ui, Icon::Stop, "Stop",
                               egui::vec2(120.0, 36.0), RED,
                               egui::Color32::WHITE, true)
                {
                    self.stop_monitor();
                }
            });
        }
        ui.add_space(10.0);
        ui.label(egui::RichText::new("Events").strong());
        egui::ScrollArea::vertical()
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for e in &self.monitor_events {
                    let color = if e.contains("[BLOCKED]") || e.contains("KNOWN-BAD") {
                        RED
                    } else if e.contains("[SUSPICIOUS]") {
                        AMBER
                    } else {
                        egui::Color32::LIGHT_GRAY
                    };
                    ui.label(egui::RichText::new(e).color(color));
                }
                if self.monitor_events.is_empty() {
                    ui.label(egui::RichText::new("No events yet.").weak());
                }
            });
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1040.0, 680.0])
            .with_min_inner_size([820.0, 540.0])
            .with_title("ShieldClean"),
        ..Default::default()
    };
    eframe::run_native(
        "ShieldClean",
        options,
        Box::new(|cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            Ok(Box::new(App::default()))
        }),
    )
}
