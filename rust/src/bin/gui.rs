//! GodotUnpacker GUI —— egui/eframe 图形界面。
//! GPL-3.0-only。

use eframe::egui;
use godot_unpacker::{analyze, extract, hex};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

enum Msg {
    Log(String),
    Progress(String, usize, usize),
    Done(usize, usize, String),
    Error(String),
}

struct App {
    apk: String,
    out: String,
    logs: Vec<String>,
    stage: String,
    cur: usize,
    total: usize,
    running: bool,
    rx: Receiver<Msg>,
    tx: Sender<Msg>,
    last_key: String,
}

fn install_chinese_font(ctx: &egui::Context) {
    // 注入系统中文字体，覆盖 egui 默认字体缺少的 CJK 字形。
    // 优先微软雅黑（TTC），其次黑体（TTF）；都加载为 FontData 供 egui 合成。
    let candidates = [
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\simsun.ttc",
        r"C:\Windows\Fonts\Deng.ttf",
    ];
    let mut fonts = egui::FontDefinitions::default();
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts.font_data.insert(
                "cjk".to_owned(),
                egui::FontData::from_owned(bytes),
            );
            // 主字体与等宽字体都把 cjk 放到最前，缺字时回退到默认字体
            fonts.families.entry(egui::FontFamily::Proportional)
                .or_default().insert(0, "cjk".to_owned());
            fonts.families.entry(egui::FontFamily::Monospace)
                .or_default().insert(0, "cjk".to_owned());
            break;
        }
    }
    ctx.set_fonts(fonts);
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        install_chinese_font(&cc.egui_ctx);
        let (tx, rx) = mpsc::channel();
        let mut app = Self {
            apk: String::new(), out: String::new(), logs: vec![],
            stage: "就绪".into(), cur: 0, total: 1, running: false,
            rx, tx, last_key: String::new(),
        };
        app.log("选择 APK 与输出目录，然后点击「开始解包」".into());
        app
    }

    fn log(&mut self, s: String) {
        self.logs.push(s);
        if self.logs.len() > 200 { self.logs.remove(0); }
    }

    fn start(&mut self) {
        if self.running { return; }
        let apk = PathBuf::from(&self.apk);
        let out = PathBuf::from(&self.out);
        if !apk.is_file() { self.log("错误：APK 文件不存在".into()); return; }
        if self.out.is_empty() { self.log("错误：请选择输出目录".into()); return; }
        self.running = true;
        self.log(format!("开始: {}", apk.display()));
        let tx = self.tx.clone();
        thread::spawn(move || {
            let progress = {
                let tx = tx.clone();
                move |s: &str, c: usize, t: usize| {
                    let _ = tx.send(Msg::Progress(s.to_string(), c, t));
                }
            };
            match analyze(&apk, &progress) {
                Ok(a) => {
                    let _ = tx.send(Msg::Log(format!("密钥: {}", hex(&a.key))));
                    let _ = tx.send(Msg::Log(format!("资源: {} 条", a.resources.len())));
                    match extract(&apk, &out, &a, &progress) {
                        Ok((ok, fail)) => {
                            let _ = tx.send(Msg::Done(ok, fail, hex(&a.key)));
                        }
                        Err(e) => { let _ = tx.send(Msg::Error(format!("{:#}", e))); }
                    }
                }
                Err(e) => { let _ = tx.send(Msg::Error(format!("{:#}", e))); }
            }
        });
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                Msg::Log(s) => self.log(s),
                Msg::Progress(s, c, t) => { self.stage = s; self.cur = c; self.total = t.max(1); }
                Msg::Done(ok, fail, key) => {
                    self.running = false;
                    self.last_key = key;
                    self.log(format!("完成: 成功 {} / 失败 {}", ok, fail));
                }
                Msg::Error(e) => { self.running = false; self.log(format!("错误: {}", e)); }
            }
        }

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("GodotUnpacker - 加密 Godot 资源解包");
            ui.label("纯本地静态分析密钥，无需设备或调试环境。GPL-3.0-only");
            ui.separator();

            ui.horizontal(|ui| {
                ui.label("APK:");
                ui.text_edit_singleline(&mut self.apk);
                if ui.button("浏览...").clicked() {
                    if let Some(p) = rfd::FileDialog::new().add_filter("APK", &["apk"]).pick_file() {
                        self.apk = p.display().to_string();
                        if self.out.is_empty() {
                            self.out = p.parent().unwrap_or(&p).join("unpacked").display().to_string();
                        }
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.label("输出:");
                ui.text_edit_singleline(&mut self.out);
                if ui.button("浏览...").clicked() {
                    if let Some(p) = rfd::FileDialog::new().pick_folder() {
                        self.out = p.display().to_string();
                    }
                }
            });

            ui.separator();
            if ui.add_enabled(!self.running, egui::Button::new("开始解包")).clicked() {
                self.start();
            }
            ui.label(format!("{}: {}/{}", self.stage, self.cur, self.total));
            let pct = self.cur as f32 / self.total as f32;
            ui.add(egui::ProgressBar::new(pct).show_percentage());
            if !self.last_key.is_empty() {
                ui.monospace(format!("密钥: {}", self.last_key));
            }
            ui.separator();
            ui.label("日志:");
            egui::ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                for line in &self.logs { ui.monospace(line); }
            });
        });
    }
}

fn main() -> eframe::Result<()> {
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([720.0, 560.0]),
        ..Default::default()
    };
    eframe::run_native("GodotUnpacker", opts, Box::new(|cc| Ok(Box::new(App::new(cc)))))
}
