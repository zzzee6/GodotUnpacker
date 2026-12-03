"""GodotUnpacker 图形界面。

基于 tkinter，后台线程执行解包，避免界面卡死。
"""
from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import core

APP_TITLE = "GodotUnpacker - 加密 Godot 资源解包工具"


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        root.title(APP_TITLE)
        root.geometry("760x560")
        root.minsize(640, 480)

        self.apk_path = tk.StringVar()
        self.out_dir = tk.StringVar()
        self.gdre_path = tk.StringVar()
        self.decompile = tk.BooleanVar(value=False)
        self.q: queue.Queue = queue.Queue()
        self.working = False

        self._build_ui()
        self.root.after(100, self._poll_queue)

    def _build_ui(self):
        pad = {"padx": 8, "pady": 6}
        main = ttk.Frame(self.root, padding=12)
        main.pack(fill=tk.BOTH, expand=True)

        # APK 选择
        f1 = ttk.LabelFrame(main, text="1. 选择 APK", padding=8)
        f1.pack(fill=tk.X, **pad)
        ttk.Entry(f1, textvariable=self.apk_path).pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Button(f1, text="浏览...", command=self._pick_apk).pack(side=tk.LEFT, padx=(6, 0))

        # 输出目录
        f2 = ttk.LabelFrame(main, text="2. 输出目录", padding=8)
        f2.pack(fill=tk.X, **pad)
        ttk.Entry(f2, textvariable=self.out_dir).pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Button(f2, text="浏览...", command=self._pick_out).pack(side=tk.LEFT, padx=(6, 0))

        # 选项
        f3 = ttk.LabelFrame(main, text="3. 选项（可选）", padding=8)
        f3.pack(fill=tk.X, **pad)
        ttk.Checkbutton(f3, text="解包后用 GDRE 反编译 GDScript", variable=self.decompile,
                        command=self._toggle_gdre).pack(anchor=tk.W)
        row = ttk.Frame(f3)
        row.pack(fill=tk.X, pady=(6, 0))
        ttk.Label(row, text="gdre_tools.exe:").pack(side=tk.LEFT)
        self.gdre_entry = ttk.Entry(row, textvariable=self.gdre_path)
        self.gdre_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(6, 0))
        ttk.Button(row, text="浏览...", command=self._pick_gdre).pack(side=tk.LEFT, padx=(6, 0))

        # 操作按钮
        btns = ttk.Frame(main)
        btns.pack(fill=tk.X, **pad)
        self.btn_start = ttk.Button(btns, text="开始解包", command=self._start)
        self.btn_start.pack(side=tk.LEFT)
        ttk.Button(btns, text="打开输出目录", command=self._open_out).pack(side=tk.LEFT, padx=6)
        ttk.Button(btns, text="清空日志", command=self._clear_log).pack(side=tk.LEFT)

        # 进度
        pf = ttk.Frame(main)
        pf.pack(fill=tk.X, **pad)
        self.progress = ttk.Progressbar(pf, mode="determinate", maximum=100)
        self.progress.pack(fill=tk.X, expand=True)
        self.progress_label = ttk.Label(pf, text="就绪")
        self.progress_label.pack(anchor=tk.W)

        # 日志
        lf = ttk.LabelFrame(main, text="日志", padding=6)
        lf.pack(fill=tk.BOTH, expand=True, **pad)
        self.log = tk.Text(lf, height=12, wrap=tk.WORD, font=("Consolas", 9))
        scroll = ttk.Scrollbar(lf, command=self.log.yview)
        self.log.configure(yscrollcommand=scroll.set)
        self.log.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self._toggle_gdre()

    def _toggle_gdre(self):
        state = tk.NORMAL if self.decompile.get() else tk.DISABLED
        self.gdre_entry.configure(state=state)

    def _log(self, msg: str):
        self.log.insert(tk.END, msg + "\n")
        self.log.see(tk.END)

    def _clear_log(self):
        self.log.delete("1.0", tk.END)

    def _pick_apk(self):
        p = filedialog.askopenfilename(title="选择 Godot APK",
                                       filetypes=[("APK 文件", "*.apk"), ("所有文件", "*.*")])
        if p:
            self.apk_path.set(p)
            if not self.out_dir.get():
                self.out_dir.set(os.path.join(os.path.dirname(p), "unpacked"))

    def _pick_out(self):
        p = filedialog.askdirectory(title="选择输出目录")
        if p:
            self.out_dir.set(p)

    def _pick_gdre(self):
        p = filedialog.askopenfilename(title="选择 gdre_tools.exe",
                                       filetypes=[("可执行文件", "*.exe"), ("所有文件", "*.*")])
        if p:
            self.gdre_path.set(p)

    def _open_out(self):
        d = self.out_dir.get()
        if d and os.path.isdir(d):
            try:
                os.startfile(d)
            except Exception as e:
                messagebox.showerror("错误", str(e))
        else:
            messagebox.showinfo("提示", "输出目录尚不存在")

    def _start(self):
        if self.working:
            return
        apk = self.apk_path.get().strip()
        out = self.out_dir.get().strip()
        if not apk or not os.path.isfile(apk):
            messagebox.showerror("错误", "请先选择有效的 APK 文件")
            return
        if not out:
            messagebox.showerror("错误", "请选择输出目录")
            return
        gdre = self.gdre_path.get().strip() if self.decompile.get() else ""
        if self.decompile.get() and (not gdre or not os.path.isfile(gdre)):
            messagebox.showerror("错误", "已启用反编译，请选择有效的 gdre_tools.exe")
            return

        self.working = True
        self.btn_start.configure(state=tk.DISABLED)
        self.progress["value"] = 0
        self._clear_log()
        self._log(f"开始解包: {apk}")
        self._log(f"输出目录: {out}")

        t = threading.Thread(target=self._work, args=(apk, out, gdre), daemon=True)
        t.start()

    def _progress(self, stage: str, cur: int, total: int):
        self.q.put(("progress", (stage, cur, total)))

    def _work(self, apk: str, out: str, gdre: str):
        try:
            result = core.analyze(apk, self._progress)
            self.q.put(("log", f"密钥: {result.key.hex()}"))
            self.q.put(("log", f"资源条目: {len(result.resources)}"))

            ok, fail = core.extract(apk, out, self._progress)
            self.q.put(("log", f"解包完成: 成功 {ok} / 失败 {fail}"))

            if gdre:
                self._run_gdre(out, gdre)
            self.q.put(("done", None))
        except Exception as e:
            self.q.put(("error", f"{type(e).__name__}: {e}"))

    def _run_gdre(self, out: str, gdre: str):
        """对每个 .gdc 逐个调用 GDRE 反编译。"""
        gdc_files = []
        for root, _, files in os.walk(out):
            for f in files:
                if f.lower().endswith(".gdc"):
                    gdc_files.append(os.path.join(root, f))
        if not gdc_files:
            self.q.put(("log", "未找到 .gdc 文件，跳过反编译"))
            return

        self.q.put(("log", f"GDRE 反编译 {len(gdc_files)} 个脚本..."))
        outdir = os.path.join(out, "_decompiled")
        os.makedirs(outdir, exist_ok=True)
        ok = fail = 0
        for i, gdc in enumerate(gdc_files):
            self.q.put(("progress", ("GDRE 反编译", i, len(gdc_files))))
            try:
                r = subprocess.run(
                    [gdre, "--headless", "--bytecode=4.5.0-stable",
                     f"--decompile={gdc}", f"--output={outdir}"],
                    capture_output=True, text=True, timeout=120,
                )
                if os.path.exists(outdir):
                    ok += 1
                else:
                    fail += 1
            except Exception:
                fail += 1
        self.q.put(("log", f"反编译完成: 成功 {ok} / 失败 {fail}，输出: {outdir}"))

    def _poll_queue(self):
        try:
            while True:
                kind, data = self.q.get_nowait()
                if kind == "progress":
                    stage, cur, total = data
                    pct = int(cur / total * 100) if total else 0
                    self.progress["value"] = pct
                    self.progress_label.configure(text=f"{stage}: {cur}/{total} ({pct}%)")
                elif kind == "log":
                    self._log(str(data))
                elif kind == "error":
                    self._log("错误: " + str(data))
                    messagebox.showerror("解包失败", str(data))
                    self._finish()
                elif kind == "done":
                    self.progress["value"] = 100
                    self.progress_label.configure(text="完成")
                    self._log("全部完成。")
                    self._finish()
        except queue.Empty:
            pass
        self.root.after(100, self._poll_queue)

    def _finish(self):
        self.working = False
        self.btn_start.configure(state=tk.NORMAL)


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
