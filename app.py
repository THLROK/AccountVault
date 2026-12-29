"""AccountVault — Local Offline Password & Account Manager (Windows Desktop UI).

Pure Python + Tkinter 9.0 + Windows CNG AES-256-GCM.
Runs 100% locally on the user's machine with zero network access.
"""

from __future__ import annotations

import ctypes
import os
from pathlib import Path
import time
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
import webbrowser
from typing import Callable, List, Optional

from crypto import (
    AuthenticationError,
    CryptoError,
    evaluate_password_strength,
    generate_password,
)
from vault import AccountEntry, VaultManager


# Color palette (modern light slate theme)
COLORS = {
    "bg": "#F1F5F9",
    "surface": "#FFFFFF",
    "sidebar": "#F8FAFC",
    "border": "#E2E8F0",
    "border_strong": "#CBD5E1",
    "text": "#0F172A",
    "text_secondary": "#475569",
    "text_muted": "#64748B",
    "primary": "#2563EB",
    "primary_hover": "#1D4ED8",
    "primary_soft": "#EFF6FF",
    "danger": "#DC2626",
    "danger_soft": "#FEF2F2",
    "success": "#16A34A",
    "warning": "#D97706",
    "warning_soft": "#FFFBEB",
    "gold": "#EAB308",
    "badge_bg": "#E2E8F0",
    "badge_fg": "#334155",
}

FONT_UI = "Microsoft YaHei UI"
FONT_MONO = "Consolas"


def enable_windows_dpi_awareness() -> None:
    """Make Tkinter render crisp text on high-DPI Windows monitors."""
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def center_window(win: tk.Toplevel | tk.Tk, width: int, height: int, parent: Optional[tk.Misc] = None) -> None:
    win.update_idletasks()
    if parent is not None:
        px = parent.winfo_rootx()
        py = parent.winfo_rooty()
        pw = parent.winfo_width()
        ph = parent.winfo_height()
        x = max(20, px + (pw - width) // 2)
        y = max(20, py + (ph - height) // 2)
    else:
        sw = win.winfo_screenwidth()
        sh = win.winfo_screenheight()
        x = max(20, (sw - width) // 2)
        y = max(20, (sh - height) // 2)
    win.geometry(f"{width}x{height}+{x}+{y}")


class StrengthBar(tk.Frame):
    """Compact password strength meter."""

    def __init__(self, master: tk.Misc, bg: str = COLORS["surface"]) -> None:
        super().__init__(master, bg=bg)
        self._bg = bg

        self.canvas = tk.Canvas(self, height=6, bg=COLORS["border"], highlightthickness=0)
        self.canvas.pack(side="left", fill="x", expand=True, pady=4)
        self.label = tk.Label(
            self,
            text="未输入",
            font=(FONT_UI, 8),
            fg=COLORS["text_muted"],
            bg=bg,
            width=6,
            anchor="e",
        )
        self.label.pack(side="right", padx=(8, 0))

        self._score = 0
        self._color = COLORS["text_muted"]
        self.canvas.bind("<Configure>", lambda _e: self._redraw())

    def update_password(self, password: str) -> None:
        score, text, color = evaluate_password_strength(password)
        self._score = score
        self._color = color
        self.label.configure(text=text, fg=color)
        self._redraw()

    def _redraw(self) -> None:
        self.canvas.delete("all")
        w = max(1, self.canvas.winfo_width())
        h = max(1, self.canvas.winfo_height())
        fill_w = int(w * (self._score / 100.0))
        if fill_w > 0:
            self.canvas.create_rectangle(0, 0, fill_w, h, fill=self._color, outline="")


class PasswordGeneratorDialog(tk.Toplevel):
    """Modal password generator dialog."""

    def __init__(
        self,
        parent: tk.Misc,
        on_copy: Callable[[str], None],
        on_use: Optional[Callable[[str], None]] = None,
    ) -> None:
        super().__init__(parent)
        self.title("强密码生成器")
        self.configure(bg=COLORS["surface"])
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        self._on_copy = on_copy
        self._on_use = on_use

        self.length_var = tk.IntVar(value=16)
        self.upper_var = tk.BooleanVar(value=True)
        self.lower_var = tk.BooleanVar(value=True)
        self.digits_var = tk.BooleanVar(value=True)
        self.symbols_var = tk.BooleanVar(value=True)
        self.no_ambig_var = tk.BooleanVar(value=True)
        self.pwd_var = tk.StringVar()

        self._build_ui()
        self._regenerate()
        center_window(self, 470, 390, parent)
        self.bind("<Escape>", lambda _e: self.destroy())

    def _build_ui(self) -> None:
        wrap = tk.Frame(self, bg=COLORS["surface"], padx=22, pady=18)
        wrap.pack(fill="both", expand=True)

        tk.Label(
            wrap,
            text="随机强密码生成器",
            font=(FONT_UI, 13, "bold"),
            fg=COLORS["text"],
            bg=COLORS["surface"],
        ).pack(anchor="w")

        # Preview box
        preview_box = tk.Frame(
            wrap,
            bg=COLORS["bg"],
            highlightbackground=COLORS["border_strong"],
            highlightthickness=1,
            padx=12,
            pady=10,
        )
        preview_box.pack(fill="x", pady=(12, 8))

        self.pwd_entry = tk.Entry(
            preview_box,
            textvariable=self.pwd_var,
            font=(FONT_MONO, 13, "bold"),
            fg=COLORS["text"],
            bg=COLORS["bg"],
            relief="flat",
            readonlybackground=COLORS["bg"],
            state="readonly",
        )
        self.pwd_entry.pack(fill="x")

        self.strength = StrengthBar(wrap, bg=COLORS["surface"])
        self.strength.pack(fill="x", pady=(0, 12))

        # Length slider
        len_row = tk.Frame(wrap, bg=COLORS["surface"])
        len_row.pack(fill="x", pady=(4, 6))
        tk.Label(
            len_row,
            text="密码长度",
            font=(FONT_UI, 10),
            fg=COLORS["text"],
            bg=COLORS["surface"],
        ).pack(side="left")
        self.len_label = tk.Label(
            len_row,
            text="16 位",
            font=(FONT_UI, 10, "bold"),
            fg=COLORS["primary"],
            bg=COLORS["surface"],
        )
        self.len_label.pack(side="right")

        scale = ttk.Scale(
            wrap,
            from_=8,
            to=48,
            orient="horizontal",
            variable=self.length_var,
            command=self._on_length_change,
        )
        scale.pack(fill="x", pady=(0, 12))

        # Character options
        opts = tk.Frame(wrap, bg=COLORS["surface"])
        opts.pack(fill="x", pady=(0, 14))

        checks = [
            ("包含大写字母 (A-Z)", self.upper_var),
            ("包含小写字母 (a-z)", self.lower_var),
            ("包含数字 (0-9)", self.digits_var),
            ("包含特殊符号 (!@#$...)", self.symbols_var),
            ("排除易混淆字符 (O / 0 / I / l / 1)", self.no_ambig_var),
        ]
        for text, var in checks:
            ttk.Checkbutton(
                opts,
                text=text,
                variable=var,
                command=self._regenerate,
            ).pack(anchor="w", pady=2)

        # Action buttons
        btns = tk.Frame(wrap, bg=COLORS["surface"])
        btns.pack(fill="x", pady=(8, 0))

        ttk.Button(btns, text="重新生成", command=self._regenerate).pack(side="left")
        ttk.Button(btns, text="复制密码", command=self._copy).pack(side="left", padx=(8, 0))

        if self._on_use is not None:
            ttk.Button(
                btns,
                text="填入此密码",
                style="Primary.TButton",
                command=self._use,
            ).pack(side="right")
        else:
            ttk.Button(btns, text="关闭", command=self.destroy).pack(side="right")

    def _on_length_change(self, val: str) -> None:
        n = int(float(val))
        self.length_var.set(n)
        self.len_label.configure(text=f"{n} 位")
        self._regenerate()

    def _regenerate(self) -> None:
        pwd = generate_password(
            length=self.length_var.get(),
            use_upper=self.upper_var.get(),
            use_lower=self.lower_var.get(),
            use_digits=self.digits_var.get(),
            use_symbols=self.symbols_var.get(),
            exclude_ambiguous=self.no_ambig_var.get(),
        )
        self.pwd_var.set(pwd)
        self.strength.update_password(pwd)

    def _copy(self) -> None:
        self._on_copy(self.pwd_var.get())

    def _use(self) -> None:
        if self._on_use:
            self._on_use(self.pwd_var.get())
        self.destroy()


class AccountEditorDialog(tk.Toplevel):
    """Modal dialog for creating or editing an account entry."""

    def __init__(
        self,
        parent: tk.Misc,
        categories: List[str],
        on_save: Callable[[AccountEntry], None],
        on_copy: Callable[[str], None],
        entry: Optional[AccountEntry] = None,
    ) -> None:
        super().__init__(parent)
        self._is_edit = entry is not None
        self._entry = entry
        self._categories = categories
        self._on_save = on_save
        self._on_copy = on_copy
        self._show_pwd = False

        self.title("编辑账号" if self._is_edit else "新建账号")
        self.configure(bg=COLORS["surface"])
        self.resizable(True, True)
        self.minsize(520, 560)
        self.transient(parent)
        self.grab_set()

        self.title_var = tk.StringVar(value=entry.title if entry else "")
        self.cat_var = tk.StringVar(value=entry.category if entry else "常用")
        self.user_var = tk.StringVar(value=entry.username if entry else "")
        self.pwd_var = tk.StringVar(value=entry.password if entry else "")
        self.url_var = tk.StringVar(value=entry.url if entry else "")
        self.bind_var = tk.StringVar(value=entry.bind_info if entry else "")
        self.fav_var = tk.BooleanVar(value=entry.favorite if entry else False)

        self._build_ui()
        if entry and entry.notes:
            self.notes_text.insert("1.0", entry.notes)
        self.strength.update_password(self.pwd_var.get())

        center_window(self, 560, 620, parent)
        self.title_entry.focus_set()
        self.bind("<Escape>", lambda _e: self.destroy())
        self.bind("<Control-s>", lambda _e: self._save())

    def _build_ui(self) -> None:
        wrap = tk.Frame(self, bg=COLORS["surface"], padx=24, pady=20)
        wrap.pack(fill="both", expand=True)

        header = tk.Frame(wrap, bg=COLORS["surface"])
        header.pack(fill="x", pady=(0, 14))
        tk.Label(
            header,
            text="编辑账号信息" if self._is_edit else "添加新账号",
            font=(FONT_UI, 14, "bold"),
            fg=COLORS["text"],
            bg=COLORS["surface"],
        ).pack(side="left")
        ttk.Checkbutton(
            header,
            text="⭐ 置顶收藏",
            variable=self.fav_var,
        ).pack(side="right")

        form = tk.Frame(wrap, bg=COLORS["surface"])
        form.pack(fill="both", expand=True)
        form.columnconfigure(1, weight=1)

        def add_label(row: int, text: str) -> None:
            tk.Label(
                form,
                text=text,
                font=(FONT_UI, 9, "bold"),
                fg=COLORS["text_secondary"],
                bg=COLORS["surface"],
                anchor="w",
            ).grid(row=row, column=0, sticky="w", pady=(8, 4), padx=(0, 12))

        # Row 0: Title
        add_label(0, "名称 *")
        self.title_entry = ttk.Entry(form, textvariable=self.title_var, font=(FONT_UI, 10))
        self.title_entry.grid(row=0, column=1, sticky="ew", pady=(8, 4))

        # Row 1: Category
        add_label(1, "分类")
        cat_combo = ttk.Combobox(form, textvariable=self.cat_var, values=self._categories, font=(FONT_UI, 10))
        cat_combo.grid(row=1, column=1, sticky="ew", pady=(8, 4))

        # Row 2: Username
        add_label(2, "账号 / 用户名")
        ttk.Entry(form, textvariable=self.user_var, font=(FONT_UI, 10)).grid(
            row=2, column=1, sticky="ew", pady=(8, 4)
        )

        # Row 3: Password + controls
        add_label(3, "密码")
        pwd_frame = tk.Frame(form, bg=COLORS["surface"])
        pwd_frame.grid(row=3, column=1, sticky="ew", pady=(8, 2))
        pwd_frame.columnconfigure(0, weight=1)

        self.pwd_entry = ttk.Entry(
            pwd_frame,
            textvariable=self.pwd_var,
            font=(FONT_MONO, 10),
            show="•",
        )
        self.pwd_entry.grid(row=0, column=0, sticky="ew")
        self.pwd_var.trace_add("write", lambda *_: self.strength.update_password(self.pwd_var.get()))

        self.toggle_btn = ttk.Button(pwd_frame, text="显示", width=6, command=self._toggle_pwd)
        self.toggle_btn.grid(row=0, column=1, padx=(6, 0))
        ttk.Button(pwd_frame, text="生成", width=6, command=self._open_generator).grid(
            row=0, column=2, padx=(6, 0)
        )

        # Row 4: Strength bar
        self.strength = StrengthBar(form, bg=COLORS["surface"])
        self.strength.grid(row=4, column=1, sticky="ew", pady=(0, 4))

        # Row 5: URL
        add_label(5, "网址")
        ttk.Entry(form, textvariable=self.url_var, font=(FONT_UI, 10)).grid(
            row=5, column=1, sticky="ew", pady=(8, 4)
        )

        # Row 6: Bind info
        add_label(6, "绑定 / 登录方式")
        bind_entry = ttk.Entry(form, textvariable=self.bind_var, font=(FONT_UI, 10))
        bind_entry.grid(row=6, column=1, sticky="ew", pady=(8, 2))
        tk.Label(
            form,
            text="例如：绑定手机 138xxxx、QQ邮箱、微信扫码登录（防久不用忘掉怎么登）",
            font=(FONT_UI, 8),
            fg=COLORS["text_muted"],
            bg=COLORS["surface"],
        ).grid(row=7, column=1, sticky="w", pady=(0, 6))

        # Row 8: Notes
        tk.Label(
            form,
            text="备注 / 密保",
            font=(FONT_UI, 9, "bold"),
            fg=COLORS["text_secondary"],
            bg=COLORS["surface"],
            anchor="nw",
        ).grid(row=8, column=0, sticky="nw", pady=(8, 4), padx=(0, 12))

        notes_wrap = tk.Frame(
            form,
            bg=COLORS["border_strong"],
            padx=1,
            pady=1,
        )
        notes_wrap.grid(row=8, column=1, sticky="nsew", pady=(8, 4))
        form.rowconfigure(8, weight=1)

        self.notes_text = tk.Text(
            notes_wrap,
            font=(FONT_UI, 9),
            height=6,
            wrap="word",
            relief="flat",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            padx=8,
            pady=6,
        )
        self.notes_text.pack(fill="both", expand=True)

        # Bottom buttons
        footer = tk.Frame(wrap, bg=COLORS["surface"])
        footer.pack(fill="x", pady=(16, 0))
        ttk.Button(footer, text="取消", command=self.destroy).pack(side="right", padx=(8, 0))
        ttk.Button(
            footer,
            text="保存账号 (Ctrl+S)",
            style="Primary.TButton",
            command=self._save,
        ).pack(side="right")

    def _toggle_pwd(self) -> None:
        self._show_pwd = not self._show_pwd
        self.pwd_entry.configure(show="" if self._show_pwd else "•")
        self.toggle_btn.configure(text="隐藏" if self._show_pwd else "显示")

    def _open_generator(self) -> None:
        def apply_pwd(pwd: str) -> None:
            self.pwd_var.set(pwd)
            if not self._show_pwd:
                self._toggle_pwd()

        PasswordGeneratorDialog(self, on_copy=self._on_copy, on_use=apply_pwd)

    def _save(self) -> None:
        title = self.title_var.get().strip()
        if not title:
            messagebox.showwarning("请填写名称", "请先输入网站或应用名称。", parent=self)
            self.title_entry.focus_set()
            return

        category = self.cat_var.get().strip() or "其他"
        notes = self.notes_text.get("1.0", "end-1c").strip()

        if self._entry:
            updated = AccountEntry(
                id=self._entry.id,
                title=title,
                category=category,
                username=self.user_var.get().strip(),
                password=self.pwd_var.get(),
                url=self.url_var.get().strip(),
                bind_info=self.bind_var.get().strip(),
                notes=notes,
                favorite=self.fav_var.get(),
                created_at=self._entry.created_at,
                updated_at=self._entry.updated_at,
                last_used_at=self._entry.last_used_at,
            )
            self._on_save(updated)
        else:
            created = AccountEntry(
                title=title,
                category=category,
                username=self.user_var.get().strip(),
                password=self.pwd_var.get(),
                url=self.url_var.get().strip(),
                bind_info=self.bind_var.get().strip(),
                notes=notes,
                favorite=self.fav_var.get(),
            )
            self._on_save(created)

        self.destroy()


class SettingsBackupDialog(tk.Toplevel):
    """Settings, master password change, encrypted backup, and CSV import/export."""

    def __init__(
        self,
        parent: tk.Misc,
        vault: VaultManager,
        on_changed: Callable[[str], None],
    ) -> None:
        super().__init__(parent)
        self.title("安全设置与备份管理")
        self.configure(bg=COLORS["surface"])
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        self.vault = vault
        self._on_changed = on_changed

        self._build_ui()
        center_window(self, 560, 480, parent)
        self.bind("<Escape>", lambda _e: self.destroy())

    def _build_ui(self) -> None:
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=14, pady=14)

        tab_sec = tk.Frame(nb, bg=COLORS["surface"], padx=18, pady=16)
        tab_bak = tk.Frame(nb, bg=COLORS["surface"], padx=18, pady=16)
        tab_csv = tk.Frame(nb, bg=COLORS["surface"], padx=18, pady=16)

        nb.add(tab_sec, text="  安全设置  ")
        nb.add(tab_bak, text="  加密备份与恢复  ")
        nb.add(tab_csv, text="  CSV 导入 / 导出  ")

        self._build_security_tab(tab_sec)
        self._build_backup_tab(tab_bak)
        self._build_csv_tab(tab_csv)

    def _build_security_tab(self, parent: tk.Frame) -> None:
        # Auto-lock & clipboard settings
        tk.Label(
            parent,
            text="自动保护策略",
            font=(FONT_UI, 11, "bold"),
            fg=COLORS["text"],
            bg=COLORS["surface"],
        ).pack(anchor="w")

        grid = tk.Frame(parent, bg=COLORS["surface"])
        grid.pack(fill="x", pady=(8, 12))

        tk.Label(
            grid,
            text="无操作自动锁定：",
            font=(FONT_UI, 9),
            fg=COLORS["text_secondary"],
            bg=COLORS["surface"],
        ).grid(row=0, column=0, sticky="w", pady=6)

        lock_options = ["3 分钟", "5 分钟", "10 分钟", "15 分钟", "30 分钟", "60 分钟", "从不自动锁定"]
        lock_map = {3: "3 分钟", 5: "5 分钟", 10: "10 分钟", 15: "15 分钟", 30: "30 分钟", 60: "60 分钟", 0: "从不自动锁定"}
        cur_lock = int(self.vault.settings.get("auto_lock_minutes", 10))
        self.lock_var = tk.StringVar(value=lock_map.get(cur_lock, "10 分钟"))
        ttk.Combobox(grid, textvariable=self.lock_var, values=lock_options, state="readonly", width=18).grid(
            row=0, column=1, sticky="w", padx=(8, 0)
        )

        tk.Label(
            grid,
            text="复制密码后自动清空剪贴板：",
            font=(FONT_UI, 9),
            fg=COLORS["text_secondary"],
            bg=COLORS["surface"],
        ).grid(row=1, column=0, sticky="w", pady=6)

        clip_options = ["10 秒", "20 秒", "30 秒", "60 秒", "不自动清空"]
        clip_map = {10: "10 秒", 20: "20 秒", 30: "30 秒", 60: "60 秒", 0: "不自动清空"}
        cur_clip = int(self.vault.settings.get("clipboard_clear_seconds", 20))
        self.clip_var = tk.StringVar(value=clip_map.get(cur_clip, "20 秒"))
        ttk.Combobox(grid, textvariable=self.clip_var, values=clip_options, state="readonly", width=18).grid(
            row=1, column=1, sticky="w", padx=(8, 0)
        )

        ttk.Button(parent, text="保存保护策略", style="Primary.TButton", command=self._save_policy).pack(
            anchor="w", pady=(2, 16)
        )

        ttk.Separator(parent, orient="horizontal").pack(fill="x", pady=(0, 14))

        # Change master password
        tk.Label(
            parent,
            text="修改主密码",
            font=(FONT_UI, 11, "bold"),
            fg=COLORS["text"],
            bg=COLORS["surface"],
        ).pack(anchor="w")

        pwd_grid = tk.Frame(parent, bg=COLORS["surface"])
        pwd_grid.pack(fill="x", pady=(8, 8))
        pwd_grid.columnconfigure(1, weight=1)

        self.old_pwd_var = tk.StringVar()
        self.new_pwd_var = tk.StringVar()
        self.confirm_pwd_var = tk.StringVar()

        rows = [
            ("当前主密码：", self.old_pwd_var),
            ("新主密码：", self.new_pwd_var),
            ("确认新主密码：", self.confirm_pwd_var),
        ]
        for idx, (lbl, var) in enumerate(rows):
            tk.Label(
                pwd_grid,
                text=lbl,
                font=(FONT_UI, 9),
                fg=COLORS["text_secondary"],
                bg=COLORS["surface"],
            ).grid(row=idx, column=0, sticky="w", pady=5, padx=(0, 10))
            ttk.Entry(pwd_grid, textvariable=var, show="•", font=(FONT_MONO, 10)).grid(
                row=idx, column=1, sticky="ew", pady=5
            )

        ttk.Button(parent, text="更新主密码", command=self._change_master_password).pack(anchor="w", pady=(6, 0))

    def _save_policy(self) -> None:
        lock_text = self.lock_var.get()
        lock_mins = 0 if "从不" in lock_text else int(lock_text.split()[0])
        clip_text = self.clip_var.get()
        clip_secs = 0 if "不自动" in clip_text else int(clip_text.split()[0])

        self.vault.settings["auto_lock_minutes"] = lock_mins
        self.vault.settings["clipboard_clear_seconds"] = clip_secs
        self.vault.save(create_backup=False)
        self._on_changed("已更新自动保护策略")
        messagebox.showinfo("保存成功", "安全保护策略已生效。", parent=self)

    def _change_master_password(self) -> None:
        old_p = self.old_pwd_var.get()
        new_p = self.new_pwd_var.get()
        cfm_p = self.confirm_pwd_var.get()

        if not old_p or not new_p:
            messagebox.showwarning("输入不完整", "请输入当前主密码和新主密码。", parent=self)
            return
        if len(new_p) < 4:
            messagebox.showwarning("密码太短", "新主密码长度至少为 4 位，建议 8 位以上。", parent=self)
            return
        if new_p != cfm_p:
            messagebox.showwarning("两次输入不一致", "两次输入的新主密码不一致，请重新确认。", parent=self)
            return

        try:
            self.vault.change_master_password(old_p, new_p)
        except AuthenticationError:
            messagebox.showerror("验证失败", "当前主密码不正确。", parent=self)
            return
        except Exception as exc:
            messagebox.showerror("修改失败", str(exc), parent=self)
            return

        self.old_pwd_var.set("")
        self.new_pwd_var.set("")
        self.confirm_pwd_var.set("")
        self._on_changed("主密码已更新并使用新密钥重新加密")
        messagebox.showinfo("修改成功", "主密码已更新，请牢记您的新主密码！", parent=self)

    def _build_backup_tab(self, parent: tk.Frame) -> None:
        tk.Label(
            parent,
            text="本地加密备份（推荐）",
            font=(FONT_UI, 11, "bold"),
            fg=COLORS["text"],
            bg=COLORS["surface"],
        ).pack(anchor="w")

        tk.Label(
            parent,
            text=(
                "所有账号都加密保存在本机 data/vault.enc 中，每次修改时软件还会自动在\n"
                "data/backups/ 保留最近 12 份历史快照。您也可以随时导出加密备份到 U 盘或\n"
                "其他磁盘目录，防止电脑故障丢失数据。"
            ),
            font=(FONT_UI, 9),
            fg=COLORS["text_secondary"],
            bg=COLORS["surface"],
            justify="left",
        ).pack(anchor="w", pady=(6, 14))

        path_box = tk.Frame(
            parent,
            bg=COLORS["bg"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=10,
            pady=8,
        )
        path_box.pack(fill="x", pady=(0, 14))
        tk.Label(
            path_box,
            text=f"当前数据文件：{self.vault.vault_path}",
            font=(FONT_UI, 8),
            fg=COLORS["text_secondary"],
            bg=COLORS["bg"],
            wraplength=480,
            justify="left",
        ).pack(anchor="w")

        btn_row = tk.Frame(parent, bg=COLORS["surface"])
        btn_row.pack(fill="x", pady=4)
        ttk.Button(
            btn_row,
            text="导出加密备份 (.enc)",
            style="Primary.TButton",
            command=self._export_enc,
        ).pack(side="left")
        ttk.Button(
            btn_row,
            text="从加密备份合并恢复",
            command=self._import_enc,
        ).pack(side="left", padx=(10, 0))
        ttk.Button(
            btn_row,
            text="打开数据目录",
            command=self._open_data_dir,
        ).pack(side="right")

    def _export_enc(self) -> None:
        path = filedialog.asksaveasfilename(
            parent=self,
            title="导出加密备份",
            defaultextension=".enc",
            initialfile=f"AccountVault_backup_{time.strftime('%Y%m%d')}.enc",
            filetypes=[("加密保险箱备份", "*.enc"), ("所有文件", "*.*")],
        )
        if not path:
            return
        try:
            self.vault.export_encrypted_backup(Path(path))
            self._on_changed("已导出加密备份")
            messagebox.showinfo("导出成功", f"加密备份已保存至：\n{path}", parent=self)
        except Exception as exc:
            messagebox.showerror("导出失败", str(exc), parent=self)

    def _import_enc(self) -> None:
        path = filedialog.askopenfilename(
            parent=self,
            title="选择加密备份文件",
            filetypes=[("加密保险箱备份", "*.enc"), ("所有文件", "*.*")],
        )
        if not path:
            return
        pwd = simpledialog.askstring(
            "输入备份文件主密码",
            "请输入该备份文件对应的主密码：",
            show="•",
            parent=self,
        )
        if not pwd:
            return
        try:
            added, updated = self.vault.import_encrypted_backup(Path(path), pwd)
            self._on_changed(f"备份导入完成：新增 {added} 条，更新 {updated} 条")
            messagebox.showinfo(
                "导入成功",
                f"已从备份中合并数据：\n新增 {added} 条记录，更新 {updated} 条较新记录。",
                parent=self,
            )
        except AuthenticationError:
            messagebox.showerror("解密失败", "备份文件的主密码不正确或文件已被篡改。", parent=self)
        except Exception as exc:
            messagebox.showerror("导入失败", str(exc), parent=self)

    def _open_data_dir(self) -> None:
        self.vault.data_dir.mkdir(parents=True, exist_ok=True)
        os.startfile(str(self.vault.data_dir))  # type: ignore[attr-defined]

    def _build_csv_tab(self, parent: tk.Frame) -> None:
        tk.Label(
            parent,
            text="从 CSV 导入账号",
            font=(FONT_UI, 11, "bold"),
            fg=COLORS["text"],
            bg=COLORS["surface"],
        ).pack(anchor="w")
        tk.Label(
            parent,
            text="支持导入 Chrome / Edge 浏览器导出的密码 CSV，也支持导入本软件导出的 CSV 文件。",
            font=(FONT_UI, 9),
            fg=COLORS["text_secondary"],
            bg=COLORS["surface"],
            wraplength=490,
            justify="left",
        ).pack(anchor="w", pady=(6, 10))
        ttk.Button(parent, text="选择 CSV 文件并导入", style="Primary.TButton", command=self._import_csv).pack(
            anchor="w", pady=(0, 18)
        )

        ttk.Separator(parent, orient="horizontal").pack(fill="x", pady=(0, 14))

        tk.Label(
            parent,
            text="导出为明文 CSV（谨慎使用）",
            font=(FONT_UI, 11, "bold"),
            fg=COLORS["danger"],
            bg=COLORS["surface"],
        ).pack(anchor="w")
        tk.Label(
            parent,
            text="注意：CSV 文件为未加密的明文表格，任何能打开该文件的人都可以直接看到密码。\n日常备份请优先使用「加密备份与恢复」。如确需导出明文表格，使用后请及时彻底删除。",
            font=(FONT_UI, 9),
            fg=COLORS["text_secondary"],
            bg=COLORS["surface"],
            wraplength=490,
            justify="left",
        ).pack(anchor="w", pady=(6, 10))
        ttk.Button(parent, text="导出明文 CSV...", command=self._export_csv).pack(anchor="w")

    def _import_csv(self) -> None:
        path = filedialog.askopenfilename(
            parent=self,
            title="选择要导入的 CSV 文件",
            filetypes=[("CSV 表格文件", "*.csv"), ("所有文件", "*.*")],
        )
        if not path:
            return
        try:
            count = self.vault.import_csv(Path(path))
            self._on_changed(f"已从 CSV 导入 {count} 条账号")
            messagebox.showinfo(
                "导入完成",
                f"成功导入 {count} 条账号记录！\n建议立即删除明文 CSV 文件以保证安全。",
                parent=self,
            )
        except Exception as exc:
            messagebox.showerror("导入失败", f"解析 CSV 时出错：{exc}", parent=self)

    def _export_csv(self) -> None:
        ok = messagebox.askyesno(
            "明文导出安全警告",
            "导出的 CSV 文件不包含加密保护，所有密码将以明文保存！\n\n确定要继续导出明文 CSV 吗？",
            icon="warning",
            parent=self,
        )
        if not ok:
            return
        path = filedialog.asksaveasfilename(
            parent=self,
            title="导出明文 CSV",
            defaultextension=".csv",
            initialfile=f"accounts_plaintext_{time.strftime('%Y%m%d')}.csv",
            filetypes=[("CSV 表格文件", "*.csv")],
        )
        if not path:
            return
        try:
            count = self.vault.export_plaintext_csv(Path(path))
            self._on_changed(f"已导出 {count} 条账号到 CSV")
            messagebox.showinfo("导出完成", f"已导出 {count} 条账号。\n请妥善保管并在使用后及时删除该明文文件。", parent=self)
        except Exception as exc:
            messagebox.showerror("导出失败", str(exc), parent=self)


class AccountVaultApp(tk.Tk):
    """Main desktop application window."""

    def __init__(self, data_dir: Optional[Path] = None) -> None:
        super().__init__()
        self.vault = VaultManager(data_dir=data_dir)

        self.title("本地账号保险箱 — AccountVault")
        self.configure(bg=COLORS["bg"])
        self.minsize(980, 640)

        self._setup_styles()

        # App runtime state
        self._current_category: str = "全部"
        self._selected_entry_id: Optional[str] = None
        self._detail_pwd_visible: bool = False
        self._last_activity_ts: float = time.monotonic()

        # Clipboard auto-clear tracking
        self._clip_secret: Optional[str] = None
        self._clip_clear_job: Optional[str] = None
        self._clip_remaining: int = 0

        # Active screen container
        self._container = tk.Frame(self, bg=COLORS["bg"])
        self._container.pack(fill="both", expand=True)

        # Activity tracking for auto-lock
        for ev in ("<KeyPress>", "<ButtonPress>", "<MouseWheel>"):
            self.bind_all(ev, self._record_activity, add="+")

        self.protocol("WM_DELETE_WINDOW", self._on_close)

        center_window(self, 1140, 720)
        self._show_auth_screen()
        self.after(5000, self._check_auto_lock)

    def _setup_styles(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("vista")
        except tk.TclError:
            try:
                style.theme_use("clam")
            except tk.TclError:
                pass

        style.configure(".", font=(FONT_UI, 9))
        style.configure(
            "Primary.TButton",
            font=(FONT_UI, 9, "bold"),
            padding=(12, 6),
        )
        style.configure(
            "TButton",
            font=(FONT_UI, 9),
            padding=(10, 5),
        )
        style.configure(
            "Treeview",
            font=(FONT_UI, 10),
            rowheight=36,
            background=COLORS["surface"],
            fieldbackground=COLORS["surface"],
            foreground=COLORS["text"],
            borderwidth=0,
        )
        style.configure(
            "Treeview.Heading",
            font=(FONT_UI, 9, "bold"),
            foreground=COLORS["text_secondary"],
            padding=(8, 8),
        )
        style.map(
            "Treeview",
            background=[("selected", COLORS["primary_soft"])],
            foreground=[("selected", COLORS["primary"])],
        )

    def _clear_container(self) -> None:
        for child in self._container.winfo_children():
            child.destroy()

    def _record_activity(self, _event: Optional[tk.Event] = None) -> None:
        self._last_activity_ts = time.monotonic()

    def _check_auto_lock(self) -> None:
        if self.vault.is_unlocked:
            mins = int(self.vault.settings.get("auto_lock_minutes", 10))
            if mins > 0 and (time.monotonic() - self._last_activity_ts) >= mins * 60:
                self._lock_vault(reason=f"超过 {mins} 分钟无操作，已自动锁定")
        self.after(5000, self._check_auto_lock)

    # =========================================================================
    # Auth / Unlock Screen
    # =========================================================================

    def _show_auth_screen(self, notice: str = "") -> None:
        self._clear_container()
        self._unbind_workspace_shortcuts()

        outer = tk.Frame(self._container, bg=COLORS["bg"])
        outer.pack(fill="both", expand=True)

        card = tk.Frame(
            outer,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border_strong"],
            highlightthickness=1,
            padx=36,
            pady=32,
            width=450,
        )
        card.place(relx=0.5, rely=0.5, anchor="center")

        # Title & security badge
        tk.Label(
            card,
            text="🔒",
            font=(FONT_UI, 30),
            bg=COLORS["surface"],
        ).pack(pady=(0, 4))

        tk.Label(
            card,
            text="本地账号保险箱",
            font=(FONT_UI, 18, "bold"),
            fg=COLORS["text"],
            bg=COLORS["surface"],
        ).pack()

        tk.Label(
            card,
            text="纯本机离线运行 · AES-256-GCM 加密 · 绝不联网上传",
            font=(FONT_UI, 9),
            fg=COLORS["text_muted"],
            bg=COLORS["surface"],
        ).pack(pady=(4, 18))

        if notice:
            tk.Label(
                card,
                text=notice,
                font=(FONT_UI, 9),
                fg=COLORS["warning"],
                bg=COLORS["warning_soft"],
                padx=10,
                pady=6,
            ).pack(fill="x", pady=(0, 12))

        is_first_run = not self.vault.exists
        self._auth_pwd_var = tk.StringVar()
        self._auth_confirm_var = tk.StringVar()
        self._auth_show_var = tk.BooleanVar(value=False)

        if is_first_run:
            tk.Label(
                card,
                text="首次使用，请设置一个「主密码」来保护所有账号：",
                font=(FONT_UI, 10, "bold"),
                fg=COLORS["text"],
                bg=COLORS["surface"],
                anchor="w",
            ).pack(fill="x", pady=(0, 8))

            tk.Label(
                card,
                text="主密码",
                font=(FONT_UI, 9),
                fg=COLORS["text_secondary"],
                bg=COLORS["surface"],
                anchor="w",
            ).pack(fill="x")
            self._auth_pwd_entry = ttk.Entry(
                card,
                textvariable=self._auth_pwd_var,
                font=(FONT_MONO, 11),
                show="•",
                width=36,
            )
            self._auth_pwd_entry.pack(fill="x", pady=(4, 4), ipady=4)

            self._auth_strength = StrengthBar(card, bg=COLORS["surface"])
            self._auth_strength.pack(fill="x", pady=(0, 8))
            self._auth_pwd_var.trace_add(
                "write", lambda *_: self._auth_strength.update_password(self._auth_pwd_var.get())
            )

            tk.Label(
                card,
                text="确认主密码",
                font=(FONT_UI, 9),
                fg=COLORS["text_secondary"],
                bg=COLORS["surface"],
                anchor="w",
            ).pack(fill="x")
            self._auth_confirm_entry = ttk.Entry(
                card,
                textvariable=self._auth_confirm_var,
                font=(FONT_MONO, 11),
                show="•",
                width=36,
            )
            self._auth_confirm_entry.pack(fill="x", pady=(4, 8), ipady=4)

            ttk.Checkbutton(
                card,
                text="显示密码",
                variable=self._auth_show_var,
                command=self._toggle_auth_pwd,
            ).pack(anchor="w", pady=(0, 10))

            tip = tk.Label(
                card,
                text="重要提示：主密码仅由您自己掌握，本软件完全离线，忘记主密码将无法恢复数据，请务必牢记！",
                font=(FONT_UI, 8),
                fg=COLORS["warning"],
                bg=COLORS["warning_soft"],
                wraplength=360,
                justify="left",
                padx=10,
                pady=8,
            )
            tip.pack(fill="x", pady=(0, 12))

            self._auth_error_label = tk.Label(
                card, text="", font=(FONT_UI, 9), fg=COLORS["danger"], bg=COLORS["surface"]
            )
            self._auth_error_label.pack(fill="x", pady=(0, 6))

            btn = tk.Button(
                card,
                text="创建本地保险箱",
                font=(FONT_UI, 10, "bold"),
                bg=COLORS["primary"],
                fg="#FFFFFF",
                activebackground=COLORS["primary_hover"],
                activeforeground="#FFFFFF",
                relief="flat",
                cursor="hand2",
                pady=9,
                command=self._handle_create_vault,
            )
            btn.pack(fill="x")

            self._auth_pwd_entry.bind("<Return>", lambda _e: self._auth_confirm_entry.focus_set())
            self._auth_confirm_entry.bind("<Return>", lambda _e: self._handle_create_vault())
        else:
            tk.Label(
                card,
                text="请输入主密码解锁保险箱",
                font=(FONT_UI, 10, "bold"),
                fg=COLORS["text"],
                bg=COLORS["surface"],
                anchor="w",
            ).pack(fill="x", pady=(0, 8))

            self._auth_pwd_entry = ttk.Entry(
                card,
                textvariable=self._auth_pwd_var,
                font=(FONT_MONO, 11),
                show="•",
                width=36,
            )
            self._auth_pwd_entry.pack(fill="x", pady=(4, 8), ipady=4)

            ttk.Checkbutton(
                card,
                text="显示密码",
                variable=self._auth_show_var,
                command=self._toggle_auth_pwd,
            ).pack(anchor="w", pady=(0, 8))

            self._auth_error_label = tk.Label(
                card, text="", font=(FONT_UI, 9), fg=COLORS["danger"], bg=COLORS["surface"]
            )
            self._auth_error_label.pack(fill="x", pady=(0, 8))

            btn = tk.Button(
                card,
                text="解锁保险箱",
                font=(FONT_UI, 10, "bold"),
                bg=COLORS["primary"],
                fg="#FFFFFF",
                activebackground=COLORS["primary_hover"],
                activeforeground="#FFFFFF",
                relief="flat",
                cursor="hand2",
                pady=9,
                command=self._handle_unlock,
            )
            btn.pack(fill="x")

            self._auth_pwd_entry.bind("<Return>", lambda _e: self._handle_unlock())

        self._auth_pwd_entry.focus_set()

    def _toggle_auth_pwd(self) -> None:
        show = "" if self._auth_show_var.get() else "•"
        self._auth_pwd_entry.configure(show=show)
        if hasattr(self, "_auth_confirm_entry") and self._auth_confirm_entry.winfo_exists():
            self._auth_confirm_entry.configure(show=show)

    def _handle_create_vault(self) -> None:
        pwd = self._auth_pwd_var.get()
        cfm = self._auth_confirm_var.get()
        if len(pwd) < 4:
            self._auth_error_label.configure(text="主密码长度至少为 4 位，建议 8 位以上。")
            return
        if pwd != cfm:
            self._auth_error_label.configure(text="两次输入的主密码不一致，请重新检查。")
            return
        try:
            self.vault.create_vault(pwd)
        except Exception as exc:
            self._auth_error_label.configure(text=f"创建失败：{exc}")
            return
        self._last_activity_ts = time.monotonic()
        self._show_main_workspace()
        self._set_status("本地加密保险箱已创建！点击右上角「+ 新建账号」开始记录吧。")

    def _handle_unlock(self) -> None:
        pwd = self._auth_pwd_var.get()
        if not pwd:
            self._auth_error_label.configure(text="请输入主密码。")
            return
        try:
            self.vault.unlock(pwd)
        except AuthenticationError:
            self._auth_error_label.configure(text="主密码错误，请重新输入。")
            self._auth_pwd_entry.selection_range(0, tk.END)
            self._auth_pwd_entry.focus_set()
            return
        except CryptoError as exc:
            self._auth_error_label.configure(text=str(exc))
            return
        except Exception as exc:
            self._auth_error_label.configure(text=f"解锁出错：{exc}")
            return

        self._last_activity_ts = time.monotonic()
        self._show_main_workspace()
        self._set_status(f"解锁成功，当前共保存 {len(self.vault.entries)} 条账号记录。")

    # =========================================================================
    # Main Workspace
    # =========================================================================

    def _show_main_workspace(self) -> None:
        self._clear_container()
        self._selected_entry_id = None
        self._detail_pwd_visible = False

        # Top toolbar
        topbar = tk.Frame(
            self._container,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=16,
            pady=10,
        )
        topbar.pack(fill="x")

        tk.Label(
            topbar,
            text="🔒 本地账号保险箱",
            font=(FONT_UI, 12, "bold"),
            fg=COLORS["text"],
            bg=COLORS["surface"],
        ).pack(side="left")

        # Search bar
        search_box = tk.Frame(
            topbar,
            bg=COLORS["bg"],
            highlightbackground=COLORS["border_strong"],
            highlightthickness=1,
            padx=8,
            pady=3,
        )
        search_box.pack(side="left", padx=(22, 10), fill="x", expand=True)

        tk.Label(search_box, text="🔍", bg=COLORS["bg"], fg=COLORS["text_muted"]).pack(side="left")
        self.search_var = tk.StringVar()
        self.search_entry = tk.Entry(
            search_box,
            textvariable=self.search_var,
            font=(FONT_UI, 10),
            bg=COLORS["bg"],
            fg=COLORS["text"],
            relief="flat",
        )
        self.search_entry.pack(side="left", fill="x", expand=True, padx=(4, 4))
        self.search_var.trace_add("write", lambda *_: self._refresh_list())

        clear_btn = tk.Label(
            search_box,
            text="✕",
            font=(FONT_UI, 9),
            bg=COLORS["bg"],
            fg=COLORS["text_muted"],
            cursor="hand2",
            padx=4,
        )
        clear_btn.pack(side="right")
        clear_btn.bind("<Button-1>", lambda _e: self._clear_search())

        # Sort dropdown
        self.sort_var = tk.StringVar(value="默认排序")
        sort_combo = ttk.Combobox(
            topbar,
            textvariable=self.sort_var,
            values=["默认排序", "按名称排序", "最近使用", "最久未用"],
            state="readonly",
            width=11,
        )
        sort_combo.pack(side="left", padx=(0, 12))
        sort_combo.bind("<<ComboboxSelected>>", lambda _e: self._refresh_list())

        # Action buttons
        add_btn = tk.Button(
            topbar,
            text="+ 新建账号",
            font=(FONT_UI, 9, "bold"),
            bg=COLORS["primary"],
            fg="#FFFFFF",
            activebackground=COLORS["primary_hover"],
            activeforeground="#FFFFFF",
            relief="flat",
            cursor="hand2",
            padx=12,
            pady=5,
            command=self._open_add_dialog,
        )
        add_btn.pack(side="left", padx=(0, 8))

        ttk.Button(topbar, text="密码生成器", command=self._open_generator_dialog).pack(side="left", padx=(0, 6))
        ttk.Button(topbar, text="设置与备份", command=self._open_settings_dialog).pack(side="left", padx=(0, 6))
        ttk.Button(topbar, text="锁定", command=lambda: self._lock_vault("已手动锁定保险箱")).pack(side="left")

        # Body: Left sidebar + Paned (List | Detail)
        body = tk.Frame(self._container, bg=COLORS["bg"])
        body.pack(fill="both", expand=True)

        # Left sidebar
        self.sidebar = tk.Frame(
            body,
            bg=COLORS["sidebar"],
            width=188,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        # Paned window for account list and details
        paned = tk.PanedWindow(
            body,
            orient="horizontal",
            bg=COLORS["border"],
            sashwidth=4,
            sashrelief="flat",
            bd=0,
        )
        paned.pack(side="left", fill="both", expand=True)

        # Center list panel
        list_panel = tk.Frame(paned, bg=COLORS["surface"])
        paned.add(list_panel, minsize=340, width=480)

        self.list_header_label = tk.Label(
            list_panel,
            text="全部账号",
            font=(FONT_UI, 10, "bold"),
            fg=COLORS["text"],
            bg=COLORS["surface"],
            anchor="w",
            padx=14,
            pady=10,
        )
        self.list_header_label.pack(fill="x")
        ttk.Separator(list_panel, orient="horizontal").pack(fill="x")

        tree_wrap = tk.Frame(list_panel, bg=COLORS["surface"])
        tree_wrap.pack(fill="both", expand=True)

        cols = ("title", "username", "category", "updated")
        self.tree = ttk.Treeview(tree_wrap, columns=cols, show="headings", selectmode="browse")
        self.tree.heading("title", text="网站 / 应用")
        self.tree.heading("username", text="账号 / 用户名")
        self.tree.heading("category", text="分类")
        self.tree.heading("updated", text="更新日期")

        self.tree.column("title", width=155, minwidth=110)
        self.tree.column("username", width=155, minwidth=100)
        self.tree.column("category", width=78, minwidth=65, anchor="center")
        self.tree.column("updated", width=92, minwidth=80, anchor="center")

        yscroll = ttk.Scrollbar(tree_wrap, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=yscroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        yscroll.pack(side="right", fill="y")

        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)
        self.tree.bind("<Double-1>", lambda _e: self._edit_selected())
        self.tree.bind("<Button-3>", self._show_context_menu)

        # Right detail panel
        self.detail_container = tk.Frame(paned, bg=COLORS["bg"])
        paned.add(self.detail_container, minsize=360)

        # Bottom status bar
        status_bar = tk.Frame(
            self._container,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=14,
            pady=6,
        )
        status_bar.pack(fill="x", side="bottom")

        self.status_label = tk.Label(
            status_bar,
            text="就绪",
            font=(FONT_UI, 9),
            fg=COLORS["text_secondary"],
            bg=COLORS["surface"],
        )
        self.status_label.pack(side="left")

        self.security_hint_label = tk.Label(
            status_bar,
            text="",
            font=(FONT_UI, 8),
            fg=COLORS["text_muted"],
            bg=COLORS["surface"],
        )
        self.security_hint_label.pack(side="right")

        self._bind_workspace_shortcuts()
        self._refresh_all()

    def _bind_workspace_shortcuts(self) -> None:
        self.bind("<Control-f>", self._shortcut_search)
        self.bind("<Control-n>", lambda _e: self._open_add_dialog())
        self.bind("<Control-l>", lambda _e: self._lock_vault("已快捷键锁定保险箱"))

    def _unbind_workspace_shortcuts(self) -> None:
        for seq in ("<Control-f>", "<Control-n>", "<Control-l>"):
            self.unbind(seq)

    def _shortcut_search(self, _e: Optional[tk.Event] = None) -> None:
        if hasattr(self, "search_entry") and self.search_entry.winfo_exists():
            self.search_entry.focus_set()
            self.search_entry.selection_range(0, tk.END)

    def _clear_search(self) -> None:
        self.search_var.set("")
        self.search_entry.focus_set()

    def _update_security_hint(self) -> None:
        mins = int(self.vault.settings.get("auto_lock_minutes", 10))
        lock_desc = f"自动锁定: {mins} 分钟" if mins > 0 else "自动锁定: 关闭"
        self.security_hint_label.configure(text=f"纯本机 AES-256-GCM 加密 · {lock_desc}")

    def _refresh_all(self) -> None:
        self._refresh_sidebar()
        self._refresh_list()
        self._refresh_detail()
        self._update_security_hint()

    def _refresh_sidebar(self) -> None:
        for child in self.sidebar.winfo_children():
            child.destroy()

        total = len(self.vault.entries)
        favs = sum(1 for e in self.vault.entries if e.favorite)

        tk.Label(
            self.sidebar,
            text="视图",
            font=(FONT_UI, 8, "bold"),
            fg=COLORS["text_muted"],
            bg=COLORS["sidebar"],
            anchor="w",
            padx=14,
            pady=8,
        ).pack(fill="x", pady=(6, 0))

        self._make_sidebar_item("全部", f"📋  全部账号", total)
        self._make_sidebar_item("收藏", f"⭐  置顶收藏", favs)

        ttk.Separator(self.sidebar, orient="horizontal").pack(fill="x", padx=12, pady=10)

        tk.Label(
            self.sidebar,
            text="账号分类",
            font=(FONT_UI, 8, "bold"),
            fg=COLORS["text_muted"],
            bg=COLORS["sidebar"],
            anchor="w",
            padx=14,
            pady=4,
        ).pack(fill="x")

        cat_counts: dict[str, int] = {}
        for e in self.vault.entries:
            cat_counts[e.category] = cat_counts.get(e.category, 0) + 1

        for cat in self.vault.get_categories():
            cnt = cat_counts.get(cat, 0)
            self._make_sidebar_item(cat, f"📁  {cat}", cnt)

    def _make_sidebar_item(self, key: str, label: str, count: int) -> None:
        active = self._current_category == key
        bg = COLORS["primary_soft"] if active else COLORS["sidebar"]
        fg = COLORS["primary"] if active else COLORS["text"]

        row = tk.Frame(self.sidebar, bg=bg, cursor="hand2", padx=14, pady=7)
        row.pack(fill="x", padx=6, pady=1)

        lbl = tk.Label(
            row,
            text=label,
            font=(FONT_UI, 9, "bold" if active else "normal"),
            fg=fg,
            bg=bg,
            anchor="w",
        )
        lbl.pack(side="left", fill="x", expand=True)

        cnt = tk.Label(
            row,
            text=str(count),
            font=(FONT_UI, 8, "bold" if active else "normal"),
            fg=COLORS["primary"] if active else COLORS["text_muted"],
            bg=bg,
        )
        cnt.pack(side="right")

        def select(_e: tk.Event) -> None:
            self._current_category = key
            self._refresh_sidebar()
            self._refresh_list()

        for w in (row, lbl, cnt):
            w.bind("<Button-1>", select)

    def _get_sort_key(self) -> str:
        mapping = {
            "默认排序": "favorite_updated",
            "按名称排序": "title",
            "最近使用": "recent_used",
            "最久未用": "least_used",
        }
        return mapping.get(self.sort_var.get(), "favorite_updated")

    def _refresh_list(self) -> None:
        query = self.search_var.get()
        fav_only = self._current_category == "收藏"
        cat = None if self._current_category in ("全部", "收藏") else self._current_category

        items = self.vault.search_entries(
            query=query,
            category=cat,
            favorites_only=fav_only,
            sort_by=self._get_sort_key(),
        )

        header_title = "置顶收藏" if fav_only else ("全部账号" if not cat else f"分类：{cat}")
        if query.strip():
            header_title += f"  ·  搜索「{query.strip()}」"
        self.list_header_label.configure(text=f"{header_title} ({len(items)})")

        prev_selected = self._selected_entry_id
        for iid in self.tree.get_children():
            self.tree.delete(iid)

        found_prev = False
        for e in items:
            prefix = "★ " if e.favorite else ""
            date_short = (e.updated_at or "")[:10]
            self.tree.insert(
                "",
                "end",
                iid=e.id,
                values=(f"{prefix}{e.title}", e.username or "—", e.category, date_short),
            )
            if e.id == prev_selected:
                found_prev = True

        if found_prev and prev_selected:
            self.tree.selection_set(prev_selected)
            self.tree.see(prev_selected)
        elif items:
            first_id = items[0].id
            self._selected_entry_id = first_id
            self._detail_pwd_visible = False
            self.tree.selection_set(first_id)
            self._refresh_detail()
        else:
            self._selected_entry_id = None
            self._refresh_detail()

    def _on_tree_select(self, _event: tk.Event) -> None:
        sel = self.tree.selection()
        new_id = sel[0] if sel else None
        if new_id != self._selected_entry_id:
            self._selected_entry_id = new_id
            self._detail_pwd_visible = False
            self._refresh_detail()

    def _show_context_menu(self, event: tk.Event) -> None:
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        self.tree.selection_set(iid)
        self._selected_entry_id = iid
        self._refresh_detail()

        entry = self.vault.get_entry(iid)
        if not entry:
            return

        menu = tk.Menu(self, tearoff=0)
        menu.add_command(label="复制账号 / 用户名", command=lambda: self._copy_plain(entry.username, "账号", entry.id))
        menu.add_command(label="复制密码", command=lambda: self._copy_secret(entry.password, entry.id))
        if entry.url:
            menu.add_command(label="打开网址", command=lambda: self._open_url(entry.url, entry.id))
        menu.add_separator()
        menu.add_command(label="编辑账号", command=self._edit_selected)
        menu.add_command(
            label="取消置顶收藏" if entry.favorite else "置顶收藏",
            command=lambda: self._toggle_fav(entry.id),
        )
        menu.add_separator()
        menu.add_command(label="删除账号", command=self._delete_selected)
        menu.tk_popup(event.x_root, event.y_root)

    # =========================================================================
    # Right Detail Panel
    # =========================================================================

    def _refresh_detail(self) -> None:
        for child in self.detail_container.winfo_children():
            child.destroy()

        entry = self.vault.get_entry(self._selected_entry_id) if self._selected_entry_id else None
        if not entry:
            empty = tk.Frame(self.detail_container, bg=COLORS["bg"])
            empty.place(relx=0.5, rely=0.48, anchor="center")

            if not self.vault.entries:
                tk.Label(empty, text="🔐", font=(FONT_UI, 34), bg=COLORS["bg"]).pack()
                tk.Label(
                    empty,
                    text="还没有保存任何账号",
                    font=(FONT_UI, 13, "bold"),
                    fg=COLORS["text"],
                    bg=COLORS["bg"],
                ).pack(pady=(6, 4))
                tk.Label(
                    empty,
                    text="把那些不常用但又怕忘的网站账号和密码存进来吧！",
                    font=(FONT_UI, 9),
                    fg=COLORS["text_muted"],
                    bg=COLORS["bg"],
                ).pack(pady=(0, 14))
                tk.Button(
                    empty,
                    text="+ 添加第一个账号",
                    font=(FONT_UI, 10, "bold"),
                    bg=COLORS["primary"],
                    fg="#FFFFFF",
                    activebackground=COLORS["primary_hover"],
                    activeforeground="#FFFFFF",
                    relief="flat",
                    cursor="hand2",
                    padx=16,
                    pady=8,
                    command=self._open_add_dialog,
                ).pack()
            else:
                tk.Label(
                    empty,
                    text="没有匹配的账号记录",
                    font=(FONT_UI, 12, "bold"),
                    fg=COLORS["text_muted"],
                    bg=COLORS["bg"],
                ).pack()
                tk.Label(
                    empty,
                    text="试试换个关键词，或者切换左侧分类。",
                    font=(FONT_UI, 9),
                    fg=COLORS["text_muted"],
                    bg=COLORS["bg"],
                ).pack(pady=(4, 0))
            return

        # Scrollable canvas inside detail container
        canvas = tk.Canvas(self.detail_container, bg=COLORS["bg"], highlightthickness=0)
        scrollbar = ttk.Scrollbar(self.detail_container, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        inner = tk.Frame(canvas, bg=COLORS["bg"], padx=20, pady=18)
        win_id = canvas.create_window((0, 0), window=inner, anchor="nw")

        inner.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(win_id, width=e.width))

        def _on_detail_wheel(ev: tk.Event) -> None:
            if canvas.winfo_exists():
                canvas.yview_scroll(int(-1 * (ev.delta / 120)), "units")

        def _bind_wheel(widget: tk.Misc) -> None:
            widget.bind("<MouseWheel>", _on_detail_wheel, add="+")
            for ch in widget.winfo_children():
                _bind_wheel(ch)

        self.after_idle(lambda: _bind_wheel(inner) if inner.winfo_exists() else None)

        # Main detail card
        card = tk.Frame(
            inner,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=22,
            pady=20,
        )
        card.pack(fill="x")

        # Card Header: Title + Category + Favorite star
        hdr = tk.Frame(card, bg=COLORS["surface"])
        hdr.pack(fill="x", pady=(0, 14))

        title_col = tk.Frame(hdr, bg=COLORS["surface"])
        title_col.pack(side="left", fill="x", expand=True)

        tk.Label(
            title_col,
            text=entry.title,
            font=(FONT_UI, 15, "bold"),
            fg=COLORS["text"],
            bg=COLORS["surface"],
            anchor="w",
            wraplength=320,
            justify="left",
        ).pack(anchor="w")

        badge = tk.Label(
            title_col,
            text=f" {entry.category} ",
            font=(FONT_UI, 8),
            fg=COLORS["badge_fg"],
            bg=COLORS["badge_bg"],
            padx=6,
            pady=2,
        )
        badge.pack(anchor="w", pady=(6, 0))

        fav_btn = tk.Button(
            hdr,
            text="★ 已收藏" if entry.favorite else "☆ 收藏",
            font=(FONT_UI, 9, "bold" if entry.favorite else "normal"),
            fg=COLORS["gold"] if entry.favorite else COLORS["text_muted"],
            bg=COLORS["surface"],
            relief="flat",
            cursor="hand2",
            command=lambda: self._toggle_fav(entry.id),
        )
        fav_btn.pack(side="right", anchor="n")

        ttk.Separator(card, orient="horizontal").pack(fill="x", pady=(0, 14))

        # Field 1: Username
        self._add_detail_field(
            card,
            label="账号 / 用户名",
            value=entry.username or "（未填写）",
            mono=False,
            actions=[
                ("复制", lambda: self._copy_plain(entry.username, "账号", entry.id))
            ] if entry.username else [],
        )

        # Field 2: Password
        pwd_display = entry.password if self._detail_pwd_visible else ("•" * max(8, min(18, len(entry.password))) if entry.password else "（未填写）")
        _, strength_text, strength_color = evaluate_password_strength(entry.password)
        pwd_label = f"密码（强度：{strength_text}）" if entry.password else "密码"

        pwd_actions = []
        if entry.password:
            pwd_actions.append(
                ("隐藏" if self._detail_pwd_visible else "显示", self._toggle_detail_pwd)
            )
            pwd_actions.append(
                ("复制密码", lambda: self._copy_secret(entry.password, entry.id), True)
            )
        self._add_detail_field(
            card,
            label=pwd_label,
            label_color=strength_color if entry.password else COLORS["text_muted"],
            value=pwd_display,
            mono=True,
            actions=pwd_actions,
        )

        # Field 3: URL
        if entry.url:
            self._add_detail_field(
                card,
                label="网址",
                value=entry.url,
                mono=False,
                value_color=COLORS["primary"],
                actions=[
                    ("打开", lambda: self._open_url(entry.url, entry.id)),
                    ("复制", lambda: self._copy_plain(entry.url, "网址", entry.id)),
                ],
            )

        # Field 4: Bind Info
        if entry.bind_info:
            self._add_detail_field(
                card,
                label="绑定手机 / 邮箱 / 第三方登录",
                value=entry.bind_info,
                mono=False,
                actions=[("复制", lambda: self._copy_plain(entry.bind_info, "绑定信息", entry.id))],
            )

        # Field 5: Notes
        if entry.notes:
            note_hdr = tk.Frame(card, bg=COLORS["surface"])
            note_hdr.pack(fill="x", pady=(10, 4))
            tk.Label(
                note_hdr,
                text="备注 / 密保 / 恢复码",
                font=(FONT_UI, 8, "bold"),
                fg=COLORS["text_muted"],
                bg=COLORS["surface"],
            ).pack(side="left")
            tk.Button(
                note_hdr,
                text="复制备注",
                font=(FONT_UI, 8),
                fg=COLORS["primary"],
                bg=COLORS["surface"],
                relief="flat",
                cursor="hand2",
                command=lambda: self._copy_plain(entry.notes, "备注", entry.id),
            ).pack(side="right")

            note_box = tk.Text(
                card,
                font=(FONT_UI, 9),
                fg=COLORS["text"],
                bg=COLORS["bg"],
                relief="flat",
                wrap="word",
                height=min(10, max(3, entry.notes.count("\n") + 2)),
                padx=10,
                pady=8,
            )
            note_box.insert("1.0", entry.notes)
            note_box.configure(state="disabled")
            note_box.pack(fill="x", pady=(0, 8))

        # Timestamps
        meta_frame = tk.Frame(card, bg=COLORS["surface"])
        meta_frame.pack(fill="x", pady=(12, 0))
        last_used_display = entry.last_used_at if entry.last_used_at else "尚未通过本软件使用"
        tk.Label(
            meta_frame,
            text=f"创建时间：{entry.created_at}    |    最后修改：{entry.updated_at}\n上次使用：{last_used_display}",
            font=(FONT_UI, 8),
            fg=COLORS["text_muted"],
            bg=COLORS["surface"],
            justify="left",
        ).pack(anchor="w")

        # Action footer
        actions_bar = tk.Frame(inner, bg=COLORS["bg"])
        actions_bar.pack(fill="x", pady=(14, 0))

        ttk.Button(actions_bar, text="编辑此账号", style="Primary.TButton", command=self._edit_selected).pack(
            side="left"
        )
        del_btn = tk.Button(
            actions_bar,
            text="删除账号",
            font=(FONT_UI, 9),
            fg=COLORS["danger"],
            bg=COLORS["danger_soft"],
            activebackground="#FEE2E2",
            activeforeground=COLORS["danger"],
            relief="flat",
            cursor="hand2",
            padx=12,
            pady=6,
            command=self._delete_selected,
        )
        del_btn.pack(side="right")

    def _add_detail_field(
        self,
        parent: tk.Frame,
        label: str,
        value: str,
        mono: bool = False,
        label_color: str = COLORS["text_muted"],
        value_color: str = COLORS["text"],
        actions: Optional[list] = None,
    ) -> None:
        block = tk.Frame(parent, bg=COLORS["surface"])
        block.pack(fill="x", pady=(0, 12))

        tk.Label(
            block,
            text=label,
            font=(FONT_UI, 8, "bold"),
            fg=label_color,
            bg=COLORS["surface"],
            anchor="w",
        ).pack(fill="x", pady=(0, 4))

        row = tk.Frame(
            block,
            bg=COLORS["bg"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=10,
            pady=7,
        )
        row.pack(fill="x")

        val_var = tk.StringVar(value=value)
        val_entry = tk.Entry(
            row,
            textvariable=val_var,
            font=(FONT_MONO if mono else FONT_UI, 10),
            fg=value_color,
            bg=COLORS["bg"],
            readonlybackground=COLORS["bg"],
            relief="flat",
            state="readonly",
        )
        val_entry.pack(side="left", fill="x", expand=True)

        if actions:
            for item in actions:
                text = item[0]
                cmd = item[1]
                primary = bool(item[2]) if len(item) > 2 else False
                if primary:
                    b = tk.Button(
                        row,
                        text=text,
                        font=(FONT_UI, 8, "bold"),
                        bg=COLORS["primary"],
                        fg="#FFFFFF",
                        activebackground=COLORS["primary_hover"],
                        activeforeground="#FFFFFF",
                        relief="flat",
                        cursor="hand2",
                        padx=10,
                        pady=3,
                        command=cmd,
                    )
                else:
                    b = tk.Button(
                        row,
                        text=text,
                        font=(FONT_UI, 8),
                        bg=COLORS["surface"],
                        fg=COLORS["text_secondary"],
                        activebackground=COLORS["border"],
                        relief="flat",
                        cursor="hand2",
                        padx=8,
                        pady=3,
                        command=cmd,
                    )
                b.pack(side="right", padx=(6, 0))

    def _toggle_detail_pwd(self) -> None:
        self._detail_pwd_visible = not self._detail_pwd_visible
        self._refresh_detail()

    # =========================================================================
    # Actions & Clipboard Security
    # =========================================================================

    def _open_add_dialog(self) -> None:
        def on_save(new_entry: AccountEntry) -> None:
            saved = self.vault.add_entry(new_entry)
            self._selected_entry_id = saved.id
            self._detail_pwd_visible = False
            self._refresh_all()
            self._set_status(f"已添加账号「{saved.title}」并加密保存。")

        AccountEditorDialog(
            self,
            categories=self.vault.get_categories(),
            on_save=on_save,
            on_copy=lambda pwd: self._copy_secret(pwd),
        )

    def _edit_selected(self) -> None:
        if not self._selected_entry_id:
            return
        entry = self.vault.get_entry(self._selected_entry_id)
        if not entry:
            return

        def on_save(updated: AccountEntry) -> None:
            self.vault.update_entry(updated)
            self._refresh_all()
            self._set_status(f"已更新账号「{updated.title}」。")

        AccountEditorDialog(
            self,
            categories=self.vault.get_categories(),
            on_save=on_save,
            on_copy=lambda pwd: self._copy_secret(pwd),
            entry=entry,
        )

    def _delete_selected(self) -> None:
        if not self._selected_entry_id:
            return
        entry = self.vault.get_entry(self._selected_entry_id)
        if not entry:
            return
        ok = messagebox.askyesno(
            "确认删除",
            f"确定要删除账号「{entry.title}」吗？\n（删除前软件会自动保留历史备份在 data/backups 目录中）",
            icon="warning",
            parent=self,
        )
        if not ok:
            return
        title = entry.title
        self.vault.delete_entry(entry.id)
        self._selected_entry_id = None
        self._refresh_all()
        self._set_status(f"已删除账号「{title}」。")

    def _toggle_fav(self, entry_id: str) -> None:
        is_fav = self.vault.toggle_favorite(entry_id)
        self._refresh_all()
        self._set_status("已加入置顶收藏" if is_fav else "已取消置顶收藏")

    def _open_url(self, url: str, entry_id: Optional[str] = None) -> None:
        target = url.strip()
        if not target:
            return
        if "://" not in target:
            target = "https://" + target
        webbrowser.open(target)
        if entry_id:
            self.vault.mark_used(entry_id)
            self._refresh_detail()
        self._set_status(f"已在默认浏览器打开：{target}")

    def _copy_plain(self, text: str, label: str, entry_id: Optional[str] = None) -> None:
        if not text:
            return
        self._cancel_clipboard_timer()
        self.clipboard_clear()
        self.clipboard_append(text)
        self.update_idletasks()
        if entry_id:
            self.vault.mark_used(entry_id)
            self._refresh_detail()
        self._set_status(f"已复制{label}到剪贴板。")

    def _copy_secret(self, secret: str, entry_id: Optional[str] = None) -> None:
        if not secret:
            return
        self._cancel_clipboard_timer()
        self.clipboard_clear()
        self.clipboard_append(secret)
        self.update_idletasks()
        if entry_id:
            self.vault.mark_used(entry_id)
            self._refresh_detail()

        clear_secs = int(self.vault.settings.get("clipboard_clear_seconds", 20))
        if clear_secs > 0:
            self._clip_secret = secret
            self._clip_remaining = clear_secs
            self._tick_clipboard_clear()
        else:
            self._set_status("已复制密码到剪贴板。")

    def _tick_clipboard_clear(self) -> None:
        if self._clip_remaining <= 0:
            self._clear_clipboard_if_matches()
            return
        self._set_status(f"已复制密码 — {self._clip_remaining} 秒后自动清空剪贴板")
        self._clip_remaining -= 1
        self._clip_clear_job = self.after(1000, self._tick_clipboard_clear)

    def _clear_clipboard_if_matches(self) -> None:
        secret = self._clip_secret
        self._cancel_clipboard_timer()
        if not secret:
            return
        try:
            current = self.clipboard_get()
        except tk.TclError:
            current = None
        if current == secret:
            self.clipboard_clear()
            self.update_idletasks()
            self._set_status("剪贴板中的密码已自动清空。")

    def _cancel_clipboard_timer(self) -> None:
        if self._clip_clear_job is not None:
            try:
                self.after_cancel(self._clip_clear_job)
            except Exception:
                pass
            self._clip_clear_job = None
        self._clip_secret = None
        self._clip_remaining = 0

    def _open_generator_dialog(self) -> None:
        PasswordGeneratorDialog(self, on_copy=lambda pwd: self._copy_secret(pwd))

    def _open_settings_dialog(self) -> None:
        def on_changed(msg: str) -> None:
            self._refresh_all()
            self._set_status(msg)

        SettingsBackupDialog(self, self.vault, on_changed=on_changed)

    def _set_status(self, message: str) -> None:
        if hasattr(self, "status_label") and self.status_label.winfo_exists():
            self.status_label.configure(text=message)

    def _lock_vault(self, reason: str = "") -> None:
        self._clear_clipboard_if_matches()
        self.vault.lock()
        self._selected_entry_id = None
        self._detail_pwd_visible = False
        self._show_auth_screen(notice=reason)

    def _on_close(self) -> None:
        self._clear_clipboard_if_matches()
        self.vault.lock()
        self.destroy()


def main() -> None:
    enable_windows_dpi_awareness()
    app = AccountVaultApp()
    app.mainloop()


if __name__ == "__main__":
    main()
