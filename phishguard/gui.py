"""The PhishGuard window: set up, turn on/off, scan now, see what happened."""

from __future__ import annotations

import imaplib
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
import webbrowser
from tkinter import messagebox, ttk

from . import auto, config, scheduler
from .inbox import guess_server

GREEN, RED, GREY = "#1a7f37", "#b42318", "#555555"


def test_login(email: str, password: str) -> None:
    conn = imaplib.IMAP4_SSL(guess_server(email))
    try:
        conn.login(email, password.replace(" ", ""))
    finally:
        try:
            conn.logout()
        except Exception:
            pass


def friendly(exc: Exception) -> str:
    msg = str(exc)
    if "AUTHENTICATIONFAILED" in msg or "Invalid credentials" in msg or "Application-specific" in msg:
        return ("Gmail didn't accept that email and App Password.\n\n"
                "Use the 16-letter App Password from myaccount.google.com/apppasswords, "
                "not your normal Gmail password.")
    if "getaddrinfo" in msg or "Name or service" in msg or "timed out" in msg:
        return "Couldn't reach Gmail. Check your internet connection."
    return msg


class App:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.jobs: queue.Queue = queue.Queue()
        self.busy = False
        root.title("PhishGuard")
        root.resizable(False, False)
        self.settings = config.load_settings()

        pad = {"padx": 12, "pady": 4}
        frame = ttk.Frame(root, padding=14)
        frame.grid()

        ttk.Label(frame, text="PhishGuard", font=("Segoe UI", 16, "bold")).grid(row=0, column=0, columnspan=2, sticky="w")
        self.status = tk.Label(frame, font=("Segoe UI", 11, "bold"))
        self.status.grid(row=1, column=0, columnspan=2, sticky="w", pady=(2, 0))
        self.last = tk.Label(frame, fg=GREY, justify="left", wraplength=420)
        self.last.grid(row=2, column=0, columnspan=2, sticky="w", pady=(0, 10))

        box = ttk.LabelFrame(frame, text=" Settings ", padding=8)
        box.grid(row=3, column=0, columnspan=2, sticky="ew")

        self.email = tk.StringVar(value=self.settings.email)
        self.password = tk.StringVar()
        self.folder = tk.StringVar(value=self.settings.folder)
        self.suspicious = tk.BooleanVar(value=self.settings.move_suspicious)
        self.interval = tk.IntVar(value=self.settings.interval_minutes)

        ttk.Label(box, text="Gmail address").grid(row=0, column=0, sticky="w", **pad)
        ttk.Entry(box, textvariable=self.email, width=34).grid(row=0, column=1, sticky="w", **pad)
        ttk.Label(box, text="App Password").grid(row=1, column=0, sticky="w", **pad)
        ttk.Entry(box, textvariable=self.password, width=34, show="•").grid(row=1, column=1, sticky="w", **pad)
        self.pw_hint = ttk.Label(box, foreground=GREY)
        self.pw_hint.grid(row=2, column=1, sticky="w", padx=12)
        ttk.Label(box, text="Move phishing to").grid(row=3, column=0, sticky="w", **pad)
        ttk.Entry(box, textvariable=self.folder, width=20).grid(row=3, column=1, sticky="w", **pad)
        ttk.Checkbutton(box, text='Also move "suspicious" emails (more caught, more mistakes)',
                        variable=self.suspicious).grid(row=4, column=0, columnspan=2, sticky="w", **pad)
        ttk.Label(box, text="Check every").grid(row=5, column=0, sticky="w", **pad)
        row = ttk.Frame(box)
        row.grid(row=5, column=1, sticky="w", **pad)
        ttk.Spinbox(row, from_=1, to=120, textvariable=self.interval, width=5).pack(side="left")
        ttk.Label(row, text=" minutes").pack(side="left")

        buttons = ttk.Frame(frame)
        buttons.grid(row=4, column=0, columnspan=2, pady=(12, 0), sticky="w")
        self.btn_on = ttk.Button(buttons, text="Save and turn on", command=self.save_and_turn_on)
        self.btn_on.pack(side="left", padx=(0, 6))
        self.btn_off = ttk.Button(buttons, text="Turn off", command=self.turn_off)
        self.btn_off.pack(side="left", padx=6)
        self.btn_scan = ttk.Button(buttons, text="Scan now", command=self.scan_now)
        self.btn_scan.pack(side="left", padx=6)

        links = ttk.Frame(frame)
        links.grid(row=5, column=0, columnspan=2, pady=(8, 0), sticky="w")
        ttk.Button(links, text="Open the folder in Gmail", command=self.open_gmail).pack(side="left", padx=(0, 6))
        ttk.Button(links, text="See what was moved (log)", command=self.open_log).pack(side="left", padx=6)
        ttk.Button(links, text="Get an App Password", command=lambda: webbrowser.open(
            "https://myaccount.google.com/apppasswords")).pack(side="left", padx=6)

        self.refresh()
        root.after(200, self.poll)

    # ------------------------------------------------------------ display
    def refresh(self) -> None:
        on = scheduler.is_on()
        st = config.load_state()
        self.status.config(
            text=f"Automatic scanning is ON (every {self.settings.interval_minutes} min)" if on
            else "Automatic scanning is OFF", fg=GREEN if on else RED)
        lines = []
        if st.last_run:
            lines.append(f"Last check: {st.last_run}. {st.last_result}")
        if st.total_moved:
            lines.append(f"{st.total_moved} email(s) moved to {self.settings.folder} so far.")
        if not self.settings.email:
            lines.append("To start: enter your Gmail address and App Password, then click Save and turn on.")
        self.last.config(text="\n".join(lines))
        has_pw = False
        if self.settings.email:
            try:
                has_pw = bool(config.get_password(self.settings.email))
            except RuntimeError:
                pass
        self.pw_hint.config(text="Saved in Windows Credential Manager. Leave blank to keep it."
                            if has_pw else "16 letters from Google. Paste it here.")

    def set_busy(self, busy: bool, text: str = "") -> None:
        self.busy = busy
        for b in (self.btn_on, self.btn_off, self.btn_scan):
            b.config(state="disabled" if busy else "normal")
        if busy:
            self.status.config(text=text, fg=GREY)
        self.root.config(cursor="watch" if busy else "")

    def run_job(self, text: str, fn, done) -> None:
        self.set_busy(True, text)

        def worker():
            try:
                self.jobs.put((done, fn(), None))
            except Exception as exc:  # shown to the user
                self.jobs.put((done, None, exc))

        threading.Thread(target=worker, daemon=True).start()

    def poll(self) -> None:
        try:
            done, result, exc = self.jobs.get_nowait()
        except queue.Empty:
            pass
        else:
            self.set_busy(False)
            done(result, exc)
            self.refresh()
        self.root.after(200, self.poll)

    # ------------------------------------------------------------ actions
    def save_and_turn_on(self) -> None:
        email = self.email.get().strip()
        password = self.password.get().strip()
        folder = self.folder.get().strip() or "PhishGuard"
        try:
            interval = max(1, min(120, int(self.interval.get())))
        except (tk.TclError, ValueError):
            interval = 5
        if "@" not in email:
            messagebox.showerror("PhishGuard", "Enter your Gmail address.")
            return
        if not auto.valid_folder(folder):
            messagebox.showerror("PhishGuard", "Use only letters, numbers, - or _ in the folder name (no spaces).")
            return
        try:
            saved_pw = config.get_password(email)
        except RuntimeError as exc:
            messagebox.showerror("PhishGuard", str(exc))
            return
        if not password and not saved_pw:
            messagebox.showerror("PhishGuard", "Paste your Gmail App Password.")
            return
        first_time = not self.settings.email or email != self.settings.email

        def job():
            test_login(email, password or saved_pw)
            if password:
                config.save_password(email, password)
            if first_time:
                config.reset_state()
            self.settings = config.Settings(email=email, folder=folder,
                                            move_suspicious=self.suspicious.get(),
                                            interval_minutes=interval)
            config.save_settings(self.settings)
            scheduler.turn_on(interval)
            return auto.run_once(self.settings)

        def done(summary, exc):
            if exc:
                messagebox.showerror("PhishGuard", friendly(exc))
                return
            self.password.set("")
            messagebox.showinfo("PhishGuard", "PhishGuard is on. It checks your inbox every "
                                f"{interval} minutes, even when this window is closed.\n\n"
                                f"First check: {summary}")

        self.run_job("Checking your Gmail login…", job, done)

    def turn_off(self) -> None:
        def done(_, exc):
            if exc:
                messagebox.showerror("PhishGuard", friendly(exc))
        self.run_job("Turning off…", scheduler.turn_off, done)

    def scan_now(self) -> None:
        def done(summary, exc):
            messagebox.showerror("PhishGuard", friendly(exc)) if exc else \
                messagebox.showinfo("PhishGuard", summary)
        self.run_job("Scanning…", lambda: auto.run_once(config.load_settings()), done)

    def open_gmail(self) -> None:
        webbrowser.open(f"https://mail.google.com/mail/u/0/#label/{self.settings.folder}")

    def open_log(self) -> None:
        path = config.log_path()
        if not path.exists():
            path.write_text("Nothing yet.\n", encoding="utf-8")
        if sys.platform.startswith("win"):
            os.startfile(path)  # type: ignore[attr-defined]
        else:
            subprocess.run(["open" if sys.platform == "darwin" else "xdg-open", str(path)])


def main() -> None:
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
