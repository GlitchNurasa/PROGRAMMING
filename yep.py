import tkinter as tk
from tkinter import messagebox, ttk
import json
import os
import random
import string
import base64
import hashlib
from cryptography.fernet import Fernet
def derive_key(master_password: str) -> bytes:
    """Derive a Fernet-compatible key from the master password using SHA-256."""
    hashed = hashlib.sha256(master_password.encode()).digest()
    return base64.urlsafe_b64encode(hashed)

def encrypt_data(data: dict, key: bytes) -> bytes:
    f = Fernet(key)
    return f.encrypt(json.dumps(data).encode())

def decrypt_data(token: bytes, key: bytes) -> dict:
    f = Fernet(key)
    return json.loads(f.decrypt(token).decode())
DATA_FILE      = "passwords.enc"
MASTER_FILE    = "master.hash"
QUESTIONS_FILE = "security_questions.hash"
SECURITY_QUESTIONS = [
    "What is your favourite food?",
    "What was the name of your first school?",
    "What is your mother's name?",
    "What was your first car?",
    "What is your favourite childhood movie?",
]

def save_passwords(passwords: dict, key: bytes):
    with open(DATA_FILE, "wb") as f:
        f.write(encrypt_data(passwords, key))

def load_passwords(key: bytes) -> dict:
    if not os.path.exists(DATA_FILE):
        return {}
    with open(DATA_FILE, "rb") as f:
        return decrypt_data(f.read(), key)

def save_master_hash(master_password: str):
    h = hashlib.sha256(master_password.encode()).hexdigest()
    with open(MASTER_FILE, "w") as f:
        f.write(h)

def verify_master(master_password: str) -> bool:
    if not os.path.exists(MASTER_FILE):
        return False
    h = hashlib.sha256(master_password.encode()).hexdigest()
    with open(MASTER_FILE, "r") as f:
        return f.read().strip() == h

def save_security_answers(answers: list):
    """Hash each answer individually and save as JSON list."""
    hashed = [hashlib.sha256(a.strip().lower().encode()).hexdigest() for a in answers]
    with open(QUESTIONS_FILE, "w") as f:
        json.dump(hashed, f)

def verify_security_answers(answers: list) -> bool:
    """Return True only if ALL answers match stored hashes."""
    if not os.path.exists(QUESTIONS_FILE):
        return False
    with open(QUESTIONS_FILE, "r") as f:
        stored = json.load(f)
    for answer, stored_hash in zip(answers, stored):
        h = hashlib.sha256(answer.strip().lower().encode()).hexdigest()
        if h != stored_hash:
            return False
    return True

def master_exists() -> bool:
    return os.path.exists(MASTER_FILE)

def questions_exist() -> bool:
    return os.path.exists(QUESTIONS_FILE)
def generate_password(enjoy: str, lucky_number: str, pet_name: str) -> str:

    combined = f"{enjoy.strip().lower()}{lucky_number.strip()}{pet_name.strip().lower()}"
    seed_hash = hashlib.sha256(combined.encode()).hexdigest()
    seed = int(seed_hash, 16) % (2**32)
    rng = random.Random(seed)

    enjoy_part  = enjoy.strip()[:2].capitalize()
    number_part = lucky_number.strip()[:2]
    pet_part    = pet_name.strip()[:2].capitalize()

    chars = string.ascii_letters + string.digits + string.punctuation
    random_part = [rng.choice(chars) for _ in range(10)]
    random_part[0] = rng.choice(string.punctuation)
    random_part[1] = rng.choice(string.digits)

    password_list = list(enjoy_part + number_part + pet_part) + random_part
    rng.shuffle(password_list)
    return "".join(password_list)
def styled_entry(parent, show=None, width=28, center=False):
    e = tk.Entry(
        parent, bg="#313244", fg="#cdd6f4",
        insertbackground="#cdd6f4", relief="flat",
        font=("Helvetica", 11), width=width,
        justify="center" if center else "left",
    )
    if show:
        e.config(show=show)
    return e

def styled_label(parent, text, size=10, color="#a6adc8", bold=False):
    return tk.Label(
        parent, text=text, bg="#1e1e2e", fg=color,
        font=("Helvetica", size, "bold" if bold else "normal")
    )

def styled_btn(parent, text, bg, fg, command, padx=20, pady=8):
    return tk.Button(
        parent, text=text, bg=bg, fg=fg,
        font=("Helvetica", 11, "bold"),
        relief="flat", padx=padx, pady=pady,
        cursor="hand2", activebackground=bg,
        command=command
    )
class SecurityQuestionsSetup:
    """
    First-time setup: user sets answers to 5 personal security questions.
    These answers are hashed and stored. They must be answered correctly
    on every subsequent login before the master password screen appears.
    """
    def __init__(self, root, on_complete):
        self.root = root
        self.on_complete = on_complete
        self.root.title("Password Manager — Security Setup")
        self.root.geometry("500x560")
        self.root.resizable(False, False)
        self.root.configure(bg="#1e1e2e")
        self._build()

    def _build(self):
        styled_label(self.root, "🔐 Password Manager", 16, "#cdd6f4", bold=True).pack(pady=(24, 4))
        styled_label(self.root, "Set up your personal security questions", 10, "#a6adc8").pack()
        styled_label(self.root, "These will be asked every time you log in.", 9, "#6c7086").pack(pady=(2, 16))

        self.entries = []
        for q in SECURITY_QUESTIONS:
            styled_label(self.root, q, 9, "#a6adc8").pack(anchor="w", padx=40)
            e = styled_entry(self.root, width=40)
            e.pack(ipady=5, padx=40, pady=(2, 10), fill="x")
            self.entries.append(e)

        self.error = styled_label(self.root, "", 9, "#f38ba8")
        self.error.pack()

        styled_btn(self.root, "Save & Continue →", "#a6e3a1", "#1e1e2e", self._save).pack(pady=(4, 16))

    def _save(self):
        answers = [e.get().strip() for e in self.entries]
        if any(a == "" for a in answers):
            self.error.config(text="Please answer all questions.")
            return
        save_security_answers(answers)
        self.root.destroy()
        self.on_complete()
class SecurityQuestionsLogin:
    """
    On every login: user must correctly answer all 5 security questions
    before being allowed to proceed to the master password screen.
    Answers are compared against stored SHA-256 hashes.
    """
    def __init__(self, root, on_success, on_fail=None):
        self.root = root
        self.on_success = on_success
        self.on_fail = on_fail
        self.attempts = 0
        self.root.title("Password Manager — Security Check")
        self.root.geometry("500x580")
        self.root.resizable(False, False)
        self.root.configure(bg="#1e1e2e")
        self._build()

    def _build(self):
        styled_label(self.root, "🔐 Password Manager", 16, "#cdd6f4", bold=True).pack(pady=(24, 4))
        styled_label(self.root, "Answer your security questions to continue", 10, "#a6adc8").pack()
        styled_label(self.root, "All answers must be correct.", 9, "#6c7086").pack(pady=(2, 16))

        self.entries = []
        for q in SECURITY_QUESTIONS:
            styled_label(self.root, q, 9, "#a6adc8").pack(anchor="w", padx=40)
            e = styled_entry(self.root, width=40)
            e.pack(ipady=5, padx=40, pady=(2, 10), fill="x")
            self.entries.append(e)

        self.error = styled_label(self.root, "", 9, "#f38ba8")
        self.error.pack()

        styled_btn(self.root, "Verify →", "#89b4fa", "#1e1e2e", self._verify).pack(pady=(4, 16))

    def _verify(self):
        answers = [e.get().strip() for e in self.entries]
        if any(a == "" for a in answers):
            self.error.config(text="Please answer all questions.")
            return

        if verify_security_answers(answers):
            self.root.destroy()
            self.on_success()
        else:
            self.attempts += 1
            remaining = 3 - self.attempts
            if remaining <= 0:
                messagebox.showerror(
                    "Access Denied",
                    "Too many incorrect attempts. The application will now close."
                )
                self.root.destroy()
            else:
                self.error.config(
                    text=f"❌ One or more answers are incorrect. {remaining} attempt(s) remaining."
                )
                for e in self.entries:
                    e.delete(0, tk.END)
class LoginWindow:
    """
    Master password screen — only reached after passing the security questions.
    """
    def __init__(self, root):
        self.root = root
        self.root.title("Password Manager — Login")
        self.root.geometry("400x280")
        self.root.resizable(False, False)
        self.root.configure(bg="#1e1e2e")

        is_new = not master_exists()

        styled_label(self.root, "🔐 Password Manager", 16, "#cdd6f4", bold=True).pack(pady=(30, 4))

        msg = "Create a master password:" if is_new else "Enter your master password:"
        styled_label(self.root, msg, 10, "#a6adc8").pack(pady=(10, 4))

        self.pass_entry = tk.Entry(
            self.root, show="•", bg="#313244", fg="#cdd6f4",
            insertbackground="#cdd6f4", relief="flat",
            font=("Helvetica", 12), width=24, justify="center"
        )
        self.pass_entry.pack(ipady=6, pady=6)
        self.pass_entry.focus()
        self.pass_entry.bind("<Return>", lambda e: self._login(is_new))

        styled_btn(
            self.root,
            "Create Vault" if is_new else "Unlock",
            "#a6e3a1", "#1e1e2e",
            lambda: self._login(is_new)
        ).pack(pady=10)

        self.error_label = styled_label(self.root, "", 9, "#f38ba8")
        self.error_label.pack()

    def _login(self, is_new: bool):
        pwd = self.pass_entry.get()
        if len(pwd) < 6:
            self.error_label.config(text="Password must be at least 6 characters.")
            return
        if is_new:
            save_master_hash(pwd)
            key = derive_key(pwd)
            self._launch_app(key)
        else:
            if verify_master(pwd):
                key = derive_key(pwd)
                self._launch_app(key)
            else:
                self.error_label.config(text="❌ Incorrect master password. Try again.")
                self.pass_entry.delete(0, tk.END)

    def _launch_app(self, key: bytes):
        self.root.destroy()
        main_root = tk.Tk()
        PasswordManagerApp(main_root, key)
        main_root.mainloop()
class PasswordManagerApp:
    def __init__(self, root, encryption_key: bytes):
        self.root = root
        self.key = encryption_key
        self.passwords = load_passwords(self.key)

        self.root.title("Password Manager")
        self.root.geometry("750x520")
        self.root.resizable(False, False)
        self.root.configure(bg="#1e1e2e")

        self._build_ui()
        self._refresh_table()

    def _build_ui(self):
        tk.Label(
            self.root, text="🔐 Password Manager",
            bg="#1e1e2e", fg="#cdd6f4",
            font=("Helvetica", 18, "bold")
        ).pack(pady=(18, 4))

        tk.Label(
            self.root, text="Your passwords are encrypted and stored locally.",
            bg="#1e1e2e", fg="#6c7086", font=("Helvetica", 9)
        ).pack()

        input_frame = tk.Frame(self.root, bg="#313244", bd=0)
        input_frame.pack(fill="x", padx=20, pady=12)

        for i, label in enumerate(["Website / App", "Username / Email", "Password"]):
            tk.Label(
                input_frame, text=label, bg="#313244", fg="#a6adc8",
                font=("Helvetica", 9)
            ).grid(row=0, column=i, padx=10, pady=(10, 2), sticky="w")

        self.entry_site = self._entry(input_frame, "e.g. google.com")
        self.entry_site.grid(row=1, column=0, padx=10, pady=(0, 10), ipadx=5, ipady=4)

        self.entry_user = self._entry(input_frame, "e.g. user@email.com")
        self.entry_user.grid(row=1, column=1, padx=10, pady=(0, 10), ipadx=5, ipady=4)

        self.entry_pass = self._entry(input_frame, "Enter or generate")
        self.entry_pass.grid(row=1, column=2, padx=10, pady=(0, 10), ipadx=5, ipady=4)

        btn_frame = tk.Frame(self.root, bg="#1e1e2e")
        btn_frame.pack(pady=4)

        self._btn(btn_frame, "➕  Add",              "#a6e3a1", "#1e1e2e", self._add_password).pack(side="left", padx=6)
        self._btn(btn_frame, "⚡  Generate Password", "#89b4fa", "#1e1e2e", self._generate).pack(side="left", padx=6)
        self._btn(btn_frame, "👁  Show Password",     "#f9e2af", "#1e1e2e", self._show_password).pack(side="left", padx=6)
        self._btn(btn_frame, "🗑  Delete",            "#f38ba8", "#1e1e2e", self._delete_password).pack(side="left", padx=6)

        table_frame = tk.Frame(self.root, bg="#1e1e2e")
        table_frame.pack(fill="both", expand=True, padx=20, pady=(10, 10))

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview",
            background="#181825", foreground="#cdd6f4",
            fieldbackground="#181825", rowheight=28, font=("Helvetica", 10))
        style.configure("Treeview.Heading",
            background="#313244", foreground="#89dceb", font=("Helvetica", 10, "bold"))
        style.map("Treeview", background=[("selected", "#45475a")])

        self.tree = ttk.Treeview(
            table_frame, columns=("site", "username", "password"),
            show="headings", selectmode="browse"
        )
        self.tree.heading("site",     text="Website / App")
        self.tree.heading("username", text="Username / Email")
        self.tree.heading("password", text="Password")
        self.tree.column("site",     width=200)
        self.tree.column("username", width=230)
        self.tree.column("password", width=260)

        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True)

        self.status_var = tk.StringVar(value="Ready.")
        tk.Label(
            self.root, textvariable=self.status_var,
            bg="#1e1e2e", fg="#6c7086", font=("Helvetica", 9), anchor="w"
        ).pack(fill="x", padx=22, pady=(0, 8))

    def _entry(self, parent, placeholder):
        e = tk.Entry(
            parent, bg="#45475a", fg="#cdd6f4", insertbackground="#cdd6f4",
            relief="flat", font=("Helvetica", 10), width=22
        )
        e.insert(0, placeholder)
        e.bind("<FocusIn>",  lambda ev, ent=e, ph=placeholder: self._clear_placeholder(ev, ent, ph))
        e.bind("<FocusOut>", lambda ev, ent=e, ph=placeholder: self._restore_placeholder(ev, ent, ph))
        return e

    def _clear_placeholder(self, event, entry, placeholder):
        if entry.get() == placeholder:
            entry.delete(0, tk.END)
            entry.config(fg="#cdd6f4")

    def _restore_placeholder(self, event, entry, placeholder):
        if not entry.get():
            entry.insert(0, placeholder)
            entry.config(fg="#585b70")

    def _btn(self, parent, text, bg, fg, command):
        return tk.Button(
            parent, text=text, bg=bg, fg=fg,
            font=("Helvetica", 10, "bold"),
            relief="flat", padx=12, pady=6,
            cursor="hand2", activebackground=bg,
            command=command
        )

    def _get_entry(self, entry, placeholder):
        val = entry.get().strip()
        return "" if val == placeholder else val

    def _add_password(self):
        site = self._get_entry(self.entry_site, "e.g. google.com")
        user = self._get_entry(self.entry_user, "e.g. user@email.com")
        pwd  = self._get_entry(self.entry_pass, "Enter or generate")

        if not site or not user or not pwd:
            messagebox.showwarning("Missing Fields", "Please fill in all three fields.")
            return

        if site in self.passwords:
            if not messagebox.askyesno("Duplicate", f"An entry for '{site}' already exists. Overwrite?"):
                return

        self.passwords[site] = {"username": user, "password": pwd}
        save_passwords(self.passwords, self.key)
        self._refresh_table()
        self._clear_inputs()
        self.status_var.set(f"Password for '{site}' saved.")

    def _delete_password(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo("No Selection", "Please select an entry to delete.")
            return
        site = self.tree.item(selected[0])["values"][0]
        if messagebox.askyesno("Confirm Delete", f"Delete password for '{site}'?"):
            del self.passwords[site]
            save_passwords(self.passwords, self.key)
            self._refresh_table()
            self.status_var.set(f"Deleted entry for '{site}'.")

    def _generate(self):
        popup = tk.Toplevel(self.root)
        popup.title("⚡ Generate Password")
        popup.geometry("400x310")
        popup.resizable(False, False)
        popup.configure(bg="#1e1e2e")
        popup.grab_set()

        tk.Label(popup, text="⚡ Personal Password Generator",
                 bg="#1e1e2e", fg="#cdd6f4", font=("Helvetica", 13, "bold")).pack(pady=(20, 4))
        tk.Label(popup, text="Your answers are used as the seed — not stored.",
                 bg="#1e1e2e", fg="#6c7086", font=("Helvetica", 9)).pack(pady=(0, 14))

        fields = [
            ("Something you enjoy  (e.g. hiking)", "e.g. hiking"),
            ("Your lucky number  (e.g. 7)",        "e.g. 7"),
            ("Name of your pet  (e.g. Buddy)",     "e.g. Buddy"),
        ]
        entries = []
        for label_text, placeholder in fields:
            tk.Label(popup, text=label_text, bg="#1e1e2e", fg="#a6adc8",
                     font=("Helvetica", 9)).pack(anchor="w", padx=30)
            e = tk.Entry(popup, bg="#313244", fg="#585b70", insertbackground="#cdd6f4",
                         relief="flat", font=("Helvetica", 10), width=36)
            e.insert(0, placeholder)
            e.bind("<FocusIn>",  lambda ev, ent=e, ph=placeholder:
                   (ent.delete(0, tk.END), ent.config(fg="#cdd6f4")) if ent.get() == ph else None)
            e.bind("<FocusOut>", lambda ev, ent=e, ph=placeholder:
                   (ent.insert(0, ph), ent.config(fg="#585b70")) if not ent.get() else None)
            e.pack(ipady=5, padx=30, pady=(2, 10), fill="x")
            entries.append((e, placeholder))

        def on_generate():
            vals = []
            for e, ph in entries:
                v = e.get().strip()
                if v == ph or not v:
                    messagebox.showwarning("Missing Input", "Please fill in all three fields.", parent=popup)
                    return
                vals.append(v)
            pwd = generate_password(vals[0], vals[1], vals[2])
            self.entry_pass.config(fg="#cdd6f4")
            self.entry_pass.delete(0, tk.END)
            self.entry_pass.insert(0, pwd)
            self.status_var.set("⚡ Generated password from your personal inputs.")
            popup.destroy()

        tk.Button(popup, text="Generate →", bg="#89b4fa", fg="#1e1e2e",
                  font=("Helvetica", 11, "bold"), relief="flat", padx=16, pady=7,
                  cursor="hand2", command=on_generate).pack(pady=(0, 10))

    def _show_password(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo("No Selection", "Please select an entry to view.")
            return
        site = self.tree.item(selected[0])["values"][0]
        user = self.passwords[site]["username"]
        pwd  = self.passwords[site]["password"]
        messagebox.showinfo(f"Password for {site}",
                            f"Website:  {site}\nUsername: {user}\nPassword: {pwd}")

    def _refresh_table(self):
        for row in self.tree.get_children():
            self.tree.delete(row)
        for site, data in self.passwords.items():
            masked = "•" * len(data["password"])
            self.tree.insert("", "end", values=(site, data["username"], masked))

    def _clear_inputs(self):
        for entry, placeholder in [
            (self.entry_site, "e.g. google.com"),
            (self.entry_user, "e.g. user@email.com"),
            (self.entry_pass, "Enter or generate"),
        ]:
            entry.delete(0, tk.END)
            entry.insert(0, placeholder)
            entry.config(fg="#585b70")
def launch_master_password():
    """Launch the master password window."""
    root = tk.Tk()
    LoginWindow(root)
    root.mainloop()

def launch_security_login():
    """Launch the security questions verification screen."""
    root = tk.Tk()
    SecurityQuestionsLogin(root, on_success=launch_master_password)
    root.mainloop()

def launch_security_setup():
    """Launch the first-time security questions setup screen."""
    root = tk.Tk()
    SecurityQuestionsSetup(root, on_complete=launch_security_login)
    root.mainloop()

if __name__ == "__main__":
    if not questions_exist():
        launch_security_setup()
    else:
        launch_security_login()