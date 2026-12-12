
import base64
import binascii
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken

from encryptioncore import CIPHER_FERNET, decrypt, encrypt, generate_key
from file_service import decrypt_file, encrypt_file, load_key, save_key


# Colors are kept here to make it easy for the team to restyle the GUI.
BG = "#0B1321"
CARD = "#142237"
PANEL = "#1B2D44"
INPUT_BG = "#0F1C2E"
TEXT = "#F0F5FC"
MUTED = "#A4B5CB"
ACCENT = "#55D6AA"
ACCENT_TEXT = "#092219"
BORDER = "#2C4058"
DANGER = "#FFB6A8"
FONT = "Segoe UI"


class FileVaultApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("File Vault | Encrypt & Decrypt")
        self.root.geometry("980x750")
        self.root.minsize(800, 640)
        self.root.configure(bg=BG)

        self.mode = "encrypt"  # encrypt or decrypt
        self.data_type = "text"  # text, image, or file
        self.selected_file: Path | None = None
        self.key: bytes | None = None
        self.key_is_saved = False

        self.file_label = tk.StringVar(value="No file selected")
        self.key_label = tk.StringVar(value="No key loaded")
        self.status = tk.StringVar(value="Choose a data type and prepare your encryption key.")

        self._build_interface()
        self._refresh_controls()

    def _label(self, parent, text, *, size=11, color=TEXT, bold=False, **kwargs):
        return tk.Label(
            parent, text=text, bg=parent.cget("bg"), fg=color,
            font=(FONT, size, "bold" if bold else "normal"),
            anchor="w", **kwargs,
        )

    def _button(self, parent, text, command, *, primary=False):
        return tk.Button(
            parent, text=text, command=command,
            bg=ACCENT if primary else PANEL,
            fg=ACCENT_TEXT if primary else TEXT,
            activebackground="#72E3BC" if primary else BORDER,
            activeforeground=ACCENT_TEXT if primary else TEXT,
            relief="flat", bd=0, cursor="hand2",
            padx=13, pady=10,
            font=(FONT, 10, "bold"),
        )

    def _build_interface(self):
        container = tk.Frame(self.root, bg=BG, padx=24, pady=20)
        container.pack(fill="both", expand=True)
        container.grid_columnconfigure(0, weight=1)
        container.grid_rowconfigure(2, weight=1)

        # Header
        header = tk.Frame(container, bg=BG)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 17))
        self._label(header, "FILE VAULT", size=22, bold=True).pack(anchor="w")
        self._label(
            header, "Encrypt and decrypt text, images, and documents with Fernet.",
            color=MUTED, size=10,
        ).pack(anchor="w", pady=(3, 0))

        # Encrypt/decrypt mode selection
        mode_bar = tk.Frame(container, bg=BG)
        mode_bar.grid(row=1, column=0, sticky="w", pady=(0, 14))
        self.mode_buttons = {}
        for mode, title in (("encrypt", "Lock  Encrypt"), ("decrypt", "Unlock  Decrypt")):
            btn = self._button(mode_bar, title, lambda value=mode: self.set_mode(value))
            btn.pack(side="left", padx=(0, 9))
            self.mode_buttons[mode] = btn

        body = tk.Frame(container, bg=BG)
        body.grid(row=2, column=0, sticky="nsew")
        body.grid_columnconfigure(0, weight=3)
        body.grid_columnconfigure(1, weight=2)
        body.grid_rowconfigure(0, weight=1)

        # Main workspace
        left = tk.Frame(body, bg=CARD, padx=18, pady=16,
                        highlightbackground=BORDER, highlightthickness=1)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 12))
        left.grid_columnconfigure(0, weight=1)
        left.grid_rowconfigure(3, weight=1)

        self._label(left, "1  CHOOSE DATA TYPE", size=10, bold=True).grid(
            row=0, column=0, sticky="w", pady=(0, 10)
        )
        kind_bar = tk.Frame(left, bg=CARD)
        kind_bar.grid(row=1, column=0, sticky="ew", pady=(0, 18))
        self.kind_buttons = {}
        for kind, title in (("text", "Aa  Text"), ("image", "Image"), ("file", "File")):
            btn = self._button(kind_bar, title, lambda value=kind: self.set_data_type(value))
            btn.pack(side="left", padx=(0, 9))
            self.kind_buttons[kind] = btn

        self.source_title = self._label(left, "2  ENTER TEXT", size=10, bold=True)
        self.source_title.grid(row=2, column=0, sticky="w", pady=(0, 9))

        source_container = tk.Frame(left, bg=CARD)
        source_container.grid(row=3, column=0, sticky="nsew")
        source_container.grid_columnconfigure(0, weight=1)
        source_container.grid_rowconfigure(0, weight=1)

        self.text_section = tk.Frame(source_container, bg=CARD)
        self.text_section.grid(row=0, column=0, sticky="nsew")
        self.text_section.grid_columnconfigure(0, weight=1)
        self.text_section.grid_rowconfigure(0, weight=1)
        self.input_text = tk.Text(
            self.text_section, wrap="word", height=8, undo=True,
            bg=INPUT_BG, fg=TEXT, insertbackground=TEXT, selectbackground="#35604F",
            bd=0, relief="flat", padx=12, pady=12, font=("Consolas", 10),
        )
        self.input_text.grid(row=0, column=0, sticky="nsew")

        self.file_section = tk.Frame(source_container, bg=CARD)
        self.file_section.grid_columnconfigure(0, weight=1)
        self._label(self.file_section, "Selected file", color=MUTED, size=10).grid(
            row=0, column=0, sticky="w", pady=(0, 7)
        )
        path_area = tk.Frame(self.file_section, bg=CARD)
        path_area.grid(row=1, column=0, sticky="ew")
        path_area.grid_columnconfigure(0, weight=1)
        self.file_entry = tk.Entry(
            path_area, textvariable=self.file_label,
            state="readonly", readonlybackground=INPUT_BG,
            fg=TEXT, bd=0, relief="flat", font=(FONT, 10),
        )
        self.file_entry.grid(row=0, column=0, sticky="ew", ipady=12, padx=(0, 8))
        self._button(path_area, "Browse...", self.browse_file).grid(row=0, column=1)
        self.file_hint = self._label(
            self.file_section,
            "Files are encrypted in binary form; their contents are not changed.",
            size=9, color=MUTED, wraplength=400, justify="left",
        )
        self.file_hint.grid(row=2, column=0, sticky="w", pady=(12, 0))

        process_line = tk.Frame(left, bg=CARD)
        process_line.grid(row=4, column=0, sticky="ew", pady=(14, 14))
        process_line.grid_columnconfigure(0, weight=1)
        self.process_button = self._button(process_line, "Encrypt text", self.process, primary=True)
        self.process_button.grid(row=0, column=0, sticky="ew")

        result_header = tk.Frame(left, bg=CARD)
        result_header.grid(row=5, column=0, sticky="ew", pady=(0, 9))
        self._label(result_header, "RESULT", size=10, bold=True).pack(side="left")
        self.copy_button = self._button(result_header, "Copy result", self.copy_result)
        self.copy_button.pack(side="right")
        self.result_text = tk.Text(
            left, height=6, wrap="word", state="disabled", bg=INPUT_BG,
            fg=TEXT, bd=0, relief="flat", padx=12, pady=12,
            font=("Consolas", 9),
        )
        self.result_text.grid(row=6, column=0, sticky="ew")
        self._label(
            left, "For files, choose an output location when you press Encrypt or Decrypt.",
            color=MUTED, size=9, wraplength=500,
        ).grid(row=7, column=0, sticky="w", pady=(12, 0))

        # Key management sidebar
        right = tk.Frame(body, bg=CARD, padx=17, pady=16,
                         highlightbackground=BORDER, highlightthickness=1)
        right.grid(row=0, column=1, sticky="nsew")
        right.grid_columnconfigure(0, weight=1)

        self._label(right, "3  MANAGE ENCRYPTION KEY", size=10, bold=True).grid(
            row=0, column=0, sticky="w", pady=(0, 13)
        )
        self._label(
            right, "Fernet (authenticated encryption)", color=ACCENT,
            bold=True, size=10,
        ).grid(row=1, column=0, sticky="w", pady=(0, 15))

        key_status = tk.Frame(right, bg=INPUT_BG, padx=12, pady=13)
        key_status.grid(row=2, column=0, sticky="ew", pady=(0, 14))
        self._label(key_status, "KEY STATUS", color=MUTED, size=9, bold=True).pack(anchor="w")
        tk.Label(
            key_status, textvariable=self.key_label, bg=INPUT_BG, fg=TEXT,
            wraplength=250, justify="left", anchor="w",
            font=(FONT, 10),
        ).pack(anchor="w", pady=(7, 0))

        self._button(right, "Generate new key", self.generate_key_action).grid(
            row=3, column=0, sticky="ew", pady=(0, 9)
        )
        self._button(right, "Save key to file", self.save_key_action).grid(
            row=4, column=0, sticky="ew", pady=(0, 9)
        )
        self._button(right, "Load existing key", self.load_key_action).grid(
            row=5, column=0, sticky="ew", pady=(0, 15)
        )

        tk.Frame(right, bg=BORDER, height=1).grid(row=6, column=0, sticky="ew", pady=(1, 16))
        self._label(right, "HOW TO USE", size=10, bold=True).grid(
            row=7, column=0, sticky="w", pady=(0, 10)
        )
        instructions = (
            "Encrypt: generate and save a key.\n"
            "Decrypt: load the matching key."
        )
        self._label(right, instructions, size=10, color=MUTED, justify="left").grid(
            row=8, column=0, sticky="w"
        )
        self._label(
            right,
            "IMPORTANT: Keep your .key file private and safe. "
            "It is required to decrypt.",
            size=9, color=DANGER, wraplength=230, justify="left",
        ).grid(row=9, column=0, sticky="w", pady=(12, 0))

        # Footer status bar
        footer = tk.Frame(container, bg=PANEL, padx=13, pady=9)
        footer.grid(row=3, column=0, sticky="ew", pady=(14, 0))
        tk.Label(
            footer, textvariable=self.status, bg=PANEL, fg=TEXT,
            anchor="w", font=(FONT, 10),
        ).pack(anchor="w")

    def _set_status(self, message: str):
        self.status.set(message)

    def _set_result(self, content: str):
        self.result_text.config(state="normal")
        self.result_text.delete("1.0", "end")
        if content:
            self.result_text.insert("1.0", content)
        self.result_text.config(state="disabled")

    def _refresh_controls(self):
        for name, button in self.mode_buttons.items():
            selected = name == self.mode
            button.config(bg=ACCENT if selected else PANEL,
                          fg=ACCENT_TEXT if selected else TEXT)
        for name, button in self.kind_buttons.items():
            selected = name == self.data_type
            button.config(bg=ACCENT if selected else PANEL,
                          fg=ACCENT_TEXT if selected else TEXT)

        if self.data_type == "text":
            self.file_section.grid_remove()
            self.text_section.grid(row=0, column=0, sticky="nsew")
            self.source_title.config(text="2  ENTER TEXT" if self.mode == "encrypt"
                                     else "2  PASTE ENCRYPTED TEXT")
        else:
            self.text_section.grid_remove()
            self.file_section.grid(row=0, column=0, sticky="nsew")
            self.source_title.config(text="2  SELECT AN IMAGE" if self.data_type == "image"
                                     else "2  SELECT A FILE")
            if self.mode == "decrypt":
                hint = "Select an encrypted .enc file (the original file type is restored)."
            elif self.data_type == "image":
                hint = "Choose a JPG, PNG, GIF, WEBP, or another image file."
            else:
                hint = "Choose a PDF, DOCX, TXT, ZIP, or any other file."
            self.file_hint.config(text=hint)

        verb = "Encrypt" if self.mode == "encrypt" else "Decrypt"
        self.process_button.config(text=f"{verb} {self.data_type}")
        self.copy_button.config(state="normal" if self.data_type == "text" else "disabled")

    def set_mode(self, mode: str):
        if mode not in ("encrypt", "decrypt"):
            return
        self.mode = mode
        self.selected_file = None
        self.file_label.set("No file selected")
        self._set_result("")
        self._refresh_controls()
        self._set_status(f"{mode.title()} mode selected.")

    def set_data_type(self, kind: str):
        if kind not in ("text", "image", "file"):
            return
        self.data_type = kind
        self.selected_file = None
        self.file_label.set("No file selected")
        self._set_result("")
        self._refresh_controls()
        self._set_status(f"{kind.title()} mode selected.")

    def browse_file(self):
        if self.mode == "decrypt":
            filters = [("Encrypted files", "*.enc"), ("All files", "*.*")]
        elif self.data_type == "image":
            filters = [("Image files", "*.png *.jpg *.jpeg *.gif *.webp *.bmp"),
                       ("All files", "*.*")]
        else:
            filters = [("All files", "*.*")]
        path = filedialog.askopenfilename(title="Choose a file", filetypes=filters)
        if path:
            self.selected_file = Path(path)
            self.file_label.set(str(self.selected_file))
            self._set_status(f"Selected: {self.selected_file.name}")

    def generate_key_action(self):
        if self.key is not None and not messagebox.askyesno(
            "Replace current key?",
            "Generate a NEW key? The current in-memory key will be replaced. "
            "Only do this if you have saved it or no longer need it.",
        ):
            return
        self.key = generate_key(CIPHER_FERNET)
        self.key_is_saved = False
        self.key_label.set("New unsaved key - save it before encrypting")
        self._set_status("New Fernet key generated. Save it to a .key file.")

    def save_key_action(self):
        if self.key is None:
            messagebox.showwarning("No key", "Generate a key or load an existing key first.")
            return
        path = filedialog.asksaveasfilename(
            title="Save encryption key (keep private)", defaultextension=".key",
            initialfile="filevault_secret.key",
            filetypes=[("Key files", "*.key"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            saved = save_key(self.key, path)
        except (OSError, ValueError) as exc:
            messagebox.showerror("Could not save key", str(exc))
            return
        self.key_is_saved = True
        self.key_label.set(f"Saved key: {saved.name}")
        self._set_status("Key saved. Keep it private and separate from encrypted files.")
        messagebox.showinfo("Key saved", "Your key was saved. Keep it safe; it is required to decrypt.")

    def load_key_action(self):
        path = filedialog.askopenfilename(
            title="Load encryption key", filetypes=[("Key files", "*.key"),
                                                     ("All files", "*.*")],
        )
        if not path:
            return
        try:
            candidate = load_key(path)
            Fernet(candidate)  # Verify that the file contains a valid Fernet key.
        except (OSError, ValueError, TypeError) as exc:
            messagebox.showerror("Invalid key", f"Could not load a Fernet key:\n{exc}")
            return
        self.key = candidate
        self.key_is_saved = True
        self.key_label.set(f"Loaded key: {Path(path).name}")
        self._set_status("Existing Fernet key loaded. Ready to encrypt or decrypt.")

    @staticmethod
    def _suggest_restored_name(filename: str) -> str:
        original = filename[:-4] if filename.lower().endswith(".enc") else filename
        path = Path(original)
        return f"{path.stem}_restored{path.suffix}" if path.suffix else original + "_restored"

    def _process_text(self):
        value = self.input_text.get("1.0", "end-1c")
        if not value.strip():
            messagebox.showwarning("No text", "Enter or paste text first.")
            return
        if self.mode == "encrypt":
            package = encrypt(CIPHER_FERNET, self.key, value.encode("utf-8"))
            output = base64.urlsafe_b64encode(package).decode("ascii")
            self._set_result(output)
            self._set_status("Text encrypted. Copy the result to share or save it.")
        else:
            # Strip optional whitespace introduced when pasting long Base64 strings.
            encoded = "".join(value.split()).encode("ascii")
            package = base64.b64decode(encoded, altchars=b"-_", validate=True)
            if not package or package[0] != CIPHER_FERNET:
                raise ValueError("This is not a Fernet-encrypted text package.")
            output = decrypt(self.key, package).decode("utf-8")
            self._set_result(output)
            self._set_status("Text successfully decrypted.")

    def _process_file(self):
        if self.selected_file is None:
            messagebox.showwarning("No file", "Choose an image or file first.")
            return
        source = self.selected_file
        if self.mode == "encrypt":
            suggested = source.name + ".enc"
            title = "Save encrypted file as"
        else:
            suggested = self._suggest_restored_name(source.name)
            title = "Save decrypted file as"
            # The GUI presents a Fernet-only workflow.
            with source.open("rb") as f:
                if f.read(1) != bytes([CIPHER_FERNET]):
                    raise ValueError("This file was not encrypted with Fernet by this program.")

        path = filedialog.asksaveasfilename(
            title=title, initialdir=str(source.parent), initialfile=suggested,
            defaultextension=".enc" if self.mode == "encrypt" else "",
            filetypes=[("Encrypted files", "*.enc"), ("All files", "*.*")]
            if self.mode == "encrypt" else [("All files", "*.*")],
        )
        if not path:
            self._set_status("Operation canceled; no files changed.")
            return

        if self.mode == "encrypt":
            result = encrypt_file(source, self.key, CIPHER_FERNET, path)
            self._set_status(f"Encrypted file saved: {result.name}")
            messagebox.showinfo("Encryption complete", f"Encrypted file saved to:\n{result}")
        else:
            result = decrypt_file(source, self.key, path)
            self._set_status(f"Decrypted file saved: {result.name}")
            messagebox.showinfo("Decryption complete", f"Restored file saved to:\n{result}")

    def process(self):
        if self.key is None:
            messagebox.showwarning(
                "Encryption key required",
                "Generate and save a key, or load a key file, before continuing.",
            )
            return
        if self.mode == "encrypt" and not self.key_is_saved:
            messagebox.showwarning(
                "Save your key first",
                "Save the newly generated key to a .key file before encrypting. "
                "Otherwise you may not be able to decrypt your data later.",
            )
            return
        try:
            if self.data_type == "text":
                self._process_text()
            else:
                self._process_file()
        except (InvalidToken, InvalidTag):
            messagebox.showerror("Decryption failed", "Wrong key or damaged encrypted data.")
            self._set_status("Decryption failed: invalid key or damaged data.")
        except (ValueError, UnicodeError, binascii.Error) as exc:
            messagebox.showerror("Invalid input", str(exc))
            self._set_status("Operation failed: invalid input.")
        except FileExistsError as exc:
            messagebox.showerror("File already exists", str(exc))
            self._set_status("No file overwritten. Choose a different output filename.")
        except OSError as exc:
            messagebox.showerror("File error", str(exc))
            self._set_status("Operation failed: could not read or write a file.")

    def copy_result(self):
        value = self.result_text.get("1.0", "end-1c")
        if not value:
            messagebox.showinfo("Nothing to copy", "Encrypt or decrypt some text first.")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self._set_status("Text result copied to clipboard.")


def main():
    root = tk.Tk()
    FileVaultApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()

