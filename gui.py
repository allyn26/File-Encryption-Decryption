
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
