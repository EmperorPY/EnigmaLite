import os  # Handles file paths and generates random bytes
import json  # Saves and loads settings cleanly in config.json
import base64  # Encodes/decodes binary data to text format
from cryptography.fernet import Fernet  # Symmetric encryption library for Fernet mode
from cryptography.hazmat.primitives import hashes  # Cryptographic hash functions
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC  # Key derivation function
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # Encryption mode 2 (AES-GCM)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305 # Encryption mode 3 (ChaCha20-Poly1305)
from tkinter import messagebox # Shows message boxes; help guide
from tkinter import filedialog # File dialog for encryption and decryprion of files
import customtkinter as ctk  # Modern GUI framework
import pyperclip  # Cross-platform clipboard operations
import secrets # Safer version of the random import; good for securtiy


script_dir = os.path.dirname(os.path.abspath(__file__)) 
config_dir = os.path.join(script_dir, "config.json")

# --- ENCRYPTION FUNCTIONS ---
def make_key(password, salt, iterations):  # Derives encryption key from password, salt and iterations
    kdf = PBKDF2HMAC(  # Initialize key derivation function
        algorithm=hashes.SHA256(),  # Use SHA-256 as hash algorithm
        length=32,  # 32-byte key for Fernet
        salt=salt,  # Random salt for key derivation
        iterations=iterations,  # Passed in, not read from the widget
    )
    return base64.urlsafe_b64encode(kdf.derive(password))  # Return encoded key


def _raw_key(password, salt, iterations):  # Raw 32-byte key for AEAD modes
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode())  # Raw bytes, not base64


def encrypt_text(message, password, iterations):  # Encrypts message with password and iterations
    salt = os.urandom(16)  # Generate random salt
    key = make_key(password=password.encode(), salt=salt, iterations=iterations)  # Derive encryption key
    f = Fernet(key)  # Initialize Fernet with derived key
    encrypted = f.encrypt(message.encode())  # Encrypt the message
    combined = salt + encrypted  # Prepend salt to ciphertext
    return base64.urlsafe_b64encode(combined).decode()  # Return as base64 string


def decrypt_text(pasted, password, iterations):  # Decrypts encrypted message with password and iterations
    raw_data = base64.urlsafe_b64decode(pasted.encode())  # Decode base64 to bytes
    salt = raw_data[:16]  # Extract salt from first 16 bytes
    decryption_message = raw_data[16:]  # Extract ciphertext (remaining bytes)
    key = make_key(password=password.encode(), salt=salt, iterations=iterations)  # Recreate encryption key
    f = Fernet(key)  # Initialize Fernet with key
    return f.decrypt(decryption_message).decode()  # Decrypt and return as string


def encrypt_gcm(message, password, iterations):  # AES-GCM encrypt
    salt = os.urandom(16)
    nonce = os.urandom(12)  # Fresh nonce every time — never reuse
    key = _raw_key(password, salt, iterations)
    ciphertext = AESGCM(key).encrypt(nonce, message.encode(), None)
    combined = salt + nonce + ciphertext  # salt(16) + nonce(12) + ciphertext
    return "GCM:" + base64.urlsafe_b64encode(combined).decode()


def decrypt_gcm(pasted, password, iterations):  # AES-GCM decrypt
    raw_data = base64.urlsafe_b64decode(pasted[4:].encode())  # strip "GCM:"
    salt = raw_data[:16]
    nonce = raw_data[16:28]
    ciphertext = raw_data[28:]
    key = _raw_key(password, salt, iterations)
    return AESGCM(key).decrypt(nonce, ciphertext, None).decode()


def encrypt_chacha(message, password, iterations):  # ChaCha20-Poly1305 encrypt
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _raw_key(password, salt, iterations)
    ciphertext = ChaCha20Poly1305(key).encrypt(nonce, message.encode(), None)
    combined = salt + nonce + ciphertext
    return "CHA:" + base64.urlsafe_b64encode(combined).decode()


def decrypt_chacha(pasted, password, iterations):  # ChaCha20-Poly1305 decrypt
    raw_data = base64.urlsafe_b64decode(pasted[4:].encode())  # strip "CHA:"
    salt = raw_data[:16]
    nonce = raw_data[16:28]
    ciphertext = raw_data[28:]
    key = _raw_key(password, salt, iterations)
    return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, None).decode()


def encrypt_with_mode(mode, message, password, iterations):  # Pick encryption mode
    if mode == "AES-GCM":
        return encrypt_gcm(message, password, iterations)
    if mode == "ChaCha20":
        return encrypt_chacha(message, password, iterations)
    return encrypt_text(message, password, iterations)  # default: PBKDF2HMAC/Fernet


def decrypt_with_mode(token, password, iterations):  # Auto-detect mode from prefix
    if token.startswith("GCM:"):
        return decrypt_gcm(token, password, iterations)
    if token.startswith("CHA:"):
        return decrypt_chacha(token, password, iterations)
    return decrypt_text(token, password, iterations)  # default: Fernet (old messages)


# --- FILE ENCRYPTION FUNCTIONS ---
def encrypt_bytes_with_mode(mode, data, password, iterations):
    salt = os.urandom(16)
    if mode == "AES-GCM":
        nonce = os.urandom(12)
        key = _raw_key(password, salt, iterations)
        ciphertext = AESGCM(key).encrypt(nonce, data, None)
        return b"GCM:" + salt + nonce + ciphertext
    if mode == "ChaCha20":
        nonce = os.urandom(12)
        key = _raw_key(password, salt, iterations)
        ciphertext = ChaCha20Poly1305(key).encrypt(nonce, data, None)
        return b"CHA:" + salt + nonce + ciphertext
    key = make_key(password=password.encode(), salt=salt, iterations=iterations)
    encrypted = Fernet(key).encrypt(data)
    return salt + encrypted


def decrypt_bytes_with_mode(raw_data, password, iterations):
    if raw_data.startswith(b"GCM:"):
        payload = raw_data[4:]
        salt, nonce, ciphertext = payload[:16], payload[16:28], payload[28:]
        key = _raw_key(password, salt, iterations)
        return AESGCM(key).decrypt(nonce, ciphertext, None)
    if raw_data.startswith(b"CHA:"):
        payload = raw_data[4:]
        salt, nonce, ciphertext = payload[:16], payload[16:28], payload[28:]
        key = _raw_key(password, salt, iterations)
        return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, None)
    salt, ciphertext = raw_data[:16], raw_data[16:]
    key = make_key(password=password.encode(), salt=salt, iterations=iterations)
    return Fernet(key).decrypt(ciphertext)


def handle_encrypt_file():
    pwd = password_entry.get()
    if not pwd:
        status_label.configure(text="⚠️ Enter a password and hash amount first.", text_color="#f59e0b")
        return
    if not hash_entry.get().strip().isdigit() or int(hash_entry.get().strip()) <= 0:
        status_label.configure(text="⚠️ Iterations must be a number greater than 0.", text_color="#f59e0b")
        return

    file_path = filedialog.askopenfilename(title="Select a file to encrypt")
    if not file_path:
        return

    try:
        raw_iterations = int(hash_entry.get().strip())
        iterations = max(100_000, raw_iterations)
        mode = enc_mode_switcher.get()

        with open(file_path, "rb") as f:
            file_bytes = f.read()

        encrypted_bytes = encrypt_bytes_with_mode(mode, file_bytes, pwd, iterations)

        out_path = file_path + ".enc"
        with open(out_path, "wb") as f:
            f.write(encrypted_bytes)

        if raw_iterations < 100_000:
            status_label.configure(text="🔒 File encrypted (iterations raised to 100,000 for security).", text_color="#f59e0b")
        else:
            status_label.configure(text=f"🔒 File encrypted: {os.path.basename(out_path)}", text_color="#10b981")
        app.after(10000, lambda: status_label.configure(text="Ready", text_color="#6b7280"))
        app.after(30000, lambda: wipe())
    except Exception:
        status_label.configure(text="❌ File encryption failed.", text_color="#ef4444")


def handle_decrypt_file():
    pwd = password_entry.get()
    if not pwd:
        status_label.configure(text="⚠️ Enter a password and hash amount first.", text_color="#f59e0b")
        return
    if not hash_entry.get().strip().isdigit() or int(hash_entry.get().strip()) <= 0:
        status_label.configure(text="⚠️ Iterations must be a number greater than 0.", text_color="#f59e0b")
        return

    file_path = filedialog.askopenfilename(
        title="Select an encrypted file",
        filetypes=[("Encrypted files", "*.enc"), ("All files", "*.*")]
    )
    if not file_path:
        return

    try:
        iterations = max(100_000, int(hash_entry.get().strip()))

        with open(file_path, "rb") as f:
            encrypted_bytes = f.read()

        decrypted_bytes = decrypt_bytes_with_mode(encrypted_bytes, pwd, iterations)

        if file_path.endswith(".enc"):
            out_path = file_path[:-4]
        else:
            folder, name = os.path.split(file_path)
            out_path = os.path.join(folder, f"decrypted_{name}")

        with open(out_path, "wb") as f:
            f.write(decrypted_bytes)

        status_label.configure(text=f"🔓 File decrypted: {os.path.basename(out_path)}", text_color="#10b981")
        app.after(10000, lambda: status_label.configure(text="Ready", text_color="#6b7280"))
        app.after(30000, lambda: wipe())
    except Exception:
        status_label.configure(text="❌ Wrong password or corrupted file.", text_color="#ef4444") # Red for error
def pgen():
    chars = "".join(upperletters + letters + numbers + symbols)
    password = "".join(secrets.choice(chars) for _ in range(16))
    password_entry.delete(0, "end")
    password_entry.insert(0, password)
    strength_test(None)
    show_pwd_var.set(True)  # reveal it so they can copy it
    toggle_password()
    status_label.configure(text="🔑 Strong password generated!", text_color="#10b981")


def handle_encrypt():  # Handle encrypt button click
    input_box.configure(state="disabled")  # Lock input during encryption
    msg = input_box.get("1.0", "end-1c").strip()  # Get message text
    pwd = password_entry.get()  # Get password
    if not msg or not pwd:  # Validate required fields
        status_label.configure(text="⚠️ Enter a password, hash amount and a message.", text_color="#f59e0b")
        input_box.configure(state="normal")  # Re-enable input
        return  # Exit validation failed
    if not hash_entry.get().strip().isdigit() or int(hash_entry.get().strip()) <= 0:
        status_label.configure(text="⚠️ Iterations must be a number greater than 0.", text_color="#f59e0b")
        input_box.configure(state="normal")  # Re-enable input
        return  # Exit validation failed
    raw_iterations = int(hash_entry.get().strip())  # The number the user typed
    iterations = max(100_000, raw_iterations)  # Minimum 100k iterations
    mode = enc_mode_switcher.get()  # Currently selected encryption mode
    result = encrypt_with_mode(mode, msg, pwd, iterations)  # Perform encryption
    output_box.configure(state="normal")  # Temporarily enable output
    output_box.delete("1.0", "end")  # Clear previous output
    output_box.insert("1.0", result)  # Display encrypted result
    output_box.configure(state="disabled")  # Lock output to prevent editing
    if raw_iterations < 100_000:
        status_label.configure(text="🔒 Message encrypted (iterations raised to 100,000 for security).", text_color="#f59e0b")
    else:
        status_label.configure(text="🔒 Message encrypted!", text_color="#10b981")  # Success message
    input_box.configure(state="normal")  # Re-enable input regardless of message
    app.after(10000, lambda: status_label.configure(text="Ready", text_color="#6b7280"))  # Reset status after 10s
    app.after(30000, lambda: wipe())  # Auto-wipe after 30s


def handle_decrypt():  # Handle decrypt button click
    token = input_box.get("1.0", "end-1c").strip()  # Get encrypted text
    pwd = password_entry.get()  # Get password
    if not token or not pwd:  # Validate required fields
        status_label.configure(text="⚠️ Enter a password, hash amount and encrypted text.", text_color="#f59e0b")
        return  # Exit validation failed
    if not hash_entry.get().strip().isdigit() or int(hash_entry.get().strip()) <= 0:
        status_label.configure(text="⚠️ Iterations must be a number greater than 0.", text_color="#f59e0b")
        return  # Exit validation failed

    try:  # Attempt decryption
        iterations = max(100_000, int(hash_entry.get().strip()))  # Minimum 100k iterations
        result = decrypt_with_mode(token, pwd, iterations)  # Decrypt (mode auto-detected)
        output_box.configure(state="normal")  # Temporarily enable output
        output_box.delete("1.0", "end")  # Clear previous output
        output_box.insert("1.0", result)  # Display decrypted result
        output_box.configure(state="disabled")  # Lock output to prevent editing
        status_label.configure(text="🔓 Message decrypted!", text_color="#10b981")  # Success message
        input_box.configure(state="normal")  # Re-enable input
        app.after(10000, lambda: status_label.configure(text="Ready", text_color="#6b7280"))  # Reset status after 10s
        app.after(30000, lambda: wipe())  # Auto-wipe after 30s
    except Exception:  # Handle decryption failure
        status_label.configure(text="❌ Wrong password or corrupted text.", text_color="#ef4444")  # Error message
        output_box.delete("1.0", "end")  # Clear output on error


def copy_output():  # Copy result to clipboard
    text = output_box.get("1.0", "end-1c").strip()  # Get output text
    if text:  # Only copy if not empty
        pyperclip.copy(text)  # Copy to system clipboard
        status_label.configure(text="📋 Copied to clipboard!", text_color="#3b82f6")  # Confirmation message


def toggle_password():  # Toggle password visibility
    if show_pwd_var.get():  # If checkbox is checked
        password_entry.configure(show="")  # Show password in plain text
    else:  # If checkbox is unchecked
        password_entry.configure(show="*")  # Hide password with asterisks


def strength_test(event):  # Validate password strength in real-time
    p_strength = 0
    strength = password_entry.get()
    if len(strength) >= 8:  # Length requirement
        p_strength += 1
    if any(char in upperletters for char in strength):  # Uppercase check
        p_strength += 1
    if any(char in letters for char in strength):  # Lowercase check
        p_strength += 1
    if any(char in numbers for char in strength):  # Number check
        p_strength += 1
    if any(char in symbols for char in strength):  # Symbol check
        p_strength += 1
    if p_strength <= 2:  # Weak: 0-2 criteria met
        strength_plabel.configure(text="Weak", text_color="#ef4444")
    elif p_strength <= 4:  # Medium: 3-4 criteria met
        strength_plabel.configure(text="Medium", text_color="#f59e0b")
    elif p_strength >= 5:  # Strong: 5 criteria met
        strength_plabel.configure(text="Strong", text_color="#10b981")
    if len(strength) == 0:  # Empty field
        strength_plabel.configure(text="Empty", text_color="#ef4444")


def hash_strength_test(event):  # Validate hash iterations in real-time
    h_strength = 0
    strength_2 = hash_entry.get()
    if len(strength_2) <= 3:  # Weak: short iteration count
        strength_hlabel.configure(text="Weak", text_color="#ef4444")
    elif len(strength_2) <= 5:  # Medium: moderate iteration count
        strength_hlabel.configure(text="Medium", text_color="#f59e0b")
    elif len(strength_2) >= 6:  # Strong: long iteration count
        strength_hlabel.configure(text="Strong", text_color="#10b981")
    if len(strength_2) == 0:  # Empty field
        strength_hlabel.configure(text="Empty", text_color="#ef4444")
    if not hash_entry.get().isdigit():  # Must be numeric
        strength_hlabel.configure(text="Invalid, must be a number", text_color="#ef4444")
    if hash_entry.get().strip() == "":  # Empty after strip
        strength_hlabel.configure(text="Invalid", text_color="#ef4444")


def paste_output():
    text = pyperclip.paste()
    input_box.delete("1.0", "end")
    input_box.insert("1.0", text)


def quit_app():  # Close the application
    app.destroy()


# --- CONFIG SAVING ---
def save_config():
    data = {
        "accent": accent_settings.get(),
        "mode": enc_mode_switcher.get(),
        "theme": current_theme,
    }
    with open(config_dir, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)


def mode_change(selected_mode):
    save_config()


current_theme = "dark"


def change_mode():  # Toggle between light and dark mode
    global current_theme
    if current_theme == "dark":
        current_theme = "light"
    else:
        current_theme = "dark"
    ctk.set_appearance_mode(current_theme)
    save_config()


def wipe():  # Clear all fields and reset UI
    input_box.delete("1.0", "end")  # Clear input box
    output_box.delete("1.0", "end")  # Clear output box
    password_entry.delete(0, "end")  # Clear password field
    password_entry.configure(placeholder_text="Shared Password")  # Restore placeholder
    hash_entry.delete(0, "end")  # Clear hash field
    hash_entry.configure(placeholder_text="Hash Amount")  # Restore placeholder
    status_label.configure(text="Cleared🧹", text_color="#3b82f6")  # Clear confirmation
    if status_label.cget("text") == "Cleared🧹":
        app.after(5000, lambda: status_label.configure(text="Ready", text_color="grey"))  # Reset status after 5s


def test_run():
    messagebox.showinfo("Test Run", "This will test the core functionality of EnigmaLite by encrypting and decrypting a message.")
    wipe()
    password_entry.insert(0, "DontUseThisPassword123!")
    strength_test(None)
    hash_entry.insert(0, "480000")
    hash_strength_test(None)
    input_box.insert("1.0", "If this can be decrypted EnigmaLite's core functionality is operational.")
    encrypt_button.invoke()
    messagebox.showinfo("Test Run", "Pressing ok will decrypt the message and show if the core functionality is operational.")
    input_box.delete("1.0", "end")
    input_box.insert("1.0", output_box.get("1.0", "end-1c"))
    decrypt_button.invoke()


def help_btn_fnc():
    messagebox.showinfo("Guide", """1. Password: type a shared password if used for messaging or just type a normal safe password for personal use.
2. Hash Amount: type a number like 480000. Below 100,000 inputs are raised to 100,000.
3. Mode: pick PBKDF2HMAC, AES-GCM, or ChaCha20. Decrypt auto-detects it.
4. Encrypt: type message → Encrypt → copy the Result.
5. Decrypt: paste scrambled text → Decrypt → read the Result.
6. Shortcuts: Ctrl+e encrypt, Ctrl+d decrypt, Ctrl+w clear, Ctrl+q close the app, Ctrl+h show this guide, Ctrl+t test run, Ctrl+m toggle theme, Ctrl+p gennerate a password, Ctrl+s to toggle password visibility, Ctrl+S to de-toggle, Ctrl+C copy output;
7. Safety: auto-wipes 30 seconds after encrypt/decrypt. Clear All wipes now.

If decryption fails, the password or hash amount is different.""")


def accent_change(event):
    # Color theme definitions
    if accent_settings.get() == "Default Accent":
        btn_fg = "#2b2b2b"
        btn_hover = "#3b3b3b"
        dd_fg = "#2b2b2b"
        dd_hover = "#3b3b3b"
        entry_border = "#555"
    elif accent_settings.get() == "Pink":
        btn_fg = "#be185d"
        btn_hover = "#db2777"
        dd_fg = "#be185d"
        dd_hover = "#db2777"
        entry_border = "#be185d"
    elif accent_settings.get() == "Blue":
        btn_fg = "#1d4ed8"
        btn_hover = "#2563eb"
        dd_fg = "#1d4ed8"
        dd_hover = "#2563eb"
        entry_border = "#1d4ed8"
    elif accent_settings.get() == "Green":
        btn_fg = "#15803d"
        btn_hover = "#16a34a"
        dd_fg = "#15803d"
        dd_hover = "#16a34a"
        entry_border = "#15803d"
    elif accent_settings.get() == "Red":
        btn_fg = "darkred"
        btn_hover = "#ef4444"
        dd_fg = "darkred"
        dd_hover = "#ef4444"
        entry_border = "darkred"
    elif accent_settings.get() == "Purple":
        btn_fg = "#7c3aed"
        btn_hover = "#8b5cf6"
        dd_fg = "#7c3aed"
        dd_hover = "#8b5cf6"
        entry_border = "#7c3aed"
    elif accent_settings.get() == "Orange":
        btn_fg = "#c2410c"
        btn_hover = "#ea580c"
        dd_fg = "#c2410c"
        dd_hover = "#ea580c"
        entry_border = "#c2410c"
    elif accent_settings.get() == "Yellow":
        btn_fg = "#DAA520"
        btn_hover = "#FFD700"
        dd_fg = "#DAA520"
        dd_hover = "#FFD700"
        entry_border = "#DAA520"
    else:
        return

    # Apply to all buttons
    encrypt_button.configure(fg_color=btn_fg, hover_color=btn_hover)
    decrypt_button.configure(fg_color=btn_fg, hover_color=btn_hover)
    clear_button.configure(fg_color=btn_fg, hover_color=btn_hover)
    help_button.configure(fg_color=btn_fg, hover_color=btn_hover)
    pgen_button.configure(fg_color=btn_fg, hover_color=btn_hover)
    test_run_button.configure(fg_color=btn_fg, hover_color=btn_hover)
    paste_button.configure(fg_color=btn_fg, hover_color=btn_hover)
    copy_button.configure(fg_color=btn_fg, hover_color=btn_hover)
    encrypt_file_button.configure(fg_color=btn_fg, hover_color=btn_hover)
    decrypt_file_button.configure(fg_color=btn_fg, hover_color=btn_hover)

    # Apply to dropdown menus
    accent_settings.configure(fg_color=dd_fg, button_color=dd_fg, button_hover_color=dd_hover)
    enc_mode_switcher.configure(fg_color=dd_fg, button_color=dd_fg, button_hover_color=dd_hover)

    # Apply to entries
    password_entry.configure(border_color=entry_border)
    hash_entry.configure(border_color=entry_border)

    save_config()


# --- GUI SETUP ---
ctk.set_appearance_mode("dark")  # Set default theme to dark
app = ctk.CTk()  # Create main application window
app.title("EnigmaLite")  # Set window title
app.geometry("500x695+300+100")  # Set window dimensions
app.resizable(False, False)  # Disable window resizing

# Character sets for password validation
upperletters = list("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
letters = list("abcdefghijklmnopqrstuvwxyz")
numbers = list("0123456789")
symbols = list("!@#$%^&*()_+-=[]{}|;:,.<>?")


# --- UI WIDGETS ---

title_frame = ctk.CTkFrame(app, fg_color="transparent")  # Title row container
title_frame.pack(fill="x", padx=30, pady=5)  # Expand horizontally

accent_settings = ctk.CTkOptionMenu(title_frame, 
    values=["Default Accent", "Pink", "Blue", "Green", "Orange", "Purple","Yellow","Red"],
    command=accent_change,    
    height=32,
    fg_color="#2b2b2b",
    button_color="#2b2b2b",        
    button_hover_color="#3b3b3b")
accent_settings.pack(pady=5, side="right")

title_label = ctk.CTkLabel(title_frame, text="🔐 EnigmaLite", font=("Segoe UI", 22, "bold"))  # App title
title_label.pack(side="left")  # Position title


# Password input row
pwd_frame = ctk.CTkFrame(app, fg_color="transparent")  # Password row container
pwd_frame.pack(fill="x", padx=30, pady=5)  # Expand horizontally

password_entry = ctk.CTkEntry(pwd_frame, placeholder_text="Shared Password", show="*", height=38, border_color="#555")  # Password field
password_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))  # Left side, expandable
password_entry.bind("<KeyRelease>", strength_test)  # Bind real-time validation

show_pwd_var = ctk.BooleanVar(value=False)  # Checkbox state variable
show_pwd_check = ctk.CTkCheckBox(pwd_frame, text="Show", variable=show_pwd_var, command=toggle_password, width=60)  # Visibility toggle
show_pwd_check.pack(side="right")  # Right side

hash_entry = ctk.CTkEntry(pwd_frame, placeholder_text="Hash Amount", height=38, border_color="#555")  # Hash iterations field
hash_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))  # Left side, expandable
hash_entry.bind("<KeyRelease>", hash_strength_test)  # Bind real-time validation

# Strength labels frame
label_frame = ctk.CTkFrame(app, fg_color="transparent")  # Labels container
label_frame.pack(fill="x", padx=30, pady=5)  # Expand horizontally
label_frame.propagate(False)  # Prevent frame shrinking

strength_plabel = ctk.CTkLabel(label_frame, text="Enter Password", font=("Segoe UI", 13), width=100)  # Password strength label
strength_plabel.grid(row=0, column=0, pady=(5, 5), sticky="w", padx=(0, 50))  # Left side, left-aligned

strength_hlabel = ctk.CTkLabel(label_frame, text="Enter Amount", font=("Segoe UI", 13))  # Hash strength label
strength_hlabel.grid(row=0, column=1, pady=(5, 5), sticky="e", padx=(55, 0))  # Right side, right-aligned

# Input text area
ctk.CTkLabel(app, text="Message or Encrypted Text:", font=("Segoe UI", 13)).pack(anchor="w", padx=32, pady=(10, 2))  # Input label
input_box = ctk.CTkTextbox(app, height=110, corner_radius=8)  # Text input box
input_box.pack(fill="x", padx=30)  # Expand horizontally

# Action buttons row
btn_frame = ctk.CTkFrame(app, fg_color="transparent")  # Button container
btn_frame.pack(fill="x", padx=30, pady=15)  # Expand horizontally

encrypt_button = ctk.CTkButton(btn_frame, text="Encrypt 🔒", command=handle_encrypt, height=38, font=("Segoe UI", 14, "bold"), fg_color="#2b2b2b", hover_color="#3b3b3b", border_width=1, border_color="#555")  # Encrypt button
encrypt_button.pack(side="left", fill="x", expand=True, padx=(0, 8))  # Left side, expandable

decrypt_button = ctk.CTkButton(btn_frame, text="Decrypt 🔓", command=handle_decrypt, height=38, fg_color="#2b2b2b", hover_color="#3b3b3b", border_width=1, border_color="#555", font=("Segoe UI", 14, "bold"))  # Decrypt button
decrypt_button.pack(side="right", fill="x", expand=True, padx=(8, 0))  # Right side, expandable

# Output text area
ctk.CTkLabel(app, text="Result:", font=("Segoe UI", 13)).pack(anchor="w", padx=32, pady=(0, 2))  # Output label
output_box = ctk.CTkTextbox(app, height=110, corner_radius=8, state="disabled")  # Read-only output box
output_box.pack(fill="x", padx=30)  # Expand horizontally

# Bottom button row
bottom_frame = ctk.CTkFrame(app, fg_color="transparent")  # Bottom button container
bottom_frame.pack(fill="x", padx=30, pady=(12, 0))  # Expand horizontally

clear_button = ctk.CTkButton(bottom_frame, text="Clear all", fg_color="#2b2b2b", hover_color="#3b3b3b", border_width=1, border_color="#555", command=wipe, width=110, height=32)  # Clear all button
clear_button.pack(side="right")  # Right side

copy_button = ctk.CTkButton(bottom_frame, text="Copy Result", command=copy_output, width=110, height=32, fg_color="#2b2b2b", hover_color="#3b3b3b", border_width=1, border_color="#555")  # Copy to clipboard
copy_button.pack(side="right", padx=(0, 10))  # Right side with padding

pgen_button = ctk.CTkButton(bottom_frame, text="Generate a password", command=pgen, width=70, height=32, fg_color="#2b2b2b", hover_color="#3b3b3b", border_width=1, border_color="#555")  # Password generator
pgen_button.pack(side="right", padx=(0, 10))  # Right side with padding

mode_box = ctk.CTkSwitch(bottom_frame, text="💡", command=change_mode, width=80, height=32)  # Theme toggle
mode_box.pack(side="right", padx=(0, 15))  # Right side with padding

yes_another_button_layer = ctk.CTkFrame(app, fg_color="transparent")
yes_another_button_layer.pack(fill="x", padx=30, pady=(12, 0))

test_run_button = ctk.CTkButton(yes_another_button_layer, text="Test Run", command=test_run, width=70, height=32, fg_color="#2b2b2b", hover_color="#3b3b3b", border_width=1, border_color="#555")  # Test run button
test_run_button.pack(side="left")  # Left side

help_button = ctk.CTkButton(yes_another_button_layer, text="User Guide (Help)", command=help_btn_fnc, width=80, height=32, fg_color="#2b2b2b", hover_color="#3b3b3b", border_width=1, border_color="#555")  # Help button
help_button.pack(side="left", padx=(10, 5))  # Left side with padding

enc_mode_switcher = ctk.CTkOptionMenu(
    yes_another_button_layer,
    values=["Fernet", "AES-GCM", "ChaCha20"],
    command=mode_change,
    height=32,
    fg_color="#2b2b2b",
    button_color="#2b2b2b",        
    button_hover_color="#3b3b3b"
)  # Encryption mode dropdown
enc_mode_switcher.pack(side="right")  # Right side

paste_button = ctk.CTkButton(yes_another_button_layer, text="Paste Output", font=("Segoe UI", 12), width=110, height=32, command=paste_output, fg_color="#2b2b2b", hover_color="#3b3b3b", border_width=1, border_color="#555")  # Paste button
paste_button.pack(side="right", padx=(5, 10))  # Right side with padding

# File encryption/decryption row
file_frame = ctk.CTkFrame(app, fg_color="transparent")
file_frame.pack(fill="x", padx=30, pady=(10, 0))

encrypt_file_button = ctk.CTkButton(file_frame, text="Encrypt File 📁🔒", command=handle_encrypt_file, height=32, fg_color="#2b2b2b", hover_color="#3b3b3b", border_width=1, border_color="#555")
encrypt_file_button.pack(side="left", fill="x", expand=True, padx=(0, 8))

decrypt_file_button = ctk.CTkButton(file_frame, text="Decrypt File 📁🔓", command=handle_decrypt_file, height=32, fg_color="#2b2b2b", hover_color="#3b3b3b", border_width=1, border_color="#555")
decrypt_file_button.pack(side="right", fill="x", expand=True, padx=(8, 0))

# Status bar
rock_bottom = ctk.CTkFrame(app, fg_color="transparent")  # Status bar container
rock_bottom.pack(fill="x", padx=30, pady=(12, 0))  # Expand horizontally

status_label = ctk.CTkLabel(rock_bottom, text="Ready", font=("Segoe UI", 12), text_color="gray")  # Status indicator
status_label.pack(side="left")  # Left side

version_label = ctk.CTkLabel(rock_bottom, text="V.1.6", font=("Segoe UI", 12), text_color="gray")  # Version label
version_label.pack(side="right")  # Right side

# --- KEYBOARD SHORTCUTS ---
# Global key bindings for power users
app.bind("<Control-e>", lambda e: handle_encrypt())  # Ctrl+E: Encrypt
app.bind("<Control-d>", lambda e: handle_decrypt())  # Ctrl+D: Decrypt
app.bind("<Control-w>", lambda e: wipe())  # Ctrl+W: Clear all
app.bind("<Control-q>", lambda e: quit_app())  # Ctrl+Q: Quit
app.bind("<Control-p>", lambda e: pgen())  # Ctrl+P: Password generator
app.bind("<Control-m>", lambda e: change_mode())  # Ctrl+M: Toggle theme
app.bind("<Control-s>", lambda e: (show_pwd_var.set(True), toggle_password()))  # Ctrl+S: Show password
app.bind("<Control-S>", lambda e: (show_pwd_var.set(False), toggle_password()))  # Ctrl+Shift+S: Hide password
app.bind("<Control-h>", lambda e: help_btn_fnc())  # Ctrl+H: Show help
app.bind("<Control-t>", lambda e: test_run())  # Ctrl+T: Test run
app.bind("<Control-C>", lambda e: copy_output())  # Ctrl+C: Copy to clipboard

# --- LOAD SAVED CONFIG ON STARTUP ---
if os.path.exists(config_dir):
    try:
        with open(config_dir, "r", encoding="utf-8") as f:
            config_data = json.load(f)

        current_theme = config_data.get("theme", "dark")
        ctk.set_appearance_mode(current_theme)
        if current_theme == "light":
            mode_box.select()
        else:
            mode_box.deselect()

        saved_mode = config_data.get("mode", "Fernet")
        enc_mode_switcher.set(saved_mode)

        saved_accent = config_data.get("accent", "Default Accent")
        accent_settings.set(saved_accent)
        accent_change(saved_accent)

    except (json.JSONDecodeError, AttributeError):
        save_config()

app.mainloop()
