import base64  # Encodes/decodes binary data to text format
import os  # Handles file paths and generates random bytes
from cryptography.fernet import Fernet  # Symmetric encryption library
from cryptography.hazmat.primitives import hashes  # Cryptographic hash functions
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC  # Key derivation function
import customtkinter as ctk  # Modern GUI framework
import pyperclip  # Cross-platform clipboard operations
import subprocess  # Launches external Python scripts
import sys  # Provides system executable path

# --- ENCRYPTION FUNCTIONS ---
def make_key(password, salt, iterations):  # Derives encryption key from password, salt and iterations
    kdf = PBKDF2HMAC(  # Initialize key derivation function
        algorithm=hashes.SHA256(),  # Use SHA-256 as hash algorithm
        length=32,  # 32-byte key for Fernet
        salt=salt,  # Random salt for key derivation
        iterations=iterations,  # Passed in, not read from the widget
    )
    return base64.urlsafe_b64encode(kdf.derive(password))  # Return encoded key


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

def pgen():  # Launch password generator in new window
    script_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pgen_for_enigma.py")
    subprocess.Popen([sys.executable, script_dir])  # Open in separate process

def handle_encrypt():  # Handle encrypt button click
    input_box.configure(state="disabled")  # Lock input during encryption
    msg = input_box.get("0.0", "end-1c").strip()  # Get message text
    pwd = password_entry.get()  # Get password
    if not msg or not pwd:  # Validate required fields
        status_label.configure(text="⚠️ Enter a password, hash amount and a message.", text_color="#f59e0b")
        input_box.configure(state="normal")  # Re-enable input
        return  # Exit validation failed
    if not hash_entry.get().strip().isdigit() or int(hash_entry.get().strip()) <= 0:
        status_label.configure(text="⚠️ Iterations must be a number greater than 0.", text_color="#f59e0b")
        input_box.configure(state="normal")  # Re-enable input
        return  # Exit validation failed
    iterations = max(100_000, int(hash_entry.get().strip()))  # Minimum 100k iterations
    result = encrypt_text(msg, pwd, iterations)  # Perform encryption
    output_box.configure(state="normal")  # Temporarily enable output
    output_box.delete("1.0", "end")  # Clear previous output
    output_box.insert("1.0", result)  # Display encrypted result
    output_box.configure(state="disabled")  # Lock output to prevent editing
    status_label.configure(text="🔒 Message encrypted!", text_color="#10b981")  # Success message
    if status_label.cget("text") == "🔒 Message encrypted!":
        input_box.configure(state="normal")  # Re-enable input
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
        result = decrypt_text(token, pwd, iterations)  # Decrypt the message
        output_box.configure(state="normal")  # Temporarily enable output
        output_box.delete("1.0", "end")  # Clear previous output
        output_box.insert("1.0", result)  # Display decrypted result
        output_box.configure(state="disabled")  # Lock output to prevent editing
        status_label.configure(text="🔓 Message decrypted!", text_color="#10b981")  # Success message
        if status_label.cget("text") == "🔓 Message decrypted!":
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

def quit_app():  # Gracefully close the application
    app.destroy()


c = 1  # Theme toggle counter

def change_mode():  # Toggle between light and dark mode
    global c
    c += 1  # Increment toggle counter
    if c % 2 == 0:  # Even iterations = light mode
        ctk.set_appearance_mode("light")
    else:  # Odd iterations = dark mode
        ctk.set_appearance_mode("dark")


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


# --- GUI SETUP ---
ctk.set_appearance_mode("dark")  # Set default theme to dark
app = ctk.CTk()  # Create main application window
app.title("EnigmaLite")  # Set window title
app.geometry("500x600")  # Set window dimensions
app.resizable(False, False)  # Disable window resizing

# Character sets for password validation
upperletters = list("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
letters = list("abcdefghijklmnopqrstuvwxyz")
numbers = list("0123456789")
symbols = list("!@#$%^&*()_+-=[]{}|;:,.<>?")


# --- UI WIDGETS ---
title_label = ctk.CTkLabel(app, text="🔐 EnigmaLite", font=("Segoe UI", 22, "bold"))  # App title
title_label.pack(pady=(20, 10))  # Position title

# Password input row
pwd_frame = ctk.CTkFrame(app, fg_color="transparent")  # Password row container
pwd_frame.pack(fill="x", padx=30, pady=5)  # Expand horizontally

password_entry = ctk.CTkEntry(pwd_frame, placeholder_text="Shared Password", show="*", height=38)  # Password field
password_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))  # Left side, expandable
password_entry.bind("<KeyRelease>", strength_test)  # Bind real-time validation

show_pwd_var = ctk.BooleanVar(value=False)  # Checkbox state variable
show_pwd_check = ctk.CTkCheckBox(pwd_frame, text="Show", variable=show_pwd_var, command=toggle_password, width=60)  # Visibility toggle
show_pwd_check.pack(side="right")  # Right side

hash_entry = ctk.CTkEntry(pwd_frame, placeholder_text="Hash Amount", height=38)  # Hash iterations field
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

encrypt_btn = ctk.CTkButton(btn_frame, text="Encrypt 🔒", command=handle_encrypt, height=38, font=("Segoe UI", 14, "bold"))  # Encrypt button
encrypt_btn.pack(side="left", fill="x", expand=True, padx=(0, 8))  # Left side, expandable

decrypt_btn = ctk.CTkButton(btn_frame, text="Decrypt 🔓", command=handle_decrypt, height=38, fg_color="#2b2b2b", hover_color="#3b3b3b", border_width=1, border_color="#555", font=("Segoe UI", 14, "bold"))  # Decrypt button
decrypt_btn.pack(side="right", fill="x", expand=True, padx=(8, 0))  # Right side, expandable

# Output text area
ctk.CTkLabel(app, text="Result:", font=("Segoe UI", 13)).pack(anchor="w", padx=32, pady=(0, 2))  # Output label
output_box = ctk.CTkTextbox(app, height=110, corner_radius=8, state="disabled")  # Read-only output box
output_box.pack(fill="x", padx=30)  # Expand horizontally

# Bottom button row
bottom_frame = ctk.CTkFrame(app, fg_color="transparent")  # Bottom button container
bottom_frame.pack(fill="x", padx=30, pady=(12, 0))  # Expand horizontally

clear_button = ctk.CTkButton(bottom_frame, text="Clear all", fg_color="#2b2b2b", hover_color="#3b3b3b", border_width=1, border_color="#555", command=wipe, width=110, height=32)  # Clear all button
clear_button.pack(side="right")  # Right side

copy_btn = ctk.CTkButton(bottom_frame, text="Copy Result", command=copy_output, width=110, height=32)  # Copy to clipboard
copy_btn.pack(side="right", padx=(0, 10))  # Right side with padding

pgen_button = ctk.CTkButton(bottom_frame, text="Generate a password", command=pgen, width=70, height=32)  # Password generator
pgen_button.pack(side="right", padx=(0, 10))  # Right side with padding

mode_box = ctk.CTkSwitch(bottom_frame, text="💡", command=change_mode, width=80, height=32)  # Theme toggle
mode_box.pack(side="right", padx=(0, 15))  # Right side with padding

# Status bar
rock_bottom = ctk.CTkFrame(app, fg_color="transparent")  # Status bar container
rock_bottom.pack(fill="x", padx=30, pady=(12, 0))  # Expand horizontally

status_label = ctk.CTkLabel(rock_bottom, text="Ready", font=("Segoe UI", 12), text_color="gray")  # Status indicator
status_label.pack(side="left")  # Left side

moto = ctk.CTkLabel(rock_bottom, text="EnigmaLite Version 1.3", font=("Segoe UI", 12), text_color="gray")  # Version label
moto.pack(side="right")  # Right side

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
app.mainloop()  # Start the GUI event loop

# --- NOTE ---
# Code comments in this file were generated by AI for clarity and documentation.
# The actual code logic and implementation was written by the developer.
