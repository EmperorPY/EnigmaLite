import base64  # Converts bytes to text and back
import os  # Generates random bytes and file handling
from cryptography.fernet import Fernet  # Encrypts and decrypts data
from cryptography.hazmat.primitives import hashes  # Provides SHA256 hashing
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC  # Turns password and salt into a key
import customtkinter as ctk  # Builds the GUI
import pyperclip  # Cross-platform clipboard support for Linux
import subprocess # To launch external programs
import sys # I need this to launch for some reason

# --- YOUR ENCRYPTION LOGIC AND ALL FUNCTIONS---
def make_key(password, salt):  # Builds a 32-byte key from password and salt
    kdf = PBKDF2HMAC(  # Configures the key derivation object
        algorithm=hashes.SHA256(),  # Uses SHA-256 hashing
        length=32,  # Sets output key length to 32 bytes
        salt=salt,  # Passes in the 16-byte salt
        iterations=int(hash_entry.get()),  # Repeats hashing the number of times specified
    )
    return base64.urlsafe_b64encode(kdf.derive(password))  # Derives key and encodes in URL-safe base64


def encrypt_text(message, password):  # Encrypts a message string using a password string
    salt = os.urandom(16)  # Generates 16 random bytes
    key = make_key(password=password.encode(), salt=salt)  # Creates key from password bytes and salt
    f = Fernet(key)  # Loads key into Fernet
    encrypted = f.encrypt(message.encode())  # Encrypts message bytes
    combined = salt + encrypted  # Joins salt bytes and encrypted bytes together
    return base64.urlsafe_b64encode(combined).decode()  # Encodes to base64 and converts to string


def decrypt_text(pasted, password):  # Decrypts an encrypted string using a password string
    raw_data = base64.urlsafe_b64decode(pasted.encode())  # Decodes base64 string back to raw bytes
    salt = raw_data[:16]  # Extracts first 16 bytes (salt)
    decryption_message = raw_data[16:]  # Extracts bytes after index 16 (ciphertext)
    key = make_key(password=password.encode(), salt=salt)  # Recreates key using password and salt
    f = Fernet(key)  # Loads key into Fernet
    return f.decrypt(decryption_message).decode()  # Decrypts ciphertext and converts to string

def pgen():
    script_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pgen_for_enigma.py")
    subprocess.Popen([sys.executable, script_dir])
    

def handle_encrypt():  # Runs when Encrypt button is clicked
    msg = input_box.get("0.0", "end-1c").strip()  # Gets text from input box
    pwd = password_entry.get()  # Gets password from entry box
    if not msg or not pwd:  # Checks if either box is empty
        status_label.configure(text="⚠️ Enter a password, hash amount and a message.", text_color="#f59e0b")  # Shows orange warning
        return  # Exits function early
    if not hash_entry.get().strip().isdigit() or int(hash_entry.get().strip()) <= 0:
        status_label.configure(text="⚠️ Iterations must be a number greater than 0.", text_color="#f59e0b")  # Shows orange warning
        return  # Exits function early
    result = encrypt_text(msg, pwd)  # Encrypts the message
    output_box.delete("1.0", "end")  # Clears output box
    output_box.insert("1.0", result)  # Inserts encrypted text into output box
    status_label.configure(text="🔒 Message encrypted!", text_color="#10b981")  # Shows green status


def handle_decrypt():  # Runs when Decrypt button is clicked
    token = input_box.get("1.0", "end-1c").strip()  # Gets encrypted text from input box
    pwd = password_entry.get()  # Gets password from entry box
    if not token or not pwd:  # Checks if either box is empty
        status_label.configure(text="⚠️ Enter a password, hash amount and encrypted text.", text_color="#f59e0b")  # Shows orange warning
        return  # Exits function early
    if not hash_entry.get().strip().isdigit() or int(hash_entry.get().strip()) <= 0:
        status_label.configure(text="⚠️ Iterations must be a number greater than 0.", text_color="#f59e0b")  # Shows orange warning
        return  # Exits function early

    try:  # Catches decryption errors
        result = decrypt_text(token, pwd)  # Decrypts the text
        output_box.delete("1.0", "end")  # Clears output box
        output_box.insert("1.0", result)  # Inserts decrypted text into output box
        status_label.configure(text="🔓 Message decrypted!", text_color="#10b981")  # Shows green status
    except Exception:  # Runs if decryption fails
        status_label.configure(text="❌ Wrong password or corrupted text.", text_color="#ef4444")  # Shows red error
        output_box.delete("0.0", "end")



def copy_output():  # Runs when Copy Result button is clicked
    text = output_box.get("1.0", "end-1c").strip()  # Gets text from output box
    if text:  # Runs only if output box is not empty
        pyperclip.copy(text)  # Cross-platform clipboard copy
        status_label.configure(text="📋 Copied to clipboard!", text_color="#3b82f6")  # Shows blue status
        


def toggle_password():  # Runs when Show checkbox is clicked
    if show_pwd_var.get():  # Checks if checkbox is checked
        password_entry.configure(show="")  # Reveals password text
    else:  # Runs if checkbox is unchecked
        password_entry.configure(show="*")  # Hides password with *s

def strength_test(event):
    p_strength = 0
    strength = password_entry.get()
    if len(strength) >= 8:
        p_strength += 1
    if any(char in upperletters for char in strength):
        p_strength += 1
    if any(char in letters for char in strength):
        p_strength += 1
    if any(char in numbers for char in strength):
        p_strength += 1
    if any(char in symbols for char in strength):
        p_strength += 1
    if p_strength <= 2:
        strength_plabel.configure(text="Weak", text_color="#ef4444")
    elif p_strength <= 4:
        strength_plabel.configure(text="Medium", text_color="#f59e0b")
    elif p_strength >= 5:
        strength_plabel.configure(text="Strong", text_color="#10b981")
    if len(strength) == 0:
        strength_plabel.configure(text="Empty", text_color="#ef4444")

def hash_strength_test(event):
    h_strength = 0
    strength_2 = hash_entry.get()
    if len(strength_2) <= 3:
        strength_hlabel.configure(text="Weak", text_color="#ef4444") # Shows red when hash is weak
    elif len(strength_2) <= 5:
        strength_hlabel.configure(text="Medium", text_color="#f59e0b")  # Shows orange when hash is medium
    elif len(strength_2) >= 6:
        strength_hlabel.configure(text="Strong", text_color="#10b981") # Shows green when hash is strong
    if len(strength_2) == 0:
        strength_hlabel.configure(text="Empty", text_color="#ef4444") # Shows red warning when hash is empty
    if not hash_entry.get().isdigit():
        strength_hlabel.configure(text="Invalid, must be a number", text_color="#ef4444") # Checks if hash is valid shows red warning
    if hash_entry.get().strip() == "":
        strength_hlabel.configure(text="Invalid", text_color="#ef4444") # Checks if hash is valid shows red warning

def quit_app():
    app.destroy()

def change_mode():
    if mode_box.get() == 1:
        ctk.set_appearance_mode("light")
    else:
        ctk.set_appearance_mode("dark")
    
def wipe():
    input_box.delete("1.0", "end")
    output_box.delete("1.0", "end")
    password_entry.delete(0, "end")
    password_entry.configure(placeholder_text="Shared Password")  # Restore placeholder
    hash_entry.delete(0, "end")
    hash_entry.configure(placeholder_text="Hash Amount")  # Restore placeholder
    strength_plabel.configure(text="Empty", text_color="#ef4444")
    strength_hlabel.configure(text="Empty", text_color="#ef4444")

# --- CUSTOMTKINTER UI ---
ctk.set_appearance_mode("dark")  # Sets theme to dark mode
app = ctk.CTk()  # Creates main window
app.title("EnigmaLite")  # Sets window title
app.geometry("500x600")  # Sets window size to 500x600 pixels
app.resizable(False, False)  # Disables window resizing


# Strenght Comparisons
upperletters = list("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
letters = list("abcdefghijklmnopqrstuvwxyz")
numbers = list("0123456789")
symbols = list("!@#$%^&*()_+-=[]{}|;:,.<>?")


# Layout Widgets
title_label = ctk.CTkLabel(app, text="🔐 EnigmaLite", font=("Segoe UI", 22, "bold"))  # Creates header label
title_label.pack(pady=(20, 10))  # Places header label

# Password Row
pwd_frame = ctk.CTkFrame(app, fg_color="transparent")  # Creates container for password row
pwd_frame.pack(fill="x", padx=30, pady=5)  # Places container across width

password_entry = ctk.CTkEntry(pwd_frame, placeholder_text="Shared Password", show="*", height=38)  # Creates password entry box
password_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))  # Places entry box on left
password_entry.bind("<KeyRelease>", strength_test)

show_pwd_var = ctk.BooleanVar(value=False)  # Tracks checkbox state
show_pwd_check = ctk.CTkCheckBox(pwd_frame, text="Show", variable=show_pwd_var, command=toggle_password, width=60)  # Creates Show checkbox
show_pwd_check.pack(side="right")  # Places checkbox on right

hash_entry = ctk.CTkEntry(pwd_frame, placeholder_text="Hash Amount", height=38)  # Creates hash entry box
hash_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))  # Places entry box on left
hash_entry.bind("<KeyRelease>", hash_strength_test)

label_frame = ctk.CTkFrame(app, fg_color="transparent")
label_frame.pack(fill="x", padx=30, pady=5)
label_frame.propagate(False)

strength_plabel = ctk.CTkLabel(label_frame, text="Enter Password", font=("Segoe UI", 13), width=100)
strength_plabel.grid(row=0, column=0, pady=(5, 5), sticky="w", padx=(0, 50))

strength_hlabel = ctk.CTkLabel(label_frame, text="Enter Amount", font=("Segoe UI", 13))
strength_hlabel.grid(row=0, column=1, pady=(5, 5), sticky="e", padx=(55, 0))

# Input Box
ctk.CTkLabel(app, text="Message or Encrypted Text:", font=("Segoe UI", 13)).pack(anchor="w", padx=32, pady=(10, 2))  # Creates and places input label
input_box = ctk.CTkTextbox(app, height=110, corner_radius=8)  # Creates multi-line input box
input_box.pack(fill="x", padx=30)  # Places input box

# Action Buttons
btn_frame = ctk.CTkFrame(app, fg_color="transparent")  # Creates container for buttons
btn_frame.pack(fill="x", padx=30, pady=15)  # Places button container

encrypt_btn = ctk.CTkButton(btn_frame, text="Encrypt 🔒", command=handle_encrypt, height=38, font=("Segoe UI", 14, "bold"))  # Creates Encrypt button
encrypt_btn.pack(side="left", fill="x", expand=True, padx=(0, 8))  # Places Encrypt button on left

decrypt_btn = ctk.CTkButton(btn_frame, text="Decrypt 🔓", command=handle_decrypt, height=38, fg_color="#2b2b2b", hover_color="#3b3b3b", border_width=1, border_color="#555", font=("Segoe UI", 14, "bold"))  # Creates Decrypt button
decrypt_btn.pack(side="right", fill="x", expand=True, padx=(8, 0))  # Places Decrypt button on right

# Output Box
ctk.CTkLabel(app, text="Result:", font=("Segoe UI", 13)).pack(anchor="w", padx=32, pady=(0, 2))  # Creates and places output label
output_box = ctk.CTkTextbox(app, height=110, corner_radius=8)  # Creates multi-line output box
output_box.pack(fill="x", padx=30)  # Places output box

# Copy & Status Row
bottom_frame = ctk.CTkFrame(app, fg_color="transparent")  # Creates container for bottom row
bottom_frame.pack(fill="x", padx=30, pady=(12, 0))  # Places bottom container

clear_button = ctk.CTkButton(bottom_frame, text="Leave No Trace", fg_color="#2b2b2b", hover_color="#3b3b3b", border_width=1, border_color="#555", command=wipe, width=110, height=32)  # Creates Clear button
clear_button.pack(side="right")  # Places Clear button on right

copy_btn = ctk.CTkButton(bottom_frame, text="Copy Result", command=copy_output, width=110, height=32)  # Creates Copy Result button
copy_btn.pack(side="right", padx=(0, 10))  # Places Copy Result button on right

pgen_button = ctk.CTkButton(bottom_frame, text="Generate a password", command=pgen, width=80, height=32)  # Creates Password Generator button
pgen_button.pack(side="right", padx=(0, 10))  # Places Password Generator button on right

mode_box = ctk.CTkCheckBox(bottom_frame, text="Light Mode", command=change_mode, width=80, height=32)  # Creates Mode button
mode_box.pack(side="right", padx=(0, 10))  # Places Mode button on right

rock_bottom = ctk.CTkFrame(app, fg_color="transparent")  # Creates container for bottom row
rock_bottom.pack(fill="x", padx=30, pady=(12, 0))  # Places bottom container

status_label = ctk.CTkLabel(rock_bottom, text="Ready", font=("Segoe UI", 12), text_color="gray")  # Creates status label
status_label.pack(side="left")  # Places status label on left

# UNIVERSAL BINDINGS
# These shortcuts work globally in the app

app.bind("<Control-e>", lambda e: handle_encrypt())
app.bind("<Control-d>", lambda e: handle_decrypt())
app.bind("<Control-w>", lambda e: wipe())
app.bind("<Control-q>", lambda e: quit_app())
app.mainloop() # Keeps the window open and responsive
