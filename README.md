# EnigmaLite v1.3

This is a project i made building with python.

## What it does

EnigmaLite is a lightweight messaging encryption system that uses industry-standard cryptographic measures to protect and secure your messages. Built with a focus on security, usability, and cross-platform compatibility.

## Features

- **Configurable Security**: Customizable hash iterations for encryption strength control
- **Real-time Validation**: Live password strength and hash validation as you type
- **Cross-platform Support**: Works on Windows, macOS, and Linux with pyperclip
- **Secure UI**: Password masking with show/hide toggle
- **Clean GUI**: Modern CustomTkinter interface with light/dark mode
- **Keyboard Shortcuts**: Power-user friendly with global key bindings
- **Privacy Features**: "Clear all" button to instantly clear all data
- **Password Generator**: Integrated password generator for secure credential creation
- **Read-only Output**: Output box is disabled after encryption/decryption to prevent accidental editing
- **Auto-clear Timers**: Status resets after 10 seconds, auto-wipe after 30 seconds
- **Responsive Design**: Compact size to fit any display

## Keyboard Shortcuts

| Shortcut | Action |
|----------|--------|
| `Ctrl + E` | Encrypt message |
| `Ctrl + D` | Decrypt message |
| `Ctrl + W` | Clear all fields |
| `Ctrl + Q` | Quit application |
| `Ctrl + P` | Open password generator |
| `Ctrl + M` | Toggle light/dark mode |
| `Ctrl + S` | Show password |
| `Ctrl + Shift + S` | Hide password |

## How to run

Make sure you install the required packages first:

```bash
pip install cryptography
pip install customtkinter
pip install pyperclip
```

Then download the script files and run the Python file:

```bash
python EnigmaLite.py
```

**Note**: To use the password generator feature, ensure `pgen_for_enigma.py` is in the same directory as `EnigmaLite.py`.

## Made with

Python, cryptography, CustomTkinter, pyperclip

## What I learned

- Advanced encryption techniques (Fernet, PBKDF2HMAC, SHA-256)
- Key derivation and salt management
- Cross-platform clipboard integration
- Event-driven GUI programming
- Real-time input validation
- Keyboard binding implementation
- Subprocess integration for external tools
- Theme switching and UI state management
- Timer-based automation for security

## Improvements from v1.2

- Added Ctrl+P shortcut for password generator
- Added Ctrl+M shortcut for theme toggle
- Added Ctrl+S shortcut to show password
- Added Ctrl+Shift+S shortcut to hide password
- Made output box read-only by default to prevent accidental editing
- Added "Cleared🧹" status message with 5-second auto-reset
- Updated version label to display version number
- Improved error handling


## Future Improvements

- File encryption/decryption
- Built-in password generator (integrated into UI instead of subprocess)
- Multiple encryption modes (AES-256, ChaCha20)
