# EnigmaLite v1.6

This is a project I made building with Python.

## What it does

EnigmaLite is a lightweight messaging encryption system that uses industry-standard cryptographic measures to protect and secure your messages. Built with a focus on security, usability, and cross-platform compatibility.

## Features

- **Multiple Encryption Modes**: Choose between PBKDF2HMAC/Fernet, AES-GCM, or ChaCha20-Poly1305
- **Configurable Security**: Customizable hash iterations for encryption strength control
- **Real-time Validation**: Live password strength and hash validation as you type
- **Cross-platform Support**: Works on Windows, macOS, and Linux with pyperclip
- **Secure UI**: Password masking with show/hide toggle
- **Clean GUI**: Modern CustomTkinter interface with light/dark mode
- **Accent Theming**: 8 color themes to customize the UI (Default, Pink, Blue, Green, Orange, Purple, Yellow, Red)
- **Keyboard Shortcuts**: Power-user friendly with global key bindings
- **Privacy Features**: "Clear all" button to instantly clear all data
- **Password Generator**: Integrated password generator for secure credential creation
- **Read-only Output**: Output box is disabled after encryption/decryption to prevent accidental editing
- **Auto-clear Timers**: Status resets after 10 seconds, auto-wipe after 30 seconds
- **Test Run**: One-click test to verify encryption/decryption functionality
- **User Guide**: Built-in help documentation with shortcut reference
- **Paste Output**: Quick-paste from clipboard to input field
- **Responsive Design**: Compact size to fit any display
- **Extreme Safety**: Secure and untraceable random password generator using the secrets library.
- **Save load preferences** Configuration file to save and load your themes, encryption modes and light and dark preferences.
- **File system** File decryprion and encryption.

## Keyboard Shortcuts

| Shortcut | Action |
|----------|--------|
| `Ctrl + E` | Encrypt message |
| `Ctrl + D` | Decrypt message |
| `Ctrl + W` | Clear all fields |
| `Ctrl + Q` | Quit application |
| `Ctrl + P` | Generate a strong password |
| `Ctrl + M` | Toggle light/dark mode |
| `Ctrl + S` | Show password |
| `Ctrl + Shift + S` | Hide password |
| `Ctrl + H` | Show user guide |
| `Ctrl + T` | Run test encryption/decryption |
| `Ctrl + C` | Copy result to clipboard |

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

## Made with

Python, cryptography, CustomTkinter, pyperclip

## What I learned

- Advanced encryption techniques (Fernet, PBKDF2HMAC, SHA-256, AES-GCM, ChaCha20-Poly1305)
- Key derivation and salt management
- AEAD (Authenticated Encryption with Associated Data) modes
- Nonce management for encryption modes
- Cross-platform clipboard integration
- Event-driven GUI programming
- Real-time input validation
- Keyboard binding implementation
- Subprocess integration for external tools
- Theme switching and UI state management
- Timer-based automation for security
- Dynamic UI theming with color schemes
- Auto-detection of encryption mode from ciphertext prefix
- Advanced json file handling

## Improvements earlier versions:

- Added 3 encryption modes: Fernet (default), AES-GCM, and ChaCha20-Poly1305
- Auto-detects encryption mode during decryption (prefix-based: "GCM:" for AES-GCM, "CHA:" for ChaCha20)
- Added accent color theming with 8 customizable color options that apply to buttons, dropdown menus, and entry borders
- Added Test Run feature to verify encryption/decryption functionality
- Added User Guide button with built-in help documentation
- Added Paste Output button for quick clipboard pasting
- Added Ctrl+H shortcut to show user guide
- Added Ctrl+T shortcut to run test
- Added Ctrl+C shortcut to copy output
- Updated encryption minimum iterations to 100,000 for security
- Improved error messages for invalid hash iterations
- Enhanced password generator to auto-reveal generated passwords and direct integration rather than external scripts
- Updated version to v1.6
- Secrets library for secure password generation
- Configuration file to save and load themes and more automatically.
- File Decryption and Encryption

## Future Improvements

- Encryption decryption history
- Save on start up choice (Through message box or something)

