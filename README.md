# File-Encryption-Decryption
FILE VAULT
==========

PROJECT DESCRIPTION
File Vault is a Python application that allows users to encrypt and decrypt
text, images, and files through a graphical user interface. The GUI uses
Fernet encryption, which requires the same secret key for encryption and
decryption.

PROGRAM FILES
main.py           - Intended main entry point for the application.
encryptioncore.py - Handles encryption, decryption, and key generation.
aes.py            - Contains the separate AES implementation.
file_service.py   - Handles file operations and saving and loading keys.
gui.py            - Provides the graphical user interface using Tkinter.

REQUIREMENTS
- Python 3.10 or newer
- Tkinter
- cryptography library

HOW TO RUN
1. Place all Python files in the same folder.
2. Open a terminal in that folder.
3. Install the required library:
   py -m pip install cryptography
4. Run the program:
   py gui.py
   If main.py is configured to launch the GUI, use py main.py instead.
   On systems without the py launcher, use python or python3.

HOW TO USE
Encryption:
1. Select Encrypt and choose Text, Image, or File.
2. Enter text or select a file.
3. Generate and save a key, or load an existing key.
4. Click the encryption button and copy or save the result.

Decryption:
1. Select Decrypt and choose the appropriate data type.
2. Paste the encrypted text or select the encrypted file.
3. Load the same key used for encryption.
4. Click the decryption button and copy or save the result.

NOTES
- The GUI uses Fernet for all three data types.
- Keep encryption keys private and separate from encrypted files.
- The original files are not deleted or overwritten.
- Encrypted data cannot be restored without the correct key.
- Do not upload private keys or sensitive files to GitHub.
- This application is intended for educational purposes and processes
  entire files in memory.
