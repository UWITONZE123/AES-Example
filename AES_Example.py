import tkinter as tk
from tkinter import messagebox
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import PBKDF2
import base64

# ==========================================
# 1. CRYPTOGRAPHY BACKEND FUNCTIONS
# ==========================================

def generate_key(password, salt):
    """
    PBKDF2 (Password-Based Key Derivation Function 2)
    This turns a weak user password into a strong 256-bit cryptographic key.
    """
    # We use a 'salt' so that two people with the same password get different keys.
    # dkLen=32 results in a 32-byte (256-bit) key, required for AES-256.
    return PBKDF2(password, salt, dkLen=32)

def encrypt_message(password, message):
    """
    Core Encryption Logic:
    Takes a string message and returns a dictionary of encrypted components.
    """
    # 1. Generate a random 'salt' (unique to this specific encryption)
    salt = get_random_bytes(16)

    # 2. Derive the actual mathematical key from the user's password
    key = generate_key(password, salt)

    # 3. Initialize the AES cipher in EAX mode (provides Privacy + Authenticity)
    # EAX stands for Encrypt-then-Authenticate-then-Translate.
    cipher = AES.new(key, AES.MODE_EAX)

    # 4. Convert text to bytes (.encode()), encrypt it, and generate a MAC 'tag'
    # The 'tag' is used later to prove the message wasn't tampered with.
    ciphertext, tag = cipher.encrypt_and_digest(message.encode())

    # 5. Return as Base64 strings. Raw bytes look like gibberish and can crash
    # text displays; Base64 turns them into safe A-Z, 0-9 characters.
    return {
        "salt": base64.b64encode(salt).decode(),
        "nonce": base64.b64encode(cipher.nonce).decode(), # Nonce = "Number used once"
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "tag": base64.b64encode(tag).decode()
    }

def decrypt_message(password, encrypted_data):
    """
    Core Decryption Logic:
    Reverses the process. If the password or data is wrong, it will fail.
    """
    # 1. Convert the Base64 text back into raw computer bytes
    salt = base64.b64decode(encrypted_data["salt"])
    nonce = base64.b64decode(encrypted_data["nonce"])
    ciphertext = base64.b64decode(encrypted_data["ciphertext"])
    tag = base64.b64decode(encrypted_data["tag"])

    # 2. Re-generate the EXACT same key using the password and the provided salt
    key = generate_key(password, salt)

    # 3. Create the cipher object using the SAME key and the original 'nonce'
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)

    # 4. Decrypt and Verify: This checks if the 'tag' matches.
    # If a single bit of the ciphertext was changed, this will throw an error.
    decrypted = cipher.decrypt_and_verify(ciphertext, tag)

    # 5. Convert bytes back into a readable string
    return decrypted.decode()

# ==========================================
# 2. GUI INTERACTION LOGIC
# ==========================================

# We store the most recent result here so the 'Decrypt' button knows what to work on.
last_encrypted = None

def encrypt():
    """Triggered when the user clicks 'Encrypt'"""
    global last_encrypted

    # Retrieve data from the GUI input fields
    password = password_entry.get()
    message = message_entry.get("1.0", tk.END).strip()

    # Basic validation: don't try to encrypt nothing!
    if not password or not message:
        messagebox.showwarning("Input Error", "Please enter both password and message.")
        return

    # Run the backend encryption function
    last_encrypted = encrypt_message(password, message)

    # Update the UI: Clear old text and show the new encrypted dictionary
    encrypted_text.delete("1.0", tk.END)
    encrypted_text.insert(tk.END, str(last_encrypted))
    decrypted_text.delete("1.0", tk.END) # Clear result of previous decryptions

def decrypt():
    """Triggered when the user clicks 'Decrypt'"""
    if last_encrypted is None:
        messagebox.showwarning("No Data", "Please encrypt a message first.")
        return

    password = password_entry.get()
    if not password:
        messagebox.showwarning("Input Error", "Please enter the password.")
        return

    try:
        # Attempt to decrypt using the password currently in the Entry box
        decrypted_msg = decrypt_message(password, last_encrypted)

        # Success! Show the original message
        decrypted_text.delete("1.0", tk.END)
        decrypted_text.insert(tk.END, decrypted_msg)
    except Exception as e:
        # This triggers if the password is wrong or the data is corrupted
        messagebox.showerror("Decryption Error", "Incorrect password or tampered data.")

# ==========================================
# 3. GUI LAYOUT (Tkinter)
# ==========================================

root = tk.Tk()
root.title("Secure AES-256 Encryptor")

# Row 0: Password Input (Using show="*" to hide characters)
tk.Label(root, text="Step 1: Enter Password:").grid(row=0, column=0, sticky="w", padx=10)
password_entry = tk.Entry(root, width=50, show="*")
password_entry.grid(row=0, column=1, pady=10, padx=10)

# Row 1: Message Input
tk.Label(root, text="Step 2: Message to Hide:").grid(row=1, column=0, sticky="nw", padx=10)
message_entry = tk.Text(root, height=4, width=50)
message_entry.grid(row=1, column=1, pady=5, padx=10)

# Row 2: Encrypt Action
tk.Button(root, text="--- ENCRYPT MESSAGE ---", command=encrypt, bg="#e1e1e1").grid(row=2, column=1, sticky="ew", pady=5)

# Row 3: Output Display (Encrypted)
tk.Label(root, text="Encrypted Metadata:").grid(row=3, column=0, sticky="nw", padx=10)
encrypted_text = tk.Text(root, height=6, width=50, fg="blue")
encrypted_text.grid(row=3, column=1, pady=5, padx=10)

# Row 4: Decrypt Action
tk.Button(root, text="--- DECRYPT MESSAGE ---", command=decrypt, bg="#e1e1e1").grid(row=4, column=1, sticky="ew", pady=5)

# Row 5: Result Display (Decrypted)
tk.Label(root, text="Original Message:").grid(row=5, column=0, sticky="nw", padx=10)
decrypted_text = tk.Text(root, height=4, width=50, fg="green")
decrypted_text.grid(row=5, column=1, pady=5, padx=10)

# Start the application loop
root.mainloop()
