import tkinter as tk
from tkinter import filedialog, messagebox
from PIL import Image, ImageTk
import os
import PyPDF2
import docx
from Crypto.Cipher import AES, Blowfish, DES
from Crypto.Util.Padding import pad, unpad
import base64

# --- Encryption Techniques ---
def caesar_cipher(text, shift, decrypt=False):
    if decrypt:
        shift = -shift
    result = ""
    for char in text:
        if char.isalpha():
            base = 65 if char.isupper() else 97
            result += chr((ord(char) - base + shift) % 26 + base)
        else:
            result += char
    return result

def vigenere_cipher(text, key, decrypt=False):
    result, key_index = "", 0
    for char in text:
        if char.isalpha():
            base = 65 if char.isupper() else 97
            shift = (ord(key[key_index]) - base) * (-1 if decrypt else 1)
            result += chr((ord(char) - base + shift) % 26 + base)
            key_index = (key_index + 1) % len(key)
        else:
            result += char
    return result

def aes_encrypt_decrypt(text, key, decrypt=False):
    key = key.encode('utf-8')
    if len(key) not in {16, 24, 32}:
        key = key.ljust(32, b'\0')[:32]

    cipher = AES.new(key, AES.MODE_ECB)

    try:
        if decrypt:
            encrypted_data = bytes.fromhex(text)
            decrypted_text = unpad(cipher.decrypt(encrypted_data), AES.block_size)
            return decrypted_text.decode('utf-8')
        else:
            padded_text = pad(text.encode('utf-8'), AES.block_size)
            return cipher.encrypt(padded_text).hex()
    except Exception as e:
        raise ValueError("An error occurred during encryption/decryption.") from e

def des_encrypt_decrypt(text, key, decrypt=False):
    key = key.encode('utf-8')
    if len(key) != 8:
        raise ValueError("Key must be exactly 8 bytes long.")

    cipher = DES.new(key, DES.MODE_ECB)
    
    if decrypt:
        decrypted_text = unpad(cipher.decrypt(bytes.fromhex(text)), DES.block_size)
        return decrypted_text.decode('utf-8')
    else:
        padded_text = pad(text.encode('utf-8'), DES.block_size)
        return cipher.encrypt(padded_text).hex()

def base64_encode_decode(text, decrypt=False):
    return base64.b64decode(text).decode() if decrypt else base64.b64encode(text.encode()).decode()

def blowfish_encrypt_decrypt(text, key, decrypt=False):
    cipher = Blowfish.new(key.encode('utf-8'), Blowfish.MODE_ECB)
    if decrypt:
        decrypted_text = unpad(cipher.decrypt(bytes.fromhex(text)), Blowfish.block_size)
        return decrypted_text.decode('utf-8')
    else:
        padded_text = pad(text.encode('utf-8'), Blowfish.block_size)
        return cipher.encrypt(padded_text).hex()

# --- Save Encrypted Text with Key ---
def save_encrypted_file(method, output, key):
    save_path = filedialog.asksaveasfilename(
        title="Save Encrypted File",
        defaultextension=".txt",
        filetypes=[("Text Files", "*.txt")]
    )
    if save_path:
        with open(save_path, "w", encoding="utf-8") as file:
            file.write(f"Encryption Method: {method}\n")
            file.write(f"Key: {key}\n")
            file.write("Encrypted Text:\n")
            file.write(output)
        messagebox.showinfo("Success", f"Encrypted file saved at:\n{save_path}")

# --- Save Decrypted Text ---
def save_decrypted_file(output, key, method):
    save_path = filedialog.asksaveasfilename(
        title="Save Decrypted File",
        defaultextension=".txt",
        filetypes=[("Text Files", "*.txt")]
    )
    if save_path:
        with open(save_path, "w", encoding="utf-8") as file:
            file.write(f"Decryption Method: {method}\n")
            file.write(f"Key: {key}\n")
            file.write("Decrypted Text:\n")
            file.write(output)
        messagebox.showinfo("Success", f"Decrypted file saved at:\n{save_path}")

# --- Process File ---
# --- Process File ---
def process_file(file_path, method, decrypt=False, key=None):
    try:
        file_ext = os.path.splitext(file_path)[1].lower()  # Corrected line
        if file_ext == ".txt":
            with open(file_path, "r", encoding="utf-8") as file:
                if decrypt:
                    lines = file.readlines()
                    stored_method = lines[0].split(":")[1].strip()
                    stored_key = lines[1].split(":")[1].strip()
                    if stored_method != method:
                        messagebox.showerror("Error", "Selected method does not match the file's encryption method.")
                        return
                    if key != stored_key:
                        messagebox.showerror("Error", "Incorrect decryption key.")
                        return
                    content = "".join(lines[3:])  # Encrypted text starts after method and key lines
                else:
                    content = file.read()
        elif file_ext == ".pdf":
            with open(file_path, "rb") as file:
                reader = PyPDF2.PdfReader(file)
                content = "".join(page.extract_text() for page in reader.pages)
        elif file_ext == ".docx":
            doc = docx.Document(file_path)
            content = "\n".join(paragraph.text for paragraph in doc.paragraphs)
        else:
            messagebox.showerror("Unsupported File", "Only TXT, PDF, and Word files are supported!")
            return

        if not decrypt:
            # Encryption logic
            if method == "Caesar Cipher":
                key = "3"  # Default shift
                result = caesar_cipher(content, int(key))
            elif method == "Vigenère Cipher":
                key = "KEY"
                result = vigenere_cipher(content, key)
            elif method == "AES":
                key = "thisisasecretkeyhisisasecretkey"  # 16 characters
                result = aes_encrypt_decrypt(content, key)
            elif method == "DES":
                key = "abcdefgh"  # 8 characters
                result = des_encrypt_decrypt(content, key)
            elif method == "Base64":
                key = "N/A"
                result = base64_encode_decode(content)
            elif method == "Blowfish":
                key = "secretkey123456"  # 16 characters
                result = blowfish_encrypt_decrypt(content, key)
            else:
                messagebox.showerror("Error", "Unsupported encryption method!")
                return
            save_encrypted_file(method, result, key)
        else:
            # Decryption logic
            try:
                if method == "Caesar Cipher":
                    result = caesar_cipher(content, int(key), decrypt=True)
                elif method == "Vigenère Cipher":
                    result = vigenere_cipher(content, key, decrypt=True)
                elif method == "AES":
                    result = aes_encrypt_decrypt(content, key, decrypt=True)
                elif method == "DES":
                    result = des_encrypt_decrypt(content, key, decrypt=True)
                elif method == "Base64":
                    result = base64_encode_decode(content, decrypt=True)
                elif method == "Blowfish":
                    result = blowfish_encrypt_decrypt(content, key, decrypt=True)
                else:
                    messagebox.showerror("Error", "Unsupported decryption method!")
                    return
                save_decrypted_file(result, key, method)
            except Exception:
                messagebox.showerror("Decryption Failed", "The key is incorrect or the data is corrupted. Please try again.")
    except Exception as e:
        messagebox.showerror("Error", f"An error occurred: {e}")


        
# --- File Browsing and Handling ---
def browse_file():
    global file_path  # Use global to store the selected file path
    file_path = filedialog.askopenfilename(
        title="Select a File",
        filetypes=[("Text Files", ".txt"), ("PDF Files", ".pdf"), ("Word Files", ".docx"), ("All Files", ".*")]
    )
    if file_path:
        file_label.config(text=f"Selected File: {file_path}")
        encrypt_button.config(state=tk.NORMAL)
        decrypt_button.config(state=tk.NORMAL)
    else:
        file_label.config(text="No file selected")

# --- Handle Encrypt/Decrypt Button ---
def handle_encrypt():
    if file_path:
        new_window = tk.Toplevel(app)
        new_window.title("Select Encryption Method")
        new_window.geometry("1300x1300")
        
        bg_image = Image.open("assets/102.jpg")  # Path to the background image
        bg_image = bg_image.resize((1300, 1300), Image.Resampling.LANCZOS)
        bg_photo = ImageTk.PhotoImage(bg_image)

        bg_label = tk.Label(new_window, image=bg_photo)
        bg_label.image = bg_photo
        bg_label.place(relwidth=1, relheight=1)

        tk.Label(new_window, text="Select Encryption Method:", font=("Lucida Calligraphy", 23), bg="sky blue", fg="Black", width=27, height=1).pack(pady=30)
        
        method_var = tk.StringVar(value="Caesar Cipher")
        methods = ["Caesar Cipher", "Vigenère Cipher", "AES", "DES", "Base64", "Blowfish"]

        option_menu = tk.OptionMenu(new_window, method_var, *methods)
        option_menu.config(font=("Lucida Calligraphy", 14, "bold"), bg="lightblue", fg="black", width=20)
        option_menu.pack(pady=20)

        encrypt_action_button = tk.Button(new_window, text="Encrypt", 
                                          command=lambda: process_file(file_path, method_var.get(), decrypt=False), 
                                          font=("Algerian", 14), bg="blue", fg="white", width=15)
        encrypt_action_button.pack(pady=10)

        new_window.mainloop()  # Keep the window open

def handle_decrypt():
    if file_path:
        new_window = tk.Toplevel(app)
        new_window.title("Select Decryption Method")
        new_window.geometry("1300x1300")
        
        bg_image = Image.open("assets/a.jpg") # Path to the decryption background image
        bg_image = bg_image.resize((1300, 1300), Image.Resampling.LANCZOS)
        bg_photo = ImageTk.PhotoImage(bg_image)

        bg_label = tk.Label(new_window, image=bg_photo)
        bg_label.image = bg_photo
        bg_label.place(relwidth=1, relheight=1)

        tk.Label(new_window, text="Select Decryption Method:", font=("Lucida Calligraphy", 23), bg="sky blue", fg="Black", width=27, height=1).pack(pady=30)

        method_var = tk.StringVar(value="Caesar Cipher")
        methods = ["Caesar Cipher", "Vigenère Cipher", "AES", "DES", "Base64", "Blowfish"]

        option_menu = tk.OptionMenu(new_window, method_var, *methods)
        option_menu.config(font=("Lucida Calligraphy", 14, "bold"), bg="lightblue", fg="black", width=20)
        option_menu.pack(pady=20)

        tk.Label(new_window, text="Enter Key:", font=("Lucida Calligraphy", 23), bg="sky blue", fg="Black", width=15, height=1).pack(pady=20)
        key_entry = tk.Entry(new_window, font=("Lucida Calligraphy", 14), width=20)
        key_entry.pack(pady=10)

        decrypt_action_button = tk.Button(new_window, text="Decrypt", 
                                           command=lambda: process_file(file_path, method_var.get(), decrypt=True, key=key_entry.get()), 
                                           font=("Algerian", 14), bg="blue", fg="white", width=15)
        decrypt_action_button.pack(pady=10)

        new_window.mainloop()  # Keep the window open

# --- Welcome Screen ---
welcome_window = tk.Tk()
welcome_window.title("Welcome")
welcome_window.geometry("1300x1300")

bg_image = Image.open("assets/welcome1.jpg")  # Path to image
bg_image = bg_image.resize((1300, 1300), Image.Resampling.LANCZOS)
bg_photo = ImageTk.PhotoImage(bg_image)

bg_label = tk.Label(welcome_window, image=bg_photo)
bg_label.image = bg_photo
bg_label.place(relwidth=1, relheight=1)

welcome_msg = tk.Label(welcome_window, text="Welcome to the \n Encryption Application!", 
                       font=("Algerian", 27, "bold"), fg="white", bg="navy blue")
welcome_msg.pack(pady=100)

def transition_to_main():
    welcome_window.destroy()
    show_main_app()

next_button = tk.Button(welcome_window, text="Next", command=transition_to_main, font=("Arial", 12), bg="blue", fg="white", width=13, height=3, bd=5)
next_button.pack(side=tk.BOTTOM, anchor=tk.SE, padx=25, pady=25)

welcome_window.mainloop()

# --- Main Window ---
app = tk.Tk()
app.title("Encryption Application")
app.geometry("1400x1400")

bg_image = Image.open("assets/103.jpg")  # Path to image
bg_image = bg_image.resize((1400, 1400), Image.Resampling.LANCZOS)
bg_photo = ImageTk.PhotoImage(bg_image)

bg_label = tk.Label(app, image=bg_photo)
bg_label.place(x=0, y=0, relwidth=1, relheight=1)

file_label = tk.Label(bg_label, text="No file selected", font=("lucida Calligraphy", 20, "bold"), bg="skyblue", fg="black")
file_label.pack(pady=10)

file_label.pack (pady=(50, 10))  # Add padding to position the label

button_frame = tk.Frame(bg_label)
button_frame.pack(pady=5)  # Reduced padding to minimize space between buttons

browse_button = tk.Button(bg_label, text="Browse File", command=browse_file, font=("lucida Calligraphy", 17, "bold"), bg="skyblue", fg="black")
browse_button.pack(pady=5)

encrypt_button = tk.Button(bg_label, text="Encrypt", command=handle_encrypt, font=("Algerian", 12), bg="lightblue", fg="black", state=tk.DISABLED, width=10, height=2)
encrypt_button.pack(padx=10, pady=10)

decrypt_button = tk.Button(bg_label, text="Decrypt", command=handle_decrypt, font=("Algerian", 12), bg="lightblue", fg="black", state=tk.DISABLED, width=10, height=2)
decrypt_button.pack(padx=10, pady=10)

exit_button = tk.Button(bg_label, text="Exit", command=app.quit, font=("Algerian", 12), bg="dark Green", fg="black", width=10, height=2)
exit_button.pack(side=tk.BOTTOM, anchor=tk.SE, padx=25, pady=25)

app.mainloop()