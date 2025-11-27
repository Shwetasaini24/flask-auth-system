import sqlite3
import hashlib
import os

# ------------------ PASSWORD HASHING ------------------ #
def hash_password(password):
    """Generate a salted hash for the password"""
    salt = os.urandom(32)  # 32 bytes salt
    key = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100000)
    return salt, key

def verify_password(salt, key, password):
    """Verify a password against stored salt and key"""
    hashed = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100000)
    return hashed == key

# ------------------ DATABASE SETUP ------------------ #
def initialize_db():
    connection = sqlite3.connect('users.db')
    cursor = connection.cursor()
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        salt BLOB NOT NULL,
        key BLOB NOT NULL,
        attempts INTEGER DEFAULT 0
    );
    ''')
    connection.commit()
    connection.close()

# ------------------ REGISTER USER ------------------ #
def register():
    username = input("Enter new username: ")
    password = input("Enter new password: ")
    
    connection = sqlite3.connect('users.db')
    cursor = connection.cursor()
    try:
        salt, key = hash_password(password)
        cursor.execute('INSERT INTO users (username, salt, key) VALUES (?, ?, ?)', (username, salt, key))
        connection.commit()
        print(f"[+] User '{username}' registered successfully!")
    except sqlite3.IntegrityError:
        print(f"[!] Username '{username}' already exists!")
    finally:
        connection.close()

# ------------------ LOGIN USER ------------------ #
def login():
    username = input("Enter username: ")
    password = input("Enter password: ")
    
    connection = sqlite3.connect('users.db')
    cursor = connection.cursor()
    cursor.execute('SELECT salt, key, attempts FROM users WHERE username = ?', (username,))
    user = cursor.fetchone()
    if user:
        salt, key, attempts = user
        if attempts >= 3:
            print("[!] Account locked due to too many failed login attempts.")
        elif verify_password(salt, key, password):
            print(f"[+] Welcome back, {username}!")
            cursor.execute('UPDATE users SET attempts = 0 WHERE username = ?', (username,))
        else:
            print("[!] Invalid username or password.")
            cursor.execute('UPDATE users SET attempts = attempts + 1 WHERE username = ?', (username,))
        connection.commit()
    else:
        print("[!] Invalid username or password.")
    connection.close()

# ------------------ CHANGE PASSWORD ------------------ #
def change_password():
    username = input("Enter username: ")
    old_password = input("Enter old password: ")
    new_password = input("Enter new password: ")

    connection = sqlite3.connect('users.db')
    cursor = connection.cursor()
    cursor.execute('SELECT salt, key FROM users WHERE username = ?', (username,))
    user = cursor.fetchone()
    if user and verify_password(user[0], user[1], old_password):
        new_salt, new_key = hash_password(new_password)
        cursor.execute('UPDATE users SET salt = ?, key = ? WHERE username = ?', (new_salt, new_key, username))
        connection.commit()
        print(f"[+] Password changed successfully for '{username}'!")
    else:
        print("[!] Invalid username or password.")
    connection.close()

# ------------------ RESET PASSWORD ------------------ #
def reset_password():
    username = input("Enter username: ")
    new_password = input("Enter new password: ")

    connection = sqlite3.connect('users.db')
    cursor = connection.cursor()
    cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
    user = cursor.fetchone()
    if user:
        new_salt, new_key = hash_password(new_password)
        cursor.execute('UPDATE users SET salt = ?, key = ?, attempts = 0 WHERE username = ?', (new_salt, new_key, username))
        connection.commit()
        print(f"[+] Password reset successfully for '{username}'!")
    else:
        print("[!] User not found.")
    connection.close()

# ------------------ MAIN MENU ------------------ #
def main():
    initialize_db()
    
    while True:
        print("\n==== USER AUTHENTICATION SYSTEM ====")
        print("1. Register")
        print("2. Login")
        print("3. Change Password")
        print("4. Reset Password")
        print("5. Exit")
        choice = input("Enter your choice (1-5): ")
        
        if choice == '1':
            register()
        elif choice == '2':
            login()
        elif choice == '3':
            change_password()
        elif choice == '4':
            reset_password()
        elif choice == '5':
            print("Exiting the system. Goodbye!")
            break
        else:
            print("[!] Invalid choice. Please enter 1-5.")

if __name__ == "__main__":
    main()
