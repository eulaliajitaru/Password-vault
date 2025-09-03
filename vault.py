from __future__ import annotations
import os
import sqlite3
import base64
from dataclasses import dataclass
from typing import Optional, List, Dict, Any
import random
import string
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.fernet import Fernet

DEFAULT_ITERATIONS = 390_000
SALT_KEY = "salt"
KDF_ITERS_KEY = "kdf_iterations"

def init_db(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON")
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS meta (
            key   TEXT PRIMARY KEY,
            value BLOB NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS credentials (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            site       TEXT NOT NULL,
            username   TEXT NOT NULL,
            password   BLOB NOT NULL,
            notes      TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )
    """)
    cur.execute("SELECT value FROM meta WHERE key = ?", (SALT_KEY,))
    if cur.fetchone() is None:
        salt = os.urandom(16)
        cur.execute("INSERT INTO meta(key, value) VALUES (?, ?)", (SALT_KEY, salt))
        cur.execute("INSERT INTO meta(key, value) VALUES (?, ?)", (KDF_ITERS_KEY, str(DEFAULT_ITERATIONS).encode()))
        conn.commit()
    return conn

def _load_salt_and_iters(conn: sqlite3.Connection) -> tuple[bytes, int]:
    cur = conn.cursor()
    cur.execute("SELECT value FROM meta WHERE key = ?", (SALT_KEY,))
    salt = cur.fetchone()[0]
    cur.execute("SELECT value FROM meta WHERE key = ?", (KDF_ITERS_KEY,))
    iterations = int(cur.fetchone()[0].decode())
    return salt, iterations

def _derive_key(master_password: str, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    key = kdf.derive(master_password.encode("utf-8"))
    return base64.urlsafe_b64encode(key)

def _validate_fields(site: str, username: str, password: str) -> None:
    if not site.strip() or not username.strip() or len(password) < 8:
        raise ValueError("Site and username cannot be empty; password must be at least 8 characters.")

@dataclass
class Credential:
    id: int
    site: str
    username: str
    password: str
    notes: Optional[str]

class Vault:
    def __init__(self, db_path: str, master_password: str):
        self.conn = init_db(db_path)
        salt, iterations = _load_salt_and_iters(self.conn)
        key = _derive_key(master_password, salt, iterations)
        self.fernet = Fernet(key)

    def add_credential(self, site: str, username: str, password: str, notes: str = "") -> int:
        _validate_fields(site, username, password)
        ciphertext = self.fernet.encrypt(password.encode("utf-8"))
        cur = self.conn.cursor()
        cur.execute("INSERT INTO credentials(site, username, password, notes) VALUES (?, ?, ?, ?)", (site.strip(), username.strip(), ciphertext, notes))
        self.conn.commit()
        return cur.lastrowid

    def get_credential(self, cred_id: int) -> Optional[Credential]:
        cur = self.conn.cursor()
        cur.execute("SELECT id, site, username, password, notes FROM credentials WHERE id = ?", (cred_id,))
        row = cur.fetchone()
        if not row:
            return None
        plaintext = self.fernet.decrypt(row[3]).decode("utf-8")
        return Credential(id=row[0], site=row[1], username=row[2], password=plaintext, notes=row[4])

    def list_credentials(self, search: Optional[str] = None) -> List[Dict[str, Any]]:
        cur = self.conn.cursor()
        if search:
            like = f"%{search.strip()}%"
            cur.execute("SELECT id, site, username, notes, created_at, updated_at FROM credentials WHERE site LIKE ? OR username LIKE ? ORDER BY site, username", (like, like))
        else:
            cur.execute("SELECT id, site, username, notes, created_at, updated_at FROM credentials ORDER BY site, username")
        rows = cur.fetchall()
        return [{"id": r[0], "site": r[1], "username": r[2], "notes": r[3], "created_at": r[4], "updated_at": r[5]} for r in rows]

    def edit_credential(self, cred_id: int, site: str, username: str, password: str, notes: str = "") -> None:
        _validate_fields(site, username, password)
        ciphertext = self.fernet.encrypt(password.encode("utf-8"))
        cur = self.conn.cursor()
        cur.execute("UPDATE credentials SET site = ?, username = ?, password = ?, notes = ?, updated_at = datetime('now') WHERE id = ?", (site.strip(), username.strip(), ciphertext, notes, cred_id))
        self.conn.commit()

    def delete_credential(self, cred_id: int) -> None:
        cur = self.conn.cursor()
        cur.execute("DELETE FROM credentials WHERE id = ?", (cred_id,))
        self.conn.commit()

    @staticmethod
    def generate_password(length: int = 16) -> str:
        if length < 8:
            raise ValueError("Password length must be at least 8 characters.")
        all_chars = string.ascii_letters + string.digits + string.punctuation
        return ''.join(random.choice(all_chars) for _ in range(length))

    def close(self) -> None:
        self.conn.close()

if __name__ == "__main__":
    print("=== Vault Demo ===")
    master = input("Master password (min 8 characters): ")
    vault = Vault(db_path="vault.db", master_password=master)

    new_id = vault.add_credential(site="example.com", username="alice", password="SuperSecret!123", notes="Demo account")
    print(f"Added credential with id={new_id}")

    cred = vault.get_credential(new_id)
    print("Retrieved decrypted credential:", cred)

    print("\nList without passwords:")
    print(vault.list_credentials())

    vault.edit_credential(new_id, site="example.com", username="alice_new", password="NewPass123!", notes="Updated demo")
    print("\nAfter edit:")
    print(vault.get_credential(new_id))

    print("\nRandom generated password:", Vault.generate_password(16))

    vault.delete_credential(new_id)
    print("\nList after deletion:")
    print(vault.list_credentials())

    vault.close()
