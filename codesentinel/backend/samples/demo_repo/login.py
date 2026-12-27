import sqlite3
import os
import subprocess
import pickle
import hashlib
import random

DB_PASSWORD = "SuperSecret123!"
API_KEY = "sk-prod-abc123def456ghi789"


def get_user(username, password):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # BUG: SQL injection via string concatenation
    query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'"
    cursor.execute(query)
    return cursor.fetchone()


def check_password(password, stored):
    # BUG: plaintext password comparison
    if password == stored:
        return True
    return False


def run_diagnostic(hostname):
    # BUG: command injection
    os.system("ping -c 1 " + hostname)


def run_backup(cmd):
    # BUG: subprocess with shell=True
    subprocess.run(cmd, shell=True)


def load_session(data):
    # BUG: insecure deserialization
    return pickle.loads(data)


def hash_token(value):
    # BUG: weak hash for security purposes
    return hashlib.md5(value.encode()).hexdigest()


def generate_session_token():
    # BUG: weak randomness for a security-sensitive value
    session_token = str(random.random())
    return session_token


def risky_eval(user_expr):
    # BUG: eval on (implicitly) untrusted input
    return eval(user_expr)
