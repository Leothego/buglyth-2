import hashlib


def password_token(password):
    return hashlib.md5(password.encode()).hexdigest()