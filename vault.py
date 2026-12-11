import hashlib
import secrets
import time
import base64
import hmac
import json

users = {}
sessions = {}

message = b"NEXUS"

encoded = base64.urlsafe_b64encode(message)
decoded = base64.urlsafe_b64decode(encoded)
SECRET_KEY = secrets.token_bytes(32)

def hash_passwords(password: str):
    password_bytes = password.encode("utf-8")
    salt = secrets.token_bytes(16)

    hsh = hashlib.scrypt(
        password_bytes,
        salt=salt,
        n=2**17,
        r=8,
        p=1,
        maxmem=256 * 1024**2
    )

    return (salt, hsh)

def verify_password(password, salt, stored_hash):
    calculated_hash = hashlib.scrypt(password.encode("utf-8"),salt=salt,
            n=2**17,
            r=8,
            p=1,
            maxmem=256 * 1024**2
        )
    return secrets.compare_digest(calculated_hash, stored_hash)

def register(username, password):
    if username in users:
        return False
    salt, hsh = hash_passwords(password)
    users[username] = {"salt" : salt, "password_hash" : hsh}
    return True

def login(username, password):
    user = users.get(username)
    if user is None:
        return False
    salt = user["salt"]
    password_hash = user["password_hash"]
    return verify_password(password, salt, password_hash)

def create_session(username, password):
    if not login(username, password):
        return None

    token = secrets.token_urlsafe(32)


    sessions[token] = {"username": username, "expires_at": time.time() + 1800}
    return token

def authenticate(token):
    session = sessions.get(token)
    if session is None:
        return None
    if time.time() >= session["expires_at"]:
        del sessions[token]
        return None
    return session["username"]

def logout(token):
    return sessions.pop(token, None) is not None

def sign(message):
    
    HMAC = hmac.new(SECRET_KEY, message, hashlib.sha256).digest()
    return HMAC

def verify_signature(message, signature):
    return secrets.compare_digest(sign(message), signature)

def encode_segment(data):
    byt = json.dumps(data).encode("utf-8")
    encoded = base64.urlsafe_b64encode(byt)
    encoded = encoded.rstrip(b"=")
    return encoded.decode("ascii")

def create_jwt(username):
    header = {"alg": "HS256", "typ": "JWT"}

    payload = {
        "sub": username,
        "exp": int(time.time()) + 1800
    }

    res = encode_segment(header) + "." + encode_segment(payload)

    signature = sign(res.encode("ascii"))
    encoded_signature = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
    return res + "." + encoded_signature

def decode_segment(segment):
    segment += "=" * (-len(segment) % 4)
    byt = base64.urlsafe_b64decode(segment)

    return json.loads(byt)

def verify_jwt(token):
    try:
        header, payload, signature = token.split(".")

        message = (header + "." + payload).encode("ascii")
        signature += "=" * (-len(signature) % 4)
        signature_bytes = base64.urlsafe_b64decode(signature)

        if not verify_signature(message,signature_bytes):
            return None

        header_data = decode_segment(header)
        payload_data = decode_segment(payload)

        if header_data["alg"] != "HS256":
            return None

        if payload_data["exp"] <= time.time():
            return None

        return payload_data["sub"]
    except (ValueError, KeyError, TypeError):
        return None
