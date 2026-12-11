import pytest
from vault import create_jwt, verify_jwt, decode_segment, encode_segment
import time


@pytest.fixture
def valid_token():
    return create_jwt("Kit")


def test_valid_jwt(valid_token):
    assert "Kit" == verify_jwt(valid_token)

@pytest.mark.parametrize("token",[
    "",
    "invalid_token",
    "header.payload",
    "a.b.c",
    "a.b.c.d"
])
def test_invalid_jwt(token):
    res = verify_jwt(token)
    assert res is None

def test_tempared_jwt(valid_token):
    header, payload, signature = valid_token.split(".")
    payload_data = decode_segment(payload)

    payload_data["sub"] = "Admin"
    payload = encode_segment(payload_data)

    tampered_token = f"{header}.{payload}.{signature}"

    assert verify_jwt(tampered_token) == None

def test_expired_jwt(valid_token, monkeypatch):
    future = time.time() + 3600

    monkeypatch.setattr(time, "time", lambda: future)
    assert verify_jwt(valid_token) is None