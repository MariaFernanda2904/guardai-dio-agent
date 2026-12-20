"""Login SQLite seguro: entrada vinculada como parâmetro, não concatenada."""

import hashlib
import hmac
import secrets
import sqlite3

_ITERATIONS = 600_000


def hash_password(password: str) -> str:
    """Gera salt e hash PBKDF2 para armazenar no campo password_hash."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, _ITERATIONS
    )
    return f"{salt.hex()}${digest.hex()}"


def _password_matches(password: str, stored_value: str) -> bool:
    """Valida a senha contra salt$hash; valor armazenado inválido falha fechado."""
    try:
        salt_hex, separator, digest_hex = stored_value.partition("$")
        if not separator:
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
        if len(salt) != 16 or len(expected) != 32:
            return False
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, _ITERATIONS
        )
        return hmac.compare_digest(actual, expected)
    except (AttributeError, TypeError, ValueError):
        return False


def login(conn: sqlite3.Connection, username: str, password: str) -> str | None:
    """Retorna o username autenticado ou None para credenciais inválidas.

    Schema esperado: users(username TEXT UNIQUE, password_hash TEXT).
    Sessões, limitação de tentativas e autorização precisam ser tratados pela
    aplicação chamadora.
    """
    if not isinstance(username, str) or not isinstance(password, str):
        return None

    row = conn.execute(
        "SELECT password_hash FROM users WHERE username = ? LIMIT 1",
        (username,),
    ).fetchone()
    if row is None or not _password_matches(password, row[0]):
        return None
    return username
