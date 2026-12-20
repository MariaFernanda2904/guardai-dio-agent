"""Exemplo defensivo: login SQLite com consulta parametrizada.

O nome deste arquivo foi mantido conforme solicitado, mas a implementação
intencionalmente não contém uma consulta vulnerável.
"""

import hashlib
import hmac
import secrets
import sqlite3

_ITERATIONS = 600_000


def hash_password(password: str) -> str:
    """Gera representação salt$hash para persistência no banco."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, _ITERATIONS
    )
    return f"{salt.hex()}${digest.hex()}"


def _password_matches(password: str, stored_value: str) -> bool:
    """Compara senha com hash PBKDF2 armazenado; entradas inválidas falham."""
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
    """Retorna o nome do usuário autenticado ou None se falhar.

    O banco deve conter users(username TEXT UNIQUE, password_hash TEXT).
    Gerenciamento de sessão, limitação de tentativas e autorização são
    responsabilidades adicionais da aplicação.
    """
    if not isinstance(username, str) or not isinstance(password, str):
        return None

    row = conn.execute(
        "SELECT username, password_hash FROM users WHERE username = ? LIMIT 1",
        (username,),
    ).fetchone()
    if row is None or not _password_matches(password, row["password_hash"]):
        return None
    return row["username"]
