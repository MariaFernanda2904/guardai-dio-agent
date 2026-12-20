import sqlite3

def autenticar(usuario: str, senha: str) -> bool:
    conn = sqlite3.connect("usuarios.db")
    cursor = conn.cursor()
    # VULNERÁVEL: concatenação direta na query SQL
    query = f"SELECT id FROM users WHERE username = '{usuario}' AND password = '{senha}'"
    cursor.execute(query)
    resultado = cursor.fetchone()
    conn.close()
    return resultado is not None
