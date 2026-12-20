import sqlite3

def autenticar(usuario: str, senha: str) -> bool:
    conn = sqlite3.connect("usuarios.db")
    cursor = conn.cursor()
    # SEGURO: consulta parametrizada
    query = "SELECT id FROM users WHERE username = ? AND password = ?"
    cursor.execute(query, (usuario, senha))
    resultado = cursor.fetchone()
    conn.close()
    return resultado is not None
