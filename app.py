import ipaddress
import os
import sqlite3
import subprocess

from flask import Flask, request, jsonify, abort

app = Flask(__name__)


# Corrección 1: SQL Injection (CWE-89) -> consulta parametrizada  
@app.route("/usuario")
def obtener_usuario():
    username = request.args.get("username", "")
    if not username or len(username) > 64:
        abort(400, "Parámetro 'username' inválido")

    conn = sqlite3.connect("usuarios.db")
    try:
        cursor = conn.cursor()
        # El driver trata 'username' como dato, nunca como código SQL
        cursor.execute("SELECT id, username FROM users WHERE username = ?", (username,))
        filas = cursor.fetchall()
    finally:
        conn.close()
    return jsonify(filas)


# Corrección 2: Command Injection (CWE-78) -> validación + sin shell
@app.route("/ping")
def hacer_ping():
    ip = request.args.get("ip", "")
    try:
        direccion = str(ipaddress.ip_address(ip))  # solo IPv4/IPv6 válidas
    except ValueError:
        abort(400, "Dirección IP inválida")

    try:
        resultado = subprocess.run(
            ["ping", "-c", "1", direccion],  # lista de argumentos, sin shell=True
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except subprocess.TimeoutExpired:
        abort(504, "Tiempo de espera agotado")
    return jsonify({"salida": resultado.stdout, "codigo": resultado.returncode})


# Corrección 3: Flask en modo debug (CWE-215) -> desactivado por defecto
if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
