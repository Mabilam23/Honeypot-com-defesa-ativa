import socket
import time
import sqlite3
import urllib.request
import urllib.parse
import json
import subprocess
import threading
from datetime import datetime

# CONFIGURAÇÕES
DISCORD_URL = "URL_DO_DISCORD"
DB_PATH = "/home/mabila-honeypot/honeypot.db"
LOG_PATH = "/home/mabila-honeypot/intrusoes.log"

# Página falsa de login servida na porta 80 (HTTP)
HTML_LOGIN_FALSO = """HTTP/1.1 200 OK\r
Server: Apache/2.4.41 (Ubuntu)\r
Content-Type: text/html; charset=utf-8\r
Connection: close\r\n\r
<!DOCTYPE html>
<html lang="pt">
<head>
    <meta charset="UTF-8">
    <title>Painel de Administração - Login</title>
    <style>
        body { font-family: Arial, sans-serif; background: #1e293b; color: #f8fafc; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
        .box { background: #0f172a; padding: 30px; border-radius: 8px; box-shadow: 0 4px 15px rgba(0,0,0,0.4); width: 320px; }
        h2 { text-align: center; margin-top: 0; color: #38bdf8; }
        input { width: 100%; padding: 10px; margin: 8px 0; border: 1px solid #334155; border-radius: 4px; background: #1e293b; color: white; box-sizing: border-box; }
        button { width: 100%; padding: 10px; background: #0284c7; color: white; border: none; border-radius: 4px; cursor: pointer; font-weight: bold; }
        button:hover { background: #0369a1; }
    </style>
</head>
<body>
    <div class="box">
        <h2>Admin Portal v2.4</h2>
        <form method="POST" action="/login">
            <input type="text" name="username" placeholder="Utilizador" required>
            <input type="password" name="password" placeholder="Palavra-passe" required>
            <button type="submit">Entrar</button>
        </form>
    </div>
</body>
</html>
"""

# BASE DE DADOS - SQLITE)
def inicializar_bd():
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS intrusoes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                data_hora TEXT NOT NULL,
                ip_atacante TEXT NOT NULL,
                porta INTEGER NOT NULL,
                servico TEXT NOT NULL,
                credenciais TEXT DEFAULT '-',
                estado TEXT NOT NULL
            )
        """)
        conn.commit()

def registar_evento(ip_atacante, porta, servico, credenciais="-", estado="Banido"):
    data_hora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.execute(
            "INSERT INTO intrusoes (data_hora, ip_atacante, porta, servico, credenciais, estado) VALUES (?, ?, ?, ?, ?, ?)",
            (data_hora, ip_atacante, porta, servico, credenciais, estado)
        )
        conn.commit()

    linha_log = f"[{data_hora}] [!] {servico} (Porta {porta}) | IP: {ip_atacante} | Credenciais: {credenciais} | Estado: {estado}"
    print(linha_log)
    with open(LOG_PATH, "a") as f:
        f.write(linha_log + "\n")

# ALERTAS DISCORD 
def disparar_alertas(ip_atacante, porta, servico, credenciais="-"):
    extra = f"\n🔑 **Credenciais Capturadas:** `{credenciais}`" if credenciais != "-" else ""
    mensagem_discord = (
        f"🚨 **ALERTA DE INTRUSÃO (HONEYPOT)** 🚨\n"
        f"**Alvo:** Porta {porta} ({servico})\n"
        f"**IP do Atacante:** `{ip_atacante}`{extra}\n"
        f"🛡️ **Ação:** IP banido na Firewall!"
    )
    try:
        if "COLE_AQUI" not in DISCORD_URL:
            req = urllib.request.Request(DISCORD_URL, method="POST")
            req.add_header("Content-Type", "application/json")
            req.add_header("User-Agent", "Mozilla/5.0")
            urllib.request.urlopen(req, data=json.dumps({"content": mensagem_discord}).encode("utf-8"), timeout=5)
    except Exception as e:
        print(f"[-] Falha ao enviar para Discord: {e}")

# DEFESA ATIVA - FIREWALL
def banir_ip(ip_atacante):
    try:
        # Verifica se a regra já existe antes de adicionar
        check = subprocess.run(["iptables", "-C", "INPUT", "-s", ip_atacante, "-j", "DROP"], capture_output=True)
        if check.returncode != 0:
            subprocess.run(["iptables", "-A", "INPUT", "-s", ip_atacante, "-j", "DROP"], check=True)
            print(f"[🛡️] Defesa Ativa: IP {ip_atacante} bloqueado pelo Iptables!")
    except Exception as e:
        print(f"[-] Erro no Iptables: {e}")

# HANDLERS POR SERVIÇO 
def tratar_ssh(cliente, ip_atacante):
    cliente.send(b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.1\r\n")
    registar_evento(ip_atacante, 22, "SSH", "-", "Banido")
    disparar_alertas(ip_atacante, 22, "SSH")
    banir_ip(ip_atacante)
    time.sleep(0.5)
    cliente.close()

def tratar_ftp(cliente, ip_atacante):
    cliente.settimeout(5)
    cliente.send(b"220 (vsFTPd 3.0.3)\r\n")
    utilizador, password = None, None

    try:
        for _ in range(4):
            dados = cliente.recv(1024).decode("utf-8", errors="ignore").strip()
            if not dados:
                break
            if dados.upper().startswith("USER "):
                utilizador = dados[5:].strip()
                cliente.send(b"331 Please specify the password.\r\n")
            elif dados.upper().startswith("PASS "):
                password = dados[5:].strip()
                cliente.send(b"530 Login incorrect.\r\n")
                break
            else:
                cliente.send(b"500 Unknown command.\r\n")
    except socket.timeout:
        pass
    except Exception:
        pass

    credenciais = f"{utilizador}:{password}" if (utilizador or password) else "Reconhecimento / Scan"
    registar_evento(ip_atacante, 21, "FTP", credenciais, "Banido")
    disparar_alertas(ip_atacante, 21, "FTP", credenciais)
    banir_ip(ip_atacante)
    cliente.close()

def tratar_http(cliente, ip_atacante):
    cliente.settimeout(5)
    try:
        pedido = cliente.recv(4096).decode("utf-8", errors="ignore")
        if pedido.startswith("POST"):
            corpo = pedido.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in pedido else ""
            params = urllib.parse.parse_qs(corpo)
            user = params.get("username", ["?"])[0]
            pwd = params.get("password", ["?"])[0]
            credenciais = f"{user}:{pwd}"

            resposta = "HTTP/1.1 401 Unauthorized\r\nServer: Apache/2.4.41 (Ubuntu)\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nAcesso Negado."
            cliente.send(resposta.encode("utf-8"))
            registar_evento(ip_atacante, 80, "HTTP (Login)", credenciais, "Banido")
            disparar_alertas(ip_atacante, 80, "HTTP (Login)", credenciais)
            banir_ip(ip_atacante)
        else:
            # No GET servimos a página falsa para atrair o atacante a submeter credenciais
            cliente.send(HTML_LOGIN_FALSO.encode("utf-8"))
            registar_evento(ip_atacante, 80, "HTTP (Visita)", "Acesso ao Portal Falso", "Monitorizado")
    except Exception:
        pass
    finally:
        cliente.close()

# MOTOR MULTI-PORTA 
def iniciar_servidor(porta, servico, handler):
    servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    servidor.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        servidor.bind(("0.0.0.0", porta))
        servidor.listen(10)
        print(f"[*] Honeypot {servico} ativo na porta {porta}...")
    except Exception as e:
        print(f"[-] Erro ao iniciar {servico} na porta {porta}: {e}")
        return

    while True:
        try:
            cliente, endereco = servidor.accept()
            t = threading.Thread(target=handler, args=(cliente, endereco[0]))
            t.daemon = True
            t.start()
        except Exception:
            pass

if __name__ == "__main__":
    inicializar_bd()
    print("[*] A iniciar Honeypot Multi-Superfície (Média Interação + SQLite)...")

    servicos = [
        (22, "SSH", tratar_ssh),
        (21, "FTP", tratar_ftp),
        (80, "HTTP", tratar_http),
    ]

    for porta, nome, funcao in servicos:
        t = threading.Thread(target=iniciar_servidor, args=(porta, nome, funcao))
        t.daemon = True
        t.start()

    while True:
        time.sleep(1)
