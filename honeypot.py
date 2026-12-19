import ipaddress
import json
import os
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from contextlib import closing
from datetime import datetime

########### CONFIGURAÇÃO
# Webhook do Discord: cola aqui o URL ou define a variável DISCORD_URL no serviço systemd
DISCORD_URL = os.environ.get("DISCORD_URL", "COLE_AQUI_O_WEBHOOK_DO_DISCORD")
DB_PATH = os.environ.get("HONEYPOT_DB", "/home/mabila-honeypot/honeypot.db")
LOG_PATH = os.environ.get("HONEYPOT_LOG", "/home/mabila-honeypot/intrusoes.log")

# Política de defesa ativa: o IP é banido ao atingir N eventos dentro da janela.
# (1 = bloqueio imediato, como na versão anterior)
TENTATIVAS_ATE_BAN = 3
JANELA_SEGUNDOS = 60

COOLDOWN_DISCORD = 30   # segundos mínimos entre alertas "normais" do mesmo IP
TIMEOUT_LIGACAO = 10    # segundos sem dados antes de largar uma ligação

# IPs que NUNCA são banidos: o próprio servidor, o teu PC (anfitrião) e o gateway da rede NAT.
# Confirma com `ip route` e `ip a` no Ubuntu. NÃO ponhas aqui o Kali (é o atacante).
IPS_PERMITIDOS = {"127.0.0.1", "192.168.164.1", "192.168.164.2", "192.168.164.130"}

############ ESTADO PARTILHADO
_lock = threading.Lock()
_lock_log = threading.Lock()
_tentativas = {}        # ip -> [timestamps]
_ultimo_alerta = {}     # ip -> timestamp


def log(msg):
    # flush=True para aparecer logo no `journalctl -u honeypot -f`
    print(msg, flush=True)


def limpar(texto, limite=200):
    """Remove caracteres de controlo (evita 'log injection') e limita o tamanho."""
    texto = str(texto)[:limite]
    return "".join(c if c.isprintable() else "?" for c in texto)


################ PÁGINA FALSA (HTTP) 
PAGINA_LOGIN = """<!DOCTYPE html>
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
        .erro { color: #f87171; text-align: center; font-size: 14px; }
    </style>
</head>
<body>
    <div class="box">
        <h2>Admin Portal v2.4</h2>
        <!--ERRO-->
        <form method="POST" action="/login">
            <input type="text" name="username" placeholder="Utilizador" required>
            <input type="password" name="password" placeholder="Palavra-passe" required>
            <button type="submit">Entrar</button>
        </form>
    </div>
</body>
</html>
"""


def resposta_http(codigo, estado, corpo, tipo="text/html; charset=utf-8"):
    corpo_b = corpo.encode("utf-8")
    cabecalho = (
        "HTTP/1.1 %d %s\r\n"
        "Server: Apache/2.4.41 (Ubuntu)\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n\r\n" % (codigo, estado, tipo, len(corpo_b))
    ).encode("utf-8")
    return cabecalho + corpo_b


################ BASE DE DADOS (SQLITE) 
def executar(sql, params=()):
    """Executa uma instrução, faz commit e FECHA a ligação."""
    with closing(sqlite3.connect(DB_PATH, timeout=10)) as conn:
        with conn:
            return conn.execute(sql, params).rowcount


def inicializar_bd():
    pasta = os.path.dirname(DB_PATH)
    if pasta:
        os.makedirs(pasta, exist_ok=True)
    with closing(sqlite3.connect(DB_PATH, timeout=10)) as conn:
        conn.execute("PRAGMA journal_mode=WAL")  # o dashboard lê enquanto o honeypot escreve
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


def registar_evento(ip, porta, servico, detalhe="-", estado="Monitorizado"):
    data_hora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    detalhe = limpar(detalhe)
    try:
        executar(
            "INSERT INTO intrusoes (data_hora, ip_atacante, porta, servico, credenciais, estado) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (data_hora, ip, porta, servico, detalhe, estado),
        )
    except sqlite3.Error as e:
        log("[-] Erro SQLite: %s" % e)

    linha = "[%s] [!] %s (Porta %d) | IP: %s | Detalhe: %s | Estado: %s" % (
        data_hora, servico, porta, ip, detalhe, estado)
    log(linha)
    try:
        with _lock_log:
            with open(LOG_PATH, "a", encoding="utf-8") as f:
                f.write(linha + "\n")
    except OSError as e:
        log("[-] Erro a escrever o log: %s" % e)


################## DEFESA ATIVA (IPTABLES) 
def banir_ip(ip):
    """
    Devolve 'novo' (regra criada agora), 'existia' (já estava bloqueado) ou None (não bloqueou).
    Usa -I (topo da cadeia) para a regra ter prioridade sobre eventuais ACCEPT anteriores.
    """
    if ip in IPS_PERMITIDOS:
        return None
    try:
        ipaddress.ip_address(ip)
        check = subprocess.run(["iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"], capture_output=True)
        if check.returncode == 0:
            return "existia"
        subprocess.run(["iptables", "-I", "INPUT", "1", "-s", ip, "-j", "DROP"],
                       check=True, capture_output=True)
        log("[🛡️] Defesa Ativa: IP %s bloqueado pelo iptables!" % ip)
        return "novo"
    except Exception as e:
        log("[-] Erro no iptables: %s" % e)
        return None


def restaurar_bloqueios():
    """As regras do iptables perdem-se no reboot; volta a aplicar os bans que a BD ainda dá como ativos."""
    try:
        with closing(sqlite3.connect(DB_PATH, timeout=10)) as conn:
            ips = [r[0] for r in conn.execute(
                "SELECT DISTINCT ip_atacante FROM intrusoes WHERE estado = 'Banido'")]
    except sqlite3.Error:
        return
    for ip in ips:
        banir_ip(ip)
    if ips:
        log("[*] %d bloqueio(s) restaurado(s) a partir da base de dados." % len(ips))


def registar_tentativa(ip):
    agora = time.time()
    with _lock:
        lista = [t for t in _tentativas.get(ip, []) if agora - t < JANELA_SEGUNDOS]
        lista.append(agora)
        _tentativas[ip] = lista
        return len(lista)


############## ALERTAS DISCORD 
def enviar_discord(texto):
    if not DISCORD_URL.startswith("https://"):
        return  # webhook ainda não configurado
    corpo = json.dumps({"content": texto[:1900], "allowed_mentions": {"parse": []}}).encode("utf-8")
    req = urllib.request.Request(
        DISCORD_URL, data=corpo, method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "Mozilla/5.0"},
    )
    try:
        urllib.request.urlopen(req, timeout=5)
    except Exception as e:
        log("[-] Falha ao enviar para o Discord: %s" % e)


def alertar(ip, porta, servico, detalhe, banido, ban_novo):
    agora = time.time()
    with _lock:
        # Ban novo passa sempre; o resto respeita o cooldown (evita spam/rate-limit do Discord)
        if not ban_novo and agora - _ultimo_alerta.get(ip, 0) < COOLDOWN_DISCORD:
            return
        _ultimo_alerta[ip] = agora
    extra = ""
    if detalhe not in ("-", ""):
        extra = "\n🔑 **Credenciais / Detalhe:** `%s`" % limpar(detalhe).replace("`", "'")
    acao = "🛡️ **Ação:** IP banido na firewall!" if banido else "👁️ **Ação:** em monitorização"
    enviar_discord(
        "🚨 **ALERTA DE INTRUSÃO (HONEYPOT)** 🚨\n"
        "**Alvo:** Porta %d (%s)\n"
        "**IP do Atacante:** `%s`%s\n%s" % (porta, servico, ip, extra, acao)
    )


########### PIPELINE DE UM EVENTO 
def processar_evento(ip, porta, servico, detalhe="-", conta_tentativa=True, com_alerta=True):
    """Regista -> decide ban -> alerta. É o único ponto de entrada dos handlers."""
    if ip in IPS_PERMITIDOS:
        registar_evento(ip, porta, servico, detalhe, "Permitido")
        return

    registar_evento(ip, porta, servico, detalhe, "Monitorizado")

    resultado = None
    if conta_tentativa and registar_tentativa(ip) >= TENTATIVAS_ATE_BAN:
        resultado = banir_ip(ip)
        if resultado:
            executar("UPDATE intrusoes SET estado = 'Banido' "
                     "WHERE ip_atacante = ? AND estado = 'Monitorizado'", (ip,))

    if com_alerta or resultado:
        alertar(ip, porta, servico, detalhe, banido=bool(resultado), ban_novo=(resultado == "novo"))


################## HANDLERS POR SERVIÇO 
def tratar_ssh(cliente, ip):
    banner_cliente = ""
    try:
        cliente.sendall(b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.1\r\n")
        cliente.settimeout(3)
        banner_cliente = cliente.recv(256).decode("utf-8", errors="ignore").strip().split("\n")[0]
    except (socket.timeout, OSError):
        pass
    # O banner do cliente (ex.: libssh de uma ferramenta de brute-force) é útil para análise
    detalhe = "Cliente: %s" % banner_cliente if banner_cliente else "Ligação sem banner (scan)"
    processar_evento(ip, 22, "SSH", detalhe)


def tratar_ftp(cliente, ip):
    registou = False
    tentativas = 0
    utilizador = None
    try:
        cliente.sendall(b"220 (vsFTPd 3.0.3)\r\n")
        leitor = cliente.makefile("rb")
        for _ in range(20):
            linha = leitor.readline(512)
            if not linha:
                break
            texto = linha.decode("utf-8", errors="ignore").strip()
            comando, _, argumento = texto.partition(" ")
            comando = comando.upper()

            if comando == "USER":
                utilizador = argumento
                cliente.sendall(b"331 Please specify the password.\r\n")
            elif comando == "PASS":
                processar_evento(ip, 21, "FTP", "%s:%s" % (utilizador or "?", argumento))
                registou = True
                tentativas += 1
                utilizador = None
                cliente.sendall(b"530 Login incorrect.\r\n")
                if tentativas >= 3:   # como um vsFTPd real: 3 tentativas por ligação
                    break
            elif comando == "SYST":
                cliente.sendall(b"215 UNIX Type: L8\r\n")
            elif comando == "QUIT":
                cliente.sendall(b"221 Goodbye.\r\n")
                break
            else:
                cliente.sendall(b"530 Please login with USER and PASS.\r\n")
    except (socket.timeout, OSError):
        pass
    finally:
        if not registou:
            processar_evento(ip, 21, "FTP", "Reconhecimento / Scan")


def ler_pedido_http(cliente):
    """Lê cabeçalhos + corpo completo (o POST pode chegar em vários pacotes)."""
    dados = b""
    while b"\r\n\r\n" not in dados and len(dados) < 16384:
        bloco = cliente.recv(4096)
        if not bloco:
            break
        dados += bloco
    cabecalho, _, corpo = dados.partition(b"\r\n\r\n")
    linhas = cabecalho.decode("iso-8859-1").split("\r\n")
    partes = linhas[0].split(" ")
    metodo = partes[0].upper() if partes[0] else ""
    caminho = partes[1] if len(partes) > 1 else "/"

    tamanho = 0
    for linha in linhas[1:]:
        if linha.lower().startswith("content-length:"):
            try:
                tamanho = min(int(linha.split(":", 1)[1].strip()), 8192)
            except ValueError:
                pass
    while len(corpo) < tamanho:
        bloco = cliente.recv(4096)
        if not bloco:
            break
        corpo += bloco
    return metodo, caminho, corpo.decode("utf-8", errors="ignore")


def tratar_http(cliente, ip):
    try:
        metodo, caminho, corpo = ler_pedido_http(cliente)
    except (socket.timeout, OSError):
        metodo, caminho, corpo = "", "/", ""

    if not metodo:
        processar_evento(ip, 80, "HTTP (Scan)", "Ligação sem pedido HTTP")
        return

    if metodo == "POST":
        params = urllib.parse.parse_qs(corpo)
        user = params.get("username", ["?"])[0]
        pwd = params.get("password", ["?"])[0]
        processar_evento(ip, 80, "HTTP (Login)", "%s:%s" % (user, pwd))
        pagina = PAGINA_LOGIN.replace("<!--ERRO-->", '<p class="erro">Credenciais inválidas.</p>')
        cliente.sendall(resposta_http(401, "Unauthorized", pagina))
    elif metodo == "GET" and caminho.split("?")[0] in ("/", "/index.html", "/login"):
        processar_evento(ip, 80, "HTTP (Visita)", "Acesso ao Portal Falso",
                         conta_tentativa=False, com_alerta=False)
        cliente.sendall(resposta_http(200, "OK", PAGINA_LOGIN))
    else:
        if caminho != "/favicon.ico":  # ruído dos browsers
            processar_evento(ip, 80, "HTTP (Scan)", "%s %s" % (metodo, caminho))
        cliente.sendall(resposta_http(404, "Not Found", "<h1>404 Not Found</h1>"))


####################### MOTOR MULTI-PORTA 
def executar_handler(handler, cliente, ip):
    try:
        cliente.settimeout(TIMEOUT_LIGACAO)
        handler(cliente, ip)
    except Exception as e:
        log("[-] Erro no handler %s (%s): %s" % (handler.__name__, ip, e))
    finally:
        try:
            cliente.close()
        except OSError:
            pass


def iniciar_servidor(porta, servico, handler):
    servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    servidor.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        servidor.bind(("0.0.0.0", porta))
        servidor.listen(50)
        log("[*] Honeypot %s ativo na porta %d..." % (servico, porta))
    except OSError as e:
        log("[-] Erro ao iniciar %s na porta %d: %s "
            "(se for 'Address already in use', há outro serviço nessa porta, ex.: o sshd real na 22)"
            % (servico, porta, e))
        return

    while True:
        try:
            cliente, endereco = servidor.accept()
        except OSError:
            time.sleep(0.1)
            continue
        t = threading.Thread(target=executar_handler, args=(handler, cliente, endereco[0]))
        t.daemon = True
        t.start()


def main():
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        sys.exit("[-] Executa como root (sudo): é preciso para as portas 21/22/80 e para o iptables.")

    inicializar_bd()
    restaurar_bloqueios()
    log("[*] A iniciar Honeypot Multi-Superfície (Média Interação + SQLite)...")
    if not DISCORD_URL.startswith("https://"):
        log("[!] Webhook do Discord não configurado: os alertas ficam só no log/dashboard.")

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


if __name__ == "__main__":
    main()
