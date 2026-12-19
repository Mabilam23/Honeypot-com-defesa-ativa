import csv
import hmac
import io
import ipaddress
import os
import sqlite3
import subprocess
from contextlib import closing

from flask import Flask, Response, abort, redirect, render_template_string, request, url_for

app = Flask(__name__)
DB_PATH = os.environ.get("HONEYPOT_DB", "/home/mabila-honeypot/honeypot.db")
DASH_USER = os.environ.get("DASH_USER", "admin")
DASH_PASS = os.environ.get("DASH_PASS", "")

NOMES_PORTAS = {21: "FTP", 22: "SSH", 80: "HTTP"}
SERVICOS_CREDS = "('FTP', 'HTTP (Login)')"

# NOTA: render_template_string tem autoescape ativo, por isso credenciais maliciosas
# (ex.: <script>) capturadas pelo honeypot aparecem como texto e não são executadas.
HTML_DASHBOARD = """
<!DOCTYPE html>
<html lang="pt">
<head>
    <meta charset="UTF-8">
    <meta http-equiv="refresh" content="10">
    <title>Honeypot SOC - Dashboard de Defesa Ativa</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
    <style>
        body { font-family: 'Segoe UI', Arial, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }
        .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; border-bottom: 1px solid #334155; padding-bottom: 16px; }
        h1 { margin: 0; color: #38bdf8; font-size: 24px; }
        h2 { font-size: 16px; color: #94a3b8; margin: 24px 0 10px; text-transform: uppercase; }
        .btn { padding: 8px 14px; border-radius: 6px; text-decoration: none; font-weight: bold; font-size: 13px; border: none; cursor: pointer; }
        .btn-csv { background: #10b981; color: white; }
        .btn-csv:hover { background: #059669; }
        .btn-unban { background: #ef4444; color: white; padding: 5px 10px; font-size: 12px; }
        .btn-unban:hover { background: #dc2626; }
        .cards { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-bottom: 24px; }
        .card { background: #1e293b; padding: 20px; border-radius: 10px; border: 1px solid #334155; }
        .card h3 { margin: 0 0 8px 0; font-size: 13px; color: #94a3b8; text-transform: uppercase; }
        .card .num { font-size: 32px; font-weight: bold; color: #f8fafc; }
        .chart-box { background: #1e293b; padding: 20px; border-radius: 10px; border: 1px solid #334155; margin-bottom: 24px; height: 300px; position: relative; }
        .duas { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
        table { width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 10px; overflow: hidden; }
        th, td { padding: 12px 14px; text-align: left; border-bottom: 1px solid #334155; font-size: 14px; }
        th { background: #020617; color: #94a3b8; text-transform: uppercase; font-size: 12px; }
        .badge { padding: 4px 8px; border-radius: 4px; font-size: 12px; font-weight: bold; }
        .banido { background: #7f1d1d; color: #fca5a5; }
        .desbloqueado { background: #14532d; color: #86efac; }
        .monitorizado { background: #1e3a8a; color: #93c5fd; }
        .permitido { background: #334155; color: #cbd5e1; }
        .vazio { color: #64748b; padding: 14px; }
        code { background: #0f172a; padding: 2px 6px; border-radius: 4px; color: #fbbf24; }
    </style>
</head>
<body>
    <div class="header">
        <h1>Honeypot Multi-Superfície — Painel SOC</h1>
        <div><a href="/exportar" class="btn btn-csv">Exportar Relatório (CSV)</a></div>
    </div>

    <div class="cards">
        <div class="card"><h3>Total de Eventos</h3><div class="num">{{ total_eventos }}</div></div>
        <div class="card"><h3>IPs Atualmente Banidos</h3><div class="num" style="color: #f87171;">{{ banidos|length }}</div></div>
        <div class="card"><h3>Credenciais Capturadas</h3><div class="num" style="color: #fbbf24;">{{ total_creds }}</div></div>
    </div>

    <div class="chart-box"><canvas id="graficoPortas"></canvas></div>

    <div class="duas">
        <div>
            <h2>IPs banidos</h2>
            <table>
                <thead><tr><th>IP</th><th>Último evento</th><th>Eventos</th><th>Ação</th></tr></thead>
                <tbody>
                {% for b in banidos %}
                    <tr>
                        <td><strong>{{ b['ip_atacante'] }}</strong></td>
                        <td>{{ b['ultimo'] }}</td>
                        <td>{{ b['eventos'] }}</td>
                        <td>
                            <form method="POST" action="/desbloquear/{{ b['ip_atacante'] }}" style="margin:0;">
                                <button type="submit" class="btn btn-unban">Desbloquear IP</button>
                            </form>
                        </td>
                    </tr>
                {% else %}
                    <tr><td colspan="4" class="vazio">Nenhum IP banido.</td></tr>
                {% endfor %}
                </tbody>
            </table>
            {% if banidos|length > 1 %}
            <form method="POST" action="/desbloquear-todos" style="margin-top:10px;">
                <button type="submit" class="btn btn-unban">Desbloquear todos</button>
            </form>
            {% endif %}
        </div>
        <div>
            <h2>Top 5 credenciais capturadas</h2>
            <table>
                <thead><tr><th>Utilizador:Palavra-passe</th><th>Vezes</th></tr></thead>
                <tbody>
                {% for c in top_creds %}
                    <tr><td><code>{{ c['credenciais'] }}</code></td><td>{{ c['n'] }}</td></tr>
                {% else %}
                    <tr><td colspan="2" class="vazio">Ainda sem credenciais.</td></tr>
                {% endfor %}
                </tbody>
            </table>
        </div>
    </div>

    <h2>Últimos 50 eventos</h2>
    <table>
        <thead>
            <tr><th>Data / Hora</th><th>IP Atacante</th><th>Porta</th><th>Serviço</th><th>Credenciais / Detalhe</th><th>Estado</th></tr>
        </thead>
        <tbody>
            {% for row in registos %}
            <tr>
                <td>{{ row['data_hora'] }}</td>
                <td><strong>{{ row['ip_atacante'] }}</strong></td>
                <td>{{ row['porta'] }}</td>
                <td>{{ row['servico'] }}</td>
                <td><code>{{ row['credenciais'] }}</code></td>
                <td>
                    {% if row['estado'] == 'Banido' %}<span class="badge banido">Banido</span>
                    {% elif row['estado'] == 'Desbloqueado' %}<span class="badge desbloqueado">Desbloqueado</span>
                    {% elif row['estado'] == 'Permitido' %}<span class="badge permitido">Permitido</span>
                    {% else %}<span class="badge monitorizado">{{ row['estado'] }}</span>
                    {% endif %}
                </td>
            </tr>
            {% else %}
            <tr><td colspan="6" class="vazio">Ainda sem eventos.</td></tr>
            {% endfor %}
        </tbody>
    </table>

    <script>
        if (typeof Chart !== 'undefined') {
            new Chart(document.getElementById('graficoPortas').getContext('2d'), {
                type: 'bar',
                data: {
                    labels: {{ labels_portas | tojson }},
                    datasets: [{
                        label: 'Ataques Detetados por Porta',
                        data: {{ valores_portas | tojson }},
                        backgroundColor: ['#38bdf8', '#f59e0b', '#a855f7', '#10b981', '#ef4444']
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    animation: false,
                    plugins: { legend: { labels: { color: '#e2e8f0' } } },
                    scales: {
                        y: { beginAtZero: true, ticks: { precision: 0, color: '#94a3b8' }, grid: { color: '#334155' } },
                        x: { ticks: { color: '#94a3b8' }, grid: { display: false } }
                    }
                }
            });
        }
    </script>
</body>
</html>
"""


################# BASE DE DADOS 
def obter_ligacao():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def garantir_tabela():
    """Evita 'no such table' se o dashboard arrancar antes do honeypot."""
    pasta = os.path.dirname(DB_PATH)
    if pasta:
        os.makedirs(pasta, exist_ok=True)
    with closing(obter_ligacao()) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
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


garantir_tabela()


##################### AUTENTICAÇÃO 
@app.before_request
def autenticar():
    if not DASH_PASS:
        return None
    a = request.authorization
    if a and hmac.compare_digest((a.username or "").encode(), DASH_USER.encode()) \
            and hmac.compare_digest((a.password or "").encode(), DASH_PASS.encode()):
        return None
    return Response("Autenticação necessária", 401,
                    {"WWW-Authenticate": 'Basic realm="Honeypot SOC"'})


############### ROTAS 
@app.route("/")
def index():
    with closing(obter_ligacao()) as conn:
        registos = conn.execute("SELECT * FROM intrusoes ORDER BY id DESC LIMIT 50").fetchall()
        total_eventos = conn.execute("SELECT COUNT(*) FROM intrusoes").fetchone()[0]
        banidos = conn.execute(
            "SELECT ip_atacante, MAX(data_hora) AS ultimo, COUNT(*) AS eventos "
            "FROM intrusoes WHERE estado = 'Banido' GROUP BY ip_atacante ORDER BY ultimo DESC"
        ).fetchall()
        total_creds = conn.execute(
            "SELECT COUNT(*) FROM intrusoes WHERE credenciais LIKE '%:%' AND servico IN " + SERVICOS_CREDS
        ).fetchone()[0]
        top_creds = conn.execute(
            "SELECT credenciais, COUNT(*) AS n FROM intrusoes "
            "WHERE credenciais LIKE '%:%' AND servico IN " + SERVICOS_CREDS +
            " GROUP BY credenciais ORDER BY n DESC LIMIT 5"
        ).fetchall()
        contagem = conn.execute(
            "SELECT porta, COUNT(*) AS total FROM intrusoes GROUP BY porta ORDER BY porta"
        ).fetchall()

    # mostra sempre as 3 portas do honeypot, mesmo com 0 ataques
    por_porta = dict((p, 0) for p in NOMES_PORTAS)
    for c in contagem:
        por_porta[c["porta"]] = c["total"]
    labels_portas = ["%s (%s)" % (p, NOMES_PORTAS[p]) if p in NOMES_PORTAS else "Porta %s" % p
                     for p in sorted(por_porta)]
    valores_portas = [por_porta[p] for p in sorted(por_porta)]

    return render_template_string(
        HTML_DASHBOARD,
        registos=registos, total_eventos=total_eventos, banidos=banidos,
        total_creds=total_creds, top_creds=top_creds,
        labels_portas=labels_portas, valores_portas=valores_portas,
    )


def remover_regra(ip):
    """Remove todas as regras DROP deste IP. Devolve True se o IP ficou realmente desbloqueado."""
    for _ in range(20):
        res = subprocess.run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"], capture_output=True)
        if res.returncode != 0:
            break
    ainda = subprocess.run(["iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"], capture_output=True)
    return ainda.returncode != 0


def marcar_desbloqueado(ip):
    with closing(obter_ligacao()) as conn:
        with conn:
            conn.execute("UPDATE intrusoes SET estado = 'Desbloqueado' "
                         "WHERE ip_atacante = ? AND estado = 'Banido'", (ip,))


@app.route("/desbloquear/<ip>", methods=["POST"])
def desbloquear(ip):
    try:
        ip = str(ipaddress.ip_address(ip))  # valida: nada de argumentos estranhos para o iptables
    except ValueError:
        abort(400)
    if not remover_regra(ip):
        return Response("Não foi possível remover a regra do iptables "
                        "(o dashboard está a correr como root?).", 500)
    marcar_desbloqueado(ip)
    return redirect(url_for("index"))


@app.route("/desbloquear-todos", methods=["POST"])
def desbloquear_todos():
    with closing(obter_ligacao()) as conn:
        ips = [r[0] for r in conn.execute(
            "SELECT DISTINCT ip_atacante FROM intrusoes WHERE estado = 'Banido'")]
    falhas = []
    for ip in ips:
        if remover_regra(ip):
            marcar_desbloqueado(ip)
        else:
            falhas.append(ip)
    if falhas:
        return Response("Falhou o desbloqueio de: " + ", ".join(falhas), 500)
    return redirect(url_for("index"))


def seguro_csv(valor):
    """Evita 'CSV injection': o Excel executaria células que começam por = + - @."""
    s = str(valor)
    if s and s != "-" and s[0] in "=+-@\t\r":
        return "'" + s
    return s


@app.route("/exportar")
def exportar_csv():
    with closing(obter_ligacao()) as conn:
        registos = conn.execute(
            "SELECT id, data_hora, ip_atacante, porta, servico, credenciais, estado "
            "FROM intrusoes ORDER BY id DESC"
        ).fetchall()

    saida = io.StringIO()
    escritor = csv.writer(saida)
    escritor.writerow(["ID", "Data_Hora", "IP_Atacante", "Porta", "Servico", "Credenciais", "Estado"])
    for r in registos:
        escritor.writerow([seguro_csv(v) for v in r])

    return Response(
        "\ufeff" + saida.getvalue(),  # BOM: o Excel mostra bem os acentos
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=relatorio_honeypot.csv"},
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
