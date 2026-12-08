from flask import Flask, render_template_string, redirect, url_for, Response
import sqlite3
import subprocess
import csv
import io

app = Flask(__name__)
DB_PATH = "/home/mabila-honeypot/honeypot.db"

HTML_DASHBOARD = """
<!DOCTYPE html>
<html lang="pt">
<head>
    <meta charset="UTF-8">
    <meta http-equiv="refresh" content="10">
    <title>Honeypot SOC - Dashboard de Defesa Ativa</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        body { font-family: 'Segoe UI', Arial, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }
        .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; border-bottom: 1px solid #334155; padding-bottom: 16px; }
        h1 { margin: 0; color: #38bdf8; font-size: 24px; }
        .btn { padding: 8px 14px; border-radius: 6px; text-decoration: none; font-weight: bold; font-size: 13px; border: none; cursor: pointer; }
        .btn-csv { background: #10b981; color: white; }
        .btn-csv:hover { background: #059669; }
        .btn-unban { background: #ef4444; color: white; padding: 5px 10px; font-size: 12px; }
        .btn-unban:hover { background: #dc2626; }
        .cards { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-bottom: 24px; }
        .card { background: #1e293b; padding: 20px; border-radius: 10px; border: 1px solid #334155; }
        .card h3 { margin: 0 0 8px 0; font-size: 13px; color: #94a3b8; text-transform: uppercase; }
        .card .num { font-size: 32px; font-weight: bold; color: #f8fafc; }
        .chart-box { background: #1e293b; padding: 20px; border-radius: 10px; border: 1px solid #334155; margin-bottom: 24px; max-height: 280px; }
        table { width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 10px; overflow: hidden; }
        th, td { padding: 12px 14px; text-align: left; border-bottom: 1px solid #334155; font-size: 14px; }
        th { background: #020617; color: #94a3b8; text-transform: uppercase; font-size: 12px; }
        .badge { padding: 4px 8px; border-radius: 4px; font-size: 12px; font-weight: bold; }
        .banido { background: #7f1d1d; color: #fca5a5; }
        .desbloqueado { background: #14532d; color: #86efac; }
        .monitorizado { background: #1e3a8a; color: #93c5fd; }
        code { background: #0f172a; padding: 2px 6px; border-radius: 4px; color: #fbbf24; }
    </style>
</head>
<body>
    <div class="header">
        <h1> Honeypot Multi-Superfície — Painel SOC</h1>
        <div>
            <a href="/exportar" class="btn btn-csv"> Exportar Relatório (CSV)</a>
        </div>
    </div>

    <div class="cards">
        <div class="card">
            <h3>Total de Eventos</h3>
            <div class="num">{{ total_eventos }}</div>
        </div>
        <div class="card">
            <h3>IPs Atualmente Banidos</h3>
            <div class="num" style="color: #f87171;">{{ ips_banidos }}</div>
        </div>
        <div class="card">
            <h3>Credenciais Capturadas</h3>
            <div class="num" style="color: #fbbf24;">{{ total_creds }}</div>
        </div>
    </div>

    <div class="chart-box">
        <canvas id="graficoPortas" height="75"></canvas>
    </div>

    <table>
        <thead>
            <tr>
                <th>Data / Hora</th>
                <th>IP Atacante</th>
                <th>Porta</th>
                <th>Serviço</th>
                <th>Credenciais / Detalhe</th>
                <th>Estado</th>
                <th>Ação</th>
            </tr>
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
                    {% if row['estado'] == 'Banido' %}
                        <span class="badge banido">Banido</span>
                    {% elif row['estado'] == 'Desbloqueado' %}
                        <span class="badge desbloqueado">Desbloqueado</span>
                    {% else %}
                        <span class="badge monitorizado">{{ row['estado'] }}</span>
                    {% endif %}
                </td>
                <td>
                    {% if row['estado'] == 'Banido' %}
                    <form method="POST" action="/desbloquear/{{ row['ip_atacante'] }}" style="margin:0;">
                        <button type="submit" class="btn btn-unban">Desbloquear IP</button>
                    </form>
                    {% else %}
                        —
                    {% endif %}
                </td>
            </tr>
            {% endfor %}
        </tbody>
    </table>

    <script>
        const ctx = document.getElementById('graficoPortas').getContext('2d');
        new Chart(ctx, {
            type: 'bar',
            data: {
                labels: {{ labels_portas | tojson }},
                datasets: [{
                    label: 'Ataques Detetados por Porta',
                    data: {{ valores_portas | tojson }},
                    backgroundColor: ['#38bdf8', '#f59e0b', '#a855f7']
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { labels: { color: '#e2e8f0' } } },
                scales: {
                    y: { beginAtZero: true, ticks: { stepSize: 1, color: '#94a3b8' }, grid: { color: '#334155' } },
                    x: { ticks: { color: '#94a3b8' }, grid: { display: false } }
                }
            }
        });
    </script>
</body>
</html>
"""

def obter_ligacao():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn

@app.route("/")
def index():
    conn = obter_ligacao()
    registos = conn.execute("SELECT * FROM intrusoes ORDER BY id DESC LIMIT 50").fetchall()
    total_eventos = conn.execute("SELECT COUNT(*) FROM intrusoes").fetchone()[0]
    ips_banidos = conn.execute("SELECT COUNT(DISTINCT ip_atacante) FROM intrusoes WHERE estado = 'Banido'").fetchone()[0]
    total_creds = conn.execute("SELECT COUNT(*) FROM intrusoes WHERE credenciais LIKE '%:%'").fetchone()[0]

    contagem = conn.execute("SELECT porta, COUNT(*) as total FROM intrusoes GROUP BY porta ORDER BY porta").fetchall()
    conn.close()

    labels_portas = [f"Porta {c['porta']}" for c in contagem]
    valores_portas = [c["total"] for c in contagem]

    return render_template_string(
        HTML_DASHBOARD,
        registos=registos,
        total_eventos=total_eventos,
        ips_banidos=ips_banidos,
        total_creds=total_creds,
        labels_portas=labels_portas,
        valores_portas=valores_portas
    )

@app.route("/desbloquear/<ip>", methods=["POST"])
def desbloquear(ip):
    # Remove todas as regras de bloqueio para este IP no iptables
    while True:
        res = subprocess.run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"], capture_output=True)
        if res.returncode != 0:
            break

    conn = obter_ligacao()
    conn.execute("UPDATE intrusoes SET estado = 'Desbloqueado' WHERE ip_atacante = ? AND estado = 'Banido'", (ip,))
    conn.commit()
    conn.close()
    return redirect(url_for("index"))

@app.route("/exportar")
def exportar_csv():
    conn = obter_ligacao()
    registos = conn.execute("SELECT id, data_hora, ip_atacante, porta, servico, credenciais, estado FROM intrusoes ORDER BY id DESC").fetchall()
    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Data_Hora", "IP_Atacante", "Porta", "Servico", "Credenciais", "Estado"])
    for r in registos:
        writer.writerow(list(r))

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=relatorio_honeypot.csv"}
    )

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
