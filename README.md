# Honeypot Multi-Superfície com Defesa Ativa

**Instituição:** Instituto Superior de Tecnologias Avançadas de Lisboa  
**Disciplina:** Projeto Final de Cibersegurança  
**Autor:** Mabila Mateus  
**Ano Letivo:** 2026/27

> **Aviso:** projeto académico para ambiente de laboratório isolado. Usa-o apenas em redes e sistemas que te pertencem ou que estás autorizada a testar, e não o exponhas à Internet sem perceberes os riscos.

## Objetivo do Projeto

Desenvolver e implementar um **honeypot de defesa ativa** em Linux (Ubuntu). Ao contrário de um honeypot tradicional, que apenas regista intrusões de forma passiva, este sistema reage de forma autónoma: simula serviços vulneráveis (FTP, SSH e HTTP), captura as credenciais usadas pelos atacantes, alerta o administrador em tempo real via Discord, bloqueia o atacante com o `iptables` e disponibiliza um painel web (mini-SOC) para monitorização.

O projeto começou como um protótipo de baixa interação (banners falsos e bloqueio imediato) e evoluiu para uma arquitetura de **média interação** com base de dados e painel de monitorização.

## Arquitetura e Ambiente de Laboratório

O projeto foi desenvolvido num laboratório virtualizado com **VMware Workstation** e rede NAT.

* **Servidor (honeypot):** Ubuntu Server, com dois serviços `systemd` independentes (`honeypot` e `honeypot-dashboard`) e `iptables` para os bloqueios.
* **Atacante:** Kali Linux, para simular reconhecimento (Nmap) e força bruta (Hydra).
* **Anfitrião:** o PC do utilizador, que acede ao painel.

```
Kali (atacante) --> Ubuntu: honeypot.py (21/22/80) --> SQLite <-- dashboard.py (5000) <-- Browser
                                  |
                                  +--> iptables (bloqueio)
                                  +--> Discord (alertas)
```

## Funcionalidades

| Componente | Descrição |
|---|---|
| Monitorização multi-porta | Escuta concorrente (threads) nas portas 21 (FTP), 22 (SSH) e 80 (HTTP) |
| Engano de reconhecimento | Banners forjados (vsFTPd 3.0.3, OpenSSH 8.2p1, Apache 2.4.41) que enganam o Nmap |
| Média interação | FTP com fluxo USER/PASS e portal de login HTTP falso, que capturam credenciais; o SSH regista o banner do cliente |
| Sondagem HTTP | Pedidos a caminhos como `/.env` ou `/wp-login.php` ficam registados como "HTTP (Scan)" |
| Base de dados | SQLite com data/hora, IP, porta, serviço, credenciais/detalhe e estado do bloqueio |
| Alertas em tempo real | Discord via webhook, com limite de frequência por IP para evitar spam |
| Defesa ativa | Bloqueio automático com `iptables` ao fim de N eventos numa janela de tempo (por omissão, 3 em 60 s; com 1 o bloqueio é imediato) |
| IPs permitidos | O servidor, o anfitrião e o gateway nunca são bloqueados |
| Persistência | Os bloqueios ativos são reaplicados ao arrancar o serviço |
| Painel SOC (Flask, porta 5000) | Métricas, gráfico por porta, IPs banidos, top 5 de credenciais, desbloqueio com um clique e exportação CSV |
| Autenticação do painel | Opcional, por variável de ambiente |

## Instalação (Ubuntu)

```bash
sudo apt update && sudo apt install -y python3 python3-flask iptables
sudo mkdir -p /home/mabila-honeypot
sudo cp honeypot.py dashboard.py /home/mabila-honeypot/
sudo cp systemd/*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now honeypot honeypot-dashboard
```

Se o `sshd` real estiver na porta 22, passa-o para outra porta (por exemplo, 2222), porque o honeypot precisa dela.

## Configuração

| Opção | Onde | Descrição |
|---|---|---|
| `DISCORD_URL` | variável de ambiente (`sudo systemctl edit honeypot`) | Webhook do Discord. **Nunca o coloques no repositório.** |
| `DASH_USER` / `DASH_PASS` | variável de ambiente (`sudo systemctl edit honeypot-dashboard`) | Autenticação do painel (sem `DASH_PASS`, o painel fica aberto à rede) |
| `IPS_PERMITIDOS` | `honeypot.py` | IPs que nunca são bloqueados (servidor, anfitrião, gateway); não incluir o atacante |
| `TENTATIVAS_ATE_BAN` / `JANELA_SEGUNDOS` | `honeypot.py` | Eventos necessários e janela de tempo |
| `COOLDOWN_DISCORD` | `honeypot.py` | Intervalo mínimo entre alertas do mesmo IP |

## Utilização

* Painel: `http://<IP-do-servidor>:5000`
* Log em tempo real: `journalctl -u honeypot -f`
* Regras ativas: `sudo iptables -L INPUT -n`
* Desbloquear um IP: botão no painel, ou `sudo iptables -D INPUT -s <IP> -j DROP`

## Como Testar

Todos os testes são feitos a partir do Kali contra o servidor Ubuntu. Depois de cada desbloqueio, espera 60 segundos para o contador de tentativas zerar.

| # | Teste | Resultado esperado |
|---|---|---|
| 1 | `curl http://[IP]/` (visita ao portal falso) | Evento registado, sem bloqueio |
| 2 | 3 pedidos `curl -d "username=...&password=..." http://[IP]/login` | Credenciais capturadas, bloqueio ao 3.º evento, alerta no Discord |
| 3 | Desbloqueio no painel | Regra removida, ligação restabelecida |
| 4 | FTP manual com `nc` | Credenciais registadas, sem bloqueio |
| 5 | `hydra -l admin -P pass.txt ftp://[IP] -t 4` | Várias credenciais capturadas, bloqueio, alerta |
| 6 | 3 ligações `ssh admin@[IP]` | Banner do cliente registado, bloqueio ao 3.º evento |
| 7 | `nmap -sT -sV -p 21,22,80 [IP]` e `sudo nmap -sS -p 21,22,80 [IP]` | O primeiro deteta e bloqueia; o scan SYN não é detetado |
| 8 | Submissão a partir do anfitrião | Estado "Permitido", sem bloqueio |
| 9 | `sudo iptables -F INPUT` e reinício do serviço | Bloqueios restaurados a partir da base de dados |
| 10 | Exportação CSV no painel | Ficheiro completo e legível |

## Dificuldades Encontradas e Soluções

* **Transição de comunicação:** inicialmente considerou-se a API do Telegram para os alertas, mas optou-se pelos Webhooks do Discord, pela maior simplicidade de integração e menor latência.
* **Bloqueio inadvertido do anfitrião:** nos primeiros testes, o IP do anfitrião (Windows) foi bloqueado pela firewall, cortando o acesso. A solução foi usar uma VM dedicada aos ataques (Kali) e, na versão atual, uma lista de IPs permitidos que nunca são bloqueados.
* **Concorrência de portas:** o script inicial parava na primeira ligação (SSH). A arquitetura foi redesenhada com *threads*, para que cada serviço corra de forma independente.
* **Bloqueio imediato nos testes:** a defesa ativa bloqueava o Kali no primeiro pedido, impedindo testes mais longos. Passou a bloquear ao fim de N eventos numa janela de tempo, e foi criado o desbloqueio rápido no painel.
* **Endereçamento em rede NAT:** a variação dos IPs atribuídos por DHCP e a separação em dois serviços `systemd` exigiram validar os endereços antes de cada sessão de testes.
* **Regras perdidas no reinício:** as regras do `iptables` desaparecem quando o sistema reinicia; o honeypot reaplica agora os bloqueios guardados na base de dados.

## Limitações Conhecidas

* Um scan SYN (`nmap -sS`) não completa a ligação TCP e, por isso, não é detetado.
* O SSH regista apenas o banner do cliente, não as credenciais.
* O painel usa o servidor de desenvolvimento do Flask, adequado a laboratório e não a produção.

## Estrutura do Repositório

```
honeypot.py                  # honeypot multi-porta com defesa ativa
dashboard.py                 # painel SOC (Flask)
systemd/                     # exemplos dos serviços systemd
requirements.txt
.gitignore                   # impede o envio de bases de dados, logs e segredos
Captura de ecrã 2026-11-12 003503.png   # serviço systemd do protótipo inicial
```

## Conclusão

O projeto demonstrou que passar de uma postura passiva para uma **defesa ativa** reduz a janela de oportunidade de um atacante. A deteção em tempo real, a captura de credenciais, o registo estruturado em SQLite e a automação da firewall permitiram neutralizar ferramentas de reconhecimento e de força bruta, e o painel SOC dá ao administrador visibilidade e controlo sobre os incidentes.
