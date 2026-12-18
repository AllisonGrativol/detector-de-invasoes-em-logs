#!/usr/bin/env python3
"""Detector de Invasões em Logs — ferramenta educacional e defensiva.

Analisa um arquivo de log LOCAL (auth.log, syslog ou access log estilo
Apache/Nginx) e aponta sinais clássicos de ataque: falhas de login repetidas
(possível força bruta), login bem-sucedido depois de muitas falhas, login como
root, acessos em horário incomum e varredura web (muitos erros 404).

USO ÉTICO OBRIGATÓRIO: analise somente logs de sistemas seus ou com
autorização expressa e documentada do responsável. A ferramenta é somente
leitura: ela não altera o log, não bloqueia ninguém, não acessa a rede e não
coleta credenciais. Para estudar sem nenhum log real, use ``--exemplo``, que
analisa um log fictício embutido (IPs de documentação, RFC 5737).

Somente biblioteca padrão do Python 3.10+. Nenhuma dependência externa.
"""

from __future__ import annotations

import argparse
import gzip
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

AVISO_ETICO = (
    "USO ÉTICO: esta ferramenta é educacional e defensiva, somente leitura. "
    "Analise SOMENTE logs de sistemas seus ou com autorização expressa e "
    "documentada do responsável. Ela não bloqueia IPs nem altera o sistema."
)

# Log fictício do modo --exemplo: força bruta seguida de login root às 3h e
# varredura web com 404. IPs das faixas de documentação (nunca são reais).
LOG_EXEMPLO = """\
Dec 17 09:12:01 servidor sshd[101]: Accepted password for alisson from 192.0.2.10 port 51022 ssh2
Dec 17 09:15:44 servidor sshd[102]: Accepted publickey for alisson from 192.0.2.10 port 51030 ssh2
Dec 17 03:01:10 servidor sshd[201]: Failed password for invalid user admin from 198.51.100.23 port 40001 ssh2
Dec 17 03:01:14 servidor sshd[202]: Failed password for invalid user admin from 198.51.100.23 port 40002 ssh2
Dec 17 03:01:19 servidor sshd[203]: Failed password for root from 198.51.100.23 port 40003 ssh2
Dec 17 03:01:25 servidor sshd[204]: Failed password for root from 198.51.100.23 port 40004 ssh2
Dec 17 03:01:31 servidor sshd[205]: Failed password for root from 198.51.100.23 port 40005 ssh2
Dec 17 03:01:37 servidor sshd[206]: Failed password for root from 198.51.100.23 port 40006 ssh2
Dec 17 03:01:43 servidor sshd[207]: Failed password for root from 198.51.100.23 port 40007 ssh2
Dec 17 03:01:49 servidor sshd[208]: Failed password for root from 198.51.100.23 port 40008 ssh2
Dec 17 03:02:02 servidor sshd[209]: Accepted password for root from 198.51.100.23 port 40009 ssh2
203.0.113.77 - - [17/Dec/2026:03:05:01 -0300] "GET /.env HTTP/1.1" 404 153
203.0.113.77 - - [17/Dec/2026:03:05:02 -0300] "GET /wp-admin HTTP/1.1" 404 153
203.0.113.77 - - [17/Dec/2026:03:05:03 -0300] "GET /phpmyadmin HTTP/1.1" 404 153
203.0.113.77 - - [17/Dec/2026:03:05:04 -0300] "GET /backup.zip HTTP/1.1" 404 153
203.0.113.77 - - [17/Dec/2026:03:05:05 -0300] "GET /config.php HTTP/1.1" 404 153
203.0.113.77 - - [17/Dec/2026:03:05:06 -0300] "GET /.git/config HTTP/1.1" 404 153
203.0.113.77 - - [17/Dec/2026:03:05:07 -0300] "GET /admin HTTP/1.1" 404 153
203.0.113.77 - - [17/Dec/2026:03:05:08 -0300] "GET /login HTTP/1.1" 404 153
203.0.113.77 - - [17/Dec/2026:03:05:09 -0300] "GET /shell.php HTTP/1.1" 404 153
203.0.113.77 - - [17/Dec/2026:03:05:10 -0300] "GET /xmlrpc.php HTTP/1.1" 404 153
203.0.113.77 - - [17/Dec/2026:03:05:11 -0300] "GET /painel HTTP/1.1" 404 153
203.0.113.77 - - [17/Dec/2026:03:05:12 -0300] "GET /teste HTTP/1.1" 404 153
192.0.2.10 - - [17/Dec/2026:09:20:00 -0300] "GET / HTTP/1.1" 200 1024
"""

# --- Expressões regulares dos formatos reconhecidos -------------------------
_RE_FALHA_SSH = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)"
)
_RE_USUARIO_INVALIDO = re.compile(r"Invalid user (\S+) from (\S+)")
_RE_SUCESSO_SSH = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) for (\S+) from (\S+)"
)
_RE_SESSAO_ROOT = re.compile(r"session opened for user root\b")
_RE_FALHA_PAM = re.compile(r"authentication failure;.*?(?:rhost=(\S+))?.*?(?:user=(\S+))?\s*$")
_RE_APACHE = re.compile(
    r'^(\S+) \S+ \S+ \[[^\]]*?:(\d{2}):\d{2}:\d{2}[^\]]*\] '
    r'"[A-Z]+ ([^"\s]+)[^"]*" (\d{3})\b'
)
_RE_HORA_SYSLOG = re.compile(r"^[A-Z][a-z]{2}\s+\d+\s+(\d{2}):\d{2}:\d{2}")
_RE_HORA_ISO = re.compile(r"\d{4}-\d{2}-\d{2}[T ](\d{2}):\d{2}:\d{2}")
_RE_IP_GENERICO = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _ip_valido(texto: str | None) -> str | None:
    """Retorna o IP normalizado, ou None se o texto não for um IP válido."""
    if not texto:
        return None
    try:
        return str(ipaddress.ip_address(texto.strip()))
    except ValueError:
        return None


def _hora_da_linha(linha: str) -> int | None:
    """Extrai a hora (0-23) de formatos syslog ou ISO, se houver."""
    for regex in (_RE_HORA_SYSLOG, _RE_HORA_ISO):
        m = regex.search(linha)
        if m:
            hora = int(m.group(1))
            return hora if 0 <= hora <= 23 else None
    return None


def analisar_linha(linha: str) -> dict | None:
    """Classifica uma linha de log. Retorna um evento ou None.

    Evento: {tipo, ip, usuario, hora, caminho, status}. Tipos: falha_login,
    sucesso_login, usuario_invalido, sessao_root, http.
    """
    linha = linha.strip()
    if not linha:
        return None
    hora = _hora_da_linha(linha)

    m = _RE_APACHE.match(linha)
    if m:
        return {"tipo": "http", "ip": _ip_valido(m.group(1)), "usuario": None,
                "hora": int(m.group(2)), "caminho": m.group(3),
                "status": int(m.group(4))}

    m = _RE_FALHA_SSH.search(linha)
    if m:
        return {"tipo": "falha_login", "ip": _ip_valido(m.group(2)),
                "usuario": m.group(1), "hora": hora,
                "caminho": None, "status": None}

    m = _RE_SUCESSO_SSH.search(linha)
    if m:
        return {"tipo": "sucesso_login", "ip": _ip_valido(m.group(2)),
                "usuario": m.group(1), "hora": hora,
                "caminho": None, "status": None}

    m = _RE_USUARIO_INVALIDO.search(linha)
    if m:
        return {"tipo": "usuario_invalido", "ip": _ip_valido(m.group(2)),
                "usuario": m.group(1), "hora": hora,
                "caminho": None, "status": None}

    if "authentication failure" in linha:
        ip_m = re.search(r"rhost=(\S+)", linha)
        user_m = re.search(r"\buser=(\S+)", linha)
        return {"tipo": "falha_login",
                "ip": _ip_valido(ip_m.group(1)) if ip_m else None,
                "usuario": user_m.group(1) if user_m else None,
                "hora": hora, "caminho": None, "status": None}

    if _RE_SESSAO_ROOT.search(linha):
        ip_m = _RE_IP_GENERICO.search(linha)
        return {"tipo": "sessao_root",
                "ip": _ip_valido(ip_m.group(0)) if ip_m else None,
                "usuario": "root", "hora": hora,
                "caminho": None, "status": None}
    return None


def _achado(severidade: str, tipo: str, descricao: str,
            recomendacao: str) -> dict:
    return {"severidade": severidade, "tipo": tipo, "descricao": descricao,
            "recomendacao": recomendacao}


def analisar(eventos: list[dict], total_linhas: int, limiar: int = 5,
             limiar_404: int = 10, hora_inicio: int = 0,
             hora_fim: int = 5, top: int = 5) -> dict:
    """Aplica as regras de detecção sobre os eventos já classificados."""
    falhas = [e for e in eventos if e["tipo"] in ("falha_login", "usuario_invalido")]
    sucessos = [e for e in eventos if e["tipo"] == "sucesso_login"]
    http = [e for e in eventos if e["tipo"] == "http"]
    erros_404 = [e for e in http if e["status"] == 404]

    falhas_por_ip = Counter(e["ip"] for e in falhas if e["ip"])
    falhas_por_usuario = Counter(e["usuario"] for e in falhas if e["usuario"])
    achados: list[dict] = []

    # 1) Força bruta: muitas falhas do mesmo IP.
    for ip, qtd in falhas_por_ip.most_common():
        if qtd >= limiar:
            sev = "alta" if qtd >= 2 * limiar else "media"
            achados.append(_achado(
                sev, "forca_bruta_ip",
                f"{qtd} falhas de login vindas do IP {ip} (limiar: {limiar}).",
                "Considere bloquear/limitar esse IP no firewall ou fail2ban, "
                "desativar login por senha no SSH e usar chaves + 2FA."))
    # 2) Muitas falhas contra a mesma conta.
    for usuario, qtd in falhas_por_usuario.most_common():
        if qtd >= limiar:
            sev = "alta" if qtd >= 2 * limiar else "media"
            achados.append(_achado(
                sev, "forca_bruta_usuario",
                f"{qtd} falhas de login contra o usuário '{usuario}' "
                f"(limiar: {limiar}).",
                "Verifique se a conta é legítima, troque a senha por uma "
                "forte/única e ative autenticação em dois fatores."))
    # 3) Sucesso depois de muitas falhas do mesmo IP: possível invasão.
    for e in sucessos:
        if e["ip"] and falhas_por_ip.get(e["ip"], 0) >= limiar:
            achados.append(_achado(
                "alta", "sucesso_apos_falhas",
                f"Login bem-sucedido de '{e['usuario']}' vindo do IP {e['ip']} "
                f"após {falhas_por_ip[e['ip']]} falhas — possível "
                "comprometimento da conta.",
                "Trate como incidente: troque a senha, revogue chaves/sessões, "
                "revise o que foi feito na conta e preserve os logs."))
    # 4) Login/sessão como root.
    roots = [e for e in sucessos if e["usuario"] == "root"] + \
            [e for e in eventos if e["tipo"] == "sessao_root"]
    if roots:
        origens = sorted({e["ip"] for e in roots if e["ip"]}) or ["origem local/desconhecida"]
        achados.append(_achado(
            "media", "login_root",
            f"{len(roots)} login(s)/sessão(ões) como root "
            f"(origem: {', '.join(origens)}).",
            "Prefira usuário comum + sudo; no SSH, avalie "
            "PermitRootLogin no/prohibit-password."))
    # 5) Logins bem-sucedidos em horário incomum.
    incomuns = [e for e in sucessos
                if e["hora"] is not None and hora_inicio <= e["hora"] < hora_fim]
    if incomuns:
        detalhes = ", ".join(
            f"{e['usuario']}@{e['ip'] or '?'} às {e['hora']:02d}h"
            for e in incomuns[:5])
        achados.append(_achado(
            "media", "horario_incomum",
            f"{len(incomuns)} login(s) bem-sucedido(s) entre "
            f"{hora_inicio:02d}h e {hora_fim:02d}h: {detalhes}.",
            "Confirme se esses acessos foram seus/da equipe; se não, "
            "investigue como possível invasão."))
    # 6) Enumeração de usuários: muitos usuários inválidos do mesmo IP.
    invalidos_por_ip: dict[str, set] = defaultdict(set)
    for e in eventos:
        if e["tipo"] == "usuario_invalido" and e["ip"]:
            invalidos_por_ip[e["ip"]].add(e["usuario"])
    for ip, usuarios in sorted(invalidos_por_ip.items()):
        if len(usuarios) >= 3:
            achados.append(_achado(
                "media", "enumeracao_usuarios",
                f"IP {ip} tentou {len(usuarios)} usuários inexistentes "
                f"({', '.join(sorted(usuarios)[:5])}).",
                "Padrão típico de varredura; limite tentativas e monitore."))
    # 7) Varredura web: muitos 404 do mesmo IP.
    qtd_404 = Counter(e["ip"] for e in erros_404 if e["ip"])
    caminhos_404: dict[str, set] = defaultdict(set)
    for e in erros_404:
        if e["ip"]:
            caminhos_404[e["ip"]].add(e["caminho"])
    for ip, qtd in qtd_404.most_common():
        if qtd >= limiar_404:
            achados.append(_achado(
                "media", "varredura_web_404",
                f"{qtd} respostas 404 para o IP {ip} em "
                f"{len(caminhos_404[ip])} caminhos distintos "
                f"(limiar: {limiar_404}) — possível varredura de páginas "
                "sensíveis.",
                "Revise os caminhos pedidos, garanta que arquivos sensíveis "
                "não estejam expostos e considere limitar esse IP."))

    ordem = {"alta": 0, "media": 1, "baixa": 2}
    achados.sort(key=lambda a: ordem[a["severidade"]])
    ips_mais_frequentes = Counter(e["ip"] for e in eventos if e["ip"])

    return {
        "resumo": {
            "linhas_analisadas": total_linhas,
            "eventos_reconhecidos": len(eventos),
            "falhas_login": len(falhas),
            "logins_bem_sucedidos": len(sucessos),
            "requisicoes_http": len(http),
            "erros_404": len(erros_404),
            "achados": len(achados),
        },
        "ips_mais_frequentes": [
            {"ip": ip, "eventos": qtd}
            for ip, qtd in ips_mais_frequentes.most_common(top)
        ],
        "achados": achados,
    }


def ler_log(caminho: str | Path) -> list[str]:
    """Lê o log (texto ou .gz) sem alterá-lo. Erros viram ValueError/OSError."""
    caminho = Path(caminho)
    if not caminho.exists():
        raise ValueError(f"arquivo de log não encontrado: {caminho}")
    if caminho.is_dir():
        raise ValueError(f"'{caminho}' é uma pasta, não um arquivo de log.")
    if caminho.suffix == ".gz":
        with gzip.open(caminho, "rt", encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()
    return caminho.read_text(encoding="utf-8", errors="replace").splitlines()


def formatar(resultado: dict, formato: str, fonte: str, exemplo: bool) -> str:
    """Formata o relatório em texto legível ou JSON."""
    if formato == "json":
        return json.dumps({"fonte": fonte, "exemplo_ficticio": exemplo,
                           **resultado}, ensure_ascii=False, indent=2)
    r = resultado["resumo"]
    linhas = []
    if exemplo:
        linhas.append("[EXEMPLO — log fictício embutido, nenhum arquivo real "
                      "foi lido]")
    linhas += [
        f"Fonte: {fonte}",
        f"Linhas analisadas: {r['linhas_analisadas']} | eventos "
        f"reconhecidos: {r['eventos_reconhecidos']}",
        f"Falhas de login: {r['falhas_login']} | logins bem-sucedidos: "
        f"{r['logins_bem_sucedidos']} | HTTP: {r['requisicoes_http']} "
        f"(404: {r['erros_404']})",
        "",
        "IPs mais frequentes:",
    ]
    if resultado["ips_mais_frequentes"]:
        linhas += [f"  {i['ip']}: {i['eventos']} evento(s)"
                   for i in resultado["ips_mais_frequentes"]]
    else:
        linhas.append("  (nenhum IP reconhecido)")
    linhas += ["", f"Achados ({r['achados']}):"]
    if not resultado["achados"]:
        linhas.append("  Nenhum padrão suspeito acima dos limiares. "
                      "Isso não garante que está tudo bem — veja os limites "
                      "no README.")
    for a in resultado["achados"]:
        rotulo = {"alta": "ALTA", "media": "MÉDIA", "baixa": "BAIXA"}[a["severidade"]]
        linhas.append(f"  [{rotulo}] {a['descricao']}")
        linhas.append(f"      Recomendação: {a['recomendacao']}")
    return "\n".join(linhas)


def _inteiro_positivo(valor: str) -> int:
    numero = int(valor)
    if numero < 1:
        raise argparse.ArgumentTypeError("deve ser um inteiro maior que zero")
    return numero


def criar_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="detector-de-invasoes-em-logs",
        description=(
            "Analisa um log local (auth.log/syslog/Apache) e detecta força "
            "bruta, login root, horários incomuns e varredura web (404). "
            "Ferramenta educacional e defensiva, somente leitura."),
        epilog=AVISO_ETICO + " Para estudar sem log real, use --exemplo.",
    )
    parser.add_argument("arquivo", nargs="?", metavar="ARQUIVO",
                        help="arquivo de log a analisar (texto ou .gz); "
                             "omitir só com --exemplo")
    parser.add_argument("--exemplo", action="store_true",
                        help="analisa o log fictício embutido (sem ler "
                             "arquivo nenhum), para estudar/demonstrar")
    parser.add_argument("--salvar-exemplo", metavar="ARQUIVO",
                        help="grava o log fictício embutido neste arquivo e sai")
    parser.add_argument("--limiar", type=_inteiro_positivo, default=5,
                        metavar="N",
                        help="falhas de login para alertar força bruta "
                             "(padrão: 5)")
    parser.add_argument("--limiar-404", type=_inteiro_positivo, default=10,
                        dest="limiar_404", metavar="N",
                        help="erros 404 do mesmo IP para alertar varredura "
                             "(padrão: 10)")
    parser.add_argument("--horario-incomum", default="0-5", metavar="INICIO-FIM",
                        help="faixa de horário incomum, ex.: 0-5 = da "
                             "meia-noite às 5h (padrão: 0-5)")
    parser.add_argument("--top", type=_inteiro_positivo, default=5, metavar="N",
                        help="quantos IPs mais frequentes mostrar (padrão: 5)")
    parser.add_argument("--formato", choices=["texto", "json"], default="texto",
                        help="formato da saída (padrão: texto)")
    parser.add_argument("--saida", metavar="ARQUIVO",
                        help="salva o relatório neste arquivo também")
    return parser


def _parse_horario(texto: str) -> tuple[int, int]:
    m = re.fullmatch(r"(\d{1,2})-(\d{1,2})", texto.strip())
    if not m:
        raise ValueError(f"horário incomum inválido: {texto!r}. Use ex.: 0-5")
    inicio, fim = int(m.group(1)), int(m.group(2))
    if not (0 <= inicio < fim <= 24):
        raise ValueError("horário incomum deve ser INICIO-FIM com "
                         "0 <= INICIO < FIM <= 24, ex.: 0-5")
    return inicio, fim


def main(argv: list[str] | None = None) -> int:
    parser = criar_parser()
    args = parser.parse_args(argv)
    try:
        hora_inicio, hora_fim = _parse_horario(args.horario_incomum)
        if args.salvar_exemplo:
            Path(args.salvar_exemplo).write_text(LOG_EXEMPLO, encoding="utf-8")
            print(f"Log fictício gravado em {args.salvar_exemplo} "
                  f"({len(LOG_EXEMPLO.splitlines())} linhas).")
            return 0
        if args.exemplo and args.arquivo:
            raise ValueError("use --exemplo OU um arquivo de log, não os dois.")
        if not args.exemplo and not args.arquivo:
            raise ValueError("informe o arquivo de log ou use --exemplo "
                             "para analisar o log fictício embutido.")
        if args.exemplo:
            linhas, fonte = LOG_EXEMPLO.splitlines(), "log fictício embutido"
        else:
            linhas, fonte = ler_log(args.arquivo), str(args.arquivo)
    except (ValueError, OSError) as erro:
        print(f"Erro: {erro}", file=sys.stderr)
        print(AVISO_ETICO, file=sys.stderr)
        return 2

    eventos = [e for e in (analisar_linha(l) for l in linhas) if e]
    resultado = analisar(eventos, len(linhas), limiar=args.limiar,
                         limiar_404=args.limiar_404, hora_inicio=hora_inicio,
                         hora_fim=hora_fim, top=args.top)
    texto = formatar(resultado, args.formato, fonte, args.exemplo)
    print(texto)
    if args.saida:
        try:
            Path(args.saida).write_text(texto + "\n", encoding="utf-8")
        except OSError as erro:
            print(f"Erro ao salvar em {args.saida}: {erro}", file=sys.stderr)
            return 2
        print(f"Relatório salvo em {args.saida}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
