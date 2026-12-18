# Arquitetura — Detector de Invasões em Logs

## Visão geral

Analisador defensivo de logs de autenticação para detectar força bruta,
anomalias e indicadores de compromisso. MVP funcional em um único arquivo
`src/main.py`, somente biblioteca padrão do Python 3.10+ (testado em
2026-12-17), somente leitura e sem rede.

## Componentes

- **Entrada**: `argparse` em português; arquivo de log (texto ou `.gz`) ou
  `--exemplo` (log fictício embutido, IPs de documentação RFC 5737);
  `--salvar-exemplo` grava esse log. Limiares configuráveis: `--limiar`
  (falhas de login), `--limiar-404` (varredura web) e `--horario-incomum`.
- **Parser**: `analisar_linha()` classifica cada linha em evento
  (`falha_login`, `sucesso_login`, `usuario_invalido`, `sessao_root`,
  `http`) com IP validado via `ipaddress`, usuário, hora e caminho/status.
  Formatos: SSH (`Failed/Accepted password|publickey`, `Invalid user`),
  PAM (`authentication failure; rhost=... user=...`), sessão root e access
  log estilo Apache/Nginx. Horas de syslog, ISO e Apache.
- **Regras**: `analisar()` agrega contadores por IP/usuário e gera achados
  com severidade (`alta`/`media`) e recomendação: força bruta por IP e por
  usuário, sucesso após muitas falhas, login root, horário incomum,
  enumeração de usuários e varredura web por 404. Também resume totais e
  IPs mais frequentes.
- **Saída**: `formatar()` gera texto legível ou JSON estruturado;
  `--saida` grava o relatório em arquivo.

## Fluxo

```text
arquivo (.log/.gz) ou --exemplo -> parser linha a linha -> eventos
  -> contadores por IP/usuário -> regras com limiares -> achados
  -> texto/JSON (+ arquivo opcional)
```

## Limites

Limiares sobre o arquivo inteiro, sem janela de tempo deslizante; formatos
fora dos padrões conhecidos são ignorados (contados como não reconhecidos).
Ver "Limites honestos" no README.

## Princípios

- Menor fluxo completo, testável sem rede e sem log real (modo `--exemplo`).
- Somente leitura: nada é alterado, bloqueado ou enviado a terceiros.
- Falhar com mensagem clara em português (código de saída 2).
