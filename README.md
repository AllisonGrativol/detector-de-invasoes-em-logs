# Detector de Invasões em Logs

![Detector de Invasões em Logs](assets/banner.svg)

<p align="center"><img src="assets/logo.svg" alt="Logotipo Detector de Invasões em Logs" width="120"></p>

Analisador defensivo de logs de autenticação para detectar força bruta, anomalias e indicadores de compromisso.

> **Status:** MVP funcional testado em 2026-12-17 — CLI em Python (só biblioteca padrão), 10 testes automatizados passando e modo `--exemplo` com log fictício embutido.

## ⚠️ Uso ético e autorizado (leia antes)

Esta é uma ferramenta **educacional e defensiva** de cibersegurança, **somente leitura**. Analise **somente** logs de sistemas seus ou com **autorização expressa e documentada** do responsável. Ela não altera o log, não bloqueia IPs, não acessa a rede e não coleta credenciais. Para estudar sem nenhum log real, use `--exemplo`.

## O que ela faz

- Lê um log local em texto ou `.gz`: `auth.log`/`syslog` (SSH/PAM) e access log estilo Apache/Nginx.
- Detecta, com severidade (ALTA/MÉDIA) e recomendação:
  - **força bruta**: falhas de login repetidas por IP e por usuário (limiar configurável com `--limiar`);
  - **sucesso após muitas falhas** do mesmo IP — possível comprometimento de conta;
  - **login/sessão como root** e **logins em horário incomum** (`--horario-incomum`, padrão 0–5h);
  - **enumeração de usuários** inexistentes e **varredura web** (muitos 404 do mesmo IP, `--limiar-404`).
- Mostra resumo (linhas, eventos, falhas, sucessos, HTTP/404) e os **IPs mais frequentes** (`--top`).
- Saída em **texto** ou **JSON** (`--formato`), com opção de salvar em arquivo (`--saida`).
- Modo **`--exemplo`**: analisa um log fictício embutido (IPs de documentação RFC 5737); `--salvar-exemplo ARQUIVO` grava esse log para você estudar o formato.

## Instalação

Requer apenas **Python 3.10+** — nenhuma dependência externa, nada para instalar com pip.

```bash
git clone https://github.com/AllisonGrativol/detector-de-invasoes-em-logs.git
cd detector-de-invasoes-em-logs
python3 src/main.py --help
```

## Uso

### 1. Exemplo fictício embutido (sem ler arquivo nenhum)

```bash
python3 src/main.py --exemplo
```

Saída real:

```text
[EXEMPLO — log fictício embutido, nenhum arquivo real foi lido]
Fonte: log fictício embutido
Linhas analisadas: 24 | eventos reconhecidos: 24
Falhas de login: 8 | logins bem-sucedidos: 3 | HTTP: 13 (404: 12)

IPs mais frequentes:
  203.0.113.77: 12 evento(s)
  198.51.100.23: 9 evento(s)
  192.0.2.10: 3 evento(s)

Achados (6):
  [ALTA] Login bem-sucedido de 'root' vindo do IP 198.51.100.23 após 8 falhas — possível comprometimento da conta.
      Recomendação: Trate como incidente: troque a senha, revogue chaves/sessões, revise o que foi feito na conta e preserve os logs.
  [MÉDIA] 8 falhas de login vindas do IP 198.51.100.23 (limiar: 5).
      Recomendação: Considere bloquear/limitar esse IP no firewall ou fail2ban, desativar login por senha no SSH e usar chaves + 2FA.
  [MÉDIA] 6 falhas de login contra o usuário 'root' (limiar: 5).
      Recomendação: Verifique se a conta é legítima, troque a senha por uma forte/única e ative autenticação em dois fatores.
  [MÉDIA] 1 login(s)/sessão(ões) como root (origem: 198.51.100.23).
      Recomendação: Prefira usuário comum + sudo; no SSH, avalie PermitRootLogin no/prohibit-password.
  [MÉDIA] 1 login(s) bem-sucedido(s) entre 00h e 05h: root@198.51.100.23 às 03h.
      Recomendação: Confirme se esses acessos foram seus/da equipe; se não, investigue como possível invasão.
  [MÉDIA] 12 respostas 404 para o IP 203.0.113.77 em 12 caminhos distintos (limiar: 10) — possível varredura de páginas sensíveis.
      Recomendação: Revise os caminhos pedidos, garanta que arquivos sensíveis não estejam expostos e considere limitar esse IP.
```

### 2. Analisar um log seu

```bash
python3 src/main.py /var/log/auth.log
python3 src/main.py /var/log/apache2/access.log.1.gz --limiar 3 --limiar-404 20
python3 src/main.py auth.log --formato json --saida relatorio.json
python3 src/main.py --salvar-exemplo exemplo.log   # grava o log fictício
```

> Dica: se o log do sistema pedir permissão de leitura, copie-o para sua pasta com a autorização do responsável — a ferramenta nunca pede sudo.

## Testes

10 testes com `unittest` (biblioteca padrão), **sem rede**, cobrindo parser SSH/Apache, regras de detecção, CLI, JSON, `.gz`, `--salvar-exemplo` e erros:

```bash
python3 -m unittest discover -s tests -v
# Ran 10 tests ... OK
```

## Limites honestos

- Reconhece padrões comuns de SSH/PAM e access log Apache/Nginx; formatos muito diferentes podem passar despercebidos (linhas não reconhecidas são ignoradas, e o resumo mostra quantos eventos foram reconhecidos).
- As regras são limiares simples sobre o arquivo inteiro, sem janela de tempo deslizante: um IP que falhou 5 vezes em um ano alerta igual a 5 vezes em um minuto.
- Horário incomum usa a hora escrita no log, sem fuso — ajuste `--horario-incomum` à sua rotina.
- "Nenhum achado" não prova que está tudo bem: log apagado/adulterado, ataque lento abaixo do limiar ou vetor sem log não aparecem aqui.
- Ela só relata e recomenda; bloquear IP, trocar senha e investigar é decisão sua.

## Estrutura

```text
.
├── assets/banner.svg
├── docs/architecture.md
├── src/main.py          # CLI completa (biblioteca padrão)
├── tests/test_main.py   # 10 testes, sem rede
├── PROMPT-MUSE.md
├── .gitignore
├── LICENSE
└── README.md
```

## Roadmap

- [x] Definir o menor caso de uso funcional
- [x] Implementar o núcleo com testes
- [x] Adicionar exemplo reproduzível de uso (modo `--exemplo`)
- [x] Revisar segurança, privacidade e limites (somente leitura)
- [ ] Janela de tempo deslizante para força bruta (ex.: 5 falhas em 10 min)
- [ ] Ler vários arquivos de log de uma vez (rotação completa)
- [ ] Publicar a primeira versão utilizável

## PROMPT PARA COLOCAR NO MUSE

Copie o texto abaixo e cole no Muse para ele instalar, implementar, testar e deixar esta ferramenta funcionando no seu computador:

```text
Muse, instale e deixe funcionando neste computador a ferramenta Detector de Invasões em Logs.

Repositório: https://github.com/AllisonGrativol/detector-de-invasoes-em-logs
O que ela é: Analisador defensivo de logs de autenticação para detectar força bruta, anomalias e indicadores de compromisso.
Topics do projeto: python, cybersecurity, log-analysis, detection, blue-team, educacao

Faça tudo, nesta ordem, sem pular etapa:

1. ANALISE O REPOSITÓRIO INTEIRO antes de programar: README.md, docs/architecture.md, descrição, topics e estrutura de pastas. Entenda qual é a ferramenta, para quem ela serve e qual é o menor funcionamento real e útil dela. Se algo estiver ambíguo, escolha a opção mais simples e segura e me diga o que escolheu.

2. IMPLEMENTE O CÓDIGO COMPLETO E FUNCIONAL dentro de src/, certinho e organizado: ponto de entrada claro (ex.: src/main.py ou CLI equivalente), código limpo e comentado em português onde ajudar, mensagens de erro claras, sem senha/token/dado pessoal no código, e requirements.txt ou pyproject.toml quando houver dependências (prefira biblioteca padrão e ferramentas gratuitas). Nada de código de mentira, função vazia ou "TODO" no caminho principal.

3. CRIE TESTES em tests/ cobrindo o caminho principal e os erros mais comuns, e RODE os testes até todos passarem. Se um teste falhar, corrija o código, não o teste só para passar.

4. INSTALE A FERRAMENTA NESTE COMPUTADOR: baixe/clone o repositório, instale as dependências, configure o que for preciso e deixe um comando ou atalho pronto para eu usar. Peça minha confirmação antes de instalar algo fora da pasta do projeto ou que peça permissão de administrador, e não apague meus arquivos.

5. DOCUMENTE INSTALAÇÃO E USO passo a passo no README, em português brasileiro simples, com exemplos reais de comando (entrada e saída esperada), para qualquer pessoa saber utilizar a ferramenta certinho sem precisar adivinhar nada. Atualize o README somente com o que foi realmente implementado e testado — nunca apresente como pronto algo que não funciona.

6. ORGANIZE AS IMAGENS: mantenha o banner em assets/banner.svg referenciado no topo do README e, quando fizer sentido, adicione diagrama ou imagem de exemplo em assets/ explicando o fluxo da ferramenta. Deixe a estrutura profissional: README, PROMPT-MUSE.md, docs/architecture.md, LICENSE, .gitignore, src/, tests/ e assets/.

SEGURANÇA E ÉTICA: esta é uma ferramenta educacional/defensiva. Ela só pode ser usada em sistemas próprios, laboratório local ou alvos com autorização expressa e escopo documentado. Não implemente função para invadir, danificar, roubar dados ou burlar proteção de terceiros; inclua esse aviso no README e, quando fizer sentido, uma confirmação de autorização antes de executar.

7. VERIFIQUE EXECUTANDO DE VERDADE: rode a ferramenta com um exemplo real, mostre a saída, rode os testes de novo e só considere pronto quando funcionar. No final, me entregue um resumo curto: o que a ferramenta faz, onde ficou instalada, o comando para usar, o que foi testado e passou, e como desinstalar se eu quiser.

Meta: sair de repositório só organizado para ferramenta nota 10 — funcionando, testada, documentada e bonita.

AUTONOMIA TOTAL (prompt único): este é um super prompt de ponta a ponta — eu mando uma vez só e você faz tudo lá dentro, sem eu precisar mandar vários comandos depois. Não pare no meio, não faça perguntas desnecessárias e decida sozinho todos os detalhes razoáveis (estrutura, nomes de arquivos, biblioteca gratuita, formato de saída). Só pare e me pergunte se houver bloqueio real de permissão/segurança ou uma decisão que só eu posso tomar. Se uma etapa falhar, tente outra forma segura antes de desistir, e continue até a ferramenta estar funcionando e testada.
```

## Licença

MIT. Consulte `LICENSE`.
