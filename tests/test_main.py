"""Testes do Detector de Invasões em Logs — sem rede, só dados fictícios."""

import contextlib
import gzip
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path

CAMINHO = Path(__file__).resolve().parents[1] / "src" / "main.py"
spec = importlib.util.spec_from_file_location("detector_main", CAMINHO)
main_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(main_mod)


def rodar(argv):
    saida, erros = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(saida), contextlib.redirect_stderr(erros):
        codigo = main_mod.main(argv)
    return codigo, saida.getvalue(), erros.getvalue()


class TestAnalisarLinha(unittest.TestCase):
    def test_falha_e_sucesso_ssh(self):
        falha = main_mod.analisar_linha(
            "Dec 17 03:01:10 srv sshd[1]: Failed password for invalid user "
            "admin from 198.51.100.23 port 40001 ssh2")
        self.assertEqual(falha["tipo"], "falha_login")
        self.assertEqual((falha["usuario"], falha["ip"], falha["hora"]),
                         ("admin", "198.51.100.23", 3))
        sucesso = main_mod.analisar_linha(
            "2026-12-17T09:12:01 srv sshd[2]: Accepted publickey for "
            "alisson from 192.0.2.10 port 51022 ssh2")
        self.assertEqual(sucesso["tipo"], "sucesso_login")
        self.assertEqual(sucesso["hora"], 9)

    def test_apache_e_linha_desconhecida(self):
        http = main_mod.analisar_linha(
            '203.0.113.77 - - [17/Dec/2026:03:05:01 -0300] '
            '"GET /.env HTTP/1.1" 404 153')
        self.assertEqual((http["tipo"], http["status"], http["caminho"]),
                         ("http", 404, "/.env"))
        self.assertIsNone(main_mod.analisar_linha("linha qualquer sem padrão"))
        self.assertIsNone(main_mod.analisar_linha(""))


class TestRegras(unittest.TestCase):
    def analisar_texto(self, texto, **kwargs):
        linhas = texto.splitlines()
        eventos = [e for e in (main_mod.analisar_linha(l) for l in linhas) if e]
        return main_mod.analisar(eventos, len(linhas), **kwargs)

    def test_exemplo_detecta_forca_bruta_e_comprometimento(self):
        resultado = self.analisar_texto(main_mod.LOG_EXEMPLO)
        tipos = {a["tipo"] for a in resultado["achados"]}
        self.assertTrue({"forca_bruta_ip", "forca_bruta_usuario",
                         "sucesso_apos_falhas", "login_root",
                         "horario_incomum", "varredura_web_404"} <= tipos)
        self.assertEqual(resultado["achados"][0]["severidade"], "alta")
        self.assertEqual(resultado["resumo"]["falhas_login"], 8)
        self.assertEqual(resultado["resumo"]["erros_404"], 12)

    def test_abaixo_do_limiar_nao_alerta(self):
        texto = "\n".join(
            f"Dec 17 10:00:0{i} srv sshd[1]: Failed password for alisson "
            "from 192.0.2.10 port 1 ssh2" for i in range(3))
        self.assertEqual(self.analisar_texto(texto, limiar=5)["achados"], [])
        self.assertTrue(self.analisar_texto(texto, limiar=3)["achados"])

    def test_log_limpo_sem_achados(self):
        texto = ("Dec 17 09:12:01 srv sshd[1]: Accepted password for "
                 "alisson from 192.0.2.10 port 51022 ssh2")
        resultado = self.analisar_texto(texto)
        self.assertEqual(resultado["achados"], [])
        self.assertEqual(resultado["ips_mais_frequentes"][0]["ip"], "192.0.2.10")


class TestCli(unittest.TestCase):
    def test_exemplo_texto_e_json(self):
        codigo, saida, _ = rodar(["--exemplo"])
        self.assertEqual(codigo, 0)
        self.assertIn("EXEMPLO", saida)
        self.assertIn("[ALTA]", saida)
        codigo, saida, _ = rodar(["--exemplo", "--formato", "json"])
        dados = json.loads(saida)
        self.assertTrue(dados["exemplo_ficticio"])
        self.assertGreater(dados["resumo"]["achados"], 0)

    def test_arquivo_real_e_gz_e_saida(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "auth.log"
            log.write_text(main_mod.LOG_EXEMPLO, encoding="utf-8")
            relatorio = Path(tmp) / "relatorio.txt"
            codigo, saida, _ = rodar([str(log), "--saida", str(relatorio)])
            self.assertEqual(codigo, 0)
            self.assertIn("falhas de login vindas do IP", saida)
            self.assertIn("Achados", relatorio.read_text(encoding="utf-8"))
            gz = Path(tmp) / "auth.log.gz"
            with gzip.open(gz, "wt", encoding="utf-8") as f:
                f.write(main_mod.LOG_EXEMPLO)
            codigo, saida, _ = rodar([str(gz)])
            self.assertEqual(codigo, 0)
            self.assertIn("198.51.100.23", saida)

    def test_salvar_exemplo(self):
        with tempfile.TemporaryDirectory() as tmp:
            destino = Path(tmp) / "exemplo.log"
            codigo, _, _ = rodar(["--salvar-exemplo", str(destino)])
            self.assertEqual(codigo, 0)
            self.assertIn("Failed password",
                          destino.read_text(encoding="utf-8"))

    def test_erros_claros(self):
        for argv, trecho in [
            ([], "--exemplo"),
            (["--exemplo", "auth.log"], "não os dois"),
            (["/nao/existe/auth.log"], "não encontrado"),
            (["--exemplo", "--horario-incomum", "25-26"], "horário"),
            (["--exemplo", "--horario-incomum", "abc"], "horário"),
        ]:
            codigo, _, erros = rodar(argv)
            self.assertEqual(codigo, 2, argv)
            self.assertIn(trecho, erros, argv)

    def test_arquivo_vazio(self):
        with tempfile.TemporaryDirectory() as tmp:
            vazio = Path(tmp) / "vazio.log"
            vazio.write_text("", encoding="utf-8")
            codigo, saida, _ = rodar([str(vazio)])
            self.assertEqual(codigo, 0)
            self.assertIn("Nenhum padrão suspeito", saida)


if __name__ == "__main__":
    unittest.main()
