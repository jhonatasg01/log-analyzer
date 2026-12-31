import os
import subprocess
import sys
from pathlib import Path
from time import sleep

from src.interface import colored, RED, GREEN


def instalar_servico():
    # 1. Verifica se o script está rodando como root (necessário para escrever em /etc/systemd/system)
    if os.geteuid() != 0:
        print(
            colored("[ERRO] Você precisa rodar o programa com 'sudo' para instalar o serviço.", RED)
        )
        return

    nome_servico = "log_analyzer"
    caminho_service = f"/etc/systemd/system/{nome_servico}.service"

    # 2. Captura automaticamente o executável Python atual (funciona mesmo com venv) e o caminho deste script
    python_exec = sys.executable
    diretorio_trabalho = Path(__file__).resolve().parent.parent
    caminho_script = diretorio_trabalho / "main.py"

    # 3. Conteúdo do arquivo .service
    # Nota: Adicione um argumento (ex: --daemon) se quiser que ele pule o menu ao rodar em segundo plano
    conteudo_service = f"""[Unit]
Description=Monitor de Logs e Alertas Brute Force
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory={diretorio_trabalho}
Environment=PYTHONUNBUFFERED=1
ExecStart={python_exec} {caminho_script} --daemon
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
"""
    try:
        print("[*] Iniciando instalação...")
        sleep(3)
        print(f"[*] Criando arquivo de serviço em {caminho_service}...")
        with open(caminho_service, "w") as f:
            f.write(conteudo_service)

        sleep(3)
        print("[*] Recarregando daemon e ativando o serviço...")
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        subprocess.run(["systemctl", "enable", f"{nome_servico}.service"], check=True)
        subprocess.run(["systemctl", "restart", f"{nome_servico}.service"], check=True)

        sleep(3)
        print(colored(f"\n[SUCESSO] O serviço '{nome_servico}' foi instalado e iniciado em segundo plano!", GREEN))
        print(colored(f"Para ver os logs, use: sudo journalctl -u {nome_servico} -f", GREEN))

    except subprocess.CalledProcessError as e:
        print(colored(f"\n[ERRO] Falha ao executar comando do systemctl: {e}", RED))
    except Exception as e:
        print(colored(f"\n[ERRO] Não foi possível criar o serviço: {e}", RED))
