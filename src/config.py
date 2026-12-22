from pathlib import Path
from src import regex

#Dicionário de tradução dos logs
TRADUCAO_RESULTADO = {
    "Failed": "Falha",
    "Invalid user": "Falha (Usuário inválido)",
    "maximum authentication attempts exceeded": (
        "Bloqueado (Excesso de tentativas)"
    ),
    "Disconnected": "Desconectado",
    "Connection closed": "Conexão encerrada",
    "Connection reset": "Conexão resetada",
    "authentication failure": "Falha na autenticação",
    "auth": "Autenticação",
    "password": "Senha",
    "Did not receive": "String de identificação não recebida",
    "banner exchange": "Troca de banners",
    "gdm-password": "Tela gráfica",
    "sshd": "SSH",
    "Bad protocol version identification": "Identificação de protocolo inválida (Scanner)",
    "Unable to negotiate with": "Falha na negociação SSH (Algoritmo incompatível)",
}

#Validação das opções do menu
def obter_opcao() -> int:
    # Validação das opções
    while True:
        try:
            valor = int(input("Escolha uma opção: "))
            if 1 <= valor <= 4:
                return valor
            print("\033[1;31mErro! opção inválida...\033[m")
        except ValueError:
            print("\033[1;31mErro! digite um valor de 1 a 4.\033[m")

#Leitura dos logs bruto
def load_events(caminho_log: Path) -> list[dict]:
    #Padrões de leitura dos logs
    padrao_pam = regex.padrao_pam()
    padrao_sshd = regex.padrao_sshd()
    eventos = []

    ##Lendo o arquivo auth.log
    with open(caminho_log, "r", encoding="utf-8") as arquivo:
        for linha in arquivo:
            #Testa o padrão PAM
            if match_pam := padrao_pam.search(linha):
                dados = match_pam.groupdict()
                dados["origem_regra"] = "PAM"
                eventos.append(dados)
                continue

            #Testa o padrão SSHD
            for padrao in padrao_sshd:
                if match_sshd := padrao.search(linha):
                    dados = match_sshd.groupdict()
                    dados["servico"] = "sshd"
                    dados["origem_regra"] = "SSHD"
                    eventos.append(dados)
                    break #Para assim que encontrar o padrão
    return eventos
