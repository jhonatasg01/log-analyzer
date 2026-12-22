import pyfiglet

def title():
    titulo = pyfiglet.figlet_format("Log Analyzer", font="big")
    print(titulo)

def linha() -> str:
    return "-" * 80

def menu():
    print(linha())
    opcoes = ["Logs brutos", "Resumo dos logs", "IPs suspeito", "Sair"]
    for i, n in enumerate(opcoes, start=1):
        print(f"\033[1;33m{i}\033[m - \033[1;34m{n}\033[m")
