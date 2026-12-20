#Leitura dos logs e aplicação da detecção
#soc-log-analyzer
#created by Jhonatas Góis
#v1.0

import pyfiglet
from src import regex

def title():
    titulo = pyfiglet.figlet_format("Log Analyzer", font="ansi_shadow")
    print(titulo)

#Padrões de leitura dos logs
padrao_data = regex.padrao_data()
padrao_sshd = regex.padrao_sshd()
padrao_pam = regex.padrao_pam()

eventos = []

##Lendo o arquivo auth.log
log = "/home/jhonatas/dev/python/soc-log-analyzer/samples/auth.log"
with open(log, "r", encoding="utf-8") as arquivo:
    for linha in arquivo:
        #Testa o padrão PAM
        match_pam = padrao_pam.search(linha)
        if match_pam:
            dados = match_pam.groupdict()
            dados["origem_regra"] = "PAM"
            eventos.append(dados)
            continue

        #Testa o padrão SSHD
        for padrao in padrao_sshd:
            match_sshd = padrao.search(linha)
            if match_sshd:
                dados = match_sshd.groupdict()
                dados["servico"] = "sshd"
                dados["origem_regra"] = "SSHD"
                eventos.append(dados)
                break #Para assim que encontrar o padrão

title()

#Mostrando cada linha dos logs
print("\033[1;32mLogs brutos extraidos:\033[m\n" + "-" * 35)
for evento in eventos:
    print(evento)

print("\n\033[1;32mAnalise dos ultimos logs:\033[m\n" + "-" * 35)
for contador, evento in enumerate(eventos, start=1):
    print(f"Evento: {contador}")

    #Data e hora: reorganiza para DD/MM/AAAA HH:MM:SS
    timestamp_bruto = evento.get('timestamp') or ''
    time_legivel = padrao_data.sub(r"\3/\2/\1 \4", timestamp_bruto)
    print(f"\033[1;34mData e hora:\033[m {time_legivel}")

    #Usuário
    usuario = evento.get('username') or "Desconhecido"
    print(f"\033[1;34mUsuário:\033[m {usuario}")

    #Serviço
    servico = evento.get('servico')
    if servico == 'gdm-password':
       print("\033[1;34mServiço usado:\033[m Tela gráfica")
    elif servico:
        print(f"\033[1;34mServiço usado:\033[m {servico}")

    #Origem do acesso
    if evento.get('tty') in ('/dev/tty1', 'tty1'):
       print("\033[1;34mOrigem de acesso:\033[m Local")
    elif evento.get('src_ip'):
        porta = f": {evento['src_port']}" if evento.get('src_port') else ""
        print(f"\033[1;34mOrigem remota (IP/Porta):\033[m {evento.get('src_ip')}{porta}")

    print("-" * 35)
