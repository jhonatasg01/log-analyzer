#Leitura dos logs e aplicação da detecção
#soc-log-analyzer
#created by Jhonatas Góis
#v1.1
from pathlib import Path
from src import regex, interface, config

traducao_resultado = config.dicionario()
padrao_data = regex.padrao_data()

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

def exibir_brutos(eventos: list[dict]) -> None:
    # Mostrando cada linha dos logs
    print(f"{interface.linha()}\n\033[1;32mLogs brutos extraidos:\033[m\n{interface.linha()}")
    for evento in eventos:
        print(evento)
    print(interface.linha())

def exibir_resumo(eventos: list[dict], load_data) -> None:
    print(f"{interface.linha()}\n\033[1;32mResumo dos ultimos logs:\033[m\n{interface.linha()}")

    for contador, evento in enumerate(eventos, start=1):
        print(f"Evento: {contador}")

        # Data e hora: reorganiza para DD/MM/AAAA HH:MM:SS
        timestamp_bruto = evento.get('timestamp') or ""
        time_legivel = load_data.sub(r"\3/\2/\1 \4", timestamp_bruto)
        print(f"\033[1;34mData e hora:\033[m {time_legivel}")

        campos_simples = [
            ("servico", "Serviço usado"),
            ("metodo", "Tipo de evento"),
            ("resultado", "Resultado"),
        ]
        for chave, rotulo in campos_simples:
            if valor := evento.get(chave):
                traduzido = traducao_resultado.get(valor, valor)
                print(f"\033[1;34m{rotulo}:\033[m {traduzido}")

        # Origem do acesso
        if evento.get('tty') in ('/dev/tty1', 'tty1'):
            print("\033[1;34mOrigem de acesso:\033[m Local")
        elif ip := evento.get('src_ip'):
            porta = f": {evento['src_port']}" if evento.get('src_port') else ""
            print(f"\033[1;34mOrigem remota (IP/Porta):\033[m {ip}{porta}")

        # Usuário
        usuario = evento.get('username') or "Desconhecido"
        print(f"\033[1;34mUsuário:\033[m {usuario}")

        # Mensagem bruta(ex. "Failed password for root from 192.168.1.50 port 54322 ssh2")
        if msg := evento.get("mensagem_bruta"):
            print(f"\033[1;34mMensagem bruta:\033[m {msg}")
        print(interface.linha())

def obter_opcao() -> int:
    # Validação das opções
    while True:
        try:
            valor = int(input("Escolha uma opção: "))
            if 1 <= valor <= 3:
                return valor
            print("\033[1;31mErro! opção inválida...\033[m")
        except ValueError:
            print("\033[1;31mErro! digite um valor de 1 a 3.\033[m")

def main() -> None:
    base_dir = Path(__file__).resolve().parent.parent
    caminho_log = base_dir / "samples" / "auth.log"

    try:
        eventos = load_events(caminho_log)
    except FileNotFoundError:
        print(f"\033[1;31mError: Arquivo de log não encontrado em '{caminho_log}'.\033[m")
        return


##Interface principal
    interface.title()

    while True:
        try:
            interface.menu()
            valor = obter_opcao()

            if valor == 1:
                exibir_brutos(eventos)
            elif valor == 2:
                exibir_resumo(eventos, load_data=padrao_data)
            elif valor == 3:
                print(f"{interface.linha()}\n\033[1;31mSaindo...\033[m")
                break

            stop = input("\033[1;32mVoltar ao menu [S/N]?\033[m ").upper().strip()
            if stop != "S":
                print(f"{interface.linha()}\n\033[1;31mSaindo...\033[m")
                break

        #Log de erros e paradas inesperadas
        except KeyboardInterrupt:
            print("-\033[1;31m\nPrograma finalizado pelo usuário.\033[m")
            break

if __name__=="__main__":
    main()
