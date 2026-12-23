#Leitura dos logs e aplicação da detecção
#log-analyzer
#created by Jhonatas Góis
#v1.6
from pathlib import Path
from src import detector, interface, config

def main() -> None:
    base_dir = Path(__file__).resolve().parent
    caminho_log = base_dir / "samples" / "auth.log"

    try:
        #eventos = load_events(caminho_log)
        eventos = detector.config.load_events(caminho_log)
    except FileNotFoundError:
        print(f"\033[1;31mError: Arquivo de log não encontrado em '{caminho_log}'.\033[m")
        return

    interface.title()

    while True:
        try:
            interface.menu()
            valor = config.obter_opcao()

            if valor == 1:
                print(interface.linha())
                detector.exibir_brutos(eventos)
            elif valor == 2:
                print(interface.linha())
                detector.exibir_resumo(eventos)
            elif valor == 3:
                detector.ips_suspeito(eventos)
            elif valor == 4:
                print(f"{interface.linha()}\n\033[1;31mSaindo...\033[m")
                break

            stop = input(f"{interface.linha()}\nVoltar ao menu [S/N]? ").upper().strip()
            if stop != "S":
                print(f"{interface.linha()}\n\033[1;31mSaindo...\033[m")
                break

        #Log de erros e paradas inesperadas
        except KeyboardInterrupt:
            print("-\033[1;31m\nPrograma finalizado pelo usuário.\033[m")
            break


if __name__=="__main__":
    main()
