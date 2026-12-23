#Detector de ameaças e exibe os logs
from datetime import datetime, timedelta
from collections import defaultdict, deque
from src import regex, interface, config, enrichment

def ips_suspeito(eventos: list[dict]) -> None:
    #Guarda uma lista com os últimos 5 horários de cada ip
    historico_ips: defaultdict[str, deque[datetime]] = defaultdict(lambda: deque(maxlen=5))
    encontrou_suspeito = False

    for evento in eventos:
        ip = evento.get('src_ip')
        ts_bruto = evento.get('timestamp')

        if isinstance(ip, str) and isinstance(ts_bruto, str):
            #Converte o timestamp para objeto de data real
            agora = datetime.fromisoformat(ts_bruto)

            fila = historico_ips[ip]
            fila.append(agora)

            #Quando tiver 5 ips, compara o último com o primeiro
            if len(fila) == 5:
                tempo_decorrido = fila[-1] - fila[0]

                if tempo_decorrido < timedelta(minutes=1):
                    #Solita dados do IP suspeito no AbuseIPDB
                    resultado = enrichment.request_abuseipdb(ip)
                    print(f"{interface.linha()}\n\033[1;31m"
                          f"[ALERTA - MÚLTIPLAS FALHAS DE LOGIN]\n"
                          f"IP de Origem: {ip} (País: {resultado['pais']})\n"
                          f"Tentativas detectadas: {len(fila)} em {tempo_decorrido.total_seconds():.1f} segundos\n"
                          f"Reputação (AbuseIPDB): {resultado['score_abuso']}% Malicioso (Denuncias: {resultado['total_denuncias']})"
                          f"\033[m"
                          )
                    encontrou_suspeito = True
                    fila.clear() #Limpeza para não repetir no 6° evento
    if not encontrou_suspeito:
        print(f"{interface.linha()}\n\033[1;32mNenhum IP suspeito!\033[m")

def exibir_brutos(eventos: list[dict]) -> None:
    #Mostrando cada linha dos logs
    print(f"\033[1;32mLogs brutos extraidos:\033[m\n{interface.linha()}")
    for evento in eventos:
        print(evento)

def exibir_resumo(eventos: list[dict]) -> None:
    print(f"\033[1;32mResumo dos ultimos logs:\033[m")

    for contador, evento in enumerate(eventos, start=1):
        print(interface.linha())
        print(f"Evento: {contador}")

        #Data e hora: reorganiza para DD/MM/AAAA HH:MM:SS
        timestamp_bruto = evento.get('timestamp') or ""
        time_legivel = regex.PADROES_DATA.sub(r"\3/\2/\1 \4", timestamp_bruto)
        print(f"\033[1;34mData e hora:\033[m {time_legivel}")

        campos_simples = [
            ("servico", "Serviço usado"),
            ("metodo", "Tipo de evento"),
            ("resultado", "Resultado"),
        ]
        for chave, rotulo in campos_simples:
            if valor := evento.get(chave):
                traduzido = config.TRADUCAO_RESULTADO.get(valor, valor)
                print(f"\033[1;34m{rotulo}:\033[m {traduzido}")

        #Origem do acesso
        if evento.get('tty') in ('/dev/tty1', 'tty1'):
            print("\033[1;34mOrigem de acesso:\033[m Local")
        elif ip := evento.get('src_ip'):
            porta = f": {evento['src_port']}" if evento.get('src_port') else ""
            print(f"\033[1;34mOrigem remota (IP/Porta):\033[m {ip}{porta}")

        #Usuário
        usuario = evento.get('username') or "Desconhecido"
        print(f"\033[1;34mUsuário:\033[m {usuario}")

        #Mensagem bruta(ex. "Failed password for root from 192.168.1.50 port 54322 ssh2")
        if msg := evento.get("mensagem_bruta"):
            print(f"\033[1;34mMensagem bruta:\033[m {msg}")
