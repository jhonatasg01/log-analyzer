# log-analyzer
# created by Jhonatas Góis
# v1.9
import sys
import time
from pathlib import Path

from src import alerter, detector, enrichment, installer, interface, parser, config
from src.models import Alert, Event

LOG_PATH = Path(__file__).resolve().parent / "samples" / "auth.log"


def enrich(alert: Alert) -> Alert:
    """Adiciona a reputação ao alerta. Se a consulta falhar, o alerta continua."""
    try:
        alert.reputation = enrichment.get_reputation(alert.ip)
    except enrichment.EnrichmentError as error:
        print(interface.colored(f"[Aviso] {alert.ip}: {error}", interface.YELLOW))

    return alert


def show_suspects(events: list[Event]) -> None:
    """Detecta, enriquece, exibe e notifica."""
    alerts = detector.detect_brute_force(events)
    if not alerts:
        print(interface.colored("Nenhum IP suspeito!", interface.GREEN))
        interface.separator()
        return
    for alert in alerts:
        enriched_alert = enrich(alert)
        interface.show_alert(enriched_alert)
        alerter.notify_alert(enriched_alert)
        interface.separator()


def run_menu(events: list[Event]) -> None:
    """Executa a opção escolhida até o usuário sair."""
    actions = {1: interface.show_raw, 2: interface.show_summary, 3: show_suspects, 4: lambda _: installer.instalar_servico()}

    while True:
        option = interface.read_option()
        # A opção "Sair" não está no dicionário e encerra o menu.
        if option not in actions:
            return

        interface.separator()
        action = actions[option]
        action(events)

        answer = input("Voltar ao menu [S/N]? ").strip().upper()
        if answer != "S":
            return


def main() -> None:
    """Ponto de entrada: orquestra o fluxo"""

    if "--daemon" in sys.argv:
        sent_alerts: set[tuple[str, int]] = set()

        while True:
            try:
                events = parser.load_events(LOG_PATH)
            except OSError as error:
                print(f"Erro ao ler '{LOG_PATH}': {error.strerror}")
            else:
                for alert in detector.detect_brute_force(events):
                    key = (alert.ip, alert.attempts)
                    if key in sent_alerts:
                        continue
                    sent_alerts.add(key)

                    enriched_alert = enrich(alert)
                    interface.show_alert(enriched_alert)
                    alerter.notify_alert(enriched_alert)
                    interface.separator()

            time.sleep(config.TIME_WINDOW.total_seconds())

    # Carrega o log
    try:
        events = parser.load_events(LOG_PATH)
    except OSError as error:
        print(interface.colored(f"Erro ao ler '{LOG_PATH}': {error.strerror}", interface.RED))
        raise SystemExit(1)

    # Inicia o menu
    print(interface.BANNER)
    try:
        run_menu(events)
    except (KeyboardInterrupt, EOFError):
        print()
    interface.separator()
    print(interface.colored("Saindo...", interface.RED))


if __name__ == "__main__":
    main()
