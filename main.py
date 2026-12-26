# log-analyzer
# created by Jhonatas Góis
# v1.8
from pathlib import Path

from src import alerter, detector, enrichment, interface, parser
from src.models import Alert, Event

LOG_PATH = Path(__file__).resolve().parent / "samples" / "auth.log"


def enrich(alert: Alert) -> Alert:
    """A falha no enriquecimento nunca pode esconder o alerta."""
    try:
        alert.reputation = enrichment.get_reputation(alert.ip)
    except enrichment.EnrichmentError as error:
        print(interface.colored(f"[Aviso] {alert.ip}: {error}", interface.YELLOW))

    return alert


def show_suspects(events: list[Event]) -> None:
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
    actions = {1: interface.show_raw, 2: interface.show_summary, 3: show_suspects}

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
    try:
        events = parser.load_events(LOG_PATH)
    except OSError as error:
        print(interface.colored(f"Erro ao ler '{LOG_PATH}': {error.strerror}", interface.RED))
        raise SystemExit(1)

    print(interface.BANNER)
    try:
        run_menu(events)
    except (KeyboardInterrupt, EOFError):
        print()
    interface.separator()
    print(interface.colored("Saindo...", interface.RED))


if __name__ == "__main__":
    main()
