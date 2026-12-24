# log-analyzer
# created by Jhonatas Góis
# v1.7
from dataclasses import replace
from pathlib import Path

from src import detector, enrichment, interface, parser
from src.models import Alert, Event

LOG_PATH = Path(__file__).resolve().parent / "samples" / "auth.log"


def enrich(alert: Alert) -> Alert:
    """A falha no enriquecimento nunca pode esconder o alerta."""
    try:
        return replace(alert, reputation=enrichment.get_reputation(alert.ip))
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
        interface.show_alert(enrich(alert))


def run_menu(events: list[Event]) -> None:
    actions = {1: interface.show_raw, 2: interface.show_summary, 3: show_suspects}
    while (option := interface.read_option()) in actions:
        interface.separator()
        actions[option](events)
        if input("Voltar ao menu [S/N]? ").strip().upper() != "S":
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


if __name__=="__main__":
    main()
