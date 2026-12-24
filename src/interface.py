"""Toda a entrada e saída do terminal."""
from src.config import METHOD_LABELS, RESULT_LABELS, SERVICE_LABELS
from src.models import Alert, Event

RED, GREEN, YELLOW, BLUE, RESET = (
    "\033[1;31m", "\033[1;32m", "\033[1;33m", "\033[1;34m", "\033[0m"
)
MENU_OPTIONS = ("Logs brutos", "Resumo dos logs", "IPs suspeitos", "Sair")

BANNER = r"""
 _                                        _                    
| |                     /\               | |                   
| |     ___   __ _     /  \   _ __   __ _| |_   _ _______ _ __ 
| |    / _ \ / _` |   / /\ \ | '_ \ / _` | | | | |_  / _ \ '__|
| |___| (_) | (_| |  / ____ \| | | | (_| | | |_| |/ /  __/ |   
|______\___/ \__, | /_/    \_\_| |_|\__,_|_|\__, /___\___|_|   
              __/ |                          __/ |             
             |___/                          |___/              
v1.7"""


def sanitize(text: str) -> str:
    """Neutraliza sequências ANSI e caracteres de controle vindos do log."""
    safe_characters = []
    for character in text:
        if character.isprintable():
            safe_characters.append(character)
        else:
            safe_characters.append("?")
    return "".join(safe_characters)


def colored(text: str, color: str) -> str:
    return f"{color}{text}{RESET}"


def separator() -> None:
    print("-" * 80)


def show_field(label: str, value: str) -> None:
    print(f"{colored(label + ':', BLUE)} {sanitize(value)}")


def read_option() -> int:
    separator()
    for number, name in enumerate(MENU_OPTIONS, start=1):
        print(f"{colored(str(number), YELLOW)} - {colored(name, BLUE)}")

    valid_options = []
    for number in range(1, len(MENU_OPTIONS) + 1):
        valid_options.append(str(number))

    while True:
        choice = input("Escolha uma opção: ").strip()
        if choice in valid_options:
            return int(choice)
        print(colored(f"Opção inválida. Digite de 1 a {len(MENU_OPTIONS)}.", RED))


def show_raw(events: list[Event]) -> None:
    for event in events:
        print(sanitize(f"{event.timestamp.isoformat()} {event.host} "
                       f"{event.service}: {event.raw_message}"))
    separator()


def show_summary(events: list[Event]) -> None:
    for number, event in enumerate(events, start=1):
        print(f"Evento: {number}")
        show_field("Data e hora", event.timestamp.strftime("%d/%m/%Y %H:%M:%S %z"))
        show_field("Serviço", SERVICE_LABELS.get(event.service, event.service))
        if event.method:
            show_field("Tipo de evento", METHOD_LABELS.get(event.method, event.method))
        show_field("Resultado", RESULT_LABELS.get(event.result, event.result))
        _show_origin(event)
        show_field("Usuário", event.username or "Desconhecido")
        show_field("Mensagem bruta", event.raw_message)
        separator()


def _show_origin(event: Event) -> None:
    if event.tty in ("/dev/tty1", "tty1"):
        show_field("Origem de acesso", "Local")
        return
    if not event.src_ip:
        return
    port = f" porta {event.src_port}" if event.src_port else ""
    show_field("Origem remota", f"{event.src_ip}{port}")


def show_alert(alert: Alert) -> None:
    separator()
    print(colored("[ALERTA - MÚLTIPLAS FALHAS DE LOGIN]", RED))
    show_field("IP de origem", alert.ip)
    show_field("Tentativas", f"{alert.attempts} em {alert.elapsed.total_seconds():.1f} s")
    if not alert.reputation:
        show_field("Reputação", "indisponível")
        return
    reputation = alert.reputation
    show_field("País", reputation.country)
    show_field("AbuseIPDB", f"{reputation.abuse_score}% de confiança de abuso "
                            f"({reputation.total_reports} denúncias)")
