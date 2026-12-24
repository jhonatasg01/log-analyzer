"""Regra de força bruta. Não imprime nada e não acessa a rede."""
from collections import defaultdict, deque
from collections.abc import Iterable
from datetime import datetime, timedelta

from src.config import MAX_ATTEMPTS, TIME_WINDOW
from src.models import Alert, Event

# Só contam se a mesma sessão não tiver nenhum "Failed".
_SECONDARY_RESULTS = {"Invalid user", "maximum authentication attempts exceeded"}


def _session(event: Event) -> tuple[str, int | None, str | None]:
    return event.host, event.pid, event.src_ip


def failed_attempts(events: Iterable[Event]) -> list[Event]:
    """Filtra falhas reais, sem linhas repetidas nem contagem dupla."""
    unique = sorted(set(events), key=lambda e: e.timestamp)
    with_failed = {_session(e) for e in unique if e.result == "Failed"}
    counted_sessions = set()
    attempts = []

    for event in unique:
        if not  event.src_ip:
            continue
        if event.result == "Failed":
            attempts.append(event)
        # O PAM do sshd duplica o "Failed password".
        elif event.result == "authentication failure" and not event.service.startswith("sshd"):
            attempts.append(event)
        elif event.result in _SECONDARY_RESULTS:
            session = _session(event)
            if session in with_failed or session in counted_sessions:
                continue
            counted_sessions.add(session)
            attempts.append(event)
    return attempts


def detect_brute_force(
        events: Iterable[Event],
        max_attempts: int = MAX_ATTEMPTS,
        window: timedelta = TIME_WINDOW,
) -> list[Alert]:
    """Gera um alerta por IP, com o maior pico dentro da janela deslizante."""
    queues: defaultdict[str, deque[datetime]] = defaultdict(deque)
    alerts: dict[str, Alert] = {}

    for event in failed_attempts(events):
        ip = event.src_ip
        if ip is None:
            continue
        queue = queues[ip]
        queue.append(event.timestamp)
        while event.timestamp - queue[0] > window:
            queue.popleft()

        if len(queue) < max_attempts:
            continue
        if ip not in alerts or len(queue) > alerts[ip].attempts:
            alerts[ip] = Alert(ip, len(queue), queue[-1] - queue[0])

    return list(alerts.values())
