"""Regra de força bruta. Apenas a lógica, não acessa a rede."""
from collections.abc import Iterable
from datetime import datetime, timedelta

from src.config import MAX_ATTEMPTS, REGRAS_LINUX_MITRE, TIME_WINDOW
from src.models import Alert, Event, Mitre

# Mitre técnicas usadas na detecção.
_BRUTE_FORCE_RULE = "ssh_brute_force"


def _get_timestamp(event: Event) -> datetime:
    """Chave para ordenar por horário"""
    return event.timestamp


def _session(event: Event) -> tuple[str, int | None, str | None]:
    """Identifica uma conexão: mesma máquina, mesmo processo e mesmo IP."""
    return event.host, event.pid, event.src_ip


def _remove_duplicates(events: Iterable[Event]) -> list[Event]:
    """Descarta linhas que aparecem mais de uma vez no log."""
    seen = set()
    unique_events = []
    for event in events:
        key = (event.timestamp, event.host, event.service, event.pid, event.raw_message)
        if key in seen:
            continue
        seen.add(key)
        unique_events.append(event)
    return unique_events


def _sessions_with_failed(events: list[Event]) -> set[tuple[str, int | None, str | None]]:
    """Lista sessões que já têm pelo menos uma linha "Failed"."""
    sessions = set()
    for event in events:
        if event.result == "Failed":
            sessions.add(_session(event))
    return sessions


def failed_attempts(events: Iterable[Event]) -> list[Event]:
    """Filtra falhas reais, em ordem de horário e sem contagem dupla."""
    unique_events = _remove_duplicates(events)
    unique_events.sort(key=_get_timestamp)

    sessions_with_failed = _sessions_with_failed(unique_events)
    counted_sessions = set()
    attempts = []

    for event in unique_events:
        # Sem IP de origem não há quem alertar (ex.: falha na tela local).
        if not event.src_ip:
            continue

        # "Failed password/publickey": cada linha é uma tentativa.
        if event.result == "Failed":
            attempts.append(event)
            continue

        # O SSH também registra pelo PAM, o que duplicaria o "Failed password".
        if event.result == "authentication failure":
            if not event.service.startswith("sshd"):
                attempts.append(event)
            continue

        # Estas linhas costumam acompanhar um "Failed" da mesma sessão.
        # Só contam se não houver nenhum, e no máximo uma vez por sessão.
        is_invalid_user = event.result == "Invalid user"
        is_max_attempts = event.result == "maximum authentication attempts exceeded"
        if is_invalid_user or is_max_attempts:
            session = _session(event)
            if session in sessions_with_failed:
                continue
            if session in counted_sessions:
                continue
            counted_sessions.add(session)
            attempts.append(event)

    return attempts


def _mitre_for(rule_key: str) -> Mitre:
    """Converte a regra do config em um objeto Mitre."""
    rule = REGRAS_LINUX_MITRE[rule_key]
    return Mitre(
        id=rule["id"],
        nome=rule["nome"],
        tatica=rule["tatica"],
        severidade=rule["severidade"],
    )


def detect_brute_force(
        events: Iterable[Event],
        max_attempts: int = MAX_ATTEMPTS,
        window: timedelta = TIME_WINDOW,
) -> list[Alert]:
    """Gera um alerta por IP, com o maior pico dentro da janela de tempo."""
    times_by_ip: dict[str, list[datetime]] = {}
    alerts: dict[str, Alert] = {}

    for event in failed_attempts(events):
        ip = event.src_ip
        if ip is None:
            continue

        if ip not in times_by_ip:
            times_by_ip[ip] = []
        times = times_by_ip[ip]
        times.append(event.timestamp)

        # Remove do início os horários que já saíram da janela.
        while event.timestamp - times[0] > window:
            times.pop(0)

        total = len(times)
        if total < max_attempts:
            continue

        # Guarda apenas o maior pico de cada IP.
        if ip not in alerts or total > alerts[ip].attempts:
            elapsed = times[-1] - times[0]
            mitre = _mitre_for(_BRUTE_FORCE_RULE)
            alerts[ip] = Alert(ip, total, elapsed, mitre=mitre)

    return list(alerts.values())
