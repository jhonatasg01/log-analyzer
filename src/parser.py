"""Converte linhas do auth.log em objetos Event."""
import re
from datetime import datetime
from ipaddress import ip_address
from pathlib import Path

from src import regex
from src.models import Event


def _valid_ip(value: str | None) -> str | None:
    """Valida um endereço IPv4 ou IPv6."""
    if not value:
        return None
    try:
        return str(ip_address(value))
    except ValueError:
        return None


def _find_match(line: str) -> re.Match[str] | None:
    """Procura e testa o padrão PAM e depois cada padrão do SSHD que reconhece
    a linha dos logs.
    """
    pam_match = regex.PAM_PATTERN.search(line)
    if pam_match:
        return pam_match

    for pattern in regex.SSHD_PATTERNS:
        sshd_match = pattern.search(line)
        if sshd_match:
            return sshd_match

    return None


def _to_int(value: str | None) -> int | None:
    """Converte texto em número, se houver valor."""
    if not value:
        return None
    return int(value)


def parse_line(line: str) -> Event | None:
    """Converte uma linha em Event. Retorna None se a linha não interessa."""
    match = _find_match(line.rstrip())
    if not match:
        return None

    # Os padrões têm campos diferentes, por isso usamos .get() nos opcionais.
    data = match.groupdict()
    try:
        timestamp = datetime.fromisoformat(data["timestamp"])
    except ValueError:
        return None

    # Sem fuso, assume o local para poder comparar com os demais eventos.
    if timestamp.tzinfo is None:
        timestamp = timestamp.astimezone()

    return Event(
        timestamp=timestamp,
        host=data["host"],
        service=data["service"],
        result=data["result"],
        raw_message=data["raw_message"],
        pid=_to_int(data.get("pid")),
        method=data.get("method"),
        username=data.get("username"),
        src_ip=_valid_ip(data.get("src_ip")),
        src_port=_to_int(data.get("src_port")),
        tty=data.get("tty"),
    )


def load_events(log_path: Path) -> list[Event]:
    """Lê o arquivo inteiro e retorna somente as linhas reconhecidas."""
    events = []
    # errors="replace": um byte inválido no log não pode derrubar a análise.
    with log_path.open(encoding="utf-8", errors="replace") as file:
        for line in file:
            event = parse_line(line)
            if event is not None:
                events.append(event)
        return events
