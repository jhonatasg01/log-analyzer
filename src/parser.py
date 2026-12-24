"""Converte linhas do auth.log em objetos Event."""
import re
from datetime import datetime
from ipaddress import ip_address
from pathlib import Path

from src import regex
from src.models import Event


def _valid_ip(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(ip_address(value))
    except ValueError:
        return None


def _match(line: str) -> re.Match[str] | None:
    for pattern in (regex.PAM_PATTERN, *regex.SSHD_PATTERNS):
        if match := pattern.search(line):
            return match
    return None


def parse_line(line: str) -> Event | None:
    match = _match(line.rstrip())
    if not match:
        return None

    data = match.groupdict()
    try:
        timestamp = datetime.fromisoformat(data["timestamp"])
    except ValueError:
        return None
    # Fuso para comparar com os demais eventos.
    if timestamp.tzinfo is None:
        timestamp = timestamp.astimezone()

    return Event(
        timestamp=timestamp,
        host=data["host"],
        service=data["service"],
        result=data["result"],
        raw_message=data["raw_message"],
        pid=int(data["pid"]) if data.get("pid") else None,
        method=data.get("method"),
        username=data.get("username"),
        src_ip=_valid_ip(data.get("src_ip")),
        src_port=int(data["src_port"]) if data.get("src_port") else None,
        tty=data.get("tty"),
    )


def load_events(log_path: Path) -> list[Event]:
    # errors="replace": um byte inválido no log não pode derrubar a análise.
    with log_path.open(encoding="utf-8", errors="replace") as file:
        parsed = (parse_line(line) for line in file)
        return [event for event in parsed if event is not None]
