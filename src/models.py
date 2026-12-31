"""Estruturas de dados compartilhadas entre os módulos."""
from dataclasses import dataclass
from datetime import datetime, timedelta


@dataclass
class Event:
    """Uma linha de log já interpretada."""
    timestamp: datetime
    host: str
    service: str
    result: str
    raw_message: str
    pid: int | None = None
    method: str | None = None
    username: str | None = None
    src_ip: str | None = None
    src_port: int | None = None
    tty: str | None = None


@dataclass
class Reputation:
    """País, pontuação de abuso e total de denúncias."""
    country: str
    abuse_score: int
    total_reports: int


@dataclass
class Mitre:
    """ID, nome, tática e severidade da técnica."""
    id: str
    nome: str
    tatica: str
    severidade: str


@dataclass
class Alert:
    """IP suspeito, tentativas, duração, reputação e regra MITRE."""
    ip: str
    attempts: int
    elapsed: timedelta
    reputation: Reputation | None = None
    mitre: Mitre | None = None
