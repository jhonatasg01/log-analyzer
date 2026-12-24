"""Estruturas de dados compartilhadas entre os módulos."""
from dataclasses import dataclass
from datetime import datetime, timedelta


@dataclass(frozen=True)
class Event:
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


@dataclass(frozen=True)
class Reputation:
    country: str
    abuse_score: int
    total_reports: int


@dataclass(frozen=True)
class Alert:
    ip: str
    attempts: int
    elapsed: timedelta
    reputation: Reputation | None = None
