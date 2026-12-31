"""Consulta de reputação no AbuseIPDB (API v2)."""
import os
from ipaddress import ip_address

import requests
from dotenv import load_dotenv

from src.models import Reputation

load_dotenv() # Carrega o arquivo .env

_URL = "https://api.abuseipdb.com/api/v2/check"
_cache: dict[str, Reputation] = {}


class EnrichmentError(Exception):
    """Falha ao obter a reputação de um IP."""


def get_reputation(ip: str, max_age_days: int = 90) -> Reputation | None:
    """Retorna None para IP não público; levanta EnrichmentError em falhas;
    consulta o AbuseIPDB, com cache.
    """
    if not ip_address(ip).is_global:
        return None
    if ip in _cache:
        return _cache[ip]

    api_key = os.getenv("ABUSEIPDB_API_KEY")
    if not api_key:
        raise EnrichmentError("ABUSEIPDB_API_KEY não definida no .env.")

    params: dict[str, str | int] = {
        "ipAddress": ip,
        "maxAgeInDays": max_age_days,
        "verbose": "",
    }

    try:
        response = requests.get(
            _URL,
            headers={"Accept": "application/json", "Key": api_key},
            params=params,
            timeout=10,
        )
        response.raise_for_status()
        data = response.json()["data"]
    except requests.HTTPError as error:
        status = error.response.status_code if error.response is not None else None
        reasons: dict[int | None, str] = {401: "chave inválida", 429: "limite diário atingido"}
        raise EnrichmentError(reasons.get(status, f"erro HTTP {status}")) from error
    except requests.RequestException as error:
        raise EnrichmentError(f"falha na requisição: {error}") from error
    except (KeyError, ValueError) as error:
        raise EnrichmentError("resposta inesperada da API") from error

    _cache[ip] = Reputation(
        country=data.get("countryName") or "Desconhecido",
        abuse_score=data.get("abuseConfidenceScore") or 0,
        total_reports=data.get("totalReports") or 0,
    )
    return _cache[ip]
