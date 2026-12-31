"""Formata alertas e envia para Discord e Telegram."""
import os
from html import escape

import requests
from dotenv import load_dotenv

from src.interface import colored, GREEN, RED, YELLOW
from src.models import Alert

load_dotenv() # Carrega o arquivo .env


def _clean(text: str) -> str:
    """Remove marcadores de Markdown de textos vindos de fora (ex.: API)."""
    return text.replace("*", "").replace("`", "")


def _format_reputation(alert: Alert) -> str:
    """Monta o trecho de reputação."""
    reputation = alert.reputation
    if reputation is None:
        return "**Reputação (AbuseIPDB):** indisponível"
    return (
        f"**País:** {_clean(reputation.country)}\n"
        f"**Reputação (AbuseIPDB):** {reputation.abuse_score}% Malicioso "
        f"({reputation.total_reports} reportes)"
    )


def formatar_alerta_mitre(alert: Alert) -> str:
    """Monta a mensagem completa em Markdown (padrão do Discord)."""
    if alert.mitre is None:
        header = "🚨 **[ALERTA SOC]**"
        rule = "**Regra:** não mapeada"
    else:
        header = f"🚨 **[ALERTA SOC - SEVERIDADE {alert.mitre.severidade}]**"
        rule = (
            f"**Regra:** {alert.mitre.nome} ({alert.mitre.id})\n"
            f"**Tática:** {alert.mitre.tatica}"
        )

    seconds = alert.elapsed.total_seconds()
    lines = [
        header,
        rule,
        f"**IP de Origem:** `{alert.ip}`",
        _format_reputation(alert),
        f"**Tentativas detectadas:** {alert.attempts} em {seconds:.1f} segundos",
        "**Ação sugerida:** Bloquear IP no firewall de borda e verificar "
        "sucesso de login posterior.",
    ]
    return "\n".join(lines)


def _replace_marker(text: str, marker: str, tag: str) -> str:
    """Troca pares de um marcador por uma tag HTML."""
    parts = text.split(marker)
    result = parts[0]
    for index in range(1, len(parts)):
        # Índices ímpares abrem a tag; os pares fecham.
        if index % 2 == 1:
            result += f"<{tag}>{parts[index]}"
        else:
            result += f"</{tag}>{parts[index]}"
    return result


def _to_telegram_html(message: str) -> str:
    """Adapta a mensagem para o Telegram; O Telegram não entende **negrito** como
    o Discord; HTML é mais seguro.
    """
    html = escape(message, quote=False)
    html = _replace_marker(html, "**", "b")
    return _replace_marker(html, "`", "code")


def _post(channel: str, url: str, payload: dict[str, object]) -> None:
    """Envia a requisição e informa o resultado, sem propagar erro de rede."""
    try:
        response = requests.post(url, json=payload, timeout=10)
    except requests.RequestException as error:
        # Não imprimir o erro completo: ele contém a URL com o token secreto.
        print(colored(f"[ERRO] Falha de conexão com o {channel} ({type(error).__name__}).", RED))
        return

    if response.ok:
        print(colored(f"[OK] Alerta enviado para o {channel}.", GREEN))
    else:
        print(colored(f"[ERRO] {channel} respondeu com status {response.status_code}.", RED))


def enviar_notificacao(mensagem: str) -> None:
    """Envia a mensagem para todos os canais configurados no .env."""
    webhook_url = os.getenv("DISCORD_WEBHOOK_URL")
    token = os.getenv("TELEGRAM_BOT_TOKEN")
    chat_id = os.getenv("TELEGRAM_CHAT_ID")

    if webhook_url:
        # allowed_mentions vazio impede @everyone acidental.
        discord_payload: dict[str, object] = {
            "content": mensagem,
            "allowed_mentions": {"parse": []},
        }
        _post("Discord", webhook_url, discord_payload)

    if token and chat_id:
        telegram_payload: dict[str, object] = {
            "chat_id": chat_id,
            "text": _to_telegram_html(mensagem),
            "parse_mode": "HTML",
        }
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        _post("Telegram", url, telegram_payload)

    if not webhook_url and not (token and chat_id):
        print(colored("[AVISO] Nenhum canal de notificação configurado no .env.", YELLOW))


def notify_alert(alert: Alert) -> None:
    """Fachada: uma falha na notificação nunca pode interromper o programa."""
    try:
        enviar_notificacao(formatar_alerta_mitre(alert))
    except Exception as error:  # Última barreira, proposital.
        print(colored(f"[ERRO] Notificação de {alert.ip} falhou ({type(error).__name__}).", RED))
