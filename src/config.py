"""Apenas constantes."""
from datetime import timedelta

MAX_ATTEMPTS = 5
TIME_WINDOW = timedelta(minutes=1)

# Dicionário de tradução dos logs
RESULT_LABELS: dict[str, str] = {
    "Failed": "Falha",
    "Invalid user": "Falha (usuário inválido)",
    "maximum authentication attempts exceeded": "Bloqueado (excesso de tentativas)",
    "Disconnected": "Desconectado",
    "Connection closed": "Conexão encerrada",
    "Connection reset": "Conexão resetada",
    "authentication failure": "Falha na autenticação",
    "Did not receive": "String de identificação não recebida",
    "banner exchange": "Troca de banners",
    "Bad protocol version identification": "Identificação de protocolo inválida (scanner)",
    "Unable to negotiate with": "Falha na negociação SSH (algoritmo incompatível)",
}

SERVICE_LABELS: dict[str, str] = {
    "gdm-password": "Tela gráfica",
    "sshd": "SSH",
    "sshd-session": "SSH",
}

METHOD_LABELS: dict[str, str] = {"auth": "Autenticação", "password": "Senha"}
