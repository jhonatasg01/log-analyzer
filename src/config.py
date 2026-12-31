"""Apenas constantes."""
from datetime import timedelta

# Limite de tentativas (5) e janela de tempo (1 minuto) por padrão.
MAX_ATTEMPTS = 5
TIME_WINDOW = timedelta(minutes=1)

# Traduções exibidas no terminal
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

# Regras Mitre Att&ck.
REGRAS_LINUX_MITRE = {
    "ssh_brute_force": {
        "id": "T1110",
        "nome": "Brute Force",
        "tatica": "Credential Access",
        "severidade": "ALTA",
        "url": "https://mitre.org"
    },
    "sudo_abuse": {
        "id": "T1548.003",
        "nome": "Sudo and Sudo Caching",
        "tatica": "Privilege Escalation",
        "severidade": "CRÍTICA",
        "url": "https://mitre.org"
    },
    "cron_persistence": {
        "id": "T1053.003",
        "nome": "Scheduled Task/Job: Cron",
        "tatica": "Persistence",
        "severidade": "MÉDIA",
        "url": "https://mitre.org"
    },
    "new_local_user": {
        "id": "T1136.001",
        "nome": "Create Account: Local Account",
        "tatica": "Persistence",
        "severidade": "ALTA",
        "url": "https://mitre.org"
    },
    "gdm_auth_failure": {
        "id": "T1110.001",
        "nome": "Brute Force: Password Guessing (GDM/Local)",
        "tatica": "Credential Access",
        "severidade": "MÉDIA",
        "url": "https://mitre.org"
    },
    "user_enumeration": {
        "id": "T1087.001",
        "nome": "Account Discovery: Local Account",
        "tatica": "Discovery",
        "severidade": "BAIXA",
        "url": "https://mitre.org"
    },
    "ssh_port_scanning": {
        "id": "T1595.002",
        "nome": "Active Scanning: Vulnerability Scanning",
        "tatica": "Reconnaissance",
        "severidade": "BAIXA",
        "url": "https://mitre.org"
    }
}
