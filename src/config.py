#Dicionário de tradução dos logs
def dicionario():
    traducao_resultado = {
        "Failed": "Falha",
        "Invalid user": "Falha (Usuário inválido)",
        "maximum authentication attempts exceeded": (
            "Bloqueado (Excesso de tentativas)"
        ),
        "Disconnected": "Desconectado",
        "Connection closed": "Conexão encerrada",
        "Connection reset": "Conexão resetada",
        "authentication failure": "Falha na autenticação",
        "auth": "Autenticação",
        "password": "Senha",
        "Did not receive": "String de identificação não recebida",
        "banner exchange": "Troca de banners",
        "gdm-password": "Tela gráfica",
        "sshd": "SSH",
        "Bad protocol version identification": "Identificação de protocolo inválida (Scanner)",
        "Unable to negotiate with": "Falha na negociação SSH (Algoritmo incompatível)",
    }
    return traducao_resultado