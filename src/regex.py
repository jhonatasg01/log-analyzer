import re

def padrao_data():
    padroes_data = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}:\d{2}:\d{2})\.\d+[+-]\d{2}:\d{2}")
    return padroes_data

def padrao_sshd():
    #Padrões para SSHD (Brute force, usuários inválidos, scanners e chaves)
    padroes_sshd = [
        #Falha de senha (usuário válido ou inválido)
        re.compile(
            r"""
            ^(?P<timestamp>\S+)\s+
            (?P<host>\S+)\s+
            sshd(?:-session)?\[\d+]:\s+
            Failed\s+(?P<metodo>password|publickey)\s+for\s+(?:invalid\s+user\s+)?
            (?P<username>\S+)\s+from\s+
            (?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<src_port>\d+)
        """,
            re.VERBOSE,
        ),
        #Tentativa de login com usuário inexistente (comum em bots/wordlists)
        re.compile(
            r"""
            ^(?P<timestamp>\S+)\s+
            (?P<host>\S+)\s+
            sshd(?:-session)?\[\d+]:\s+
            Invalid\s+user\s+(?P<username>\S+)\s+from\s+
            (?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})(?:\s+port\s+(?P<src_port>\d+))?
        """,
            re.VERBOSE,
        ),
        #Desconexão na fase preauth / Banner exchange (típico de scanners como Nmap/Masscan)
        re.compile(
            r"""
            ^(?P<timestamp>\S+)\s+
            (?P<host>\S+)\s+
            sshd(?:-session)?\[\d+]:\s+
            (?:Connection\s+(?:closed|reset)\s+by\s+(?:authenticating\s+user\s+(?P<username>\S+)\s+)?|
            Did\s+not\s+receive\s+identification\s+string\s+from\s+|
            banner\s+exchange:\s+Connection\s+from\s+)
            (?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<src_port>\d+)
        """,
            re.VERBOSE,
        ),
        #Excesso de tentativas de autenticação (Bloqueio nativo do SSHD)
        re.compile(
            r"""
            ^(?P<timestamp>\S+)\s+
            (?P<host>\S+)\s+
            sshd(?:-session)?\[\d+]:\s+
            maximum\s+authentication\s+attempts\s+exceeded\s+for\s+(?:invalid\s+user\s+)?
            (?P<username>\S+)\s+from\s+
            (?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<src_port>\d+)
        """,
            re.VERBOSE,
        ),
    ]
    return padroes_sshd

def padrao_pam():
    #Padrão para PAM (Captura falhas no SSH, su, sudo, cockpit, gdm, etc.)
    padroes_pam = re.compile(
        r"""
        ^(?P<timestamp>\S+)\s+
        (?P<host>\S+)\s+
        (?P<servico>[\w-]+)(?:\[?\d*])?:\s+
        pam_unix\([^)]+\):\s+authentication\s+failure;
        (?:.*?tty=(?P<tty>\S+))?
        (?:.*?rhost=(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3}))?
        (?:.*?user=(?P<username>\S+))?
    """,
        re.VERBOSE,
    )
    return padroes_pam


