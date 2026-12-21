import re

def padrao_data():
    padroes_data = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}:\d{2}:\d{2})\.\d+[+-]\d{2}:\d{2}")
    return padroes_data

def padrao_pam():
  # Padrão para PAM (Captura falhas no SSH, su, sudo, cockpit, gdm, etc.)
  padroes_pam = re.compile(
      r"""
        ^(?P<timestamp>\S+)\s+
        (?P<host>\S+)\s+
        (?P<servico>[\w-]+)(?:\[?\d*])?:\s+
        (?P<mensagem_bruta>
            pam_unix\([^:]+:(?P<metodo>[^)]+)\):\s+
            (?P<resultado>authentication\s+failure);
            (?:.*?tty=(?P<tty>\S+))?
            (?:.*?rhost=(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3}))?
            (?:.*?user=(?P<username>\S+))?.*
        )
        """,
      re.VERBOSE,
  )
  return padroes_pam

def padrao_sshd():
  padroes_sshd = [
      # 1. Falha de senha ou chave (ex: Failed password...)
      re.compile(
          r"""
            ^(?P<timestamp>\S+)\s+
            (?P<host>\S+)\s+
            sshd(?:-session)?\[\d+]:\s+
            (?P<mensagem_bruta>
                (?P<resultado>Failed)\s+(?P<metodo>password|publickey)\s+for\s+(?:invalid\s+user\s+)?
                (?P<username>\S+)\s+from\s+
                (?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<src_port>\d+).*
            )
            """,
          re.VERBOSE,
      ),
      # 2. Tentativa com usuário inexistente (ex: Invalid user...)
      re.compile(
          r"""
            ^(?P<timestamp>\S+)\s+
            (?P<host>\S+)\s+
            sshd(?:-session)?\[\d+]:\s+
            (?P<mensagem_bruta>
                (?P<resultado>Invalid\s+user)\s+(?P<username>\S+)\s+from\s+
                (?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})(?:\s+port\s+(?P<src_port>\d+))?.*
            )
            """,
          re.VERBOSE,
      ),
      # 3. Desconexões e scanners (Inclui "Disconnected from" e "Connection closed/reset")
      re.compile(
          r"""
            ^(?P<timestamp>\S+)\s+
            (?P<host>\S+)\s+
            sshd(?:-session)?\[\d+]:\s+
            (?P<mensagem_bruta>
                (?P<resultado>Connection\s+(?:closed|reset)|Disconnected|Did\s+not\s+receive|banner\s+exchange)
                (?:.*?authenticating\s+user\s+(?P<username>\S+))?.*?
                (?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<src_port>\d+).*
            )
            """,
          re.VERBOSE,
      ),
      # 4. Excesso de tentativas (Inclui o "error: " opcional no início)
      re.compile(
          r"""
            ^(?P<timestamp>\S+)\s+
            (?P<host>\S+)\s+
            sshd(?:-session)?\[\d+]:\s+
            (?P<mensagem_bruta>
                (?:error:\s+)?(?P<resultado>maximum\s+authentication\s+attempts\s+exceeded)\s+for\s+(?:invalid\s+user\s+)?
                (?P<username>\S+)\s+from\s+
                (?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<src_port>\d+).*
            )
            """,
          re.VERBOSE,
      ),
      # 5. Erros de protocolo e negociação (Scanners HTTP, algoritmos antigos, etc.)
      re.compile(
          r"""
        ^(?P<timestamp>\S+)\s+
        (?P<host>\S+)\s+
        sshd(?:-session)?\[\d+]:\s+
        (?P<mensagem_bruta>
            (?P<resultado>Bad\s+protocol\s+version\s+identification|Unable\s+to\s+negotiate\s+with).*?
            (?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<src_port>\d+).*
        )
        """,
          re.VERBOSE,
      ),
  ]
  return padroes_sshd
