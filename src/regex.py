"""Padrões compilados uma única vez, na importação do módulo.

Usuário e mensagens são controlados pelo atacante: sempre que o formato
permite, o IP é ancorado no FIM da linha para impedir IP forjado.
"""
import re

_PREFIX = r"^(?P<timestamp>\S+)\s+(?P<host>\S+)\s+"
_SSHD = _PREFIX + r"(?P<service>sshd(?:-session)?)\[(?P<pid>\d+)\]:\s+"
_FROM = r"\s+from\s+(?P<src_ip>\S+)\s+port\s+(?P<src_port>\d+)"
_END = r"(?:\s+\[preauth\])?$"


def _sshd(message: str) -> re.Pattern[str]:
    """Monta um padrão com o prefixo comum do SSH."""
    return re.compile(_SSHD + rf"(?P<raw_message>{message})")


SSHD_PATTERNS: tuple[re.Pattern[str], ...] = (
    _sshd(
        r"(?P<result>Failed)\s+(?P<method>password|publickey)\s+for\s+"
        rf"(?:invalid\s+user\s+)?(?P<username>.*){_FROM}\s+ssh2(?::\s.*)?$"
    ),
    _sshd(
        r"(?P<result>Invalid user)\s+(?P<username>.*)\s+from\s+"
        r"(?P<src_ip>\S+)(?:\s+port\s+(?P<src_port>\d+))?$"
    ),
    _sshd(
        r"(?:error:\s+)?(?P<result>maximum authentication attempts exceeded)\s+for\s+"
        rf"(?:invalid\s+user\s+)?(?P<username>.*){_FROM}\s+ssh2{_END}"
    ),
    _sshd(
        r"(?P<result>Connection (?:closed|reset)|Disconnected)\s+(?:by|from)\s+"
        r"(?:(?:(?:authenticating|invalid)\s+)?user\s+(?P<username>.*)\s+)?"
        rf"(?P<src_ip>\S+)\s+port\s+(?P<src_port>\d+){_END}"
    ),
    _sshd(rf"(?P<result>Did not receive) identification string{_FROM}$"),
    _sshd(
        r"(?P<result>banner exchange): Connection from\s+"
        r"(?P<src_ip>\S+)\s+port\s+(?P<src_port>\d+).*"
    ),
    _sshd(rf"(?P<result>Bad protocol version identification)\s.*{_FROM}$"),
    _sshd(
        r"(?P<result>Unable to negotiate with)\s+"
        r"(?P<src_ip>\S+)\s+port\s+(?P<src_port>\d+):.*"
    ),
)

PAM_PATTERN = re.compile(
    _PREFIX
    + r"(?P<service>[\w-]+)(?:\[(?P<pid>\d+)]|])?:\s+"
    r"(?P<raw_message>pam_unix\([^:]+:(?P<method>[^)]+)\):\s+"
    r"(?P<result>authentication failure);"
    r"(?=(?:.*?\stty=(?P<tty>\S+))?)"
    r"(?=(?:.*?\srhost=(?P<src_ip>\S+))?)"
    r"(?=(?:.*?\suser=(?P<username>.+))?)"
    r".*)"
)
