import unittest

from src.detector import detect_brute_force
from src.models import Event
from src.parser import parse_line


def line(second: int, message: str, pid: int = 1) -> str:
    """Cria uma linha de log para os testes."""
    return f"2026-12-19T01:00:{second:02d}.000001+00:00 h sshd[{pid}]: {message}"


def parse(text: str) -> Event:
    """Interpreta a linha e falha se ela não for reconhecida."""
    event = parse_line(text)
    assert event is not None, f"Linha não reconhecida: {text}"
    return event


FAILED = "Failed password for root from 8.8.8.8 port 22 ssh2"


class CoreTest(unittest.TestCase):
    """Seis testes sobre ordem, duplicatas, contagem dupla, IP forjado, IPv6 e usuário do PAM."""
    def test_brute_force_out_of_order(self):
        events = [parse(line(s, FAILED)) for s in (4, 0, 3, 1, 2)]
        self.assertEqual(detect_brute_force(events)[0].attempts, 5)

    def test_duplicated_lines_count_once(self):
        events = [parse(line(1, FAILED))] * 10
        self.assertEqual(detect_brute_force(events), [])

    def test_invalid_user_is_not_counted_twice(self):
        events = []
        for pid in range(3):
            events.append(parse_line(line(pid, "Invalid user a from 8.8.8.8 port 22", pid)))
            events.append(parse_line(line(pid + 10, FAILED, pid)))
        self.assertEqual(detect_brute_force(events), [])

    def test_forged_ip_in_username(self):
        event = parse(line(0, "Invalid user a from 8.8.8.8 from 6.6.6.6 port 5"))
        self.assertEqual(event.src_ip, "6.6.6.6")

    def test_ipv6(self):
        event = parse(line(0, "Failed password for root from 2001:db8::1 port 22 ssh2"))
        self.assertEqual(event.src_ip, "2001:db8::1")

    def test_pam_user_is_not_ruser(self):
        event = parse(
            "2026-12-19T01:00:00+00:00 h su: pam_unix(su:auth): authentication failure; "
            "logname= uid=0 euid=0 tty=pts/0 ruser=bob rhost=  user=alice"
        )
        self.assertEqual(event.username, "alice")


if __name__ == "__main__":
    unittest.main()
