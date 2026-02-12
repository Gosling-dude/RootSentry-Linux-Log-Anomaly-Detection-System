from rootsentry.config import RuleConfig
from rootsentry.log_parser import LogParser
from rootsentry.rule_engine import RuleEngine


def test_bruteforce_rule_fires_on_threshold():
    parser = LogParser()
    engine = RuleEngine(RuleConfig(brute_force_attempts=3, brute_force_window_seconds=120))

    lines = [
        "Feb 12 09:00:01 host sshd[1]: Failed password for user a from 203.0.113.10 port 1 ssh2",
        "Feb 12 09:00:10 host sshd[1]: Failed password for user b from 203.0.113.10 port 2 ssh2",
        "Feb 12 09:00:20 host sshd[1]: Failed password for user c from 203.0.113.10 port 3 ssh2",
    ]

    alerts = []
    for line in lines:
        event = parser.parse("/var/log/auth.log", line)
        alerts.extend(engine.evaluate(event))

    assert any(alert.event_type == "brute_force_detected" for alert in alerts)
