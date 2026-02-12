from rootsentry.log_parser import LogParser


def test_parses_failed_ssh_event():
    parser = LogParser()
    line = "Feb 12 09:00:01 host sshd[2345]: Failed password for invalid user admin from 203.0.113.10 port 51322 ssh2"
    event = parser.parse("/var/log/auth.log", line)

    assert event.event_type == "failed_ssh_login"
    assert event.username == "admin"
    assert event.source_ip == "203.0.113.10"


def test_handles_malformed_entry():
    parser = LogParser()
    event = parser.parse("/var/log/auth.log", "totally malformed line")
    assert event.event_type == "malformed"
