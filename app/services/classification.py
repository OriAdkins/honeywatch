"""Map a raw honeypot event to a human-readable attack type. Pure, like detection."""

# Checked in order; first substring match on the lowercased HTTP path wins.
_HTTP_RULES: list[tuple[str, tuple[str, ...]]] = [
    ("WordPress probe", ("wp-", "xmlrpc.php", "wordpress")),
    ("Secrets / config exposure", (".env", ".git", "actuator", "config", "backup", ".sql", ".zip")),
    ("Admin panel probe", ("admin", "phpmyadmin", "login", "manager")),
    ("Router / IoT exploit", ("cgi-bin", "boaform", "hnap", "goform")),
    ("Web shell probe", ("shell", "cmd", ".php?")),
]


def classify(service: str, path: str | None, username: str | None) -> str:
    if service == "ssh":
        return "SSH login attempt" if username is not None else "SSH connection"
    if service == "http":
        p = (path or "").lower()
        for label, needles in _HTTP_RULES:
            if any(n in p for n in needles):
                return label
        return "Other HTTP probe"
    return "Other"
