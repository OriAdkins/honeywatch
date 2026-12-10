from dataclasses import dataclass
from typing import Literal

from app.services.detection import Alert


@dataclass(frozen=True)
class Recommendation:
    priority: Literal["low", "medium", "high"]
    title: str
    detail: str


def recommend(username_counts: dict[str, int], alerts: list[Alert]) -> list[Recommendation]:
    recs: list[Recommendation] = []
    total = sum(username_counts.values())
    root = username_counts.get("root", 0)
    if total and root / total >= 0.4:
        recs.append(
            Recommendation(
                "high",
                "Disable direct root SSH login",
                f"{root / total:.0%} of observed login attempts target 'root'. Set "
                "PermitRootLogin no and use key-based auth with a non-default admin user.",
            )
        )
    rules = {a.rule for a in alerts}
    if "brute_force" in rules:
        recs.append(
            Recommendation(
                "high",
                "Rate-limit and lock out repeated failures",
                "Brute-force bursts were detected. Add fail2ban or equivalent, enforce MFA, and "
                "prefer SSH keys over passwords.",
            )
        )
    if "credential_stuffing" in rules:
        recs.append(
            Recommendation(
                "medium",
                "Defend against credential stuffing",
                "Sources are rotating through many usernames. Check passwords against breach lists "
                "and add per-account throttling and anomaly alerts.",
            )
        )
    if "web_scan" in rules:
        recs.append(
            Recommendation(
                "medium",
                "Reduce web attack surface",
                "Scanners are probing for known paths. Remove unused endpoints and admin panels, "
                "keep software patched, and consider a WAF.",
            )
        )
    if not recs:
        recs.append(
            Recommendation("low", "No urgent findings", "Keep monitoring; baseline noise only.")
        )
    return recs
