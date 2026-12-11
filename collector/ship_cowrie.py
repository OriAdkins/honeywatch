"""Ship Cowrie honeypot events to the HoneyWatch ingest API.

Runs on the honeypot host. Standard library only (plus `geoip2` if you want country lookup):

    HONEYWATCH_URL=https://honeywatch.example.com HONEYWATCH_INGEST_API_KEY=... \\
        python3 ship_cowrie.py --log /home/cowrie/cowrie/var/log/cowrie/cowrie.json

The read position is saved after every successful upload, so restarts resume where they left
off. Delivery is at-least-once: a batch whose response is lost in transit is sent again.
"""

import argparse
import json
import logging
import os
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any, BinaryIO
from urllib.parse import urlsplit

log = logging.getLogger("ship_cowrie")

BATCH_MAX = 500  # matches the API's EventBatch limit
LOGIN_EVENTS = {"cowrie.login.failed", "cowrie.login.success"}


def _str(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def to_event(record: dict[str, Any], country: str | None = None) -> dict[str, Any] | None:
    """Map one Cowrie JSON record to an EventIn payload, or None if we don't track it."""
    eid = record.get("eventid")
    ts, ip = _str(record.get("timestamp")), _str(record.get("src_ip"))
    if not ts or not ip:
        return None
    event: dict[str, Any] = {"ts": ts, "src_ip": ip, "service": "ssh"}
    if eid in LOGIN_EVENTS:
        event["username"] = _str(record.get("username"))
        event["password"] = _str(record.get("password"))
    elif eid != "cowrie.session.connect":
        return None
    if country:
        event["country"] = country
    return event


class TailReader:
    """Follows a log file across restarts (saved offset) and rotation (inode change)."""

    def __init__(self, path: Path, state_path: Path):
        self.path, self.state_path = path, state_path
        self.f: BinaryIO | None = None
        self.inode: int | None = None

    def _open(self, offset: int) -> None:
        if self.f:
            self.f.close()
        self.f = self.path.open("rb")  # binary: exact byte offsets, never splits a UTF-8 char
        self.inode = os.fstat(self.f.fileno()).st_ino
        size = os.fstat(self.f.fileno()).st_size
        self.f.seek(offset if offset <= size else 0)  # file shrank: truncated, start over

    def start(self) -> None:
        state = {}
        if self.state_path.exists():
            state = json.loads(self.state_path.read_text())
        same_file = state.get("inode") == self.path.stat().st_ino
        self._open(state.get("offset", 0) if same_file else 0)

    def read_lines(self, max_lines: int) -> list[str]:
        """Return up to max_lines complete lines. A partial last line is left for next time."""
        assert self.f is not None  # noqa: S101 - start() must be called first
        lines: list[str] = []
        while len(lines) < max_lines:
            pos = self.f.tell()
            line = self.f.readline()
            if not line:
                break
            if not line.endswith(b"\n"):  # Cowrie is mid-write; re-read once it's complete
                self.f.seek(pos)
                break
            lines.append(line.decode("utf-8", errors="replace"))
        return lines

    def check_rotation(self) -> None:
        """Call only after the current handle is fully drained, so no lines are skipped."""
        try:
            if self.path.stat().st_ino != self.inode:
                log.info("log rotated, switching to new %s", self.path)
                self._open(0)
        except FileNotFoundError:
            pass  # between rotate and re-create; try again next poll

    def commit(self) -> None:
        assert self.f is not None  # noqa: S101
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"inode": self.inode, "offset": self.f.tell()}))
        os.replace(tmp, self.state_path)  # atomic, so a crash never leaves a corrupt state file


class PermanentError(Exception):
    pass


def make_poster(url: str, api_key: str) -> Callable[[list[dict[str, Any]]], None]:
    endpoint = url.rstrip("/") + "/api/v1/events"

    def post(events: list[dict[str, Any]]) -> None:
        req = urllib.request.Request(  # noqa: S310 - scheme validated in main()
            endpoint,
            data=json.dumps({"events": events}).encode(),
            headers={"Content-Type": "application/json", "X-API-Key": api_key},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15):  # noqa: S310
                pass
        except urllib.error.HTTPError as e:
            if e.code == 422:
                raise PermanentError(e.read()[:300].decode(errors="replace")) from e
            raise

    return post


def send(events: list[dict[str, Any]], post: Callable, sleep: Callable = time.sleep) -> None:
    """Send a batch, retrying transient failures forever. A rejected (422) batch is re-sent one
    event at a time so a single bad record can't block the stream; bad records are dropped."""
    delay = 2.0
    while True:
        try:
            post(events)
            return
        except PermanentError as e:
            if len(events) == 1:
                log.warning("dropping event rejected by API: %s (%s)", events[0], e)
                return
            log.warning("batch rejected, retrying events individually")
            for ev in events:
                send([ev], post, sleep)
            return
        except Exception as e:  # network down, 5xx, 401 from a bad key: wait and retry
            log.error("upload failed (%s), retrying in %.0fs", e, delay)
            sleep(delay)
            delay = min(delay * 2, 300)


def make_geo(db_path: str | None) -> Callable[[str], str | None]:
    if not db_path:
        return lambda ip: None
    import geoip2.database  # optional dependency: pip install geoip2
    import geoip2.errors

    reader = geoip2.database.Reader(db_path)

    def lookup(ip: str) -> str | None:
        try:
            return reader.country(ip).country.iso_code
        except (geoip2.errors.AddressNotFoundError, ValueError):
            return None

    return lookup


def run(reader: TailReader, post: Callable, geo: Callable, poll: float) -> None:
    reader.start()
    while True:
        lines = reader.read_lines(BATCH_MAX)
        events = []
        for line in lines:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            ip = _str(record.get("src_ip"))
            if ev := to_event(record, geo(ip) if ip else None):
                events.append(ev)
        if events:
            send(events, post)
            log.info("shipped %d events", len(events))
        if lines:
            reader.commit()
        if len(lines) < BATCH_MAX:
            reader.check_rotation()
            time.sleep(poll)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--log", required=True, type=Path, help="path to cowrie.json")
    p.add_argument("--state", type=Path, default=Path("/var/lib/honeywatch-shipper/state.json"))
    p.add_argument("--geoip-db", help="GeoLite2-Country.mmdb for country lookup (optional)")
    p.add_argument("--poll", type=float, default=5.0, help="seconds between checks when idle")
    args = p.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    url, key = os.environ.get("HONEYWATCH_URL"), os.environ.get("HONEYWATCH_INGEST_API_KEY")
    if not url or not key:
        sys.exit("HONEYWATCH_URL and HONEYWATCH_INGEST_API_KEY must be set")
    parts = urlsplit(url)
    if parts.scheme != "https" and parts.hostname not in ("localhost", "127.0.0.1"):
        sys.exit("HONEYWATCH_URL must be https:// (the API key would be sent in clear text)")

    args.state.parent.mkdir(parents=True, exist_ok=True)
    run(TailReader(args.log, args.state), make_poster(url, key), make_geo(args.geoip_db), args.poll)


if __name__ == "__main__":
    main()
