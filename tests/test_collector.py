import json
import os

import pytest

from collector.ship_cowrie import PermanentError, TailReader, send, to_event

TS = "2026-12-10T12:00:00.000000Z"


def test_to_event_maps_logins_and_connects():
    login = {"eventid": "cowrie.login.failed", "timestamp": TS, "src_ip": "203.0.113.5",
             "username": "root", "password": "toor"}  # fmt: skip
    assert to_event(login, "CN") == {
        "ts": TS, "src_ip": "203.0.113.5", "service": "ssh",
        "username": "root", "password": "toor", "country": "CN",
    }  # fmt: skip
    connect = {"eventid": "cowrie.session.connect", "timestamp": TS, "src_ip": "203.0.113.5"}
    assert to_event(connect) == {"ts": TS, "src_ip": "203.0.113.5", "service": "ssh"}


def test_to_event_ignores_untracked_and_malformed():
    assert (
        to_event({"eventid": "cowrie.command.input", "timestamp": TS, "src_ip": "1.2.3.4"}) is None
    )
    assert to_event({"eventid": "cowrie.login.failed", "timestamp": TS}) is None
    assert to_event({"eventid": "cowrie.login.failed", "timestamp": TS, "src_ip": 5}) is None


def test_tail_reader_resumes_and_skips_partial_lines(tmp_path):
    log, state = tmp_path / "cowrie.json", tmp_path / "state.json"
    log.write_bytes(b'{"a":1}\n{"b":2}\n{"c":')  # last line still being written
    r = TailReader(log, state)
    r.start()
    assert r.read_lines(10) == ['{"a":1}\n', '{"b":2}\n']
    r.commit()
    r.f.close()

    with log.open("ab") as f:
        f.write(b"3}\n")
    r2 = TailReader(log, state)  # simulated restart resumes from the saved offset
    r2.start()
    assert r2.read_lines(10) == ['{"c":3}\n']
    r2.f.close()


@pytest.mark.skipif(
    os.name == "nt", reason="Windows can't rename open files; shipper is Linux-only"
)
def test_tail_reader_drains_old_file_then_follows_rotation(tmp_path):
    log, rotated = tmp_path / "cowrie.json", tmp_path / "cowrie.json.1"
    log.write_bytes(b'{"a":1}\n')
    r = TailReader(log, tmp_path / "state.json")
    r.start()
    os.replace(log, rotated)
    with rotated.open("ab") as f:
        f.write(b'{"late":1}\n')  # written to the old file just before rotation
    log.write_bytes(b'{"new":1}\n')

    assert r.read_lines(10) == ['{"a":1}\n', '{"late":1}\n']  # old handle drained first
    r.check_rotation()
    assert r.read_lines(10) == ['{"new":1}\n']
    r.f.close()


def test_send_retries_transient_errors_then_succeeds():
    calls, sleeps = [], []

    def post(events):
        calls.append(events)
        if len(calls) < 3:
            raise OSError("network down")

    send([{"x": 1}], post, sleeps.append)
    assert len(calls) == 3 and sleeps == [2.0, 4.0]


def test_send_isolates_and_drops_rejected_events():
    delivered = []

    def post(events):
        if len(events) > 1 or events[0]["bad"]:
            raise PermanentError("422")
        delivered.append(events[0])

    send(
        [{"bad": False, "i": 1}, {"bad": True, "i": 2}, {"bad": False, "i": 3}],
        post,
        lambda s: None,
    )
    assert [e["i"] for e in delivered] == [1, 3]


def test_state_file_is_valid_json(tmp_path):
    log, state = tmp_path / "cowrie.json", tmp_path / "state.json"
    log.write_bytes(b"{}\n")
    r = TailReader(log, state)
    r.start()
    r.read_lines(10)
    r.commit()
    r.f.close()
    assert json.loads(state.read_text())["offset"] == 3
