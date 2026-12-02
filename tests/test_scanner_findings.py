from types import SimpleNamespace
import csv
import json
from threading import Event

import requests

from src.tools.dork_scanner import DorkScanner
from src.tools.fast_scanner import FastScanner


def response(text="", status=200):
    return SimpleNamespace(text=text, status_code=status)


def test_dork_timeout_is_inconclusive_not_vulnerable(monkeypatch):
    replies = iter([response("baseline")] + [requests.Timeout("slow") for _ in range(4)])

    def fake_get(*args, **kwargs):
        item = next(replies)
        if isinstance(item, BaseException):
            raise item
        return item

    monkeypatch.setattr("src.tools.dork_scanner.requests.get", fake_get)

    result = DorkScanner().test_sql_injection_payloads("https://example.test/item?id=1")

    assert result["status"] == "inconclusive"
    assert result["confidence"] == "none"
    assert result["vulnerable"] is False
    assert result["tested_payloads"][0]["vulnerable"] is False


def test_dork_response_difference_is_only_a_potential(monkeypatch):
    long_a = "A" * 600
    long_b = "B" * 600
    replies = iter([
        response("baseline"),
        response(long_a), response(long_b),
        response("same"), response("same"),
    ])
    monkeypatch.setattr("src.tools.dork_scanner.requests.get", lambda *a, **k: next(replies))

    result = DorkScanner().test_sql_injection_payloads("https://example.test/item?id=1")

    assert result["status"] == "potential"
    assert result["potentially_vulnerable"] is True
    assert result["vulnerable"] is False
    assert result["confidence"] == "medium"
    assert result["evidence"][0]["type"] == "true_false_response_difference"


def test_dork_sql_error_signature_is_reported_as_evidence(monkeypatch):
    replies = iter([
        response("normal page"),
        response("You have an error in your SQL syntax"),
        response("normal page"), response("normal page"), response("normal page"),
    ])
    monkeypatch.setattr("src.tools.dork_scanner.requests.get", lambda *a, **k: next(replies))

    result = DorkScanner().test_sql_injection_payloads("https://example.test/item?id=1")

    assert result["status"] == "confirmed"
    assert result["confidence"] == "high"
    assert result["vulnerable"] is True
    assert result["evidence"][0]["type"] == "sql_error_signature"


def test_fast_scanner_preserves_query_parameters_when_building_probe_url():
    url = FastScanner._query_value_url(
        "https://example.test/item?id=1&sort=recent", "' OR '1'='1"
    )

    from urllib.parse import parse_qsl, urlsplit

    assert parse_qsl(urlsplit(url).query) == [
        ("id", "1' OR '1'='1"),
        ("sort", "recent"),
    ]


def test_fast_scanner_does_not_confirm_generic_server_error():
    scanner = FastScanner(max_workers=1)

    class Session:
        def __init__(self):
            self.replies = iter([response("Internal Server Error", 500),
                                 response("Internal Server Error", 500)])

        def get(self, *args, **kwargs):
            return next(self.replies)

    assert scanner._sql_error_evidence(
        "https://example.test/item?id=1", Session()
    ) == []


def test_fast_scanner_url_pattern_alone_is_not_a_confirmed_finding():
    scanner = FastScanner(max_workers=1)

    class Session:
        def get(self, *args, **kwargs):
            return response("same normal page")

        def close(self):
            pass

    session = Session()
    scanner.session_pool.get_nowait()
    scanner.session_pool.put(session)
    result = scanner._scan_url_for_sqli_worker("https://example.test/item?id=1")

    assert result["status"] == "indication"
    assert result["vulnerable"] is False
    assert result["confidence"] == "low"
    assert result["evidence"][0]["type"] == "url_pattern"


def test_fast_scanner_returns_explicit_cancelled_results():
    scanner = FastScanner(max_workers=1)
    cancel_event = Event()
    cancel_event.set()

    results = scanner.scan_urls_for_sqli_parallel(
        ["https://example.test/item?id=1"], cancel_event=cancel_event
    )

    result = results["https://example.test/item?id=1"]
    assert result["status"] == "cancelled"
    assert result["vulnerable"] is False


def test_scan_finding_report_exports_status_confidence_and_evidence(tmp_path):
    scanner = DorkScanner()
    scanner.record_scan_result({
        "url": "https://example.test/item?id=1",
        "status": "potential",
        "confidence": "medium",
        "evidence": [{"type": "true_false_response_difference", "length_delta": 180}],
    })
    scanner.record_scan_result({
        "url": "https://example.test/item?id=2",
        "status": "not_detected",
        "confidence": "low",
        "evidence": [],
    })
    report = tmp_path / "findings.csv"

    assert scanner.export_vulnerable_urls(str(report), "csv") is True
    with report.open(newline="", encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))

    assert len(rows) == 1
    assert rows[0]["status"] == "potential"
    assert rows[0]["confidence"] == "medium"
    assert json.loads(rows[0]["evidence"]) == [
        {"type": "true_false_response_difference", "length_delta": 180}
    ]
