"""Deny-list feed sync (FR-27): HTTPS only, strict parsing, never an empty list."""
import io
import json

import pytest

from trainman.policy.feeds import FeedError, list_info, parse_feed, sync

from .test_control import PASS, approve, attach, env, run  # noqa: F401 - env is a fixture

SPAMHAUS_TXT = "; Spamhaus DROP List 2026/11/28\n; Expires\n1.10.16.0/20 ; SBL256894\n1.19.0.0/16 ; SBL434604\n"
SPAMHAUS_JSON = ('{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}\n'
                 '{"cidr":"2001:db8::/32","sblid":"SBL1","rir":"ripencc"}\n{"type":"metadata","timestamp":1}\n')
ZONE = "1.0.1.0/24\n1.0.2.0/23\n# comment\nnot-a-network\n"


def test_formats():
    assert parse_feed(SPAMHAUS_TXT) == ["1.10.16.0/20", "1.19.0.0/16"]
    assert parse_feed(SPAMHAUS_JSON) == ["1.10.16.0/20", "2001:db8::/32"]
    assert parse_feed(ZONE) == ["1.0.1.0/24", "1.0.2.0/23"]
    assert parse_feed("<html>error</html>") == []


class Opener:
    def __init__(self, bodies):
        self.bodies, self.urls = bodies, []

    def __call__(self, req, timeout):
        self.urls.append(req.full_url)
        body = self.bodies[req.full_url]
        if isinstance(body, Exception):
            raise body
        return io.BytesIO(body.encode())


def test_sync_writes_lists_and_keeps_the_old_one_on_failure(tmp_path):
    (tmp_path / "feeds").mkdir()
    (tmp_path / "feeds" / "sources.yaml").write_text(
        "feeds:\n  spamhaus-drop: https://feeds.example/drop.json\n  broken: https://feeds.example/broken\n"
        "  plain: http://feeds.example/plain\ngeo:\n  CN: https://feeds.example/cn.zone\n")
    (tmp_path / "feeds" / "broken.txt").write_text("9.9.9.0/24\n")
    opener = Opener({"https://feeds.example/drop.json": SPAMHAUS_JSON, "https://feeds.example/broken": "<html/>",
                     "https://feeds.example/cn.zone": ZONE})
    results = {r["list"]: r for r in sync(tmp_path, opener=opener)}
    assert results["feeds/spamhaus-drop"]["ok"] and results["feeds/spamhaus-drop"]["entries"] == 2
    assert results["geo/CN"]["ok"]
    assert not results["feeds/broken"]["ok"] and (tmp_path / "feeds" / "broken.txt").read_text() == "9.9.9.0/24\n"
    assert not results["feeds/plain"]["ok"] and "HTTPS only" in results["feeds/plain"]["error"]
    assert "http://feeds.example/plain" not in opener.urls
    info = list_info(tmp_path / "feeds" / "spamhaus-drop.txt")
    assert info["entries"] == "2" and info["source"] == "https://feeds.example/drop.json" and len(info["sha256"]) == 64


def test_sync_needs_a_sources_file(tmp_path):
    with pytest.raises(FeedError):
        sync(tmp_path, opener=Opener({}))


def test_the_report_names_the_lists_a_run_used(env):
    svc, _, _ = env
    (svc.state / "feeds").mkdir()
    (svc.state / "feeds" / "spamhaus-drop.txt").write_text("# source: https://feeds.example/drop\n# entries: 1\n"
                                                          "# sha256: abc\n198.51.100.0/24\n")
    svc.auth.set_passphrase(PASS)
    attach(svc)
    approve(svc)
    run(svc.seal("run-aaaa1111", "completed"))
    report = json.loads((svc.runs["run-aaaa1111"].dir / "report" / "report.json").read_text())
    assert report["coverage"]["deny_lists"]["feeds/spamhaus-drop"]["sha256"] == "abc"
    assert report["coverage"]["deny_lists_missing"] == ["geo/CN"]
