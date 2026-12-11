import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import openxs_collector as c
import pytest


@pytest.fixture(autouse=True)
def _lock_file(tmp_path, monkeypatch):
    monkeypatch.setattr(c, "LOCK_FILE", str(tmp_path / "collector.lock"))


def test_main_runs_all_jobs_and_reports_status(capsys):
    c.JOBS = [("ok-job", lambda: "did the thing")]
    assert c.main() == 0
    assert "[ok-job] did the thing" in capsys.readouterr().out


def test_main_reports_failure_but_keeps_running_other_jobs(capsys):
    def failing():
        raise RuntimeError("boom")

    calls = []
    c.JOBS = [("broken", failing), ("fine", lambda: calls.append(1) or "ok")]
    assert c.main() == 1  # at least one job failed
    out = capsys.readouterr()
    assert "[broken] FAILED: boom" in out.err
    assert "[fine] ok" in out.out
    assert calls == [1]  # the second job still ran despite the first failing


def test_main_skips_when_previous_run_still_holds_the_lock(capsys):
    calls = []
    c.JOBS = [("job", lambda: calls.append(1) or "ran")]
    held = c._acquire_lock()  # simulates a previous collector still running
    try:
        assert c.main() == 0
        assert calls == []  # no job ran on top of the in-flight one
        assert "still in progress" in capsys.readouterr().out
    finally:
        held.close()
    assert c.main() == 0  # lock released -> next tick runs normally
    assert calls == [1]
