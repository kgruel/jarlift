"""`./dev upstream`, which the weekly workflow runs: scripts/upstream.sh against a stand-in `gh`."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
OLD, NEW = "a" * 40, "b" * 40
TITLE = f"yt-dlp changed cookies.py ({NEW[:8]})"

# Answers from files in $STATE, and logs each `gh issue` and `gh label` command but `list`.
GH = """#!/bin/sh
case "$1 $2" in
    "api "*per_page=1) cat "$STATE/latest" ;;
    "api "*per_page=100) echo "bbbbbbbb 2026-01-01 a change by @someone" ;;
    "api "*/contents/*) cat "$STATE/at-${2##*ref=}" ;;
    "issue list") cat "$STATE/open" ;;
    *) echo "$1 $2 $*" >> "$STATE/calls" ;;
esac
"""


class Upstream:
    def __init__(self, tmp_path: Path) -> None:
        self.checkout, self.state = tmp_path / "checkout", tmp_path / "state"
        shutil.copytree(ROOT / "scripts", self.checkout / "scripts")
        self.reviewed = self.checkout / "scripts" / "ytdlp-cookies-reviewed"
        self.reviewed.write_text(OLD + "\n")
        self.state.mkdir()
        for name, text in {"latest": NEW, f"at-{OLD}": "old = 1\n", f"at-{NEW}": "new = 2\n", "open": ""}.items():
            (self.state / name).write_text(text)
        gh = tmp_path / "bin" / "gh"
        gh.parent.mkdir()
        gh.write_text(GH)
        gh.chmod(0o700)
        path = f"{gh.parent}{os.pathsep}{os.environ['PATH']}"
        self.env = os.environ | {"PATH": path, "STATE": str(self.state), "GITHUB_REPOSITORY": "owner/jarlift"}

    def run(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        command = ["bash", str(self.checkout / "scripts" / "upstream.sh"), *arguments]
        return subprocess.run(command, env=self.env, capture_output=True, text=True, timeout=30)

    def calls(self) -> list[str]:
        """The first two words of each logged command."""
        log = self.state / "calls"
        return [" ".join(line.split()[:2]) for line in log.read_text().splitlines()] if log.exists() else []


@pytest.fixture
def upstream(tmp_path: Path) -> Upstream:
    return Upstream(tmp_path)


def test_no_change_reports_nothing(upstream: Upstream) -> None:
    (upstream.state / f"at-{NEW}").write_text("old = 1\n")
    done = upstream.run("--issue")
    assert (done.returncode, upstream.calls()) == (0, [])
    assert "as reviewed" in done.stdout


def test_a_change_is_reported_with_its_diff_and_the_command_that_records_the_review(upstream: Upstream) -> None:
    done = upstream.run()
    assert done.returncode == 0
    assert "\n-old = 1\n+new = 2\n" in done.stdout
    assert f"./dev upstream --reviewed {NEW}" in done.stdout


def test_a_commit_subject_in_the_report_mentions_nobody(upstream: Upstream) -> None:
    outside_code = re.sub(r"^~~~~\w*\n.*?^~~~~$", "", upstream.run().stdout, flags=re.M | re.S)
    assert "@" not in outside_code


def test_a_long_diff_fits_in_an_issue(upstream: Upstream) -> None:
    (upstream.state / f"at-{NEW}").write_text("caf\u00e9 = 1\n" * 20_000)
    done = upstream.run()
    assert len(done.stdout) < 65536
    assert "The diff is cut short." in done.stdout


@pytest.mark.parametrize(
    ("open_issue", "calls"),
    [
        ("", ["label create", "issue create"]),
        (f"7 {TITLE}\n", []),
        ("7 yt-dlp changed cookies.py (cccccccc)\n", ["issue edit", "issue comment"]),
    ],
    ids=["none open", "already reported", "an earlier change is open"],
)
def test_there_is_one_open_issue_and_it_is_current(upstream: Upstream, open_issue: str, calls: list[str]) -> None:
    (upstream.state / "open").write_text(open_issue)
    done = upstream.run("--issue")
    assert done.returncode == 0, done.stderr
    assert upstream.calls() == calls


@pytest.mark.parametrize("missing", ["latest", f"at-{OLD}", f"at-{NEW}"])
def test_a_file_github_cannot_give_fails_the_job(upstream: Upstream, missing: str) -> None:
    """If yt-dlp moves the file, a job that passed would look like no change."""
    (upstream.state / missing).unlink()
    assert upstream.run("--issue").returncode != 0
    assert upstream.calls() == []


def test_only_a_full_commit_is_recorded_as_reviewed(upstream: Upstream) -> None:
    for wrong in ([], ["main"], [NEW[:8]]):
        assert upstream.run("--reviewed", *wrong).returncode == 2
    assert upstream.reviewed.read_text() == OLD + "\n"
    assert upstream.run("--reviewed", NEW).returncode == 0
    assert upstream.reviewed.read_text() == NEW + "\n"


def test_the_recorded_review_is_a_full_commit() -> None:
    assert re.fullmatch(r"[0-9a-f]{40}\n", (ROOT / "scripts" / "ytdlp-cookies-reviewed").read_text())


def test_the_workflow_runs_the_command_weekly_and_may_write_issues_only() -> None:
    text = (ROOT / ".github" / "workflows" / "upstream.yml").read_text()
    assert re.search(r'^    - cron: "\d+ \d+ \* \* [0-6]"$', text, re.M)
    assert "\npermissions:\n  contents: read\n  issues: write\n\n" in text
    assert re.findall(r"^        run: (.*)$", text, re.M) == ["./dev upstream --issue"]
