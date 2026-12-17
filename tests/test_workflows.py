"""The workflows do what the family's release and CI rules say, run as GitHub runs them.

publish.yml publishes only from the tag v<project.version>. It uploads with ``skip-existing: true``,
so a tag pushed without a version bump would build the old version, skip the upload and report
success; and workflow_dispatch can start from any branch or tag. The guard job fails both before
anything is tested, built or uploaded. These tests run the guard's own shell, as written in the
workflow, against the project's real pyproject.toml.

ci.yml runs ``./dev check`` in each matrix cell, and nothing else that checks the code, so CI and a
local check cannot disagree.

This file is byte-identical in every library of the family.
"""

from __future__ import annotations

import os
import re
import subprocess
import tomllib
from pathlib import Path

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
VERSION: str = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
GUARD = "Check the tag names the project version"


def _jobs(workflow: str) -> dict[str, str]:
    """Each job of a workflow, by id, with its text."""
    body = (WORKFLOWS / workflow).read_text(encoding="utf-8").split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([\w-]+):\n", body, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2], strict=True))


def _steps(job: str) -> list[dict[str, str]]:
    """Each step of a job, in order: its keys, each with its value's text. A block value (``run: |``)
    keeps its lines, dedented."""
    steps: list[dict[str, str]] = []
    for chunk in re.split(r"^      - ", job, flags=re.M)[1:]:
        step: dict[str, str] = {}
        key = ""
        for line in ("        " + chunk).splitlines():
            if re.match(r"^        [\w-]+:", line):
                key, _, value = line.strip().partition(":")
                assert key not in step, f"{key!r} twice in one step"
                step[key] = value.strip()
            elif key and (line.startswith("          ") or not line.strip()):
                step[key] += "\n" + line[10:]
        steps.append({key: value.rstrip() for key, value in step.items()})
    return steps


def _label(step: dict[str, str]) -> str:
    return step.get("name") or step.get("uses", "?")


def _script(step: dict[str, str]) -> str:
    run = step.get("run", "")
    assert run.startswith("|\n"), f"step {_label(step)!r} has no `run: |` block"
    return run.removeprefix("|\n") + "\n"


def _guard_step() -> dict[str, str]:
    (step,) = [step for step in _steps(_jobs("publish.yml")["guard"]) if step.get("name") == GUARD]
    return step


def _run_guard(ref: str, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    kind, _, name = ref.removeprefix("refs/").partition("/")
    env = {
        "PATH": os.environ["PATH"],
        "GITHUB_REF": ref,
        "GITHUB_REF_NAME": name,
        "GITHUB_REF_TYPE": "tag" if kind == "tags" else "branch",
    }
    script = _script(_guard_step())
    return subprocess.run(["bash", "-euo", "pipefail", "-c", script], cwd=cwd, env=env, capture_output=True, text=True)


# --- publish.yml -----------------------------------------------------------------------------------

TAG = f"refs/tags/v{VERSION}"
NAMES = [f"v{VERSION}", VERSION, f"v{VERSION}.post1", f"v{VERSION}rc1", f"v{VERSION}0", f"V{VERSION}", "v0.0.0", "main"]


@pytest.mark.parametrize("ref", [f"refs/{kind}/{name}" for kind in ("tags", "heads") for name in NAMES])
def test_the_guard_passes_only_the_tag_that_names_the_version(ref: str) -> None:
    done = _run_guard(ref)
    assert (done.returncode == 0) == (ref == TAG), done.stdout + done.stderr
    if ref != TAG:
        assert f"refs/tags/v{VERSION}" in done.stdout + done.stderr, "the error names the tag that would pass"


@settings(max_examples=25, deadline=None)
@given(
    kind=st.sampled_from(["tags", "heads"]),
    name=st.text(st.characters(exclude_categories=("Cs",), exclude_characters="\0"), max_size=16),
)
@example(kind="heads", name=f"v{VERSION}")
@example(kind="tags", name="")
def test_the_guard_fails_every_other_ref(kind: str, name: str) -> None:
    ref = f"refs/{kind}/{name}"
    assert (_run_guard(ref).returncode == 0) == (ref == TAG)


@pytest.mark.parametrize("version", ["0.1.1", "1.0.0", "0.1.0.dev1"])
def test_the_guard_reads_the_version_it_is_given(version: str, tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(f'[project]\nname = "x"\nversion = "{version}"\n', encoding="utf-8")
    assert _run_guard(f"refs/tags/v{version}", cwd=tmp_path).returncode == 0
    assert _run_guard(f"refs/tags/v{VERSION}" if version != VERSION else "refs/tags/v0.0.0", cwd=tmp_path).returncode


def test_publish_runs_on_a_version_tag_or_by_hand() -> None:
    text = (WORKFLOWS / "publish.yml").read_text(encoding="utf-8")
    triggers = text.split("\non:\n", 1)[1].split("\njobs:\n", 1)[0]
    assert [line for line in triggers.splitlines() if line.strip()] == [
        "  push:",
        "    tags:",
        '      - "v*"',
        "  workflow_dispatch:",
    ]


def test_nothing_is_tested_built_or_uploaded_before_the_guard_passes() -> None:
    jobs = _jobs("publish.yml")
    assert list(jobs) == ["guard", "ci", "publish"]
    assert [_label(step) for step in _steps(jobs["guard"])] == ["actions/checkout@v4", GUARD]
    assert re.search(r"^    needs: guard$", jobs["ci"], re.M)
    assert re.search(r"^    uses: \./\.github/workflows/ci\.yml$", jobs["ci"], re.M)
    assert re.search(r"^    needs: \[guard, ci\]$", jobs["publish"], re.M)
    assert not re.search(r"^    (?:if|continue-on-error):", jobs["guard"] + jobs["ci"] + jobs["publish"], re.M)


def test_the_guard_step_is_a_name_and_a_script_and_nothing_else() -> None:
    """An ``if:`` would let a run skip it, ``continue-on-error:`` would let the job pass it, and
    ``env:`` or ``shell:`` would change what its script reads or how it fails."""
    assert sorted(_guard_step()) == ["name", "run"]


def test_publish_builds_checks_and_uploads_with_skip_existing() -> None:
    steps = _steps(_jobs("publish.yml")["publish"])
    assert steps[-3:] == [
        {"name": "Build distributions", "run": "uv build"},
        {"name": "Verify distributions", "run": "uvx twine check --strict dist/*"},
        {"name": "Publish to PyPI", "uses": "pypa/gh-action-pypi-publish@release/v1", "with": "\nskip-existing: true"},
    ]


# --- ci.yml ----------------------------------------------------------------------------------------


def _ci_steps() -> list[dict[str, str]]:
    jobs = _jobs("ci.yml")
    assert list(jobs) == ["check"], "ci.yml has one job, check"
    return _steps(jobs["check"])


def test_ci_runs_dev_check_and_nothing_else_that_checks_the_code() -> None:
    steps = _ci_steps()
    assert [step.get("run") for step in steps if "run" in step and step.get("name") != "Install spock"] == [
        "./dev check"
    ]
    assert steps[-1] == {"name": "Check", "run": "./dev check"}
    assert os.access(ROOT / "dev", os.X_OK), "./dev is not executable"
    assert not re.search(r"^    (?:if|continue-on-error):", _jobs("ci.yml")["check"], re.M)
    skippable = [_label(step) for step in steps if {"if", "continue-on-error"} & set(step)]
    assert skippable == ["Install spock"], "only the spock step may be skipped"
    (spock,) = [step for step in steps if step.get("name") == "Install spock"]
    assert "continue-on-error" not in spock


def test_ci_tests_every_python_the_package_claims() -> None:
    text = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    (matrix,) = re.findall(r"^        python-version: \[(.*)\]$", text, re.M)
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    claimed = re.findall(r'"Programming Language :: Python :: (3\.\d+)"', pyproject)
    assert [v.strip().strip('"') for v in matrix.split(",")] == claimed
    (setup_uv,) = [step for step in _ci_steps() if step.get("uses", "").startswith("astral-sh/setup-uv@")]
    assert re.search(r"^python-version: \$\{\{ matrix\.python-version \}\}(?:\s|$)", setup_uv.get("with", ""), re.M), (
        "setup-uv sets UV_PYTHON per cell"
    )


def test_ci_fetches_the_tags_the_changelog_test_compares() -> None:
    (checkout,) = [step for step in _ci_steps() if step.get("uses") == "actions/checkout@v4"]
    assert re.search(r"^fetch-depth: 0\b", checkout.get("with", "").strip(), re.M)


def test_ci_installs_the_spock_that_dev_check_names() -> None:
    """CI installs spock only where specs/ holds a model. ./dev check names the version it expects,
    so a local spock and CI's cannot drift apart unnoticed."""
    (step,) = [step for step in _ci_steps() if step.get("name") == "Install spock"]
    assert step["if"] == "hashFiles('specs/*.spock') != ''"
    (pinned,) = re.findall(r'SPOCK_VERSION: "([^"]+)"', step["env"])
    scripts = [ROOT / "dev", *sorted((ROOT / "scripts").rglob("*.sh"))]
    named = {
        v for path in scripts if path.is_file() for v in re.findall(r"^\s*SPOCK_VERSION=(\S+)", path.read_text(), re.M)
    }
    if not list(ROOT.glob("specs/*.spock")):
        pytest.skip("no specs/*.spock: CI skips the step")
    assert named == {pinned}, "SPOCK_VERSION in the dev scripts and in ci.yml differ"


#: Each runner in ci.yml's matrix: the RUNNER_OS and RUNNER_ARCH GitHub sets on it, and the spock
#: release target built for that OS and CPU.
RUNNERS = {
    "ubuntu-latest": ("Linux", "X64", "x86_64-unknown-linux-musl"),
    "macos-latest": ("macOS", "ARM64", "aarch64-apple-darwin"),
}


def test_every_ci_runner_has_a_spock_target() -> None:
    (row,) = re.findall(r"^        os: \[(.*)\]$", (WORKFLOWS / "ci.yml").read_text(encoding="utf-8"), re.M)
    assert [os_.strip() for os_ in row.split(",")] == list(RUNNERS)


@pytest.mark.parametrize("runner", list(RUNNERS))
def test_ci_downloads_the_spock_built_for_the_runner(runner: str, tmp_path: Path) -> None:
    """The step downloads the release archive for the runner's OS and CPU. An archive whose
    checksum does not match stops the step before spock reaches PATH. A stub curl records the URL
    and writes an archive that cannot match."""
    runner_os, arch, target = RUNNERS[runner]
    (step,) = [step for step in _ci_steps() if step.get("name") == "Install spock"]
    pinned = dict(re.findall(r'^([A-Z0-9_]+): "?([^"\n]*?)"?$', step["env"], re.M))
    stubs = tmp_path / "bin"
    stubs.mkdir()
    (stubs / "curl").write_text(
        '#!/usr/bin/env bash\nwhile [ $# -gt 1 ]; do [ "$1" = -o ] && out="$2"; shift; done\n'
        'echo "$1" >> "$CURL_LOG"\necho "not spock" > "$out"\n',
        encoding="utf-8",
    )
    (stubs / "curl").chmod(0o755)
    (tmp_path / "temp").mkdir()
    env = {
        **pinned,
        "PATH": f"{stubs}{os.pathsep}{os.environ['PATH']}",
        "RUNNER_OS": runner_os,
        "RUNNER_ARCH": arch,
        "RUNNER_TEMP": str(tmp_path / "temp"),
        "GITHUB_PATH": str(tmp_path / "github_path"),
        "CURL_LOG": str(tmp_path / "curl.log"),
    }
    done = subprocess.run(["bash", "-e", "-c", _script(step)], env=env, capture_output=True, text=True)
    assert done.returncode != 0, "an archive with the wrong checksum was accepted"
    url = f"https://github.com/leostera/spock/releases/download/v{pinned['SPOCK_VERSION']}/spock-{target}.tar.gz"
    assert (tmp_path / "curl.log").read_text(encoding="utf-8").splitlines() == [url]
    assert not (tmp_path / "github_path").exists(), "spock reached PATH"
