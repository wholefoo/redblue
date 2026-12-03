"""Hermes-Dev H5, report-only: .github/scripts/hermes-merge-report.sh never merges anything.

It reports which of Hermes-Dev's own PRs qualify for the operator to merge.

Runs the real script with a stand-in `gh` (a small Python program on PATH) that serves canned
GitHub answers and records any merge attempt (there must never be one). Needs bash and jq
(GitHub's Ubuntu runners have both); skipped where either is missing.
"""

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".github" / "scripts" / "hermes-merge-report.sh"
REPO = "wholefoo/redblue"
SHA = "a" * 40
SHA_B = "b" * 40
APP = 15368
REQUIRED = ["test (3.11)", "locked (3.11)", "postgres"]
SAFE_FILE = "packages/core/redblue_core/x.py"

pytestmark = pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")) or sys.platform == "win32",
    reason="needs bash and jq (runs on the Linux CI)",
)

STUB = r'''#!/usr/bin/env python3
import json, os, sys
state = json.load(open(os.environ["STUB_STATE"]))
args = sys.argv[1:]
with open(os.environ["STUB_LOG"], "a") as log:
    log.write(json.dumps(args) + "\n")
def out(x):
    print(json.dumps(x)); sys.exit(0)
for pat in state.get("fail", []):
    if pat in " ".join(args):
        sys.stderr.write("HTTP 502\n"); sys.exit(1)
if args[:2] == ["pr", "list"]:
    out(state["prs"])
if args[:2] == ["pr", "merge"]:
    sys.exit(0)
path = [a for a in args if a.startswith("repos/")][0]
if path == "repos/" + state["repo"]:
    out({"default_branch": "main"})
if path.endswith("/rules/branches/main"):
    out(state["rules"])
if "/pulls/" in path and "/files" in path:
    out(state["files"].get(path.split("/pulls/")[1].split("/")[0], []))
if "/check-runs" in path:
    out({"check_runs": state["runs"].get(path.split("/commits/")[1].split("/")[0], [])})
sys.stderr.write("unexpected: %r\n" % args); sys.exit(2)
'''


def rules(names=REQUIRED, app=APP):
    checks = [{"context": n, "integration_id": app} for n in names]
    return [
        {"type": "deletion"},
        {"type": "required_status_checks", "parameters": {"required_status_checks": checks}},
    ]


def pr(num=7, **over):
    base = {
        "number": num, "title": f"hermes: change {num}", "headRefName": "hermes/20261130-x",
        "headRefOid": SHA, "headRepositoryOwner": {"login": "wholefoo-lab"},
        "author": {"login": "wholefoo-bot"},
        "isCrossRepository": True, "isDraft": False, "labels": [], "mergeable": "MERGEABLE",
        "baseRefName": "main", "changedFiles": 2, "additions": 30, "deletions": 5,
    }
    base.update(over)
    return base


def green(sha=SHA, names=REQUIRED, conclusion="success", app=APP):
    return {sha: [
        {"name": n, "status": "completed", "conclusion": conclusion, "app": {"id": app},
         "started_at": "2026-11-30T00:00:00Z"}
        for n in names
    ]}


def run(tmp_path, *, prs, files=None, runs=None, rule_set=None, mode="", fail=()):
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    gh = bindir / "gh"
    gh.write_text(STUB)
    gh.chmod(gh.stat().st_mode | stat.S_IEXEC)
    if files is None:
        files = {str(p["number"]): [{"filename": SAFE_FILE}] for p in prs}
    state = {
        "repo": REPO, "prs": prs, "files": files, "runs": green() if runs is None else runs,
        "rules": rules() if rule_set is None else rule_set, "fail": list(fail),
    }
    (tmp_path / "state.json").write_text(json.dumps(state))
    log = tmp_path / "log.jsonl"
    log.write_text("")
    env = {
        **os.environ,
        "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
        "STUB_STATE": str(tmp_path / "state.json"), "STUB_LOG": str(log),
        "GITHUB_REPOSITORY": REPO, "HERMES_AUTOMERGE": mode,
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md"),
    }
    r = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, timeout=60)
    calls = [json.loads(line) for line in log.read_text().splitlines() if line.strip()]
    merges = [c for c in calls if c[:2] == ["pr", "merge"]]
    run.calls = calls
    return r, merges


def test_a_green_small_safe_pr_qualifies_and_is_never_merged(tmp_path):
    r, merges = run(tmp_path, prs=[pr()])
    assert r.returncode == 0, r.stderr
    assert merges == []
    assert f"#7 QUALIFIES at {SHA[:12]}" in r.stdout
    assert f"gh pr merge 7 --merge --match-head-commit {SHA}" in r.stdout  # the operator's command
    assert "Nothing was merged" in r.stdout


def test_no_switch_turns_merging_on(tmp_path):
    # The first draft merged when the repository variable HERMES_AUTOMERGE was "on". Not any more.
    for mode in ("on", "true", "ON"):
        r, merges = run(tmp_path, prs=[pr()], mode=mode)
        assert merges == [] and "#7 QUALIFIES" in r.stdout, mode


@pytest.mark.parametrize("path", [
    "tests/test_core.py", "packages/core/tests/test_x.py", "packages/core/test_thing.py",
    "packages/x/thing_test.py", "conftest.py", ".github/workflows/ci.yml",
    ".github/scripts/hermes-merge-report.sh", "action/action.yml", "evals/run.py", "Makefile",
    "pyproject.toml", "packages/core/pyproject.toml", "requirements.txt", "requirements.in",
    "uv.lock", "package.json", "Dockerfile", ".redblue.yml", "setup.cfg",
])
def test_strict_path_rule_waits_for_the_operator(tmp_path, path):
    files = {"7": [{"filename": SAFE_FILE}, {"filename": path}]}
    r, merges = run(tmp_path, prs=[pr()], files=files)
    assert "touches protected paths" in r.stdout and "QUALIFIES" not in r.stdout, path


def test_moving_a_test_away_counts_as_touching_it(tmp_path):
    moved = {"filename": "packages/core/redblue_core/old_check.py",
             "previous_filename": "tests/test_old_check.py", "status": "renamed"}
    r, merges = run(tmp_path, prs=[pr()], files={"7": [moved]})
    assert merges == [] and "tests/test_old_check.py" in r.stdout


@pytest.mark.parametrize("over,reason", [
    ({"headRepositoryOwner": {"login": "someone"}}, "not from wholefoo-lab's fork"),
    ({"isCrossRepository": False}, "not from wholefoo-lab's fork"),
    ({"author": {"login": "wholefoo"}}, "not opened by wholefoo-bot"),
    ({"author": {"login": "wholefoo-lab"}}, "not opened by wholefoo-bot"),
    ({"headRepositoryOwner": {"login": "wholefoo-bot"}}, "not from wholefoo-lab's fork"),
    ({"headRefName": "feature/x"}, "branch is not hermes/*"),
    ({"baseRefName": "release"}, "not into main"),
    ({"isDraft": True}, "draft"),
    ({"labels": [{"name": "hold"}]}, "labelled hold"),
    ({"mergeable": "UNKNOWN"}, "mergeable=UNKNOWN"),
    ({"mergeable": "CONFLICTING"}, "mergeable=CONFLICTING"),
    ({"changedFiles": 21}, "21 files"),
    ({"additions": 390, "deletions": 20}, "410 changed lines"),
])
def test_each_condition_is_required(tmp_path, over, reason):
    r, merges = run(tmp_path, prs=[pr(**over)])
    assert merges == [] and reason in r.stdout, (over, r.stdout)


def test_required_checks_come_from_the_ruleset_and_must_all_be_green(tmp_path):
    red = green()
    red[SHA][1]["conclusion"] = "failure"
    r, merges = run(tmp_path, prs=[pr()], runs=red)
    assert merges == [] and "locked (3.11)=failure" in r.stdout
    r, merges = run(tmp_path, prs=[pr()], runs=green(names=["test (3.11)", "postgres"]))
    assert merges == [] and "locked (3.11)=missing" in r.stdout
    running = green()
    running[SHA][0].update(status="in_progress", conclusion=None)
    r, merges = run(tmp_path, prs=[pr()], runs=running)
    assert merges == [] and "test (3.11)=in_progress" in r.stdout


def test_a_check_from_another_app_cannot_stand_in(tmp_path):
    r, merges = run(tmp_path, prs=[pr()], runs=green(app=99999))
    assert merges == [] and "=missing" in r.stdout


def test_the_newest_run_of_a_check_decides(tmp_path):
    runs = green()
    runs[SHA].append({"name": "postgres", "status": "completed", "conclusion": "failure",
                      "app": {"id": APP}, "started_at": "2026-11-30T01:00:00Z"})
    r, merges = run(tmp_path, prs=[pr()], runs=runs)
    assert merges == [] and "postgres=failure" in r.stdout


def test_no_required_checks_means_nothing_merges(tmp_path):
    r, merges = run(tmp_path, prs=[pr()], rule_set=[{"type": "deletion"}])
    assert r.returncode == 0 and "Nothing qualifies" in r.stdout and "#7" not in r.stdout


def test_fails_closed_when_github_cannot_be_read(tmp_path):
    # Found while writing it: a failed read inside $(...) must never become "may merge".
    r, merges = run(tmp_path, prs=[pr()], fail=["check-runs"])
    assert merges == [] and "could not read its checks" in r.stdout
    r, merges = run(tmp_path, prs=[pr()], fail=["/files"])
    assert merges == [] and "could not read its files" in r.stdout
    r, merges = run(tmp_path, prs=[pr()], runs={SHA: []})
    assert merges == [] and "no check runs reported" in r.stdout


def test_only_the_eligible_pr_of_several_qualifies(tmp_path):
    prs = [pr(7), pr(8, isDraft=True), pr(9, headRefOid=SHA_B)]
    runs = {**green(), **green(sha=SHA_B, conclusion="failure")}
    r, merges = run(tmp_path, prs=prs, runs=runs)
    assert merges == []
    assert "#7 QUALIFIES" in r.stdout and "#8 needs your review" in r.stdout
    assert "#9 needs your review" in r.stdout and "Done: 1 of 3 qualify" in r.stdout


def test_the_workflow_never_runs_pr_code():
    wf = (ROOT / ".github" / "workflows" / "hermes-merge-report.yml").read_text()
    triggers = wf.split("jobs:")[0]
    assert "ref: ${{ github.event.repository.default_branch }}" in wf
    assert "pull_request" not in triggers  # no pull_request / pull_request_target trigger
    assert "head_sha" not in wf and "github.event.workflow_run.head" not in wf
    assert "persist-credentials: false" in wf


def test_it_cannot_merge_at_all():
    # CLAUDE.md non-negotiable 5: agents never merge PRs. No merge command, and a read-only token.
    wf = (ROOT / ".github" / "workflows" / "hermes-merge-report.yml").read_text()
    perms = wf.split("permissions:")[1].split("concurrency:")[0]
    assert "write" not in perms and "contents: read" in perms and "pull-requests: read" in perms
    code = [ln for ln in SCRIPT.read_text().splitlines() if not ln.lstrip().startswith("#")]
    calls = [ln for ln in code if "gh pr merge" in ln and not ln.lstrip().startswith("say ")]
    assert calls == [], calls


def test_the_list_asks_github_for_the_bot_s_prs(tmp_path):
    r, _ = run(tmp_path, prs=[pr()])
    lists = [c for c in run.calls if c[:2] == ["pr", "list"]]
    assert lists and all(c[c.index("--author") + 1] == "wholefoo-bot" for c in lists), lists


def test_the_bot_and_the_fork_owner_must_differ(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_PR_ACCOUNT", "wholefoo-lab")
    r, merges = run(tmp_path, prs=[pr(author={"login": "wholefoo-lab"})])
    assert r.returncode != 0 and merges == [] and "QUALIFIES" not in r.stdout
    assert "must not equal" in r.stderr
