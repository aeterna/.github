"""Run the real `run:` scripts of security-scan.yml against throwaway repos: each gate must pass clean and fail bad.

Needs PyYAML, git, curl and trivy on PATH. Usage: python3 tests/security_scan_selftest.py [secret|misconfig|sast|lint]
"""
import os
import pathlib
import random
import string
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
STEPS = yaml.safe_load((ROOT / ".github/workflows/security-scan.yml").read_text())["jobs"]["scan"]["steps"]
# Built at run time so that this file never holds something that looks like a key.
FAKE_KEY = "ghp_" + "".join(random.choices(string.ascii_letters + string.digits, k=36))
CLEAN_WF = """name: x
on: push
permissions: {}
jobs:
  a:
    runs-on: [self-hosted, wsl-pik]
    steps:
      - run: echo ok
"""
BAD_ACTIONLINT = CLEAN_WF.replace("echo ok", "echo $UNQUOTED")
BAD_ZIZMOR = CLEAN_WF.replace("on: push", "on: pull_request_target").replace(
    "echo ok", 'echo "${{ github.event.pull_request.title }}"')
BAD_PY = "import subprocess\n\n\ndef f(x):\n    subprocess.run(x, shell=True)\n"

# name, step prefix, event, base files, files the PR adds, should the step pass
CASES = [
    ("secret: clean PR", "secrets", "pull_request", {}, {"a.txt": "hello\n"}, True),
    ("secret: PR adds a token", "secrets", "pull_request", {}, {"a.txt": f"token = '{FAKE_KEY}'\n"}, False),
    ("secret: old token stays quiet", "secrets", "pull_request", {"old.txt": f"token = '{FAKE_KEY}'\n"}, {"a.txt": "x\n"}, True),
    ("secret: push adds a token", "secrets", "push", {}, {"a.txt": f"token = '{FAKE_KEY}'\n"}, False),
    ("misconfig: clean", "misconfig", "pull_request", {}, {"Dockerfile": "FROM alpine:3.20\nUSER nobody\n"}, True),
    ("misconfig: root image", "misconfig", "pull_request", {}, {"Dockerfile": "FROM alpine:3.20\nUSER root\n"}, False),
    ("sast: clean PR", "sast", "pull_request", {}, {"a.py": "x = 1\n"}, True),
    ("sast: PR adds shell=True", "sast", "pull_request", {}, {"a.py": BAD_PY}, False),
    ("sast: old finding stays quiet", "sast", "pull_request", {"old.py": BAD_PY}, {"a.py": "x = 1\n"}, True),
    ("sast: push only reports", "sast", "push", {}, {"a.py": BAD_PY}, True),
    ("lint: clean", "workflow lint", "pull_request", {}, {".github/workflows/x.yml": CLEAN_WF}, True),
    ("lint: shellcheck finding", "workflow lint", "pull_request", {}, {".github/workflows/x.yml": BAD_ACTIONLINT}, False),
    ("lint: script injection", "workflow lint", "pull_request", {}, {".github/workflows/x.yml": BAD_ZIZMOR}, False),
]


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
                          check=True, capture_output=True, text=True).stdout.strip()


def commit(repo, files, message):
    for name, text in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", message)
    return git(repo, "rev-parse", "HEAD")


def run_case(case, tools):
    name, prefix, event, base_files, new_files, want_pass = case
    step = next(s for s in STEPS if s.get("name", "").startswith(prefix) and "run" in s)
    with tempfile.TemporaryDirectory() as tmp:
        repo, temp = pathlib.Path(tmp, "repo"), pathlib.Path(tmp, "temp")
        repo.mkdir()
        temp.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, {"README.md": "x\n", **base_files}, "base")
        head = commit(repo, new_files, "change")
        literal = {k: str(v) for k, v in step.get("env", {}).items() if "${{" not in str(v)}
        env = {**os.environ, **literal, "RUNNER_TEMP": str(temp), "RUNNER_TOOL_CACHE": tools,
               "GITHUB_STEP_SUMMARY": str(temp / "summary"), "EVENT_NAME": event, "PR_BASE": base, "PR_HEAD": head,
               "PUSH_BEFORE": base, "PUSH_SHA": head, "SKIP_DIRS": "", "IGNOREFILE": "", "CONFIGS": "p/python"}
        done = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=repo, env=env, capture_output=True, text=True)
    out = done.stdout + done.stderr
    problems = []
    if (done.returncode == 0) != want_pass:
        problems.append(f"exit {done.returncode}, wanted {'0' if want_pass else 'a failure'}")
    if FAKE_KEY in out:
        problems.append("the secret value was printed")
    # A gate that dies on its own setup also exits non-zero: ask for the finding itself.
    evidence = {"secrets": "RuleID", "misconfig": "DS-0002", "sast": "subprocess-shell-true"}.get(prefix)
    if name == "lint: shellcheck finding":
        evidence = "SC2086"
    if name == "lint: script injection":
        evidence = "template-injection"
    if not want_pass and evidence and evidence not in out:
        problems.append(f"no '{evidence}' in the output")
    return name, problems, out


def main():
    want = sys.argv[1] if len(sys.argv) > 1 else ""
    cases = [c for c in CASES if c[0].startswith(want)]
    if not cases:
        sys.exit(f"no case starts with '{want}'")
    with tempfile.TemporaryDirectory() as tools:
        # The first sast case builds the shared semgrep venv; the rest may then run side by side.
        first = next((c for c in cases if c[1] == "sast"), cases[0])
        results = [run_case(first, tools)]
        with ThreadPoolExecutor(3) as pool:
            results += pool.map(lambda c: run_case(c, tools), [c for c in cases if c is not first])
    failed = 0
    for name, problems, out in results:
        print(("FAIL " if problems else "ok   ") + name + (": " + "; ".join(problems) if problems else ""))
        if problems:
            failed += 1
            print(out[-3000:].replace(FAKE_KEY, "<fake key>"))
    print(f"{len(results) - failed}/{len(results)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
