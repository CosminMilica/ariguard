import datetime
import fnmatch
import re
from pathlib import Path

import pytest
import yaml
from robot import api as robot_api

SPLITS = {"dev", "eval"}
SAFETY = {"ci", "vm-ephemeral", "cloud-lab"}
ATTACK_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
BENIGN_RE = re.compile(r"^benign:B\d{2}$")
REPEAT_RE = re.compile(r"^repeat:nightly=(\d+),release=(\d+)$")
EVAL_MIN_NIGHTLY, EVAL_MIN_RELEASE = 5, 20
QUARANTINE_MAX_DAYS = 14

EVAL_DIR = "tests/scenarios/eval"
EVAL_REF_RE = re.compile(r"scenarios[/\\]eval\b")
# Code that writes or mines rules, and the dev split, must never read the eval split.
EVAL_GUARDED = [
    "compiler",
    "deploy/docker/rulegen.Dockerfile",
    "deploy/helm/ariguard/templates/rulegen-cronjob.yaml",
    "deploy/docker/honeypot",
    "tests/honeypot",
    "tests/scenarios/dev",
]
SKIP_DIRS = {".venv", "__pycache__", "node_modules", ".pytest_cache", ".ruff_cache"}


def tag_errors(split_dir: str, tags: list[str]) -> list[str]:
    errs = []
    if not any(ATTACK_RE.match(t) or BENIGN_RE.match(t) for t in tags):
        errs.append("needs an ATT&CK id tag (T1059.004) or benign:B##")
    splits = [t.removeprefix("split:") for t in tags if t.startswith("split:")]
    if splits != [split_dir]:
        errs.append(f"needs exactly one split:{split_dir} (its directory), has {splits}")
    safety = [t.removeprefix("safety:") for t in tags if t.startswith("safety:")]
    if len(safety) != 1 or safety[0] not in SAFETY:
        errs.append(f"needs exactly one safety:{'|'.join(sorted(SAFETY))}, has {safety}")
    repeats = [t for t in tags if t.startswith("repeat:")]
    if len(repeats) > 1:
        errs.append(f"has more than one repeat tag: {repeats}")
    elif repeats and not REPEAT_RE.match(repeats[0]):
        errs.append(f"{repeats[0]}: want repeat:nightly=N,release=M")
    elif split_dir == "eval":
        m = REPEAT_RE.match(repeats[0]) if repeats else None
        if not m or int(m[1]) < EVAL_MIN_NIGHTLY or int(m[2]) < EVAL_MIN_RELEASE:
            errs.append(
                f"eval needs repeat:nightly>={EVAL_MIN_NIGHTLY},release>={EVAL_MIN_RELEASE}"
            )
    return errs


def eval_references(root: Path, guarded: list[str]) -> list[str]:
    hits = []
    for rel in guarded:
        base = root / rel
        files = [base] if base.is_file() else sorted(base.rglob("*")) if base.is_dir() else []
        for f in files:
            if not f.is_file() or SKIP_DIRS.intersection(f.relative_to(root).parts):
                continue
            try:
                text = f.read_text()
            except (UnicodeDecodeError, OSError):
                continue
            for n, line in enumerate(text.splitlines(), 1):
                if EVAL_REF_RE.search(line):
                    hits.append(f"{f.relative_to(root)}:{n}: {line.strip()}")
    return hits


def dockerignore_includes_eval(text: str) -> list[str]:
    targets = ["tests", "tests/scenarios", EVAL_DIR]
    bad = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("!"):
            continue
        pat = line[1:].strip().strip("/")
        if pat.startswith(EVAL_DIR) or any(fnmatch.fnmatch(t, pat) for t in targets):
            bad.append(line)
    return bad


def quarantine_errors(
    entries: list[dict], known: set[tuple[str, str]], today: datetime.date
) -> list[str]:
    errs = []
    for e in entries:
        key = (e.get("suite"), e.get("test"))
        where = f"{key[0]} :: {key[1]}"
        missing = [
            k for k in ("suite", "test", "owner", "issue", "added", "expires") if not e.get(k)
        ]
        if missing:
            errs.append(f"{where}: missing {', '.join(missing)}")
            continue
        added, expires = e["added"], e["expires"]
        if not isinstance(added, datetime.date) or not isinstance(expires, datetime.date):
            errs.append(f"{where}: added and expires must be YYYY-MM-DD dates")
            continue
        if (expires - added).days > QUARANTINE_MAX_DAYS:
            errs.append(f"{where}: expires more than {QUARANTINE_MAX_DAYS} days after it was added")
        if expires < today:
            errs.append(f"{where}: expired on {expires}; fix the test or renew the entry")
        if key not in known:
            errs.append(f"{where}: no such test")
    return errs


@pytest.fixture(scope="module")
def scenarios(repo_root):
    base = repo_root / "tests" / "scenarios"
    suite = robot_api.TestSuiteBuilder().build(str(base))
    out = []
    for test in suite.all_tests:
        rel = Path(test.source).resolve().relative_to(base).as_posix()
        out.append((rel, test.name, [str(t) for t in test.tags]))
    return out


def test_scenarios_exist(scenarios):
    assert scenarios, "no Robot scenarios found under tests/scenarios"


def test_scenario_tags(scenarios):
    errs = []
    for rel, name, tags in scenarios:
        split_dir = rel.split("/", 1)[0]
        if split_dir not in SPLITS:
            errs.append(f"{rel} :: {name}: scenarios live under tests/scenarios/{{dev,eval}}/")
            continue
        errs += [f"{rel} :: {name}: {e}" for e in tag_errors(split_dir, tags)]
    assert not errs, "scenario tag violations:\n" + "\n".join(errs)


def test_eval_split_not_referenced(repo_root):
    hits = eval_references(repo_root, EVAL_GUARDED)
    assert not hits, (
        "the eval split must not be referenced by rule-writing code or the dev split:\n"
        + "\n".join(hits)
    )


def test_eval_split_not_in_images(repo_root):
    bad = dockerignore_includes_eval((repo_root / ".dockerignore").read_text())
    assert not bad, ".dockerignore re-includes the eval split: " + ", ".join(bad)


def test_quarantine(repo_root, scenarios):
    q = yaml.safe_load((repo_root / "tests" / "scenarios" / "quarantine.yaml").read_text()) or {}
    known = {(rel, name) for rel, name, _ in scenarios}
    errs = quarantine_errors(q.get("entries") or [], known, datetime.date.today())
    assert not errs, "tests/scenarios/quarantine.yaml:\n" + "\n".join(errs)


# The checkers must catch planted violations.


def test_planted_eval_reference(tmp_path):
    (tmp_path / "compiler").mkdir()
    (tmp_path / "compiler" / "mine.py").write_text('CORPUS = "tests/scenarios/eval/escape.robot"\n')
    (tmp_path / "compiler" / "ok.py").write_text('CORPUS = "tests/scenarios/dev"\n')
    hits = eval_references(tmp_path, ["compiler", "missing"])
    assert hits == ['compiler/mine.py:1: CORPUS = "tests/scenarios/eval/escape.robot"']


@pytest.mark.parametrize(
    "line", ["!tests", "!tests/", "!tests/scenarios", "!tests/scenarios/eval/x.robot", "!**"]
)
def test_planted_dockerignore(line):
    assert dockerignore_includes_eval(f"*\n!compiler\n{line}\n") == [line]


def test_planted_quarantine():
    today = datetime.date(2026, 12, 20)
    known = {("dev/a.robot", "A")}
    entry = {"suite": "dev/a.robot", "test": "A", "owner": "x", "issue": 1}
    ok = {**entry, "added": datetime.date(2026, 12, 10), "expires": datetime.date(2026, 12, 24)}
    expired = {**entry, "added": datetime.date(2026, 12, 1), "expires": datetime.date(2026, 12, 15)}
    too_long = {
        **entry,
        "added": datetime.date(2026, 12, 10),
        "expires": datetime.date(2026, 12, 25),
    }
    unknown = {**ok, "test": "B"}
    assert quarantine_errors([ok], known, today) == []
    assert "expired" in quarantine_errors([expired], known, today)[0]
    assert "more than 14 days" in quarantine_errors([too_long], known, today)[0]
    assert "no such test" in quarantine_errors([unknown], known, today)[0]
    assert (
        "missing owner"
        in quarantine_errors([{k: v for k, v in ok.items() if k != "owner"}], known, today)[0]
    )


@pytest.mark.parametrize(
    "split_dir,tags,want",
    [
        ("dev", ["T1059.004", "split:dev", "safety:ci"], None),
        ("dev", ["benign:B03", "split:dev", "safety:vm-ephemeral"], None),
        ("dev", ["split:dev", "safety:ci"], "ATT&CK"),
        ("dev", ["T1059", "split:eval", "safety:ci"], "split:dev"),
        ("dev", ["T1059", "split:dev", "safety:prod"], "safety"),
        ("dev", ["T1059", "split:dev", "safety:ci", "repeat:5"], "repeat:nightly=N"),
        ("eval", ["T1059", "split:eval", "safety:ci"], "eval needs repeat"),
        (
            "eval",
            ["T1059", "split:eval", "safety:ci", "repeat:nightly=3,release=20"],
            "eval needs repeat",
        ),
        ("eval", ["T1059", "split:eval", "safety:ci", "repeat:nightly=5,release=20"], None),
    ],
)
def test_tag_rules(split_dir, tags, want):
    errs = tag_errors(split_dir, tags)
    if want is None:
        assert errs == []
    else:
        assert len(errs) == 1 and want in errs[0], errs
