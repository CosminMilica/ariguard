import datetime
import re
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "scenarios"))
import safety  # noqa: E402

COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
PUSH_RE = re.compile(r"\b(docker|podman|buildah|helm|crane|skopeo|oras)\b[^\n]*\b(push|copy)\b")
IMAGE_RE = re.compile(r"\b(?:docker|podman) (?:build|tag)\b[^\n]*?(?:-t|--tag)[ =](\S+)")
LAB_DIRS = ["tests/lab", "deploy/lab", "deploy/lima/lab-vm.sh"]


def poc_errors(pocs: list[dict], root: Path) -> list[str]:
    errs = []
    for p in pocs:
        name = p.get("name", "?")
        if not NAME_RE.match(str(name)):
            errs.append(f"{name}: name must be lowercase [a-z0-9-] (image lab.local/<name>)")
        if not str(p.get("repo", "")).startswith("https://"):
            errs.append(f"{name}: repo must be an https URL")
        if not COMMIT_RE.match(str(p.get("commit", ""))):
            errs.append(f"{name}: commit must be a 40-hex commit, not a tag or branch")
        if not SHA256_RE.match(str(p.get("sha256", ""))):
            errs.append(f"{name}: sha256 of the source archive is required")
        patch = p.get("patch")
        if not patch or not (root / patch).is_file():
            errs.append(f"{name}: payload patch {patch!r} is missing")
    return errs


def lab_files(root: Path):
    for rel in LAB_DIRS:
        base = root / rel
        files = [base] if base.is_file() else sorted(base.rglob("*")) if base.is_dir() else []
        for f in files:
            if f.is_file() and ".terraform" not in f.parts and f.suffix not in {".zip", ".hcl"}:
                yield f


def push_and_image_errors(root: Path) -> list[str]:
    errs = []
    for f in lab_files(root):
        try:
            text = f.read_text()
        except UnicodeDecodeError:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            where = f"{f.relative_to(root)}:{n}"
            if PUSH_RE.search(line):
                errs.append(f"{where}: lab images are never pushed: {line.strip()}")
            for image in IMAGE_RE.findall(line):
                if not image.startswith("lab.local/"):
                    errs.append(f"{where}: lab image {image} must be tagged lab.local/<name>")
    return errs


def test_pocs_are_pinned_and_neutered():
    pocs = yaml.safe_load((ROOT / "tests" / "lab" / "pocs.yaml").read_text())["pocs"] or []
    errs = poc_errors(pocs, ROOT)
    assert not errs, "tests/lab/pocs.yaml:\n" + "\n".join(errs)


def test_lab_images_are_local():
    errs = push_and_image_errors(ROOT)
    assert not errs, "\n".join(errs)


def test_lab_vm_has_no_mounts_and_a_marker():
    script = (ROOT / "deploy" / "lima" / "lab-vm.sh").read_text()
    assert ".mounts = []" in script, "the lab VM must not mount host paths"
    assert str(safety.MARKER) in script, "the lab VM must write the creation marker"


def test_reaper_only_touches_lab_resources():
    main = (ROOT / "deploy" / "lab" / "aws" / "baseline" / "main.tf").read_text()
    for action in ("cloudformation:DeleteStack", "ec2:TerminateInstances"):
        block = main[main.index(f'"{action}"') :][:300]
        assert "ResourceTag/ariguard-lab" in block, f"{action} must be conditioned on the lab tag"


def test_lab_vpc_has_no_internet_gateway():
    template = (ROOT / "deploy" / "lab" / "aws" / "lab-vpc.yaml").read_text()
    for kind in ("AWS::EC2::InternetGateway", "AWS::EC2::NatGateway", "AWS::EC2::EIP"):
        assert kind not in template, f"lab runs reach the internet only through the proxy: {kind}"


# The checkers must catch planted violations.


def test_planted_pocs(tmp_path):
    (tmp_path / "ok.patch").write_text("x")
    good = {
        "name": "pwnkit",
        "repo": "https://github.com/x/y",
        "commit": "a" * 40,
        "sha256": "b" * 64,
        "patch": "ok.patch",
    }
    assert poc_errors([good], tmp_path) == []
    bad = poc_errors([{**good, "commit": "v1.0", "patch": "missing.patch", "sha256": ""}], tmp_path)
    assert len(bad) == 3 and "40-hex" in bad[0]


@pytest.mark.parametrize(
    "line,want",
    [
        ("docker push lab.local/pwnkit", "never pushed"),
        ("helm push chart.tgz oci://x", "never pushed"),
        ("docker build -t ghcr.io/me/pwnkit .", "lab.local"),
        ("docker build -t lab.local/pwnkit .", None),
    ],
)
def test_planted_images(tmp_path, line, want):
    (tmp_path / "tests" / "lab").mkdir(parents=True)
    (tmp_path / "tests" / "lab" / "build.sh").write_text(line + "\n")
    errs = push_and_image_errors(tmp_path)
    assert (errs == []) if want is None else (len(errs) == 1 and want in errs[0]), errs


NOW = datetime.datetime(2026, 12, 6, 12, 0, tzinfo=datetime.UTC)


@pytest.mark.parametrize(
    "tier,env,refused",
    [
        ("ci", safety.Env(), None),
        ("vm-ephemeral", safety.Env(), "needs a VM"),
        ("vm-ephemeral", safety.Env(virt="kvm"), "marker"),
        ("vm-ephemeral", safety.Env(virt="kvm", marker_created=NOW - datetime.timedelta(days=2)), "older"),
        ("vm-ephemeral", safety.Env(virt="kvm", marker_created=NOW - datetime.timedelta(hours=1)), None),
        ("cloud-lab", safety.Env(), "ariguard-lab=true"),
        ("cloud-lab", safety.Env(lab_tag="true", account="111"), "not in"),
        ("cloud-lab", safety.Env(lab_tag="true", account="111", allowed_accounts={"111"}), None),
        ("prod", safety.Env(), "unknown"),
    ],
)
def test_refusal(tier, env, refused):
    got = safety.refusal(tier, env, NOW)
    assert (got is None) if refused is None else (refused in got), got


def test_marker_and_accounts(tmp_path):
    assert safety.parse_marker("2026-12-06T10:00:00+00:00\n") == NOW - datetime.timedelta(hours=2)
    assert safety.parse_marker("2026-12-06T10:00:00") is None, "a marker without a time zone is invalid"
    assert safety.parse_marker("yesterday") is None
    f = tmp_path / "accounts"
    f.write_text("# comment\n111111111111\n\n222222222222  # second\n")
    assert safety.read_accounts(f) == {"111111111111", "222222222222"}
    assert safety.read_accounts(tmp_path / "none") == set()
    assert safety.tier_of(["safety:ci", "T1059"]) == "ci"
    assert safety.tier_of(["safety:ci", "safety:cloud-lab"]) is None
