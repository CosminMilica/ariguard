"""Prerunmodifier: refuses scenarios whose safety tier this machine does not satisfy (T.3).

A refused test keeps its name and tags but its body becomes a single `Fail  refused: <reason>`,
so a refusal is a visible failure, never a silent skip. See docs/lab-safety.md.
"""

import datetime
import json
import shutil
import subprocess
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from robot.api import SuiteVisitor

HERE = Path(__file__).resolve().parent
ACCOUNTS = HERE.parents[1] / "deploy" / "lab" / "aws" / "accounts"
MARKER = Path("/etc/ariguard-lab-vm")
MARKER_MAX_AGE = datetime.timedelta(hours=24)
IMDS = "http://169.254.169.254"


@dataclass
class Env:
    virt: str = "none"  # systemd-detect-virt --vm
    marker_created: datetime.datetime | None = None
    lab_tag: str | None = None  # IMDS instance tag ariguard-lab
    account: str | None = None  # IMDS identity document accountId
    allowed_accounts: set[str] = field(default_factory=set)


def refusal(tier: str, env: Env, now: datetime.datetime) -> str | None:
    """Returns why tier may not run in env, or None when it may."""
    if tier == "ci":
        return None
    if tier == "vm-ephemeral":
        if env.virt in ("", "none"):
            return "vm-ephemeral needs a VM; systemd-detect-virt found none"
        if env.marker_created is None:
            return f"vm-ephemeral needs the lab VM marker {MARKER} (make lab-vm-up)"
        if now - env.marker_created > MARKER_MAX_AGE:
            return f"lab VM marker is older than {MARKER_MAX_AGE}; recreate the VM"
        return None
    if tier == "cloud-lab":
        if env.lab_tag != "true":
            return "cloud-lab needs an instance tagged ariguard-lab=true (make lab-up)"
        if env.account not in env.allowed_accounts:
            return f"account {env.account} is not in deploy/lab/aws/accounts"
        return None
    return f"unknown safety tier {tier!r}"


def tier_of(tags) -> str | None:
    tiers = [str(t).removeprefix("safety:") for t in tags if str(t).startswith("safety:")]
    return tiers[0] if len(tiers) == 1 else None


def parse_marker(text: str) -> datetime.datetime | None:
    """The marker holds the VM's creation time in RFC 3339 (deploy/lima/lab-vm.sh)."""
    try:
        created = datetime.datetime.fromisoformat(text.strip())
    except ValueError:
        return None
    return created if created.tzinfo else None


def read_accounts(path: Path = ACCOUNTS) -> set[str]:
    if not path.exists():
        return set()
    lines = (line.split("#", 1)[0].strip() for line in path.read_text().splitlines())
    return {line for line in lines if line}


def _virt() -> str:
    if not shutil.which("systemd-detect-virt"):
        return "none"
    out = subprocess.run(["systemd-detect-virt", "--vm"], capture_output=True, text=True)
    return out.stdout.strip() or "none"


def _imds(path: str, token: str) -> str | None:
    req = urllib.request.Request(IMDS + path, headers={"X-aws-ec2-metadata-token": token})
    try:
        with urllib.request.urlopen(req, timeout=1) as r:
            return r.read().decode()
    except OSError:
        return None


def probe() -> Env:
    env = Env(virt=_virt(), allowed_accounts=read_accounts())
    if MARKER.exists():
        env.marker_created = parse_marker(MARKER.read_text())
    req = urllib.request.Request(
        IMDS + "/latest/api/token",
        method="PUT",
        headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"},
    )
    try:
        with urllib.request.urlopen(req, timeout=1) as r:
            token = r.read().decode()
    except OSError:
        return env
    env.lab_tag = _imds("/latest/meta-data/tags/instance/ariguard-lab", token)
    doc = _imds("/latest/dynamic/instance-identity/document", token)
    if doc:
        env.account = json.loads(doc).get("accountId")
    return env


class safety(SuiteVisitor):
    def __init__(self):
        self.env = probe()
        self.now = datetime.datetime.now(datetime.UTC)

    def start_suite(self, suite):
        for test in suite.tests:
            tier = tier_of(test.tags)
            reason = refusal(tier, self.env, self.now) if tier else "no single safety: tag"
            if reason:
                test.setup = None
                test.teardown = None
                test.body.clear()
                test.body.create_keyword("Fail", args=[f"refused: {reason}"])
