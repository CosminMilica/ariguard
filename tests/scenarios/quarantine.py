"""Prerunmodifier: tags the tests listed in quarantine.yaml `quarantined`.

Run with `--skiponfailure quarantined` so their failures are reported as skips.
"""

from pathlib import Path

import yaml
from robot.api import SuiteVisitor

HERE = Path(__file__).resolve().parent
TAG = "quarantined"


def load(path: Path = HERE / "quarantine.yaml") -> list[dict]:
    return (yaml.safe_load(path.read_text()) or {}).get("entries") or []


class quarantine(SuiteVisitor):
    def __init__(self):
        self.listed = {(e["suite"], e["test"]) for e in load()}

    def start_suite(self, suite):
        if not suite.source or Path(suite.source).is_dir():
            return
        rel = Path(suite.source).resolve().relative_to(HERE).as_posix()
        for test in suite.tests:
            if (rel, test.name) in self.listed:
                test.tags.add(TAG)
