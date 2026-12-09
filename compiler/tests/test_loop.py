"""The autonomous loop (F11): build a bundle from the library + mined shadow rules, promote/retire
from measured telemetry, and talk to the console over HTTP (stub server)."""

from __future__ import annotations

import base64
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import ClassVar

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from ariguard_compiler import loop, signing
from ariguard_compiler.autogen import ENFORCE, RETIRE, SHADOW, ShadowMetrics

ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / "compiler" / "rules"
SIGMA_GEN = ROOT / "compiler" / "rules" / "sigma" / "generated"
FLEET = ROOT / "testdata" / "traces" / "fleet"
NS_PER_DAY = loop.NS_PER_DAY


def _has_kill(rule) -> bool:
    """A rule enforces iff one of its transitions carries the kill action (3)."""
    return any(action == 3 for _, action in rule.transitions.values())


def _auto_name(result) -> str:
    names = [n for n, m in result.decisions.items() if n.startswith("auto-")]
    assert names, f"no auto rule proposed; decisions={result.decisions}"
    return names[0]


# --- build ------------------------------------------------------------------------------------


def test_feed_rules_enter_shadow_not_enforcing():
    # Unproven feed rules (no telemetry) must enter in shadow with no kill/deny action — even though
    # Sigma authors a kill terminal. The C6 fix. We feed the committed sigma rules as a feed source.
    from ariguard_compiler import feeds

    raw = feeds.ingest_dir(SIGMA_GEN)
    assert any(a != 0 for r in raw.rules for (_t, a) in r.transitions.values()), (
        "feed fixture has no enforcing action to downgrade"
    )
    result = loop.build_bundle(rules_dir=str(RULES), feeds_dir=str(SIGMA_GEN))
    shadow_feeds = {n for n, m in result.decisions.items() if m == SHADOW}
    assert shadow_feeds, "expected at least one shadow feed rule"
    for r in result.rules:
        if r.name in shadow_feeds:
            assert all(a == 0 for (_t, a) in r.transitions.values()), f"{r.name} enforces in shadow"


def test_to_shadow_strips_actions_keeps_states():
    from ariguard_compiler import feeds
    from ariguard_compiler.loop import _to_shadow

    fr = next(
        r
        for r in feeds.ingest_dir(SIGMA_GEN).rules
        if any(a != 0 for (_t, a) in r.transitions.values())
    )
    sh = _to_shadow(fr)
    assert sh.transitions.keys() == fr.transitions.keys()
    assert all(
        sh.transitions[k][0] == fr.transitions[k][0] for k in fr.transitions
    )  # next_state kept
    assert all(a == 0 for (_t, a) in sh.transitions.values())
    assert any(a != 0 for (_t, a) in fr.transitions.values())  # original untouched


def test_build_proposes_mined_rules_in_shadow():
    result = loop.build_bundle(rules_dir=str(RULES), corpus=str(FLEET))
    assert len(result.bundle) > 0
    # the curated library is present and enforcing
    names = {r.name for r in result.rules}
    assert {"container-escape", "fileless-exec", "reverse-shell"} <= names
    # a mined rule was proposed, and it is SHADOW -- no kill action anywhere in it
    auto = _auto_name(result)
    assert result.decisions[auto] == SHADOW
    rule = next(r for r in result.rules if r.name == auto)
    assert not _has_kill(rule), "a shadow rule must never carry a kill action"


def test_admits_mined_rule_into_the_full_library():
    # The full curated library (hand + generated) has one free execve slot, so the fleet-mined
    # rule is admitted as a shadow proposal — 12 rules, nothing skipped.
    result = loop.build_bundle(rules_dir=str(RULES), sigma_dir=str(SIGMA_GEN), corpus=str(FLEET))
    autos = [r.name for r in result.rules if r.name.startswith("auto-")]
    assert autos, "expected the mined rule to be admitted"
    assert result.decisions[autos[0]] == SHADOW
    assert not result.skipped_budget


def _fill_execve_rule(path):
    """A hand rule whose chain is MAX_BINDINGS_PER_HOOK execve steps — it alone fills the hook."""
    import yaml

    from ariguard_compiler.schema import MAX_BINDINGS_PER_HOOK

    n = MAX_BINDINGS_PER_HOOK
    states = [f"s{i}" for i in range(n + 1)]
    rule = {
        "name": "fill-execve",
        "scope": "process",
        "window_seconds": 10,
        "states": states,
        "terminal": [states[-1]],
        "events": {f"e{i}": [{"hook": "execve"}] for i in range(n)},
        "transitions": [
            {
                "from": states[i],
                "event": f"e{i}",
                "to": states[i + 1],
                "action": "kill" if i == n - 1 else "observe",
            }
            for i in range(n)
        ],
    }
    path.write_text(yaml.safe_dump(rule))


def test_skips_a_proposal_when_a_hook_is_full(tmp_path):
    # A base library that already fills execve leaves no room; the mined execve-ending rule is
    # skipped this pass (recorded in skipped_budget), not a build failure.
    _fill_execve_rule(tmp_path / "fill.yml")
    result = loop.build_bundle(rules_dir=str(tmp_path), corpus=str(FLEET))
    assert len(result.bundle) > 0
    assert result.skipped_budget, "expected the mined execve rule to be skipped on a full budget"
    assert all(not r.name.startswith("auto-") for r in result.rules)


def test_promotes_on_clean_telemetry():
    base = loop.build_bundle(rules_dir=str(RULES), corpus=str(FLEET))
    auto = _auto_name(base)
    telem = {auto: ShadowMetrics(attack_hits=5, benign_fires=0, days_observed=10.0)}

    result = loop.build_bundle(rules_dir=str(RULES), corpus=str(FLEET), telemetry=telem)
    assert result.decisions[auto] == ENFORCE
    rule = next(r for r in result.rules if r.name == auto)
    assert _has_kill(rule), "a promoted rule must enforce (kill terminal)"


def test_retires_on_a_single_benign_fire():
    base = loop.build_bundle(rules_dir=str(RULES), corpus=str(FLEET))
    auto = _auto_name(base)
    telem = {auto: ShadowMetrics(attack_hits=99, benign_fires=1, days_observed=30.0)}

    result = loop.build_bundle(rules_dir=str(RULES), corpus=str(FLEET), telemetry=telem)
    assert result.decisions[auto] == RETIRE
    assert auto not in {r.name for r in result.rules}, "a retired rule must leave the bundle"


def test_metrics_measures_shadow_age_from_first_seen_not_hit_span():
    # M4: shadow age is the wall-clock time from the first hit to now, NOT the span between first and
    # last hit. A single hit (first == last) previously gave days_observed == 0, so a rule could never
    # satisfy min_days at the default min_hits=1 — min_days and min_hits were silently coupled.
    from ariguard_compiler.autogen import ENFORCE, decide_mode

    now = 1_000 * NS_PER_DAY
    one_hit = {
        "rule": "auto-x",
        "hits": 1,
        "benign_fires": 0,
        "first_seen_ns": now - 8 * NS_PER_DAY,
        "last_seen_ns": now - 8 * NS_PER_DAY,  # a single hit: first == last, zero span
    }
    m = loop._metrics(one_hit, now_ns=now)
    assert m.attack_hits == 1
    assert m.days_observed == pytest.approx(8.0)
    # the whole point: it now promotes at the defaults (min_days=7, min_hits=1)
    assert decide_mode(m) == ENFORCE
    # a missing/zero first_seen (no recorded hits) yields 0 days, not a huge epoch-based age
    assert loop._metrics({"rule": "r", "first_seen_ns": 0}, now_ns=now).days_observed == 0.0


def test_held_in_shadow_when_window_too_short():
    base = loop.build_bundle(rules_dir=str(RULES), corpus=str(FLEET))
    auto = _auto_name(base)
    telem = {auto: ShadowMetrics(attack_hits=5, benign_fires=0, days_observed=1.0)}  # < min_days

    result = loop.build_bundle(rules_dir=str(RULES), corpus=str(FLEET), telemetry=telem)
    assert result.decisions[auto] == SHADOW
    rule = next(r for r in result.rules if r.name == auto)
    assert not _has_kill(rule)


# --- console I/O over HTTP --------------------------------------------------------------------


class _StubConsole(BaseHTTPRequestHandler):
    put_bodies: ClassVar[list[bytes]] = []
    put_sigs: ClassVar[list[str | None]] = []

    def log_message(self, *a):  # silence
        pass

    def do_GET(self):
        if self.path.startswith("/api/v1/audit/export"):
            body = b'{"id":1,"cgroup_id":42,"pid":7,"ts_ns":100,"hook":"execve","dst_ip":""}\n'
            self._send(200, "application/x-ndjson", body)
        elif self.path.startswith("/api/v1/traces/export"):
            # A honeypot attack line and a learn-mode benign line (F11): pull_traces must preserve
            # each line's explicit label, so the benign one flows into the baseline, not the attack
            # corpus (the ATTACK default is only for bare, label-less lines).
            body = (
                b'{"label":"attack","source":"honeypot","events":'
                b'[{"hook":"ptrace"},{"hook":"ptrace"},{"hook":"bpf"}]}\n'
                b'{"label":"benign","source":"learn:node-a/prod/api-0#7:100","events":'
                b'[{"hook":"openat"},{"hook":"execve"}]}\n'
                # a label-less record (C7): must be SKIPPED, never defaulted to attack
                b'{"source":"learn:node-a/prod/worker-9#3:9","events":[{"hook":"connect"}]}\n'
            )
            self._send(200, "application/x-ndjson", body)
        elif self.path == "/api/v1/rules/telemetry":
            # The console normalises audit ts_ns to server wall-clock, so first_seen_ns is a real
            # wall-clock time. Shadow age is measured first_seen -> now (M4): a rule first seen 10 days
            # ago reads as ~10 days observed regardless of how many hits it has.
            now = time.time_ns()
            rows = [
                {
                    "rule": "auto-x",
                    "hits": 5,
                    "benign_fires": 0,
                    "first_seen_ns": now - 10 * NS_PER_DAY,
                    "last_seen_ns": now,
                }
            ]
            self._send(200, "application/json", json.dumps(rows).encode())
        else:
            self._send(404, "text/plain", b"nope")

    def do_PUT(self):
        n = int(self.headers.get("Content-Length", 0))
        _StubConsole.put_bodies.append(self.rfile.read(n))
        _StubConsole.put_sigs.append(self.headers.get("X-Policy-Signature"))
        self.send_response(204)
        self.send_header("X-Policy-Version", "deadbeefcafe0001")
        self.end_headers()

    def _send(self, code, ctype, body):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def stub_console():
    _StubConsole.put_bodies = []
    _StubConsole.put_sigs = []
    srv = HTTPServer(("127.0.0.1", 0), _StubConsole)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_pull_traces(stub_console):
    traces = loop.pull_traces(stub_console)
    # the label-less third record is skipped (C7), not defaulted to attack
    assert len(traces) == 2
    assert traces[0].label == "attack"
    assert traces[0].hooks == ("ptrace", "ptrace", "bpf")
    # the learn-mode line keeps its explicit benign label and source (F11), so it feeds the baseline
    assert traces[1].label == "benign"
    assert traces[1].source.startswith("learn:")
    assert traces[1].hooks == ("openat", "execve")
    # nothing labeled from the unlabeled 'connect' record (would poison the baseline as attack)
    assert all("worker-9" not in t.source for t in traces)


def test_console_roundtrip(stub_console):
    rows = loop.pull_audit(stub_console)
    assert rows == [
        {"id": 1, "cgroup_id": 42, "pid": 7, "ts_ns": 100, "hook": "execve", "dst_ip": ""}
    ]

    telem = loop.fetch_telemetry(stub_console)
    assert telem["auto-x"].attack_hits == 5
    assert telem["auto-x"].days_observed == pytest.approx(10.0, abs=0.01)

    version = loop.push_bundle(stub_console, b"BUNDLE-BYTES")
    assert version == "deadbeefcafe0001"
    assert _StubConsole.put_bodies == [b"BUNDLE-BYTES"]
    assert _StubConsole.put_sigs == [None]


def _keypair(tmp_path, name="policy"):
    """A key pair written the way `ariguard-ctl keygen` writes it."""
    key = Ed25519PrivateKey.generate()
    seed = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    (tmp_path / f"{name}.key").write_text(base64.b64encode(seed + pub).decode() + "\n")
    (tmp_path / f"{name}.pub").write_text(base64.b64encode(pub).decode() + "\n")
    return tmp_path / f"{name}.key", tmp_path / f"{name}.pub"


def _cli(stub_console, *extra):
    return loop.main(
        ["--rules-dir", str(RULES), "--corpus", str(FLEET), "--console", stub_console, *extra]
    )


def test_cli_pushes_a_signed_bundle_the_agents_key_verifies(stub_console, tmp_path):
    key, pub = _keypair(tmp_path)
    assert _cli(stub_console, "--signing-key", str(key), "--policy-pubkey", str(pub)) == 0
    [body], [sig] = _StubConsole.put_bodies, _StubConsole.put_sigs
    assert sig and signing.verify(signing.load_public_key(pub), body, sig)


def test_cli_refuses_a_signing_key_that_does_not_match_the_agents_key(stub_console, tmp_path):
    key, _ = _keypair(tmp_path, "signer")
    _, other = _keypair(tmp_path, "agents")
    assert _cli(stub_console, "--signing-key", str(key), "--policy-pubkey", str(other)) == 2
    assert _StubConsole.put_bodies == []


def test_cli_refuses_an_agent_key_without_a_signing_key(stub_console, tmp_path):
    _, pub = _keypair(tmp_path)
    with pytest.raises(SystemExit):
        _cli(stub_console, "--policy-pubkey", str(pub))
    assert _StubConsole.put_bodies == []


def test_cli_rejects_a_corrupt_signing_key(stub_console, tmp_path):
    key, _ = _keypair(tmp_path)
    raw = bytearray(base64.b64decode(key.read_text()))
    raw[40] ^= 0xFF  # public half no longer matches the seed
    key.write_text(base64.b64encode(bytes(raw)).decode())
    assert _cli(stub_console, "--signing-key", str(key)) == 2
    assert _StubConsole.put_bodies == []


def test_cli_dry_run_writes_a_bundle(tmp_path):
    out = tmp_path / "policy.bin"
    rc = loop.main(
        ["--rules-dir", str(RULES), "--corpus", str(FLEET), "--out", str(out), "--dry-run"]
    )
    assert rc == 0
    assert out.read_bytes()[:4]  # a non-empty bundle was written


def test_build_mines_a_backbone_rule_from_honeypot_traces():
    # a honeypot attack (rare-hook backbone) passed as extra_traces becomes a shadow rule, even
    # though contrast mining alone would not (a single sparse trace has no frequency support).
    import ariguard_compiler.trace as T

    hp = T.Trace(
        label="attack",
        source="hp",
        events=(
            T.Event("execve", path="/usr/bin/unshare"),
            T.Event("unshare"),
            T.Event("execve", path="/usr/bin/setns"),
            T.Event("setns"),
        ),
    )
    result = loop.build_bundle(rules_dir=str(RULES), corpus=str(FLEET), extra_traces=[hp])
    autos = [r.name for r in result.rules if r.name.startswith("auto-")]
    assert any("unshare" in n and "setns" in n for n in autos), f"backbone rule missing: {autos}"


def _unshare_setns(label):
    import ariguard_compiler.trace as T

    return T.Trace(
        label=label,
        source="hp",
        events=(
            T.Event("execve", path="/usr/bin/unshare"),
            T.Event("unshare"),
            T.Event("execve", path="/usr/bin/setns"),
            T.Event("setns"),
        ),
    )


def test_benign_honeypot_baseline_suppresses_a_backbone():
    # the same unshare+setns backbone, but now a benign honeypot trace exhibits it too. It must flow
    # into the baseline (not be mined as an attack), so the backbone fires on benign and is gated out.
    attack = _unshare_setns("attack")
    benign = _unshare_setns("benign")
    result = loop.build_bundle(
        rules_dir=str(RULES), corpus=str(FLEET), extra_traces=[attack, benign]
    )
    autos = [r.name for r in result.rules if r.name.startswith("auto-")]
    assert not any("unshare" in n and "setns" in n for n in autos), (
        f"backbone should be suppressed by the benign baseline: {autos}"
    )


def _unshare_setns_src(label, source):
    import ariguard_compiler.trace as T

    return T.Trace(
        label=label,
        source=source,
        events=(
            T.Event("execve", path="/usr/bin/unshare"),
            T.Event("unshare"),
            T.Event("execve", path="/usr/bin/setns"),
            T.Event("setns"),
        ),
    )


def test_learn_attack_trace_discovers_a_novel_chain():
    # F11: an attack-labeled learn trace (a production pod that tripped a threat state) seeds a
    # backbone just like a honeypot attack — discovery is source-agnostic.
    attack = _unshare_setns_src("attack", "learn:node-a/prod/api-0#7:100")
    result = loop.build_bundle(rules_dir=str(RULES), corpus=str(FLEET), extra_traces=[attack])
    autos = [r.name for r in result.rules if r.name.startswith("auto-")]
    assert any("unshare" in n and "setns" in n for n in autos), f"backbone rule missing: {autos}"


def test_learn_benign_baseline_suppresses_a_chain():
    # F11: the real benign baseline from production — a benign-labeled learn trace exhibiting the same
    # chain — flows into the baseline and gates the backbone out (fewer false positives, the point of
    # learn-mode). This closes the discovery loop against real traffic.
    attack = _unshare_setns_src("attack", "learn:node-a/prod/api-0#7:100")
    benign = _unshare_setns_src("benign", "learn:node-a/prod/worker-3#9:200")
    result = loop.build_bundle(
        rules_dir=str(RULES), corpus=str(FLEET), extra_traces=[attack, benign]
    )
    autos = [r.name for r in result.rules if r.name.startswith("auto-")]
    assert not any("unshare" in n and "setns" in n for n in autos), (
        f"backbone should be suppressed by the production benign baseline: {autos}"
    )


def test_thresholds_propagate_to_promotion():
    # a window too short for the default (7d/1hit) still promotes once --min-days/--min-hits relax it.
    base = loop.build_bundle(rules_dir=str(RULES), corpus=str(FLEET))
    auto = _auto_name(base)
    telem = {auto: ShadowMetrics(attack_hits=1, benign_fires=0, days_observed=1.0)}

    held = loop.build_bundle(rules_dir=str(RULES), corpus=str(FLEET), telemetry=telem)
    assert held.decisions[auto] == SHADOW

    promoted = loop.build_bundle(
        rules_dir=str(RULES), corpus=str(FLEET), telemetry=telem, min_days=1.0, min_hits=1
    )
    assert promoted.decisions[auto] == ENFORCE
