"""The autonomous rule-generation loop (F11): keep the fleet's policy current, cheaply, no LLM.

This is the orchestrator that wires the already-built pieces into one closed loop:

* **learn** -- load a labeled trace corpus (fleet baseline + honeypot/attack) and mine novel
  kill-chains with :mod:`ariguard_compiler.autogen` (frequency statistics + the deterministic gate);
* **ingest** -- compile the community detection feeds we can express
  (:mod:`ariguard_compiler.feeds`), so the library tracks the market for free;
* **build** -- link the hand-written rules, the generated Sigma rules, the feed rules and the mined
  rules into one bundle, with every self-proposed rule in **shadow** (observe terminal, never kills);
* **promote** -- read each rule's measured behavior from the console (hits, false positives, days
  observed) and let :func:`decide_mode` promote a proven shadow rule to enforce, hold it, or retire
  one that fired on benign traffic;
* **distribute** -- ``PUT`` the compiled bundle to the console (F7); agents poll and hot-swap it
  with no image rebuild.

Everything here is offline except the console calls (plain ``urllib``): no model, no API key,
deterministic for a given corpus + telemetry. With ``--signing-key`` the pushed bundle is signed
(:mod:`ariguard_compiler.signing`), so agents with a policy public key accept it.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import autogen, feeds, mine, signing, trace
from .autogen import ENFORCE, RETIRE, SHADOW, AutoRule, ShadowMetrics, decide_mode
from .emit import _validate, emit_bundle, rule_files
from .schema import MAX_BINDINGS_PER_HOOK, MAX_RULES, Rule, RuleError, load_rule, parse_rule

NS_PER_DAY = 86_400 * 1_000_000_000


# --- console I/O (F7) -------------------------------------------------------------------------


def _request(
    url: str, *, data: bytes | None = None, method: str, token: str
) -> urllib.request.Request:
    """Build a control-plane request carrying the shared bearer token, if one is set."""
    req = urllib.request.Request(url, data=data, method=method)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    return req


def pull_audit(
    console: str, *, since: int = 0, limit: int = 20_000, timeout: float = 30.0, token: str = ""
) -> list[dict]:
    """Pull raw audit events (JSONL) from the console for a mining pass.

    Returns the parsed rows with ``id > since``, oldest first, so the caller can page by the last
    id. An empty/204 response yields ``[]``.
    """
    url = f"{console.rstrip('/')}/api/v1/audit/export?since={int(since)}&limit={int(limit)}"
    req = _request(url, method="GET", token=token)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8")
    return [json.loads(line) for line in body.splitlines() if line.strip()]


def pull_traces(
    console: str, *, since: int = 0, limit: int = 20_000, timeout: float = 30.0, token: str = ""
) -> list[trace.Trace]:
    """Pull full-syscall traces (honeypot attacks and F11 learn-mode production traffic) for mining.

    Each stored trace carries its own explicit ``label`` (the console defaults a missing one to attack
    at ingest, and learn-mode always sends one). We therefore require an explicit valid label here and
    SKIP any record without one — never defaulting production traffic to ATTACK, which would poison the
    benign baseline and turn normal behaviour into kill rules.
    """
    url = f"{console.rstrip('/')}/api/v1/traces/export?since={int(since)}&limit={int(limit)}"
    req = _request(url, method="GET", token=token)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8")
    objs = [json.loads(line) for line in body.splitlines() if line.strip()]
    labeled = [
        o for o in objs if isinstance(o, dict) and o.get("label") in (trace.ATTACK, trace.BENIGN)
    ]
    return trace.from_records(labeled)


def fetch_telemetry(
    console: str, *, timeout: float = 30.0, token: str = ""
) -> dict[str, ShadowMetrics]:
    """Read per-rule observed behavior from the console and map it to :class:`ShadowMetrics`."""
    url = f"{console.rstrip('/')}/api/v1/rules/telemetry"
    req = _request(url, method="GET", token=token)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        rows = json.loads(resp.read().decode("utf-8") or "[]")
    now_ns = time.time_ns()
    return {r["rule"]: _metrics(r, now_ns=now_ns) for r in rows}


def _metrics(row: dict, *, now_ns: int | None = None) -> ShadowMetrics:
    """Map a console telemetry row to :class:`ShadowMetrics`.

    ``days_observed`` is the rule's shadow AGE — the wall-clock time from its first recorded hit
    (``first_seen_ns``) to now — not the span between its first and last hit. The console normalises
    audit ``ts_ns`` to server wall-clock at ingest (console/backend/ingest/audit.go), so
    ``first_seen_ns`` is comparable to the local clock. Measuring from the hit span instead made
    promotion unsatisfiable at the default ``min_hits=1``: a single hit has ``first == last`` → 0 days
    → never old enough, which silently coupled ``min_days`` and ``min_hits`` (M4). A missing/zero
    ``first_seen_ns`` (no hits recorded) yields 0 days.
    """
    now = time.time_ns() if now_ns is None else now_ns
    first = int(row.get("first_seen_ns", 0))
    days = (now - first) / NS_PER_DAY if first > 0 else 0.0
    return ShadowMetrics(
        attack_hits=int(row.get("hits", 0)),
        benign_fires=int(row.get("benign_fires", 0)),
        days_observed=max(0.0, days),
    )


def push_bundle(
    console: str, bundle: bytes, *, timeout: float = 30.0, token: str = "", signature: str = ""
) -> str:
    """PUT the compiled bundle to the control plane (F7); returns the stored version."""
    url = f"{console.rstrip('/')}/api/v1/policy"
    req = _request(url, data=bundle, method="PUT", token=token)
    req.add_header("Content-Type", "application/octet-stream")
    if signature:
        req.add_header(signing.HEADER, signature)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.headers.get("X-Policy-Version", "")


# --- the build ---------------------------------------------------------------------------------


@dataclass
class BuildResult:
    """The outcome of one loop pass, before (or instead of) distribution."""

    rules: list[Rule]
    bundle: bytes
    auto: list[AutoRule]
    decisions: dict[str, str] = field(
        default_factory=dict
    )  # auto-rule name -> shadow|enforce|retire
    skipped_feeds: list[tuple[str, str]] = field(default_factory=list)
    skipped_budget: list[str] = field(default_factory=list)  # proposals dropped: rule/binding cap

    @property
    def summary(self) -> str:
        promoted = [n for n, m in self.decisions.items() if m == ENFORCE]
        retired = [n for n, m in self.decisions.items() if m == RETIRE]
        shadow = [n for n, m in self.decisions.items() if m == SHADOW]
        return (
            f"{len(self.rules)} rules in bundle ({len(self.bundle)} bytes); "
            f"auto: {len(shadow)} shadow, {len(promoted)} promoted, {len(retired)} retired; "
            f"feeds skipped: {len(self.skipped_feeds)}; budget skipped: {len(self.skipped_budget)}"
        )


def _base_rules(rules_dir: str | None, sigma_dir: str | None) -> list[Rule]:
    """The curated library: hand-written YAML rules plus the generated Sigma rules."""
    rules = [load_rule(f) for f in rule_files(rules_dir)]
    if sigma_dir:
        from . import sigma

        rules += [sigma.compile_sigma(f) for f in rule_files(sigma_dir)]
    return rules


def build_bundle(
    *,
    rules_dir: str | None = None,
    sigma_dir: str | None = None,
    corpus: str | None = None,
    feeds_dir: str | None = None,
    telemetry: dict[str, ShadowMetrics] | None = None,
    extra_traces: list[trace.Trace] | None = None,
    name_prefix: str = "auto",
    min_days: float = 7.0,
    min_hits: int = 1,
    **autogen_kwargs,
) -> BuildResult:
    """One deterministic loop pass: learn + ingest + build (+ promote), returning the linked bundle.

    The curated library is always enforced. Community-feed and mined rules are *proposals*: they
    enter in shadow and are only switched to enforce by :func:`decide_mode` on their measured
    ``telemetry``. A rule that fired on benign (muted) traffic is retired. The result is capped at
    ``MAX_RULES`` -- the curated library first, then the highest-scoring survivors.
    """
    telemetry = telemetry or {}
    base = _base_rules(rules_dir, sigma_dir)

    feed_result = feeds.ingest_dir(feeds_dir) if feeds_dir else feeds.FeedResult()

    # The mining corpus: the baked fixture scenarios (benign baseline + honeypot/attack) plus any
    # live honeypot traces pulled from the console. The benign baseline the miner needs comes from
    # the corpus; honeypot traces add fresh attack behavior to discover novel chains against it.
    traces = list(trace.load(corpus)) if corpus else []
    traces += extra_traces or []

    auto: list[AutoRule] = []
    if traces:
        auto = [
            r
            for r in autogen.autogenerate(traces, name_prefix=name_prefix, **autogen_kwargs)
            if r.accepted
        ]

    # Per-trace discovery from the honeypot: contrast mining needs a pattern frequent across many
    # runs, which sparse honeypot traffic rarely gives, so also turn each attack's rare-hook backbone
    # into a candidate directly (gated against the corpus + honeypot benign baseline). Only attack
    # traces seed backbones; benign honeypot traffic flows into the baseline above to suppress chains
    # that also occur in normal activity.
    attack_extra = [t for t in (extra_traces or []) if t.label == trace.ATTACK]
    if attack_extra:
        baseline = [t for t in traces if t.label == trace.BENIGN]
        known = {r.candidate.hooks for r in auto}
        auto += [
            r
            for r in autogen.backbone_rules(
                attack_extra,
                baseline,
                known_chains=known,
                name_prefix=name_prefix,
                scope=autogen_kwargs.get("scope", "process"),
                window_seconds=autogen_kwargs.get("window_seconds", mine.DEFAULT_WINDOW_SECONDS),
            )
            if r.accepted and r.candidate.hooks not in known
        ]

    # Decide each proposal's mode from its measured behavior, newest rule = shadow by default.
    proposals: list[tuple[Rule, str, str]] = []  # (rule, name, mode), highest score first
    decisions: dict[str, str] = {}
    for fr in feed_result.rules:
        mode = _decide(fr.name, telemetry, min_days=min_days, min_hits=min_hits)
        if mode == RETIRE:
            decisions[fr.name] = RETIRE
            continue
        decisions[fr.name] = mode
        # Feed rules carry authored actions (Sigma defaults terminal action to kill). A rule that
        # telemetry has not promoted must enter in shadow, exactly like a mined rule — so downgrade
        # its actions to observe unless it is ENFORCE. Otherwise a brand-new, unproven feed rule would
        # SIGKILL on first match while the console reports it as "shadow".
        rule = fr if mode == ENFORCE else _to_shadow(fr)
        proposals.append((rule, fr.name, mode))
    for ar in sorted(auto, key=lambda r: -r.candidate.score):
        mode = _decide(ar.name, telemetry, min_days=min_days, min_hits=min_hits)
        decisions[ar.name] = mode
        if mode == RETIRE:
            continue
        rule_dict = mine.candidate_to_rule(
            ar.candidate,
            ar.name,
            scope=autogen_kwargs.get("scope", "process"),
            window_seconds=autogen_kwargs.get("window_seconds", mine.DEFAULT_WINDOW_SECONDS),
            enforce=(mode == ENFORCE),
        )
        proposals.append((parse_rule(rule_dict), ar.name, mode))

    if len(base) > MAX_RULES:
        raise RuleError(f"curated library alone has {len(base)} rules, over the {MAX_RULES} cap")

    # Admit proposals that fit both the rule-count cap and the per-hook binding budget. The curated
    # library has priority, so a busy hook (e.g. execve at capacity) can leave no room for a mined
    # rule; that proposal is skipped this pass rather than failing the whole build.
    tally: dict[int, int] = {}
    for ru in base:
        for b in ru.bindings:
            tally[b.hook] = tally.get(b.hook, 0) + 1
    chosen: list[Rule] = []
    skipped_budget: list[str] = []
    for rule, name, _ in proposals:
        add: dict[int, int] = {}
        for b in rule.bindings:
            add[b.hook] = add.get(b.hook, 0) + 1
        over_rules = len(base) + len(chosen) >= MAX_RULES
        over_bindings = any(tally.get(h, 0) + n > MAX_BINDINGS_PER_HOOK for h, n in add.items())
        if over_rules or over_bindings:
            skipped_budget.append(name)
            continue
        for h, n in add.items():
            tally[h] = tally.get(h, 0) + n
        chosen.append(rule)
    rules = base + chosen

    _validate(rules)
    bundle = emit_bundle(rules)
    kept = {r.name for r in chosen}
    decisions = {n: m for n, m in decisions.items() if m == RETIRE or n in kept}
    return BuildResult(rules, bundle, auto, decisions, feed_result.skipped, skipped_budget)


def _to_shadow(rule: Rule) -> Rule:
    """A copy of ``rule`` with every transition action downgraded to observe (0): shadow mode never
    kills or denies. Used for not-yet-promoted feed rules, which otherwise keep their authored (often
    kill) actions."""
    observed = {k: (to, 0) for k, (to, _action) in rule.transitions.items()}
    return replace(rule, transitions=observed)


def _decide(
    name: str,
    telemetry: dict[str, ShadowMetrics],
    *,
    min_days: float = 7.0,
    min_hits: int = 1,
) -> str:
    """A proposed rule's mode: shadow until the console's telemetry promotes or retires it."""
    m = telemetry.get(name)
    return decide_mode(m, min_days=min_days, min_hits=min_hits) if m else SHADOW


# --- CLI ---------------------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ariguard-rulegen-loop",
        description="Autonomous rule-generation loop: learn + ingest feeds + build + promote + "
        "distribute, no LLM.",
    )
    parser.add_argument("--rules-dir", help="curated hand-written rules (always enforced)")
    parser.add_argument("--sigma-dir", help="generated Sigma correlation rules")
    parser.add_argument("--corpus", help="labeled trace corpus to mine (fleet baseline + honeypot)")
    parser.add_argument("--feeds", help="directory of community Sigma rules to ingest")
    parser.add_argument("--console", help="console base URL; pull telemetry, push the bundle (F7)")
    parser.add_argument(
        "--token", default=os.environ.get("ARIGUARD_TOKEN", ""), help="control-plane bearer token"
    )
    parser.add_argument("--honeypot", help="console base URL to pull honeypot traces from and mine")
    parser.add_argument("--out", help="also write the compiled bundle here")
    parser.add_argument("--name-prefix", default="auto")
    parser.add_argument("--scope", default="process", choices=["process", "cgroup"])
    parser.add_argument("--window-seconds", type=int, default=mine.DEFAULT_WINDOW_SECONDS)
    parser.add_argument(
        "--min-days",
        type=float,
        default=7.0,
        help="minimum shadow age (days) before a proposal may promote to enforce",
    )
    parser.add_argument(
        "--min-hits",
        type=int,
        default=1,
        help="minimum shadow fires on attack traffic before a proposal may promote",
    )
    parser.add_argument("--dry-run", action="store_true", help="build and report, never push")
    parser.add_argument(
        "--signing-key", help="ed25519 private key file (ariguard-ctl keygen); signs the bundle"
    )
    parser.add_argument(
        "--policy-pubkey",
        help="the agents' public key file; the signature must verify under it before a push",
    )
    args = parser.parse_args(argv)

    if not args.rules_dir and not args.sigma_dir:
        parser.error("need at least --rules-dir or --sigma-dir for the curated library")
    if args.policy_pubkey and not args.signing_key:
        parser.error(
            "--policy-pubkey needs --signing-key: agents with that key reject unsigned bundles"
        )
    try:
        key = signing.load_private_key(args.signing_key) if args.signing_key else None
        pub = signing.load_public_key(args.policy_pubkey) if args.policy_pubkey else None
    except (signing.SigningError, OSError) as exc:
        print(f"ariguard-rulegen-loop: {exc}", file=sys.stderr)
        return 2

    telemetry: dict[str, ShadowMetrics] = {}
    if args.console and not args.dry_run:
        try:
            telemetry = fetch_telemetry(args.console, token=args.token)
        except (urllib.error.URLError, OSError) as exc:
            print(
                f"ariguard-rulegen-loop: telemetry fetch failed, treating all as shadow: {exc}",
                file=sys.stderr,
            )

    honeypot_url = args.honeypot or args.console
    extra_traces: list[trace.Trace] = []
    if honeypot_url and not args.dry_run:
        try:
            extra_traces = pull_traces(honeypot_url, token=args.token)
            if extra_traces:
                print(f"pulled {len(extra_traces)} honeypot trace(s) from {honeypot_url}")
        except (urllib.error.URLError, OSError) as exc:
            print(
                f"ariguard-rulegen-loop: honeypot pull failed, mining corpus only: {exc}",
                file=sys.stderr,
            )

    try:
        result = build_bundle(
            rules_dir=args.rules_dir,
            sigma_dir=args.sigma_dir,
            corpus=args.corpus,
            feeds_dir=args.feeds,
            telemetry=telemetry,
            extra_traces=extra_traces,
            name_prefix=args.name_prefix,
            min_days=args.min_days,
            min_hits=args.min_hits,
            scope=args.scope,
            window_seconds=args.window_seconds,
        )
    except (RuleError, trace.TraceError, OSError) as exc:
        print(f"ariguard-rulegen-loop: {exc}", file=sys.stderr)
        return 2

    for name, modeval in sorted(result.decisions.items()):
        print(f"  {modeval.upper():8} {name}")
    print(result.summary)

    signature = signing.sign(key, result.bundle) if key else ""
    if pub and not signing.verify(pub, result.bundle, signature):
        print(
            "ariguard-rulegen-loop: --signing-key does not match --policy-pubkey; "
            "agents would reject the bundle, not pushing",
            file=sys.stderr,
        )
        return 2

    if args.out:
        Path(args.out).write_bytes(result.bundle)
        print(f"wrote bundle -> {args.out}")

    if args.console and not args.dry_run:
        try:
            version = push_bundle(
                args.console, result.bundle, token=args.token, signature=signature
            )
        except (urllib.error.URLError, OSError) as exc:
            print(f"ariguard-rulegen-loop: push failed: {exc}", file=sys.stderr)
            return 1
        kind = "signed bundle" if signature else "unsigned bundle"
        print(f"pushed {kind} -> {args.console} (version {version})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
