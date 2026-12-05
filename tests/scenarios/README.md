# System scenarios (Robot Framework)

End-to-end scenarios across agent, console, store and response (D18, `docs/edr-plan.md` §0.1).
Natural language describes the test, the keyword libraries in `lib/AriGuard` execute it.

```
tests/scenarios/
  dev/              scenarios rule authors may read and iterate on
  eval/             held-out split, never an input to rule writing (see eval/README.md)
  lib/AriGuard/     keyword libraries: Agent, ClickHouse, Response (skeletons until T.9)
  quarantine.yaml   flaky list
  quarantine.py     prerunmodifier that applies it
```

## Tags

| Tag | Rule |
|---|---|
| `T1059.004` or `benign:B03` | at least one ATT&CK id, or the benign workload id |
| `split:dev` / `split:eval` | exactly one, matching the directory |
| `safety:ci` / `safety:vm-ephemeral` / `safety:cloud-lab` | exactly one: where the scenario may run |
| `repeat:nightly=N,release=M` | runs per pipeline; required in `eval` with N ≥ 5 and M ≥ 20 |

## Quarantine

A flaky scenario goes into `quarantine.yaml` with an owner, an issue and an expiry at most 14 days
after it was added. It keeps running, but its failure is reported as a skip. Once the entry expires
the meta check fails: fix the test or renew the entry on purpose.

## Run

    make ci-scenarios    # dry run: syntax, keyword names and arguments; nothing executes

`tests/meta/test_scenarios.py` checks the tags, the quarantine list and that the eval split is not
referenced by the compiler, rulegen, the honeypot, the dev split or an image build.
