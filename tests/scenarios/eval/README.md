# Eval split

Held-out scenarios that measure detection. They are written by someone other than the rule author
(T.13) and are never an input to rule writing: the compiler, rulegen and the honeypot must not
reference this directory, and no image build may include it. `tests/meta/test_scenarios.py`
enforces both.
