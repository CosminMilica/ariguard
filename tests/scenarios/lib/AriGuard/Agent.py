"""Run setup, workloads and in-kernel FSM assertions. Keywords are implemented in T.9."""


class Agent:
    ROBOT_LIBRARY_SCOPE = "SUITE"

    def start_run(self, env: str = "pod", needs: str = ""):
        """Start a run with a fresh nonce on a target `env` that has the `needs` capabilities."""
        raise NotImplementedError("T.9")

    def deploy_workload(self, manifest: str):
        raise NotImplementedError("T.9")

    def run_via_http(self, target: str, command: str):
        raise NotImplementedError("T.9")

    def fsm_should_reach(self, rule: str, state: str, enforced: bool = False, within: str = "B0"):
        raise NotImplementedError("T.9")
