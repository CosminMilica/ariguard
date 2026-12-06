"""Event and alert assertions against the event store (E3). Keywords are implemented in T.9."""


class ClickHouse:
    ROBOT_LIBRARY_SCOPE = "SUITE"

    def event_should_exist(self, kind: str, within: str = "B1", **fields):
        raise NotImplementedError("T.9")

    def alert_should_exist(self, engine: str, rule: str, within: str = "B2"):
        raise NotImplementedError("T.9")
