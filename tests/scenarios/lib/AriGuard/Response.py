"""Response assertions: kill, deny, quarantine. Keywords are implemented in T.9."""


class Response:
    ROBOT_LIBRARY_SCOPE = "SUITE"

    def payload_marker_should_be_absent(self):
        raise NotImplementedError("T.9")

    def pod_should_be_quarantined(self, egress_probe: str = "fails"):
        raise NotImplementedError("T.9")
