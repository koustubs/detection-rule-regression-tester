EXIT = {
    "ok": 0,
    "pass": 0,
    "internal": 1,
    "input_error": 2,
    "unsupported": 3,
    "incomplete": 4,
    "invalid_evidence": 5,
    "semantic_mismatch": 6,
    "control_failed": 7,
    "cleanup_failed": 8,
    "oracle_conflict": 9,
}

STATUSES = (
    "pass",
    "expected_seeded_discrepancy",
    "semantic_mismatch",
    "oracle_conflict",
    "conversion_error",
    "execution_error",
    "incomplete",
    "unsupported",
    "input_error",
)


class P19Error(Exception):
    status = "internal"

    def __init__(self, reason, detail=""):
        super().__init__(f"{self.status}: {reason}" + (f" ({detail})" if detail else ""))
        self.reason = reason
        self.detail = detail


class InputError(P19Error):
    status = "input_error"


class Unsupported(P19Error):
    status = "unsupported"

    def __init__(self, construct, location):
        super().__init__(construct, location)
        self.construct = construct
        self.location = location


class OracleConflict(P19Error):
    status = "oracle_conflict"


class CleanupError(P19Error):
    status = "cleanup_failed"
