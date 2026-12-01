"""A rejection: the report is deleted and nothing of it is kept. The code goes into the Action's log; the detail never
holds log content, only shapes and numbers."""


class Reject(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


class Waiting(Exception):
    """Not all parts are in yet: nothing is done, a later event (or the sweep, after the timeout) decides."""
