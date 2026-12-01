"""Independent, on-demand Web presentation; no eager framework imports."""


class BackendError(Exception):
    def __init__(self, code="backend_unavailable", *, keep_channel=False):
        self.code = code
        self.keep_channel = keep_channel
        super().__init__(code)
