"""Lightweight prometheus_client stub for static analysis and simple local runs.
This provides minimal Gauge/Counter/Histogram classes and a start_http_server stub.
"""

class _MetricBase:
    def __init__(self, *args, **kwargs):
        pass

    def set(self, v):
        return None

    def inc(self, v=1):
        return None

    def labels(self, *args, **kwargs):
        return self

    def observe(self, v):
        return None


class Gauge(_MetricBase):
    pass


class Counter(_MetricBase):
    pass


class Histogram(_MetricBase):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)


def start_http_server(port: int, addr: str = '0.0.0.0'):
    print(f"prometheus stub: start_http_server called on {addr}:{port}")
