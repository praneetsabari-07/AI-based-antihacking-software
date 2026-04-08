"""Minimal psutil stub for static analysis and safe local use."""

class NoSuchProcess(Exception):
    pass

class AccessDenied(Exception):
    pass

class TimeoutExpired(Exception):
    pass

class Process:
    def __init__(self, pid=0, name='process', cmdline=None):
        self.pid = pid
        self._name = name
        self._cmdline = cmdline or []

    def cmdline(self):
        return self._cmdline

    def name(self):
        return self._name

    def terminate(self):
        return None

    def wait(self, timeout=None):
        return None

    def kill(self):
        return None

    def __repr__(self):
        return f"Process(pid={self.pid}, name={self._name})"


def cpu_percent(interval=None):
    return 0.0


def virtual_memory():
    class VM:
        percent = 0.0
    return VM()


def process_iter(attrs=None):
    # No running processes in stub
    return []
