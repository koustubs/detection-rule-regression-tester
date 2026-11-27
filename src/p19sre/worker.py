import multiprocessing as mp

from .backend import execute
from .convert import convert


def handle(task):
    conv = convert(task["rule_text"], task["pipeline_text"], task["options"], task["bounds"]["max_sql_bytes"])
    out = {"conversion": conv, "execution": None}
    if conv["status"] == "ok" and task.get("db"):
        out["execution"] = execute(task["db"], conv["sql"], task["bounds"])
    return out


def _serve(conn):
    while True:
        task = conn.recv()
        if task is None:
            break
        try:
            conn.send(handle(task))
        except Exception as e:
            conn.send({"worker_error": f"{type(e).__name__}: {e}"})
    conn.close()


class Worker:
    def __init__(self, start_timeout):
        self.start_timeout = start_timeout
        self.proc = None
        self.conn = None
        self.started = 0
        self.killed = 0

    def _start(self):
        ctx = mp.get_context("spawn")
        self.conn, child = ctx.Pipe()
        self.proc = ctx.Process(target=_serve, args=(child,), daemon=True)
        self.proc.start()
        child.close()
        self.started += 1

    def run(self, task, timeout):
        if self.proc is not None and not self.proc.is_alive():
            self._reap(kill=False)
        fresh = self.proc is None
        if fresh:
            self._start()
        self.conn.send(task)
        if self.conn.poll(timeout + (self.start_timeout if fresh else 0)):
            try:
                return self.conn.recv()
            except EOFError:
                self._reap(kill=True)
                return {"worker_error": "worker exited"}
        self._reap(kill=True)
        return {"timeout": True}

    def _reap(self, kill):
        if self.proc is not None:
            if kill and self.proc.is_alive():
                self.proc.terminate()
                self.killed += 1
            self.proc.join(10)
            if self.proc.is_alive():
                self.proc.kill()
                self.proc.join(10)
        if self.conn is not None:
            self.conn.close()
        alive = self.proc is not None and self.proc.is_alive()
        self.proc = self.conn = None
        return not alive

    def close(self):
        if self.proc is not None and self.proc.is_alive():
            try:
                self.conn.send(None)
                self.proc.join(10)
            except OSError:
                pass
        return self._reap(kill=True)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
