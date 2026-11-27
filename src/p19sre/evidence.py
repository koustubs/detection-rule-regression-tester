import shutil
from pathlib import Path

from .jsonio import canonical, dumps, sha256
from .outcomes import InputError


class Bundle:
    def __init__(self, out):
        self.final = Path(out)
        self.dir = self.final.with_name(self.final.name + ".partial")
        if self.final.exists() or self.dir.exists():
            raise InputError("output_exists", str(self.final))
        self.dir.mkdir(parents=True)
        self.done = False
        self.cleanup_failed = False

    def path(self, rel):
        p = self.dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    def write_bytes(self, rel, data):
        self.path(rel).write_bytes(data)

    def write_text(self, rel, text):
        self.write_bytes(rel, text.encode("utf-8"))

    def write_json(self, rel, obj):
        self.write_text(rel, dumps(obj))

    def write_jsonl(self, rel, rows):
        self.write_text(rel, "".join(canonical(r) + "\n" for r in rows))

    def finalize(self):
        files = sorted(p for p in self.dir.rglob("*") if p.is_file())
        sums = {p.relative_to(self.dir).as_posix(): sha256(p.read_bytes()) for p in files}
        self.write_json("checksums.json", {"algorithm": "sha256", "files": sums})
        self.dir.rename(self.final)
        self.done = True
        return self.final

    def abort(self):
        if self.done or not self.dir.exists() or not self.dir.name.endswith(".partial"):
            return
        shutil.rmtree(self.dir)

    def __enter__(self):
        return self

    def __exit__(self, etype, exc, tb):
        if etype is not None:
            try:
                self.abort()
            except Exception as cleanup:
                self.cleanup_failed = True
                exc.add_note(f"cleanup of {self.dir} also failed: {cleanup}")
        return False


def write_checksums(directory):
    directory = Path(directory)
    files = sorted(p for p in directory.rglob("*") if p.is_file() and p.name != "checksums.json")
    sums = {p.relative_to(directory).as_posix(): sha256(p.read_bytes()) for p in files}
    (directory / "checksums.json").write_bytes(dumps({"algorithm": "sha256", "files": sums}).encode())
