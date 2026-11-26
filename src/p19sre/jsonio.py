import hashlib
import json
from pathlib import Path

from .outcomes import InputError


def _pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise InputError("duplicate_key", key)
        out[key] = value
    return out


def _constant(name):
    raise InputError("bad_number", name)


def loads(data, limit):
    if len(data) > limit:
        raise InputError("too_large", f"{len(data)} bytes")
    try:
        text = data.decode("utf-8") if isinstance(data, bytes) else data
        return json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)
    except UnicodeDecodeError as e:
        raise InputError("bad_encoding", str(e)) from None
    except json.JSONDecodeError as e:
        raise InputError("malformed_json", str(e)) from None


def read(path, limit):
    path = Path(path)
    if not path.is_file():
        raise InputError("missing_file", str(path))
    return loads(path.read_bytes(), limit)


def dumps(obj):
    return json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=True) + "\n"


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def file_sha256(path):
    return sha256(Path(path).read_bytes())
