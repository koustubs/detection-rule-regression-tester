import yaml

from .outcomes import InputError

_ALLOWED_TAGS = {"tag:yaml.org,2002:" + t for t in ("str", "int", "null", "bool", "float", "seq", "map")}


def _check(node, bounds):
    sizes = {}
    seen = set()
    aliases = 0

    def walk(n, depth):
        nonlocal aliases
        if depth > bounds["max_yaml_depth"]:
            raise InputError("yaml_too_deep")
        if id(n) in sizes:
            aliases += 1
            if aliases > bounds["max_yaml_aliases"]:
                raise InputError("yaml_alias_limit")
            return sizes[id(n)]
        if id(n) in seen:
            raise InputError("yaml_recursive")
        seen.add(id(n))
        if n.tag not in _ALLOWED_TAGS:
            raise InputError("yaml_tag", n.tag)
        size = 1
        if isinstance(n, yaml.MappingNode):
            keys = set()
            for k, v in n.value:
                if not isinstance(k, yaml.ScalarNode):
                    raise InputError("yaml_complex_key")
                if (k.tag, k.value) in keys:
                    raise InputError("duplicate_key", k.value)
                keys.add((k.tag, k.value))
                size += walk(k, depth + 1) + walk(v, depth + 1)
        elif isinstance(n, yaml.SequenceNode):
            for v in n.value:
                size += walk(v, depth + 1)
        sizes[id(n)] = size
        if size > bounds["max_yaml_nodes"]:
            raise InputError("yaml_too_large")
        return size

    walk(node, 0)


def load(data, bounds):
    if len(data) > bounds["max_file_bytes"]:
        raise InputError("too_large", f"{len(data)} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise InputError("bad_encoding", str(e)) from None
    loader = yaml.SafeLoader(text)
    try:
        node = loader.get_single_node()
        if node is None:
            raise InputError("empty_document")
        _check(node, bounds)
        return loader.construct_document(node)
    except yaml.YAMLError as e:
        raise InputError("malformed_yaml", " ".join(str(e).split())[:200]) from None
    finally:
        loader.dispose()
