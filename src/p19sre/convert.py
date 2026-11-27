import warnings


def convert(rule_text, pipeline_text, options, max_sql_bytes):
    from sigma.backends.sqlite import sqliteBackend
    from sigma.collection import SigmaCollection
    from sigma.processing.pipeline import ProcessingPipeline

    out = {"status": "ok", "sql": None, "query_count": None, "warnings": [], "error": None}
    queries = None
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        try:
            pipeline = ProcessingPipeline.from_yaml(pipeline_text)
            backend = sqliteBackend(pipeline, **options)
            queries = backend.convert(SigmaCollection.from_yaml(rule_text))
        except Exception as e:
            out["status"] = "conversion_error"
            out["error"] = f"{type(e).__name__}: {e}"
    out["warnings"] = [f"{w.category.__name__}: {w.message}" for w in caught]
    if queries is not None:
        out["query_count"] = len(queries)
        if len(queries) != 1 or not isinstance(queries[0], str):
            out["status"] = "conversion_error"
            out["error"] = f"expected exactly one sql string, got {len(queries)}"
        elif len(queries[0].encode("utf-8")) > max_sql_bytes:
            out["status"] = "conversion_error"
            out["error"] = "sql longer than the bound"
        else:
            out["sql"] = queries[0]
    return out
