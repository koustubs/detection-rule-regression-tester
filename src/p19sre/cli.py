import argparse
import json
import sys

from .outcomes import EXIT, P19Error


def _doctor(args):
    from .backend import probes
    from .identity import git_state, runtime, source_tree, stamp

    results, options = probes()
    report = {"at": stamp(), "runtime": runtime(), "source": source_tree(), "git": git_state(),
              "sqlite_compile_options": options}
    if args.probes:
        report["probes"] = results
    text = json.dumps(report, indent=1)
    if args.out:
        with open(args.out, "x", encoding="utf-8", newline="\n") as fh:
            fh.write(text + "\n")
    else:
        sys.stdout.write(text + "\n")
    return 0 if all(p["ok"] for p in results) else EXIT["control_failed"]


def _slice(args):
    from .slice import run_slice

    return run_slice(args.out)


def _validate(args):
    from .contract import check_contract, inventory, load_contract, oracle_check, run_controls

    ctx = load_contract(args.contract)
    events = inventory(ctx)
    problems = check_contract(ctx)
    conflicts = oracle_check(ctx, events)
    controls = run_controls(ctx)
    bad_controls = [x["control"] for x in controls if not x["ok"]]
    report = {"contract_sha256": ctx["contract_sha256"], "base_events": len(ctx["base"]),
              "boundary_events": len(ctx["boundary"]), "variants": len(ctx["variants"]),
              "eligible_events": len(events), "rules": len(ctx["rules"]), "problems": problems,
              "oracle_conflicts": conflicts, "controls_failed": bad_controls}
    sys.stdout.write(json.dumps(report, indent=1) + "\n")
    if conflicts:
        return EXIT["oracle_conflict"]
    if problems:
        return EXIT["input_error"]
    return EXIT["control_failed"] if bad_controls else 0


def _freeze(args):
    from .contract import freeze

    files = freeze(args.contract)
    sys.stdout.write(f"pinned {len(files)} files in {args.contract}\n")
    return 0


def _run(args):
    from .campaign import run_campaign

    profiles = args.profiles.split(",") if args.profiles else None
    return run_campaign(args.contract, args.out, profiles=profiles, adhoc_pipeline=args.pipeline,
                        kind="adhoc" if args.pipeline else "principal")


def _recheck(args):
    from .campaign import recheck

    return recheck(args.source, args.out)


def _reduce(args):
    from .reducer import reduce_run

    return reduce_run(args.run, args.direction.replace("-", "_"), args.out)


def _verify(args):
    from .verify import main_verify

    code, text = main_verify(args.bundle)
    sys.stdout.write(text + "\n")
    return code


def _report(args):
    from .report import build_report

    return build_report(args.principal, args.recheck, args.reduced, args.out)


def build_parser():
    p = argparse.ArgumentParser(prog="p19")
    sub = p.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("doctor")
    d.add_argument("--probes", action="store_true")
    d.add_argument("--out")
    d.set_defaults(fn=_doctor)
    s = sub.add_parser("slice")
    s.add_argument("--out", required=True)
    s.set_defaults(fn=_slice)
    v = sub.add_parser("validate-contract")
    v.add_argument("--contract", required=True)
    v.set_defaults(fn=_validate)
    f = sub.add_parser("freeze")
    f.add_argument("--contract", required=True)
    f.set_defaults(fn=_freeze)
    r = sub.add_parser("run")
    r.add_argument("--contract", required=True)
    r.add_argument("--out", required=True)
    g = r.add_mutually_exclusive_group()
    g.add_argument("--profiles")
    g.add_argument("--pipeline")
    r.set_defaults(fn=_run)
    rc = sub.add_parser("recheck")
    rc.add_argument("--from", dest="source", required=True)
    rc.add_argument("--out", required=True)
    rc.set_defaults(fn=_recheck)
    rd = sub.add_parser("reduce")
    rd.add_argument("--run", required=True)
    rd.add_argument("--direction", required=True, choices=["false-negative", "false-positive"])
    rd.add_argument("--out", required=True)
    rd.set_defaults(fn=_reduce)
    vf = sub.add_parser("verify")
    vf.add_argument("bundle")
    vf.set_defaults(fn=_verify)
    rp = sub.add_parser("report")
    rp.add_argument("--principal", required=True)
    rp.add_argument("--recheck", required=True)
    rp.add_argument("--reduced", nargs=2, required=True)
    rp.add_argument("--out", required=True)
    rp.set_defaults(fn=_report)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except P19Error as e:
        sys.stderr.write(f"{e}\n")
        return EXIT.get(e.status, 1)
