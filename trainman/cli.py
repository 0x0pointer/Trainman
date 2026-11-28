"""The ``trainman`` command."""
from __future__ import annotations

import argparse
import datetime as dt
import getpass
import json
import os
import sys
from pathlib import Path

DEFAULT_STATE = os.environ.get("TRAINMAN_STATE", "/var/lib/trainman")


def _state(args) -> Path:
    return Path(args.state)


def cmd_passphrase(args) -> int:
    from trainman.control.auth import Auth, AuthError
    if not sys.stdin.isatty():
        print("set the passphrase from an interactive terminal", file=sys.stderr)
        return 2
    first = getpass.getpass("New operator passphrase: ")
    if first != getpass.getpass("Repeat it: "):
        print("the two entries differ; nothing changed", file=sys.stderr)
        return 1
    try:
        Auth(_state(args) / "secrets").set_passphrase(first)
    except AuthError as exc:
        print(exc.message, file=sys.stderr)
        return 1
    print("operator passphrase set (stored as an argon2id hash)")
    return 0


def cmd_token(args) -> int:
    from trainman.control.auth import Auth
    print(Auth(_state(args) / "secrets").token)
    return 0


def cmd_pubkey(args) -> int:
    from trainman.report import keys
    sys.stdout.write(keys.public_pem(keys.load_or_create(_state(args) / "keys").public_key()).decode())
    return 0


def cmd_verify(args) -> int:
    from trainman.report.manifest import verify_bundle
    result = verify_bundle(Path(args.bundle), Path(args.pubkey).read_bytes(),
                           records=Path(args.records) if args.records else None,
                           expected_manifest_sha256=args.manifest_sha256)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(f"{result.status}  (manifest sha256 {result.manifest_sha256}, sign-off: {result.signoff})")
        for p in result.problems:
            print(f"  - {p}")
    return 0 if result.status == "verified" else 1


def cmd_policy_check(args) -> int:
    from trainman.policy import PolicyError, load_policy, policy_hash
    from trainman.policy.compile import compile_plan
    from trainman.policy.lists import chatter_endpoints
    try:
        policy = load_policy(Path(args.file).read_text())
        chatter_endpoints(policy)
        plan = compile_plan(policy, dt.datetime.now(dt.timezone.utc))
    except PolicyError as exc:
        print(f"rejected at {exc.path}: {exc.msg}", file=sys.stderr)
        return 1
    print(f"ok  {policy_hash(policy)}  profile={policy.profile}  engagement={policy.engagement}")
    for g in plan.groups:
        what = ", ".join(list(g.v4) + list(g.v6) + [f"*{d}" for d in g.domains])
        print(f"  check {g.check:<7} {g.cls:<15} {what[:100]}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="trainman", description="Trainman traffic observer for agent-smith")
    p.add_argument("--state", default=DEFAULT_STATE, help="state directory (default %(default)s)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve-control", help="run the control daemon (unprivileged)")
    sub.add_parser("serve-netd", help="run the watcher (network admin, host namespace)")
    sub.add_parser("serve-sensor", help="run the passive sensor's supervisor (capture only, host namespace)")
    pp = sub.add_parser("passphrase", help="operator passphrase")
    pp.add_argument("action", choices=["set"])
    sub.add_parser("token", help="print the service token agent-smith uses")
    sub.add_parser("pubkey", help="print this install's public key")
    v = sub.add_parser("verify", help="verify an exported report bundle offline")
    v.add_argument("bundle")
    v.add_argument("--pubkey", required=True, help="the install's public key (PEM)")
    v.add_argument("--records", help="the record stream, to check the chain as well")
    v.add_argument("--manifest-sha256", help="the manifest hash Trainman holds, when available")
    v.add_argument("--json", action="store_true")
    pc = sub.add_parser("policy", help="check a policy file")
    pc.add_argument("action", choices=["check"])
    pc.add_argument("file")
    args = p.parse_args(argv)

    if args.cmd == "serve-control":
        from trainman.control.app import main as serve
        os.environ.setdefault("TRAINMAN_STATE", args.state)
        serve()
        return 0
    if args.cmd == "serve-netd":
        from trainman.enforcer.daemon import main as serve
        os.environ.setdefault("TRAINMAN_STATE", args.state)
        serve()
        return 0
    if args.cmd == "serve-sensor":
        from trainman.sensor.daemon import main as serve
        serve()
        return 0
    return {"passphrase": cmd_passphrase, "token": cmd_token, "pubkey": cmd_pubkey, "verify": cmd_verify,
            "policy": cmd_policy_check}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
