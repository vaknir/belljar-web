"""User installation and the stable Belljar MCP launcher."""

import argparse
import json
import subprocess
import sys

from .. import runtime as rt
from . import clients, setup, upgrades


def parser():
    root = argparse.ArgumentParser(prog="belljar", description=__doc__)
    root.add_argument("--version", action="version", version="belljar " + rt.VERSION)
    sub = root.add_subparsers(dest="action", required=True)
    skills = sub.add_parser("skills", help="Inspect bundled guidance without installing it")
    skills.add_argument("operation", choices=["get"])
    skills.add_argument("name", choices=["research"])
    sub.add_parser("serve", help="Start the stdio MCP server")
    for name in ("doctor", "status"):
        sub.add_parser(name).add_argument("--json", action="store_true")
    sub.choices["doctor"].add_argument(
        "--reader", action="store_true", help="Check static reading without Docker"
    )
    sub.add_parser("update", help="Stage and verify a release from PyPI").add_argument(
        "version", nargs="?"
    )
    sub.add_parser("rollback", help="Switch back to the previous installation")
    for action in ("update", "rollback"):
        sub.choices[action].add_argument(
            "--reader",
            action="store_true",
            help="Verify a Reader-only installation without Docker",
        )
    for action in ("doctor", "update"):
        sub.choices[action].add_argument("--dns", help="Resolver for this command only")
    choices = [*clients.locations(), "all"]
    for name in ("setup", "config", "install", "uninstall"):
        p = sub.add_parser(name)
        if name == "setup":
            group = p.add_mutually_exclusive_group()
            group.add_argument("--client", choices=choices, action="append")
            group.add_argument("--prepare-only", action="store_true")
            p.add_argument(
                "--local-image", help="Trusted image ID for development wheels only"
            )
            p.add_argument(
                "--skip-feed",
                action="store_true",
                help="Skip the Retire.js feed download",
            )
            p.add_argument(
                "--search",
                action="store_true",
                help="Start optional local SearXNG using Compose",
            )
        elif name == "config":
            p.add_argument("--client", choices=choices[:-1], default="claude")
        else:
            p.add_argument(
                "clients",
                nargs="+" if name == "install" else "*",
                metavar="CLIENT",
                help=", ".join(choices),
            )
        if name != "config":
            p.add_argument("--dry-run", action="store_true")
        if name in ("setup", "install"):
            p.add_argument(
                "--replace",
                action="store_true",
                help="Back up and replace an existing Belljar entry",
            )
        if name != "uninstall":
            p.add_argument("--profile", choices=clients.PROFILES)
            p.add_argument("--dns", help="system (default), cloudflare, google, quad9 or custom:hostname:public-IP")
            guide = p.add_mutually_exclusive_group()
            guide.add_argument("--research-skill", action="store_true", default=None,
                               help="Include research guidance (default except Basic)")
            guide.add_argument("--no-research-skill", dest="research_skill", action="store_false",
                               help="Omit research guidance without changing capabilities")
            for flag in ("handoff", "connections", "prompt", "payment", "text-only"):
                p.add_argument("--" + flag, action="store_true")
    return root


def _execute(a):
    if a.action == "skills":
        from ..research_skill import research_guide

        sys.stdout.write(research_guide())
        return
    if a.action == "serve":
        from ..launch import main

        return main()
    if a.action == "doctor":
        dns = clients.preparation_dns(explicit=a.dns)
        return subprocess.call(
            [
                sys.executable,
                rt.ROOT / "scripts/doctor.py",
                *(["--dns", dns] if dns else []),
                *(["--json"] if a.json else []),
                *(["--reader"] if a.reader else []),
            ]
        )
    if a.action == "status":
        from ..online import pinned_image

        data = {
            "version": rt.VERSION,
            "runtime": str(rt.WORK),
            "browser": pinned_image(),
            "detected": clients.detected(),
            "helpers": (rt.WORK / "node_modules").is_dir(),
        }
        print(
            json.dumps(data, indent=2)
            if a.json
            else "\n".join(f"{k}: {v}" for k, v in data.items())
        )
        return
    if a.action in ("update", "rollback"):
        if not rt.INSTALLED:
            raise ValueError("Use a wheel installation for managed upgrades")
        return (
            upgrades.update(a.version, reader=a.reader, **({"dns": a.dns} if a.dns is not None else {}))
            if a.action == "update"
            else upgrades.rollback(reader=a.reader)
        )
    if a.action == "uninstall":
        return clients.configure(a.clients or ["all"], None, dry=a.dry_run)
    if (
        a.action == "setup"
        and not a.prepare_only
        and not a.client
        and sys.stdin.isatty()
        and not a.dry_run
    ):
        print("Detected:", ", ".join(clients.detected()) or "none")
        print("Choices:", ", ".join(clients.locations()), "or all detected")
        a.client = input("Clients separated by spaces [required]: ").split()
        if any(name not in [*clients.locations(), "all"] for name in a.client):
            raise ValueError("Unknown client")
        if a.client and not a.profile:
            a.profile = (
                input("Profile reader/basic/optimized/advanced [optimized]: ").strip()
                or None
            )
    if a.action == "setup" and not (a.client or a.prepare_only or a.dry_run):
        raise ValueError("Choose --client codex (or another client), or use --prepare-only to skip configuration")
    env = clients.profile(
        a.profile or "optimized",
        handoff=a.handoff,
        connections=a.connections,
        prompt=a.prompt,
        payment=a.payment,
        text_only=a.text_only,
        research_skill=a.research_skill,
    )
    if a.dns is not None:
        from ..config import DNS, load
        a.dns = a.dns.strip()
        env[DNS] = a.dns
        load(env)
    if a.action in ("setup", "install") and rt.INSTALLED and __name__ != "__main__":
        names = a.client if a.action == "setup" else a.clients
        if a.dns != "system" and (a.dns or clients.managed_dns(names) - {"system"}):
            upgrades.require_dns_support(upgrades.active())
    if a.action == "config":
        key = clients.locations()[a.client][1]
        doc = {key: {clients.SERVER: clients.entry(a.client, env)}}
        print(
            clients.tomlkit.dumps(doc)
            if a.client == "codex"
            else json.dumps(doc, indent=2)
        )
        return
    if a.action == "setup":
        reader = a.profile == "reader"
        if reader and (a.search or a.local_image):
            raise ValueError("Reader setup cannot use a Docker image or local search")
        if a.client:
            clients.configure(a.client, env, replace=a.replace, dry=True)
        if a.dry_run:
            print(
                "Would prepare static reader and helpers"
                if reader
                else "Would prepare browser and helpers"
                + (" and search" if a.search else "")
            )
            return
        current = upgrades.active() if rt.INSTALLED and __name__ != "__main__" else None
        # Feed selection is independent of the per-client settings written below.
        dns = None if a.skip_feed else clients.preparation_dns(a.client, a.dns)
        if current:
            extra = ["--profile", "reader"] if reader else []
            if dns and (dns != "system" or upgrades.supports_dns(current)):
                extra.extend(["--dns", dns])
            if a.skip_feed:
                extra.append("--skip-feed")
            if a.search:
                extra.append("--search")
            if a.local_image:
                extra.extend(["--local-image", a.local_image])
            upgrades.prepare(current, extra)
        else:
            setup.run(
                a.local_image,
                **({"dns": dns} if dns else {}),
                skip_feed=a.skip_feed,
                with_search=a.search,
                reader=reader,
            )
        print(
            "Static reader prepared without Docker."
            if reader
            else "Browser protocol verified. Run belljar doctor to review optional services."
        )
        if not a.client:
            return
        a.clients = a.client
    clients.configure(a.clients, env, replace=a.replace, dry=a.dry_run)


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    try:
        if (
            rt.INSTALLED
            and __name__ != "__main__"
            and args
            and args[0] in ("serve", "status", "doctor", "--version")
        ):
            upgrades.dispatch(args)
        return _execute(parser().parse_args(args)) or 0
    except (
        ValueError,
        TypeError,
        OSError,
        subprocess.SubprocessError,
        EOFError,
    ) as exc:
        print("belljar:", exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
