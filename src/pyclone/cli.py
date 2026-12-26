"""Command-line interface for pyclone (inspired by rclone)."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from pyclone import __version__
from pyclone.backends import list_backends, open_remote
from pyclone.backends.base import BackendError
from pyclone.config import ConfigManager
from pyclone.filters import FilterConfig, parse_size
from pyclone.models import format_bytes
from pyclone.operations import (
    TransferOptions,
    check,
    copy,
    delete_path,
    list_entries,
    move,
    render_tree,
    size_summary,
    sync,
)


def _add_filter_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--include",
        action="append",
        default=[],
        metavar="PATTERN",
        help="Include files matching glob pattern (repeatable)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="Exclude files matching glob pattern (repeatable)",
    )
    parser.add_argument("--min-size", metavar="SIZE", help="Minimum file size (e.g. 10K, 5M)")
    parser.add_argument("--max-size", metavar="SIZE", help="Maximum file size (e.g. 100M, 1G)")


def _add_transfer_args(parser: argparse.ArgumentParser) -> None:
    _add_filter_args(parser)
    parser.add_argument("--dry-run", action="store_true", help="Show actions without making changes")
    parser.add_argument("--checksum", action="store_true", help="Compare by MD5/ETag checksum")
    parser.add_argument("--size-only", action="store_true", help="Compare by file size only")
    parser.add_argument(
        "--transfers",
        type=int,
        default=4,
        metavar="N",
        help="Number of concurrent file transfers (default: 4)",
    )
    parser.add_argument(
        "--bwlimit",
        metavar="RATE",
        help="Bandwidth limit per second (e.g. 500K, 10M)",
    )


def _build_filters(args: argparse.Namespace) -> FilterConfig:
    return FilterConfig(
        includes=getattr(args, "include", []) or [],
        excludes=getattr(args, "exclude", []) or [],
        min_size=parse_size(args.min_size) if getattr(args, "min_size", None) else None,
        max_size=parse_size(args.max_size) if getattr(args, "max_size", None) else None,
    )


def _build_transfer_options(args: argparse.Namespace) -> TransferOptions:
    verbose = getattr(args, "verbose", False)
    dry_run = getattr(args, "dry_run", False)
    bwlimit = parse_size(args.bwlimit) if getattr(args, "bwlimit", None) else None

    def _printer(msg: str) -> None:
        if verbose or dry_run or msg.startswith("ERROR"):
            print(msg, file=sys.stderr if msg.startswith("ERROR") else sys.stdout)

    return TransferOptions(
        dry_run=dry_run,
        checksum=getattr(args, "checksum", False),
        size_only=getattr(args, "size_only", False),
        transfers=getattr(args, "transfers", 4),
        bwlimit=bwlimit,
        filters=_build_filters(args),
        on_event=_printer,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pyclone",
        description="Open-source cloud storage sync and management CLI inspired by rclone.",
    )
    parser.add_argument("--config", metavar="PATH", help="Path to pyclone.conf")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose transfer output")
    parser.add_argument("--version", action="version", version=f"pyclone {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # version
    sub.add_parser("version", help="Show pyclone version")

    # backends
    p_backends = sub.add_parser("backends", help="List available storage backends and options")
    p_backends.add_argument("name", nargs="?", help="Show config schema for a specific backend")

    # config
    p_cfg = sub.add_parser("config", help="Manage remote configurations")
    cfg_sub = p_cfg.add_subparsers(dest="config_cmd", required=True)

    p_cfg_show = cfg_sub.add_parser("show", help="Print configured remotes")
    p_cfg_show.add_argument("--show-secrets", action="store_true", help="Do not redact secrets")

    cfg_sub.add_parser("listremotes", help="List configured remote names")

    p_cfg_create = cfg_sub.add_parser("create", help="Create or update a remote")
    p_cfg_create.add_argument("name", help="Remote name (e.g. my-s3)")
    p_cfg_create.add_argument("type", help="Backend type (e.g. s3, local, memory)")
    p_cfg_create.add_argument(
        "params",
        nargs="*",
        metavar="KEY=VALUE",
        help="Backend configuration key=value pairs",
    )

    p_cfg_del = cfg_sub.add_parser("delete", help="Delete a configured remote")
    p_cfg_del.add_argument("name", help="Remote name to delete")

    # ls / lsl / lsd
    for cmd_name, help_text in (
        ("ls", "List objects with size and path"),
        ("lsl", "List objects with size, modification time, and path"),
        ("lsd", "List top-level directories and files"),
    ):
        p_ls = sub.add_parser(cmd_name, help=help_text)
        p_ls.add_argument("target", help="Remote path (e.g. my-s3:prefix or ./dir)")
        _add_filter_args(p_ls)

    # tree
    p_tree = sub.add_parser("tree", help="Display contents as a tree")
    p_tree.add_argument("target", help="Remote path")
    _add_filter_args(p_tree)

    # copy / sync / move / check
    for cmd_name, help_text in (
        ("copy", "Copy files from source to destination, skipping identical files"),
        ("sync", "Make destination identical to source (deletes extra files in destination)"),
        ("move", "Move files from source to destination"),
        ("check", "Check if files in source and destination match"),
    ):
        p_op = sub.add_parser(cmd_name, help=help_text)
        p_op.add_argument("source", help="Source remote:path or local path")
        p_op.add_argument("dest", help="Destination remote:path or local path")
        _add_transfer_args(p_op)

    # delete
    p_del = sub.add_parser("delete", help="Delete matching objects at target")
    p_del.add_argument("target", help="Target remote:path or local path")
    _add_filter_args(p_del)
    p_del.add_argument("--dry-run", action="store_true", help="Show deletions without deleting")

    # mkdir
    p_mkdir = sub.add_parser("mkdir", help="Create a directory/prefix")
    p_mkdir.add_argument("target", help="Target remote:path or local path")

    # cat
    p_cat = sub.add_parser("cat", help="Stream a file to stdout")
    p_cat.add_argument("target", help="Target file remote:path or local path")

    # size
    p_size = sub.add_parser("size", help="Show total object count and size")
    p_size.add_argument("target", help="Target remote:path or local path")
    _add_filter_args(p_size)

    return parser


def _print_stats(label: str, stats) -> None:
    print(
        f"{label}: copied={stats.copied}, skipped={stats.skipped}, "
        f"deleted={stats.deleted}, errors={stats.errors}, "
        f"transferred={format_bytes(stats.bytes_transferred)} "
        f"in {stats.elapsed_seconds:.2f}s ({format_bytes(stats.speed_bps)}/s)"
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the `pyclone` CLI."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    cm = ConfigManager(args.config)

    try:
        if args.command == "version":
            print(f"pyclone {__version__}")
            return 0

        if args.command == "backends":
            backends = list_backends()
            if args.name:
                cls = backends.get(args.name.lower())
                if cls is None:
                    print(f"Unknown backend: {args.name}", file=sys.stderr)
                    return 1
                print(f"{cls.backend_type}: {cls.description}")
                schema = cls.config_schema()
                if schema:
                    print("Options:")
                    for key, desc in schema.items():
                        print(f"  {key:<22} {desc}")
                else:
                    print("Options: (none)")
                return 0
            for name, cls in backends.items():
                print(f"{name:<12} {cls.description}")
            return 0

        if args.command == "config":
            if args.config_cmd == "show":
                text = cm.dump(redact_secrets=not args.show_secrets)
                print(text if text else f"(No remotes configured in {cm.path})")
                return 0
            if args.config_cmd == "listremotes":
                for remote in cm.list_remotes():
                    print(f"{remote}:")
                return 0
            if args.config_cmd == "create":
                opts: dict[str, str] = {}
                for item in args.params:
                    if "=" not in item:
                        print(f"Invalid parameter {item!r}; expected KEY=VALUE", file=sys.stderr)
                        return 2
                    k, v = item.split("=", 1)
                    opts[k.strip()] = v.strip()
                # Validate backend type exists
                if args.type.lower() not in list_backends():
                    print(f"Unknown backend type: {args.type}", file=sys.stderr)
                    return 2
                cm.set_remote(args.name, args.type.lower(), opts)
                print(f"Saved remote '{args.name}' ({args.type}) to {cm.path}")
                return 0
            if args.config_cmd == "delete":
                if cm.delete_remote(args.name):
                    print(f"Deleted remote '{args.name}'")
                    return 0
                print(f"Remote '{args.name}' not found", file=sys.stderr)
                return 1

        if args.command in {"ls", "lsl", "lsd"}:
            backend, prefix = open_remote(args.target, cm)
            with backend:
                recursive = args.command != "lsd"
                entries = list_entries(backend, prefix, recursive=recursive, filters=_build_filters(args))
                for obj in entries:
                    if args.command == "ls":
                        if not obj.is_dir:
                            print(f"{obj.size:>10} {obj.path}")
                    elif args.command == "lsl":
                        if not obj.is_dir:
                            print(f"{obj.size:>10} {obj.mtime_iso} {obj.path}")
                    else:
                        kind = "DIR " if obj.is_dir else "FILE"
                        print(f"{kind} {obj.size:>10} {obj.path}")
            return 0

        if args.command == "tree":
            backend, prefix = open_remote(args.target, cm)
            with backend:
                print(render_tree(backend, prefix, filters=_build_filters(args)))
            return 0

        if args.command in {"copy", "sync", "move"}:
            src_backend, src_prefix = open_remote(args.source, cm)
            dst_backend, dst_prefix = open_remote(args.dest, cm)
            opts = _build_transfer_options(args)
            with src_backend, dst_backend:
                if args.command == "copy":
                    stats = copy(src_backend, src_prefix, dst_backend, dst_prefix, opts)
                elif args.command == "sync":
                    stats = sync(src_backend, src_prefix, dst_backend, dst_prefix, opts)
                else:
                    stats = move(src_backend, src_prefix, dst_backend, dst_prefix, opts)
            _print_stats(args.command.upper(), stats)
            return 0 if stats.errors == 0 else 1

        if args.command == "check":
            src_backend, src_prefix = open_remote(args.source, cm)
            dst_backend, dst_prefix = open_remote(args.dest, cm)
            opts = _build_transfer_options(args)
            with src_backend, dst_backend:
                res = check(src_backend, src_prefix, dst_backend, dst_prefix, opts)
            for p in res.missing_in_dst:
                print(f"MISSING IN DST: {p}")
            for p in res.missing_in_src:
                print(f"MISSING IN SRC: {p}")
            for p in res.differ:
                print(f"DIFFER:         {p}")
            print(
                f"CHECK: matched={len(res.matched)}, differ={len(res.differ)}, "
                f"missing_in_dst={len(res.missing_in_dst)}, missing_in_src={len(res.missing_in_src)}"
            )
            return 0 if res.ok else 1

        if args.command == "delete":
            backend, prefix = open_remote(args.target, cm)
            opts = _build_transfer_options(args)
            with backend:
                stats = delete_path(backend, prefix, opts)
            _print_stats("DELETE", stats)
            return 0 if stats.errors == 0 else 1

        if args.command == "mkdir":
            backend, prefix = open_remote(args.target, cm)
            with backend:
                backend.mkdir(prefix)
            return 0

        if args.command == "cat":
            backend, prefix = open_remote(args.target, cm)
            with backend:
                with backend.open_read(prefix) as stream:
                    while chunk := stream.read(65536):
                        sys.stdout.buffer.write(chunk)
                    sys.stdout.buffer.flush()
            return 0

        if args.command == "size":
            backend, prefix = open_remote(args.target, cm)
            with backend:
                count, total = size_summary(backend, prefix, filters=_build_filters(args))
            print(f"Total objects: {count}")
            print(f"Total size:    {format_bytes(total)} ({total} Bytes)")
            return 0

        parser.print_help()
        return 2
    except (BackendError, KeyError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
