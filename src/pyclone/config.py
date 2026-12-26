"""Configuration management and remote specification parsing.

Stores remote definitions in an rclone-compatible INI format:
    [my-s3]
    type = s3
    endpoint = https://s3.amazonaws.com
    region = us-east-1
    access_key_id = ...
    secret_access_key = ...
    bucket = my-bucket
"""

from __future__ import annotations

import configparser
import os
import re
from dataclasses import dataclass
from pathlib import Path


DEFAULT_CONFIG_FILENAME = "pyclone.conf"

# Matches Windows drive letter paths like C:\foo or C:/foo
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")


@dataclass(frozen=True)
class RemoteSpec:
    """Parsed remote specification like `my-s3:folder/sub` or `/local/path`."""

    remote_name: str | None  # None means local filesystem path
    path: str

    @property
    def is_local(self) -> bool:
        return self.remote_name is None


def get_default_config_path() -> Path:
    """Return the default configuration file path."""
    env_path = os.environ.get("PYCLONE_CONFIG")
    if env_path:
        return Path(env_path)
    if os.name == "nt":
        base = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "pyclone" / DEFAULT_CONFIG_FILENAME


def parse_remote_spec(spec: str) -> RemoteSpec:
    """Parse a remote specification string into a RemoteSpec.

    Examples:
        "my-s3:backups/2026" -> RemoteSpec("my-s3", "backups/2026")
        "my-s3:"             -> RemoteSpec("my-s3", "")
        "/tmp/data"          -> RemoteSpec(None, "/tmp/data")
        "C:\\Users\\me\\data" -> RemoteSpec(None, "C:\\Users\\me\\data")
        "./relative/dir"     -> RemoteSpec(None, "./relative/dir")
    """
    if not spec:
        raise ValueError("Remote specification cannot be empty")

    # Windows drive paths (e.g. C:\foo or D:/bar) are always local
    if _WINDOWS_DRIVE_RE.match(spec):
        return RemoteSpec(remote_name=None, path=spec)

    # Check for remote:path syntax where remote name has no path separators
    if ":" in spec:
        prefix, rest = spec.split(":", 1)
        if prefix and "/" not in prefix and "\\" not in prefix and not prefix.startswith("."):
            cleaned = rest.lstrip("/")
            return RemoteSpec(remote_name=prefix, path=cleaned)

    return RemoteSpec(remote_name=None, path=spec)


class ConfigManager:
    """Manages reading and writing remote configurations."""

    def __init__(self, config_path: Path | str | None = None) -> None:
        self.path = Path(config_path) if config_path else get_default_config_path()

    def _load_parser(self) -> configparser.ConfigParser:
        parser = configparser.ConfigParser(interpolation=None)
        if self.path.exists():
            parser.read(self.path, encoding="utf-8")
        return parser

    def _save_parser(self, parser: configparser.ConfigParser) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "w", encoding="utf-8") as fh:
            parser.write(fh)
        # Restrict permissions on POSIX systems since config may contain secrets
        if os.name != "nt":
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass

    def list_remotes(self) -> list[str]:
        """Return sorted list of configured remote names."""
        parser = self._load_parser()
        return sorted(parser.sections())

    def get_remote(self, name: str) -> dict[str, str]:
        """Return configuration dictionary for a named remote."""
        parser = self._load_parser()
        if not parser.has_section(name):
            raise KeyError(
                f"Remote '{name}' not found in {self.path}. "
                f"Create it with: pyclone config create {name} <type> [key=value ...]"
            )
        return dict(parser.items(name))

    def set_remote(self, name: str, backend_type: str, options: dict[str, str]) -> None:
        """Create or update a remote configuration."""
        if not name or ":" in name or "/" in name or "\\" in name:
            raise ValueError(f"Invalid remote name: {name!r}")
        parser = self._load_parser()
        if parser.has_section(name):
            parser.remove_section(name)
        parser.add_section(name)
        parser.set(name, "type", backend_type)
        for key, value in options.items():
            if key == "type":
                continue
            parser.set(name, key, str(value))
        self._save_parser(parser)

    def delete_remote(self, name: str) -> bool:
        """Delete a remote by name. Returns True if it existed."""
        parser = self._load_parser()
        if not parser.has_section(name):
            return False
        parser.remove_section(name)
        self._save_parser(parser)
        return True

    def dump(self, redact_secrets: bool = True) -> str:
        """Return formatted INI text of all remotes, optionally redacting secrets."""
        parser = self._load_parser()
        secret_keys = {"secret_access_key", "password", "token", "access_token", "refresh_token"}
        lines: list[str] = []
        for section in parser.sections():
            lines.append(f"[{section}]")
            for key, value in parser.items(section):
                if redact_secrets and key.lower() in secret_keys and value:
                    display = "****" + value[-4:] if len(value) > 4 else "****"
                else:
                    display = value
                lines.append(f"{key} = {display}")
            lines.append("")
        return "\n".join(lines).rstrip()
