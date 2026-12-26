"""Pluggable storage backend registry."""

from __future__ import annotations

from typing import Callable

from pyclone.backends.base import Backend
from pyclone.config import ConfigManager, RemoteSpec, parse_remote_spec

_REGISTRY: dict[str, type[Backend]] = {}


def register_backend(name: str) -> Callable[[type[Backend]], type[Backend]]:
    """Class decorator to register a Backend implementation by type name."""

    def decorator(cls: type[Backend]) -> type[Backend]:
        cls.backend_type = name
        _REGISTRY[name.lower()] = cls
        return cls

    return decorator


def get_backend_class(name: str) -> type[Backend]:
    """Return the registered Backend class for `name`."""
    _ensure_builtin_backends_loaded()
    key = name.lower()
    if key not in _REGISTRY:
        available = ", ".join(sorted(_REGISTRY))
        raise ValueError(f"Unknown backend type {name!r}. Available: {available}")
    return _REGISTRY[key]


def list_backends() -> dict[str, type[Backend]]:
    """Return a copy of all registered backend classes."""
    _ensure_builtin_backends_loaded()
    return dict(sorted(_REGISTRY.items()))


def create_backend(
    backend_type: str,
    config: dict[str, str],
    *,
    config_manager: ConfigManager | None = None,
) -> Backend:
    """Instantiate a backend from its type name and config dictionary."""
    cls = get_backend_class(backend_type)
    kwargs = {k: v for k, v in config.items() if k != "type"}
    if backend_type.lower() == "crypt" and config_manager is not None:
        return cls(**kwargs, config_manager=config_manager)  # type: ignore[call-arg]
    return cls(**kwargs)


def open_remote(
    spec_str: str,
    config_manager: ConfigManager | None = None,
) -> tuple[Backend, str]:
    """Resolve a remote spec (`remote:path` or local path) into `(Backend, prefix)`.

    For local paths, the backend root is set to the target directory (or parent
    directory if `spec_str` points to an existing file), and the returned prefix
    is either "" (directory) or the filename.
    """
    _ensure_builtin_backends_loaded()
    spec: RemoteSpec = parse_remote_spec(spec_str)

    if spec.is_local:
        from pathlib import Path
        from pyclone.backends.local import LocalBackend

        p = Path(spec.path)
        if p.exists() and p.is_file():
            return LocalBackend(root=str(p.parent)), p.name
        return LocalBackend(root=str(p)), ""

    cm = config_manager or ConfigManager()
    assert spec.remote_name is not None
    cfg = cm.get_remote(spec.remote_name)
    backend_type = cfg.get("type")
    if not backend_type:
        raise ValueError(f"Remote '{spec.remote_name}' is missing required 'type' option")
    backend = create_backend(backend_type, cfg, config_manager=cm)
    return backend, Backend.normalize_path(spec.path)


_BUILTINS_LOADED = False


def _ensure_builtin_backends_loaded() -> None:
    global _BUILTINS_LOADED
    if _BUILTINS_LOADED:
        return
    _BUILTINS_LOADED = True
    # Import built-in backends so their @register_backend decorators execute
    from pyclone.backends import crypt, gdrive, local, memory, s3, webdav  # noqa: F401
