"""airlock configuration: defaults < config.toml < AIRLOCK_<SECTION>_<KEY> env."""
from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, fields, replace
from pathlib import Path
from typing import Any, Mapping


@dataclass(frozen=True)
class ProxyConfig:
    port: int = 8444
    hosts: tuple[str, ...] = ("api.anthropic.com",)


@dataclass(frozen=True)
class ControlConfig:
    port: int = 8446


@dataclass(frozen=True)
class AskConfig:
    rules: Path | None = None  # resolved to <data dir>/private/ask-rules.toml (holds your secret values)
    timeout: float = 300


@dataclass(frozen=True)
class AutoConfig:
    rules: Path | None = None


@dataclass(frozen=True)
class LocalAIConfig:
    url: str = "http://127.0.0.1:8080"
    api_key_env: str = "LOCALAI_API_KEY"
    detectors: tuple[str, ...] = ()
    timeout: float = 60
    required: bool = True
    entities: tuple[str, ...] = ()  # act only on these entity types; empty: all
    min_score: float = 0.0  # ignore detections scored below this


@dataclass(frozen=True)
class Config:
    proxy: ProxyConfig
    control: ControlConfig
    ask: AskConfig
    auto: AutoConfig
    localai: LocalAIConfig
    config_dir: Path
    data_dir: Path
    state_dir: Path

    @property
    def token_path(self) -> Path:
        """Owner-only file holding the control API token."""
        return self.data_dir / "private" / "control-token"


_SECTIONS: dict[str, type] = {
    "proxy": ProxyConfig,
    "control": ControlConfig,
    "ask": AskConfig,
    "auto": AutoConfig,
    "localai": LocalAIConfig,
}


def _xdg(env: Mapping[str, str], var: str, fallback: str) -> Path:
    value = env.get(var)
    if value:
        return Path(value)
    return Path(env.get("HOME", str(Path.home()))) / fallback


def _expand(value: str, env: Mapping[str, str]) -> Path:
    if value == "~" or value.startswith("~/"):
        return Path(env.get("HOME", str(Path.home()))) / value[2:]
    return Path(value)


def _coerce(name: str, raw: Any, kind: Any, env: Mapping[str, str], from_env: bool) -> Any:
    """Convert a TOML or env value to the dataclass field's type."""
    text = str(kind)
    try:
        if text in {"int", "<class 'int'>"}:
            if isinstance(raw, bool):
                raise ValueError
            return int(raw)
        if text in {"float", "<class 'float'>"}:
            if isinstance(raw, bool):
                raise ValueError
            return float(raw)
        if text in {"bool", "<class 'bool'>"}:
            if isinstance(raw, bool):
                return raw
            lowered = str(raw).strip().lower()
            if lowered in {"1", "true", "yes", "on"}:
                return True
            if lowered in {"0", "false", "no", "off"}:
                return False
            raise ValueError
        if "tuple" in text:
            items = raw.split(",") if from_env else raw
            if not isinstance(items, list | tuple):
                raise ValueError
            return tuple(str(item).strip() for item in items if str(item).strip())
        if "Path" in text:
            if raw in ("", None):
                return None
            return _expand(str(raw), env)
        if not isinstance(raw, str):
            raise ValueError
        return raw
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid value for {name}") from exc


def load_config(path: Path | None = None, env: Mapping[str, str] | None = None) -> Config:
    env = os.environ if env is None else env
    config_dir = _xdg(env, "XDG_CONFIG_HOME", ".config") / "airlock"
    data_dir = _xdg(env, "XDG_DATA_HOME", ".local/share") / "airlock"
    state_dir = _xdg(env, "XDG_STATE_HOME", ".local/state") / "airlock"
    path = config_dir / "config.toml" if path is None else path

    document: dict[str, Any] = {}
    if path.exists():
        with path.open("rb") as handle:
            document = tomllib.load(handle)

    sections: dict[str, Any] = {}
    for section, cls in _SECTIONS.items():
        values = document.get(section, {})
        if not isinstance(values, dict):
            raise ValueError(f"config section must be a table: {section}")
        known = {f.name: f for f in fields(cls)}
        for key in values:
            if key not in known:
                raise ValueError(f"unknown config key: {section}.{key}")
        obj = cls()
        for key, field in known.items():
            env_name = f"AIRLOCK_{section.upper()}_{key.upper()}"
            if env_name in env:
                obj = replace(obj, **{key: _coerce(env_name, env[env_name], field.type, env, True)})
            elif key in values:
                obj = replace(obj, **{key: _coerce(f"{section}.{key}", values[key], field.type, env, False)})
        sections[section] = obj
    for section in document:
        if section not in _SECTIONS:
            raise ValueError(f"unknown config section: {section}")

    if sections["ask"].rules is None:
        sections["ask"] = replace(sections["ask"], rules=data_dir / "private" / "ask-rules.toml")
    if sections["auto"].rules is None and (config_dir / "auto-rules.toml").exists():
        sections["auto"] = replace(sections["auto"], rules=config_dir / "auto-rules.toml")
    return Config(**sections, config_dir=config_dir, data_dir=data_dir, state_dir=state_dir)
