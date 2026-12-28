import json
import os
from dataclasses import dataclass, field

from util import atomic_write

STATUS_ACTIVE = "active"
STATUS_INVALID = "invalid"

# Columns of the retired ledger (TSV): name, retired_at, last_id, fail_count, last_ok
RETIRED_COLUMNS = 5


@dataclass
class ChannelState:
    last_id: int = 0
    status: str = STATUS_ACTIVE
    last_ok: str = ""
    fail_count: int = 0
    retired_at: int = 0

    def to_dict(self) -> dict:
        return {
            "last_id": self.last_id,
            "status": self.status,
            "last_ok": self.last_ok,
            "fail_count": self.fail_count,
            "retired_at": self.retired_at,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "ChannelState":
        return cls(
            last_id=int(data.get("last_id", 0)),
            status=str(data.get("status", STATUS_ACTIVE)),
            last_ok=str(data.get("last_ok", "")),
            fail_count=int(data.get("fail_count", 0)),
            retired_at=int(data.get("retired_at", 0)),
        )


@dataclass
class State:
    channels: dict[str, ChannelState] = field(default_factory=dict)
    retired: dict[str, ChannelState] = field(default_factory=dict)
    version: int = 1
    updated: str = ""
    run_count: int = 0


def _prefer(a: ChannelState, b: ChannelState) -> ChannelState:
    """Pick the more informative of two records for the same channel name."""
    if a.last_id != b.last_id:
        return a if a.last_id > b.last_id else b
    a_active = a.status == STATUS_ACTIVE
    b_active = b.status == STATUS_ACTIVE
    if a_active != b_active:
        return a if a_active else b
    return a if a.fail_count <= b.fail_count else b


def _as_int(value: str | None, default: int = 0) -> int:
    if value is None:
        return default
    try:
        return int(value.strip())
    except ValueError:
        return default


def load_state(path: str) -> State:
    if not path or not os.path.exists(path):
        return State()
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
        if not isinstance(raw, dict):
            return State()
        raw_channels = raw.get("channels") or {}
        if not isinstance(raw_channels, dict):
            return State()
        channels: dict[str, ChannelState] = {}
        for name, data in raw_channels.items():
            try:
                parsed = ChannelState.from_dict(data)
            except (TypeError, ValueError, AttributeError):
                continue
            key = name.lower()
            existing = channels.get(key)
            channels[key] = parsed if existing is None else _prefer(existing, parsed)
        return State(
            channels=channels,
            version=int(raw.get("version", 1)),
            updated=str(raw.get("updated", "")),
            run_count=int(raw.get("run_count", 0)),
        )
    except (OSError, ValueError, TypeError):
        return State()


def save_state(path: str, state: State) -> None:
    data = {
        "version": state.version,
        "updated": state.updated,
        "run_count": state.run_count,
        "channels": {name: cs.to_dict() for name, cs in sorted(state.channels.items())},
    }
    atomic_write(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def load_retired(path: str) -> dict[str, ChannelState]:
    """Read the retired ledger: one tab-separated record per line, name first."""
    if not path or not os.path.exists(path):
        return {}
    retired: dict[str, ChannelState] = {}
    try:
        with open(path, encoding="utf-8") as f:
            for raw_line in f:
                line = raw_line.rstrip("\n")
                if not line or line.startswith("#"):
                    continue
                parts = line.split("\t")
                name = parts[0].strip().lower()
                if not name:
                    continue
                parts += [""] * (RETIRED_COLUMNS - len(parts))
                retired[name] = ChannelState(
                    last_id=_as_int(parts[2]),
                    status=STATUS_INVALID,
                    last_ok=parts[4],
                    fail_count=_as_int(parts[3]),
                    retired_at=_as_int(parts[1]),
                )
        return retired
    except OSError:
        return {}


def save_retired(path: str, retired: dict[str, ChannelState]) -> None:
    lines: list[str] = []
    for name in sorted(retired):
        cs = retired[name]
        lines.append(
            "\t".join(
                [name, str(cs.retired_at), str(cs.last_id), str(cs.fail_count), cs.last_ok]
            )
        )
    body = "\n".join(lines)
    if body:
        body += "\n"
    atomic_write(path, body)


def split_retired(state: State) -> State:
    """Move already-retired channels out of the active map.

    Old state files kept retired channels inline; running this on load migrates
    them to the ledger and keeps `channels` limited to polled entries.
    """
    channels: dict[str, ChannelState] = {}
    retired = dict(state.retired)
    for name, cs in state.channels.items():
        if cs.retired_at > 0:
            retired[name] = cs
        else:
            channels[name] = cs
    return State(
        channels=channels,
        retired=retired,
        version=state.version,
        updated=state.updated,
        run_count=state.run_count,
    )


def load_all(channels_path: str, retired_path: str) -> State:
    state = load_state(channels_path)
    state.retired = load_retired(retired_path)
    return split_retired(state)


def save_all(channels_path: str, retired_path: str, state: State) -> None:
    save_state(channels_path, state)
    save_retired(retired_path, state.retired)


def apply_run(
    base: State,
    updates: dict[str, ChannelState],
    retire_after: int,
    retry_after: int,
) -> State:
    channels = dict(base.channels)
    retired = dict(base.retired)
    run_count = base.run_count + 1
    for name, update in updates.items():
        existing = channels.get(name) or retired.get(name) or ChannelState()
        if update.status == STATUS_INVALID:
            fail_count = existing.fail_count + 1
            entry = ChannelState(
                last_id=max(existing.last_id, update.last_id),
                status=STATUS_INVALID,
                last_ok=existing.last_ok,
                fail_count=fail_count,
                retired_at=existing.retired_at,
            )
            if retire_after > 0 and fail_count >= retire_after:
                entry.retired_at = run_count
                retired[name] = entry
                channels.pop(name, None)
            else:
                channels[name] = entry
                retired.pop(name, None)
        else:
            channels[name] = ChannelState(
                last_id=max(existing.last_id, update.last_id),
                status=update.status,
                last_ok=update.last_ok or existing.last_ok,
                fail_count=0,
                retired_at=0,
            )
            retired.pop(name, None)
    return State(
        channels=channels,
        retired=retired,
        version=base.version,
        updated=base.updated,
        run_count=run_count,
    )


def is_due(state: State, name: str, retry_after: int) -> bool:
    channel = state.channels.get(name) or state.retired.get(name)
    if channel is None or channel.retired_at == 0:
        return True
    if retry_after <= 0:
        return True
    return state.run_count - channel.retired_at >= retry_after


def select_channels(seed: list[str], state: State, retry_after: int) -> list[str]:
    names = (
        {c.lower() for c in seed}
        | {c.lower() for c in state.channels}
        | {c.lower() for c in state.retired}
    )
    return sorted(name for name in names if is_due(state, name, retry_after))
