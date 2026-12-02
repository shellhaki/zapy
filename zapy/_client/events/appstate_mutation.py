"""App-state mutation event parser (``src/client/events/appstate-mutation.ts``).

The schema tables (``getAppstateSchemaByActionName`` and friends) are
generated from ``spec/appstate`` and land with the app-state layer
(``zapy._appstate``). They are imported lazily so this module stays
importable until that layer lands; calling
:func:`parse_app_state_mutation_event` before then raises ``ImportError``.
"""

from __future__ import annotations

import importlib
import json
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class AppStateMutation:
    """One raw app-state mutation record (mirrors ``WaAppStateMutation``)."""

    source: str
    collection: str
    version: int
    timestamp: int
    index: str
    operation: str
    value: Any = None


@dataclass(frozen=True, slots=True)
class AppStateMutationRaw:
    """The ``_raw`` envelope kept on every parsed mutation event."""

    index: str
    index_parts: list[str]
    value: Any = field(default=None)


def _parse_index_parts(index: str) -> list[str] | None:
    try:
        parsed: Any = json.loads(index)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, list):
        return None
    parts: list[str] = []
    for item in parsed:
        if isinstance(item, str):
            parts.append(item)
            continue
        if isinstance(item, bool):
            parts.append(str(item))
            continue
        if isinstance(item, (int, float)):
            parts.append(str(item))
            continue
        return None
    return parts


def _clone_message(value: dict[str, Any]) -> dict[str, Any]:
    return dict(value)


def _decode_enum_name(raw: Any, enum_path: str, decode_enum_value: Any) -> Any:
    if isinstance(raw, bool) or not isinstance(raw, int):
        return raw
    decoded = decode_enum_value(enum_path, raw)
    return decoded if decoded is not None else raw


def _map_if_changed(items: list[Any], map_fn: Any) -> list[Any]:
    out: list[Any] | None = None
    for i, item in enumerate(items):
        mapped = map_fn(item)
        if mapped is not item:
            if out is None:
                out = list(items)
            out[i] = mapped
    return out if out is not None else items


def _decode_at_path(
    container: dict[str, Any],
    segments: list[str],
    depth: int,
    root: dict[str, Any],
    enum_path: str,
    decode_enum_value: Any,
) -> dict[str, Any]:
    head = segments[depth]
    value = container.get(head)
    if value is None:
        return container
    if depth == len(segments) - 1:
        if isinstance(value, list):
            next_value: Any = _map_if_changed(
                value,
                lambda item: _decode_enum_name(item, enum_path, decode_enum_value),
            )
        else:
            next_value = _decode_enum_name(value, enum_path, decode_enum_value)
    elif isinstance(value, list):
        next_value = _map_if_changed(
            value,
            lambda item: (
                _decode_at_path(
                    item, segments, depth + 1, root, enum_path, decode_enum_value
                )
                if isinstance(item, dict)
                else item
            ),
        )
    elif isinstance(value, dict):
        next_value = _decode_at_path(
            value, segments, depth + 1, root, enum_path, decode_enum_value
        )
    else:
        return container
    if next_value is value:
        return container
    target = container if container is root else _clone_message(container)
    target[head] = next_value
    return target


def _apply_enum_decode_to_data(
    enum_fields: Any,
    data: dict[str, Any],
    decode_enum_value: Any,
    resolve_enum_object: Any,
) -> None:
    if not enum_fields:
        return
    for field_path, enum_path in dict(enum_fields).items():
        if resolve_enum_object(enum_path) is None:
            continue
        segments = str(field_path).split(".")
        _decode_at_path(data, segments, 0, data, str(enum_path), decode_enum_value)


def _unwrap_data(
    schema: Any, value: Any, decode_enum_value: Any, resolve_enum_object: Any
) -> dict[str, Any] | None:
    if value is None:
        return None
    value_field = schema.valueField
    inner: dict[str, Any] | None
    if value_field is None:
        rest: dict[str, Any] = {}
        for key in _message_keys(value):
            if key == "timestamp":
                continue
            rest[key] = _message_get(value, key)
        inner = rest
    else:
        sub = _message_get(value, value_field)
        if sub is None or not isinstance(sub, dict):
            # Generated protobuf messages expose fields, not dicts; copy them.
            sub = _message_to_dict(sub) if sub is not None else None
            if not isinstance(sub, dict):
                return None
        else:
            sub = dict(sub)
        inner = sub
    assert inner is not None
    _apply_enum_decode_to_data(
        schema.valueEnumFields, inner, decode_enum_value, resolve_enum_object
    )
    return inner


def _message_keys(value: Any) -> list[str]:
    if isinstance(value, dict):
        return list(value.keys())
    if hasattr(value, "DESCRIPTOR"):
        return [f.name for f in value.DESCRIPTOR.fields]
    return [k for k in dir(value) if not k.startswith("_")]


def _message_get(value: Any, key: str) -> Any:
    if isinstance(value, dict):
        return value.get(key)
    return getattr(value, key, None)


def _message_to_dict(value: Any) -> dict[str, Any] | None:
    if isinstance(value, dict):
        return dict(value)
    if hasattr(value, "DESCRIPTOR"):
        return {f.name: getattr(value, f.name) for f in value.DESCRIPTOR.fields}
    return None


def parse_app_state_mutation_event(mutation: AppStateMutation) -> dict[str, Any] | None:
    """Parse one app-state mutation into its typed ``WaAppStateMutationEvent`` shape.

    Returns ``None`` when the index does not parse or names no known schema.
    The result is a plain dict (the oracle's union type has one member per
    schema): ``schema``/``operation`` plus the decoded index args, data, the
    ``source``/``collection``/``version``/``timestamp`` base and the
    ``_raw`` envelope.
    """
    spec = importlib.import_module("zapy._appstate.spec")
    parts = _parse_index_parts(mutation.index)
    if not parts:
        return None
    resolved = spec.get_appstate_schema_by_action_name(parts[0])
    if resolved is None:
        return None
    index_args = spec.decode_index_args_from_schema(resolved.schema, parts)
    if not index_args:
        return None
    index_args = dict(index_args)
    legacy = spec.WA_APPSTATE_LEGACY_INDEX_ARGS.get(resolved.key)
    if legacy:
        for legacy_name, current_name in dict(legacy).items():
            index_args[legacy_name] = index_args[current_name]
    value_raw = mutation.value
    base: dict[str, Any] = {
        "source": mutation.source,
        "collection": mutation.collection,
        "version": mutation.version,
        "timestamp": mutation.timestamp,
        "_raw": {
            "index": mutation.index,
            "indexParts": parts,
            "value": value_raw,
        },
    }
    if mutation.operation == "remove":
        return {
            "schema": resolved.key,
            "operation": "remove",
            **index_args,
            **base,
        }
    data = _unwrap_data(
        resolved.schema, value_raw, spec.decode_enum_value, spec.resolve_enum_object
    )
    return {
        "schema": resolved.key,
        "operation": "set",
        **index_args,
        **(data or {}),
        **base,
    }
