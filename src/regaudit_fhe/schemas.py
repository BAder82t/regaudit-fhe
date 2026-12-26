"""JSON Schema loader + validator.

Bundles the schemas under ``schemas/`` at install time; each primitive
input, primitive output, and the audit envelope itself has a Draft
2020-12 schema pinned to a specific URL, and every CLI / HTTP entry
point validates against the corresponding schema before invoking the
audit primitive.

Pinning a schema version is the regulator-facing contract: an auditor
can pin ``regaudit-fhe.report.v1`` and reject envelopes that fail
``validate_envelope``.

Copyright (C) 2026 VaultBytes Innovations Ltd
Licensed under AGPL-3.0-or-later.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from functools import cache
from itertools import islice
from pathlib import Path
from typing import Any, cast

from jsonschema import Draft202012Validator

PRIMITIVES = ("fairness", "provenance", "concordance", "calibration", "drift", "disagreement")
# Primitives whose result is an issuer's statement rather than a computed audit: they have no input/output
# schema pair and no ``audit`` command; their result is validated in code (see ``regaudit_fhe.ai_run``).
STATEMENT_PRIMITIVES = ("ai_run",)
DIRECTIONS = ("input", "output")


class SchemaError(ValueError):
    """Raised when a payload fails JSON Schema validation."""


def _schemas_dir() -> Path:
    """Return the schemas directory shipped inside the installed package.

    There is deliberately no fallback to the current working directory or to a source checkout:
    a schema silently taken from elsewhere would hide a packaging defect (a wheel without its
    schemas) and would let the working directory choose which schema validates a payload.
    """
    path = Path(__file__).parent / "schemas"
    if not path.is_dir():
        raise FileNotFoundError(
            f"the regaudit-fhe schemas directory is missing from the installed package: {path}"
        )
    return path


@cache
def load_schema(name: str) -> dict[str, Any]:
    """Load a schema by name. Names follow the convention
    ``<primitive>.<direction>`` for primitives and ``envelope`` for
    the audit envelope.
    """
    if name == "envelope":
        path = _schemas_dir() / "envelope.schema.json"
    elif name == "envelope.v2":
        path = _schemas_dir() / "envelope.v2.schema.json"
    elif "." in name:
        primitive, direction = name.split(".", 1)
        if primitive not in PRIMITIVES or direction not in DIRECTIONS:
            raise KeyError(f"unknown schema {name!r}")
        path = _schemas_dir() / f"{primitive}.{direction}.schema.json"
    else:
        raise KeyError(f"schema name must be 'envelope' or '<primitive>.<direction>'; got {name!r}")
    with path.open("r", encoding="utf-8") as fh:
        return cast(dict[str, Any], json.load(fh))


def list_schemas() -> tuple[str, ...]:
    out = ["envelope", "envelope.v2"]
    for p in PRIMITIVES:
        for d in DIRECTIONS:
            out.append(f"{p}.{d}")
    return tuple(out)


# A payload can break the schema once per element. Building an error for each took gigabytes for a 1 MiB payload.
MAX_REPORTED_ERRORS = 10


def validate(name: str, payload: Mapping[str, Any]) -> None:
    """Validate ``payload`` against the named schema. Raises
    :class:`SchemaError` with the locations of the first violations, at most
    ``MAX_REPORTED_ERRORS`` of them."""
    schema = load_schema(name)
    validator = Draft202012Validator(schema)
    found = list(islice(validator.iter_errors(dict(payload)), MAX_REPORTED_ERRORS + 1))
    errors = sorted(found[:MAX_REPORTED_ERRORS], key=lambda e: e.path)
    if not errors:
        return
    msgs = []
    for err in errors:
        loc = "/".join(str(p) for p in err.absolute_path) or "<root>"
        msgs.append(f"{loc}: {err.message}")
    if len(found) > MAX_REPORTED_ERRORS:
        msgs.append("[truncated: further violations are not listed]")
    raise SchemaError(f"payload does not conform to schema {name!r}: " + "; ".join(msgs))


def validate_input(primitive: str, payload: Mapping[str, Any]) -> None:
    validate(f"{primitive}.input", payload)


def validate_output(primitive: str, payload: Mapping[str, Any]) -> None:
    validate(f"{primitive}.output", payload)


def validate_envelope(payload: Mapping[str, Any]) -> None:
    validate("envelope", payload)


def validate_envelope_v2(payload: Mapping[str, Any]) -> None:
    """Validate a ``regaudit-fhe.report.v2`` envelope against its JSON Schema."""
    validate("envelope.v2", payload)
