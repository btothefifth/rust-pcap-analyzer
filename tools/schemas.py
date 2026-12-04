"""A JSON Schema (draft 2020-12) validator for exactly the keywords the schemas
under docs/schemas/ use. Standard library only.

A schema that uses any other keyword is refused (`SchemaError`) rather than
validated loosely: an unknown keyword would otherwise be ignored and the
schema would say less than it appears to. References are local only: the
root (`#`) or a definition (`#/$defs/<name>`). `pattern` is searched, not anchored,
as in JSON Schema; the schemas anchor their own patterns.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any

# Keywords that only annotate.
ANNOTATIONS = frozenset({"$comment", "$id", "$schema", "title", "description"})
# Keywords that constrain, each checked below.
ASSERTIONS = frozenset(
    {
        "$ref",
        "$defs",
        "type",
        "properties",
        "patternProperties",
        "required",
        "additionalProperties",
        "items",
        "enum",
        "const",
        "pattern",
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "minimum",
        "maximum",
        "anyOf",
        "oneOf",
        "allOf",
        "if",
        "then",
        "else",
        "contains",
        "minContains",
        "uniqueItems",
    }
)
KEYWORDS = ANNOTATIONS | ASSERTIONS
TYPES = frozenset({"null", "boolean", "integer", "number", "string", "array", "object"})


class SchemaError(ValueError):
    """The schema itself is outside the supported subset or malformed."""


def type_of(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    raise TypeError(f"not a JSON value: {type(value).__name__}")


def has_type(value: Any, name: str) -> bool:
    actual = type_of(value)
    return actual == name or (name == "number" and actual == "integer")


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def equal(a: Any, b: Any) -> bool:
    """JSON equality: true is not 1, and 1 equals 1.0."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if type_of(a) != type_of(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(equal(x, y) for x, y in zip(a, b, strict=True))
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(equal(a[k], b[k]) for k in a)
    return a == b


def check_schema(schema: Any, path: str = "#") -> None:
    """Refuse a schema that uses a keyword outside the subset."""
    if isinstance(schema, bool):
        return
    if not isinstance(schema, dict):
        raise SchemaError(f"{path}: a schema is an object or a boolean")
    for key, value in schema.items():
        if key not in KEYWORDS:
            raise SchemaError(f"{path}: unsupported keyword {key!r}")
        if key in {"properties", "patternProperties", "$defs"}:
            if not isinstance(value, dict):
                raise SchemaError(f"{path}/{key}: expected an object")
            for name, sub in value.items():
                if key == "patternProperties":
                    re.compile(name)
                check_schema(sub, f"{path}/{key}/{name}")
        elif key in {"anyOf", "oneOf", "allOf"}:
            if not isinstance(value, list) or not value:
                raise SchemaError(f"{path}/{key}: expected a nonempty array")
            for index, sub in enumerate(value):
                check_schema(sub, f"{path}/{key}/{index}")
        elif key in {"items", "additionalProperties", "if", "then", "else", "contains"}:
            check_schema(value, f"{path}/{key}")
        elif key == "type":
            names = value if isinstance(value, list) else [value]
            if not names or any(name not in TYPES for name in names):
                raise SchemaError(f"{path}/type: unknown type {value!r}")
        elif key == "pattern":
            re.compile(value)
        elif key == "$ref" and not (
            isinstance(value, str) and (value == "#" or value.startswith("#/$defs/"))
        ):
            raise SchemaError(f"{path}/$ref: only # and #/$defs/ references are supported")


class Validator:
    """Validates instances against one root schema."""

    def __init__(self, schema: dict, max_errors: int = 20):
        check_schema(schema)
        self.root = schema
        self.max_errors = max_errors

    def resolve(self, ref: str) -> Any:
        if ref == "#":
            return self.root
        name = ref[len("#/$defs/") :]
        try:
            return self.root["$defs"][name]
        except KeyError:
            raise SchemaError(f"unresolved reference {ref}") from None

    def errors(self, instance: Any) -> list[str]:
        found = []
        for error in self.iter_errors(instance, self.root, "$"):
            found.append(error)
            if len(found) >= self.max_errors:
                break
        return found

    def valid(self, instance: Any, schema: Any) -> bool:
        return next(self.iter_errors(instance, schema, "$"), None) is None

    def iter_errors(self, value: Any, schema: Any, path: str) -> Iterator[str]:
        if schema is True:
            return
        if schema is False:
            yield f"{path}: no value is allowed here"
            return
        if "$ref" in schema:
            yield from self.iter_errors(value, self.resolve(schema["$ref"]), path)
        if "type" in schema:
            names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
            if not any(has_type(value, name) for name in names):
                yield f"{path}: {type_of(value)} is not {' or '.join(names)}"
                return
        if "const" in schema and not equal(value, schema["const"]):
            yield f"{path}: {canonical(value)[:80]} is not {canonical(schema['const'])}"
        if "enum" in schema and not any(equal(value, option) for option in schema["enum"]):
            yield f"{path}: {canonical(value)[:80]} is not one of {canonical(schema['enum'])[:200]}"
        if isinstance(value, str):
            yield from self.string(value, schema, path)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if "minimum" in schema and value < schema["minimum"]:
                yield f"{path}: {value} is below {schema['minimum']}"
            if "maximum" in schema and value > schema["maximum"]:
                yield f"{path}: {value} is above {schema['maximum']}"
        if isinstance(value, list):
            yield from self.array(value, schema, path)
        if isinstance(value, dict):
            yield from self.object(value, schema, path)
        for sub in schema.get("allOf", []):
            yield from self.iter_errors(value, sub, path)
        if "anyOf" in schema and not any(self.valid(value, sub) for sub in schema["anyOf"]):
            yield f"{path}: matches none of anyOf"
        if "oneOf" in schema:
            matches = sum(self.valid(value, sub) for sub in schema["oneOf"])
            if matches != 1:
                yield f"{path}: matches {matches} of oneOf, not exactly one"
        if "if" in schema:
            branch = "then" if self.valid(value, schema["if"]) else "else"
            if branch in schema:
                yield from self.iter_errors(value, schema[branch], path)

    def string(self, value: str, schema: dict, path: str) -> Iterator[str]:
        if "pattern" in schema and not re.search(schema["pattern"], value):
            yield f"{path}: {value[:80]!r} does not match {schema['pattern']}"
        if "minLength" in schema and len(value) < schema["minLength"]:
            yield f"{path}: shorter than {schema['minLength']}"
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            yield f"{path}: longer than {schema['maxLength']}"

    def array(self, value: list, schema: dict, path: str) -> Iterator[str]:
        if "minItems" in schema and len(value) < schema["minItems"]:
            yield f"{path}: fewer than {schema['minItems']} items"
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            yield f"{path}: more than {schema['maxItems']} items"
        if "items" in schema:
            for index, item in enumerate(value):
                yield from self.iter_errors(item, schema["items"], f"{path}[{index}]")
        if "contains" in schema:
            matches = sum(self.valid(item, schema["contains"]) for item in value)
            if matches < schema.get("minContains", 1):
                yield f"{path}: {matches} items match contains"
        if schema.get("uniqueItems"):
            seen = set()
            for item in value:
                key = canonical(item)
                if key in seen:
                    yield f"{path}: repeated item {key[:80]}"
                    break
                seen.add(key)

    def object(self, value: dict, schema: dict, path: str) -> Iterator[str]:
        for name in schema.get("required", []):
            if name not in value:
                yield f"{path}: missing {name!r}"
        properties = schema.get("properties", {})
        patterns = schema.get("patternProperties", {})
        for name, item in value.items():
            matched = False
            if name in properties:
                matched = True
                yield from self.iter_errors(item, properties[name], f"{path}.{name}")
            for pattern, sub in patterns.items():
                if re.search(pattern, name):
                    matched = True
                    yield from self.iter_errors(item, sub, f"{path}.{name}")
            if not matched and "additionalProperties" in schema:
                extra = schema["additionalProperties"]
                if extra is False:
                    yield f"{path}: unexpected member {name!r}"
                else:
                    yield from self.iter_errors(item, extra, f"{path}.{name}")


class ValidationError(ValueError):
    """An instance does not satisfy its schema."""


def validate(instance: Any, schema: dict) -> None:
    """Raise `ValidationError` listing the first errors when `instance` is invalid."""
    errors = Validator(schema).errors(instance)
    if errors:
        raise ValidationError("; ".join(errors))
