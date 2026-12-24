"""Mutation fuzzer for the ``ai_run`` v2 parser and verifier. A script, not a test: pytest does not collect it.

    python tests/fuzz/fuzz_ai_run_v2.py --seed 1 --seconds 60 --out DIR

It mutates the valid committed vectors at byte, JSON and base64 level, and signs some of the mutants again with the
vector key. Every input goes through ``parse_report_strict``, ``verify_trusted`` (development and confidential
profiles) and ``evaluate_evidence``. The oracle does not use the library's parser. An input is a failure if

* an exception other than ``EnvelopeFormatError`` or ``CanonicalError`` leaves ``parse_report_strict``, or any
  exception leaves the other two;
* the verdict is ``TRUSTED`` and the payload bytes, decoded here, were never signed by the vector key, or the
  signature does not verify over a pre-authentication encoding built here, or the payload breaks a rule of the
  specification as re-implemented here, or the fields reported differ from those in the payload;
* a signed payload that satisfies those rules, in an envelope this script did not damage, is refused;
* one input takes more than 5 seconds of CPU time.

``progress.json`` in the output folder is rewritten every few seconds. A failing input is written there as
``fail-<n>.bin`` with ``fail-<n>.json`` beside it. The exit code is 1 if anything failed. Iteration ``i`` depends
only on the seed and ``i``: ``--start I --iterations 1`` runs one again. The key is the published RFC 8032 test key.
"""

from __future__ import annotations

import argparse
import base64
import copy
import faulthandler
import hashlib
import importlib.util
import json
import math
import random
import re
import signal
import sys
import tempfile
import time
import traceback
from collections import Counter
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature

from regaudit_fhe.canonical import CanonicalError
from regaudit_fhe.evidence_policy import evaluate_evidence, parse_policy
from regaudit_fhe.replay import SqliteReplayCache
from regaudit_fhe.report_v2 import EnvelopeFormatError
from regaudit_fhe.trusted import parse_report_strict, verify_trusted
from regaudit_fhe.verification import VerificationPolicy

VECTORS = Path(__file__).resolve().parents[1] / "vectors" / "ai_run_v2"
CPU_LIMIT = 5.0
MAX_BYTES = 4 * 1024 * 1024
MAX_SAFE = 2**53 - 1
TYPE = "application/vnd.in-toto+json"


def _load_vectors() -> Any:
    spec = importlib.util.spec_from_file_location("ai_run_v2_vectors", VECTORS / "generate.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GEN = _load_vectors()
SIGNER = GEN.signer()
PUBLIC = SIGNER.public_key
FINGERPRINT = json.loads((VECTORS / "vectors.json").read_text(encoding="utf-8"))["key"][
    "public_key_fingerprint"
]


# --- the specification, written a second time ----------------------------------------------


class Broken(Exception):
    """The payload does not satisfy the specification."""


def need(condition: bool, why: str) -> None:
    if not condition:
        raise Broken(why)


def strict_json(raw: bytes) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        need(len({k for k, _ in items}) == len(items), "duplicate key")
        return dict(items)

    def constant(name: str) -> Any:
        raise Broken(name)

    need(not raw.startswith(b"\xef\xbb\xbf"), "bom")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, RecursionError) as exc:
        raise Broken(f"json: {exc}") from exc
    stack = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        need(depth <= 64, "depth")
        if isinstance(item, float):
            need(math.isfinite(item), "not finite")
        elif isinstance(item, str):
            need(not any(0xD800 <= ord(c) <= 0xDFFF for c in item), "surrogate")
        elif isinstance(item, list):
            stack += [(v, depth + 1) for v in item]
        elif isinstance(item, dict):
            stack += [(v, depth + 1) for pair in item.items() for v in pair]
    return value


def obj(value: Any, required: str, optional: str = "") -> dict[str, Any]:
    need(type(value) is dict, "object")
    must, may = set(required.split()), set(optional.split())
    need(must <= set(value) <= must | may, "fields")
    checked: dict[str, Any] = value
    return checked


def text(value: Any, limit: int = 128) -> str:
    need(type(value) is str and 1 <= len(value) <= limit, "string")
    return str(value)


def items(value: Any, low: int, high: int) -> list[Any]:
    need(type(value) is list and low <= len(value) <= high, "list")
    return list(value)


def number(value: Any) -> None:
    need(type(value) in (int, float), "number")
    need(type(value) is float or abs(value) <= MAX_SAFE, "integer range")


def integer(value: Any, low: int) -> None:
    need(type(value) is int and low <= value <= MAX_SAFE, "integer")


def hexa(value: Any, *lengths: int) -> None:
    need(type(value) is str and len(value) in lengths, "hex length")
    need(set(value) <= set("0123456789abcdef"), "hex")


def instant(value: Any) -> datetime:
    pattern = (
        r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,6}))?Z"
    )
    match = re.fullmatch(pattern, value) if type(value) is str else None
    need(match is not None, "time")
    assert match is not None
    parts = [int(p) for p in match.groups()[:6]]
    micro = int((match[7] or "0").ljust(6, "0"))
    try:
        return datetime(*parts, micro, tzinfo=timezone.utc)  # type: ignore[arg-type,misc]
    except ValueError as exc:
        raise Broken("time") from exc


def check_payload(raw: bytes) -> dict[str, Any]:
    """The statement in ``raw``, or :class:`Broken`."""
    top = obj(strict_json(raw), "_type subject predicateType predicate")
    need(top["_type"] == "https://in-toto.io/Statement/v1", "_type")
    need(top["predicateType"] == GEN.PREDICATE_TYPE, "predicateType")
    subject = obj(items(top["subject"], 1, 1)[0], "name digest")
    text(subject["name"])
    hexa(obj(subject["digest"], "sha256")["sha256"], 64)
    pred = obj(
        top["predicate"],
        "statement issuer keyId publicKeyFingerprint deploymentId auditRunId issuedAt trustPolicyVersion inputs claims",
        "audience runtime",
    )
    need(
        pred["statement"] == "issuer statement; the verifier does not re-run or check it", "notice"
    )
    for name in ("issuer", "keyId", "deploymentId"):
        text(pred[name], 256)
    hexa(pred["publicKeyFingerprint"], 64)
    run = pred["auditRunId"]
    pattern = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    need(type(run) is str and re.fullmatch(pattern, run) is not None, "uuid")
    instant(pred["issuedAt"])
    integer(pred["trustPolicyVersion"], 0)
    if "audience" in pred:
        names = [text(v, 256) for v in items(pred["audience"], 1, 64)]
        need(len(set(names)) == len(names), "audience twice")
    roles: dict[str, str] = {}
    for entry in items(pred["inputs"], 0, 64):
        obj(entry, "role resource", "version")
        role = entry["role"]
        need(type(role) is str, "role")
        need(
            role in {"evaluation_dataset", "inference_input", "configuration", "code"},
            "role",
        )
        resource = obj(entry["resource"], "name digest", "uri")
        name = text(resource["name"])
        need(name not in roles, "input twice")
        roles[name] = role
        if role == "code":
            digest = obj(resource["digest"], "", "sha256 gitCommit")
            need(len(digest) > 0, "code digest")
        else:
            digest = obj(resource["digest"], "sha256")
        if "sha256" in digest:
            hexa(digest["sha256"], 64)
        if "gitCommit" in digest:
            hexa(digest["gitCommit"], 40, 64)
        if "uri" in resource:
            text(resource["uri"], 1000)
        if "version" in entry:
            text(entry["version"])
    if "runtime" in pred:
        runtime = obj(pred["runtime"], "", "packages properties")
        if "packages" in runtime:
            packages = [obj(p, "name version") for p in items(runtime["packages"], 1, 64)]
            need(all(text(p["name"]) and text(p["version"]) for p in packages), "package")
            need(len({p["name"] for p in packages}) == len(packages), "package twice")
        if "properties" in runtime:
            properties = runtime["properties"]
            need(type(properties) is dict and 1 <= len(properties) <= 32, "properties")
            need(all(text(k) and text(v) for k, v in properties.items()), "property")
    seen = set()
    for claim in items(pred["claims"], 1, 64):
        obj(claim, "kind metric value unit method", "dataset sampleSize interval")
        need(claim["kind"] == "evaluation_metric", "kind")
        number(claim["value"])
        text(claim["unit"])
        text(claim["method"], 1000)
        if "dataset" in claim:
            need(roles.get(text(claim["dataset"])) == "evaluation_dataset", "dataset")
        key = (text(claim["metric"]), claim.get("dataset"))
        need(key not in seen, "claim twice")
        seen.add(key)
        if "sampleSize" in claim:
            integer(claim["sampleSize"], 1)
        if "interval" in claim:
            interval = obj(claim["interval"], "lower upper level method")
            for bound in ("lower", "upper", "level"):
                number(interval[bound])
            need(interval["lower"] <= interval["upper"], "interval")
            need(0 < interval["level"] < 1, "level")
            text(interval["method"], 1000)
    return top


def may_be_trusted(statement: dict[str, Any]) -> bool:
    """Whether the vector trust store and policy accept this statement once it is properly signed."""
    pred = statement["predicate"]
    issued = instant(pred["issuedAt"])
    return (
        pred["keyId"] == GEN.KEY_ID
        and pred["issuer"] == GEN.ISSUER
        and pred["deploymentId"] == GEN.DEPLOYMENT
        and pred["publicKeyFingerprint"] == FINGERPRINT
        and GEN.VERIFIER in pred.get("audience", [GEN.VERIFIER])
        and issued <= GEN.NOW + timedelta(minutes=5)
        and GEN.NOW - issued <= timedelta(days=GEN.MAX_AGE_DAYS)
    )


def canonical_base64(value: Any) -> bytes:
    """Standard or URL-safe base64, in the one spelling that its alphabet has for these bytes."""
    need(type(value) is str and value.isascii(), "base64 text")
    raw = base64.b64decode(value.replace("-", "+").replace("_", "/"), validate=True)
    spellings = (base64.b64encode(raw).decode(), base64.urlsafe_b64encode(raw).decode())
    need(value in spellings, "base64 spelling")
    return raw


def pae(payload: bytes) -> bytes:
    return b"DSSEv1 " + b" ".join(
        (str(len(TYPE)).encode(), TYPE.encode(), str(len(payload)).encode(), payload)
    )


# --- mutations -------------------------------------------------------------------------------

TOKENS = [
    b"\x00", b"\xff", b"\xef\xbb\xbf", b"\n", b'"', b"\\", b"{", b"}", b"[", b"]", b",", b":", b"NaN", b"-0", b"1e999",
    b"1e-999", b"1.0", b"9007199254740992", b"null", b"true", b"\\u0000", b"\\ud800", b"\\u202e", b"\xc0\xaf", b"0x1",
    b"/*", b"//", b"+1", b"01", b"\xe2\x80\x8b", b"\xf0\x9f\x98\x80",
]  # fmt: skip
VALUES: list[Any] = [
    None, True, False, 0, 1, -1, 0.0, -0.0, 0.5, 1.0, 1e308, 5e-324, 2**53 - 1, 2**53, -(2**53), 10**400, "", " ", "a",
    "a" * 128, "a" * 129, "a" * 256, "a" * 257, "\U0001f600" * 128, "\U0001f600" * 129, "\x00", "\x1b[2J", "\u202e",
    "a" * 64, "A" * 64, "a" * 63, "a" * 64 + "\n", "a" * 40, [], {}, [[]], {"a": 1}, [None], "2026-12-01T24:00:00Z",
    "2026-12-01T12:00:00.123456Z", "2026-12-01T12:00:00z", "2026-12-01T12:00:60Z", "9999-12-31T23:59:59Z",
    "0001-01-01T00:00:00Z", "2026-12-01T12:00:00\uff0e1Z", "evaluation_dataset", "code", "configuration",
]  # fmt: skip
KEYS = [
    "x", "", "__class__", "audience", "runtime", "interval", "sampleSize", "dataset", "gitCommit", "sha256", "uri",
    "version", "packages", "properties", "Issuer", "issuer ", "keyid", "keyId", "payloadType", "schema",
]  # fmt: skip


def mutate_bytes(rng: random.Random, data: bytes) -> bytes:
    raw = bytearray(data)
    for _ in range(rng.choice((1, 1, 1, 2, 4, 16))):
        at = rng.randrange(len(raw) + 1)
        end = min(len(raw), at + rng.choice((1, 2, 8, 64)))
        kind = rng.randrange(7)
        if kind == 0 and at < len(raw):
            raw[at] ^= 1 << rng.randrange(8)
        elif kind == 1:
            raw[at:at] = rng.choice(TOKENS)
        elif kind == 2:
            del raw[at:end]
        elif kind == 3:
            raw[at:at] = raw[at:end]
        elif kind == 4:
            raw[at:end] = rng.choice(TOKENS)
        elif kind == 5:
            del raw[at:]
        elif at < len(raw):
            raw[at] = rng.randrange(256)
    return bytes(raw)


def nodes(value: Any) -> list[Any]:
    found, stack = [], [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict | list):
            found.append(item)
            stack += item.values() if isinstance(item, dict) else item
    return found


def fresh(rng: random.Random) -> Any:
    """A copy, so that a later edit cannot change ``VALUES``: every iteration depends on its seed and number only."""
    return copy.deepcopy(rng.choice(VALUES))


def edit_scalar(rng: random.Random, value: Any) -> Any:
    """A near miss of ``value``: an edge of its range, or another spelling of it."""
    if isinstance(value, str):
        at = rng.randrange(len(value) + 1)
        extra = rng.choice(("\n", " ", "\u200b", "\x00", "A", "\u0430", "0"))
        inserted = value[:at] + extra + value[at + rng.randrange(2) :]
        return rng.choice((inserted, value + extra, value.upper(), value.replace("-", "")))
    if isinstance(value, int | float):
        edges: list[Any] = [value + 1, -value, MAX_SAFE, MAX_SAFE + 1, -MAX_SAFE, 0, 1, True]
        if abs(value) < 2**60:
            edges += [value * 2**60, float(value)]
        return rng.choice(edges)
    return fresh(rng)


def mutate_json(rng: random.Random, value: Any) -> None:
    for _ in range(rng.choice((1, 1, 1, 2, 3))):
        containers = nodes(value)
        if rng.random() < 0.5:
            # Every scalar with the same probability, however deep or crowded its object is.
            scalars = [
                (node, key)
                for node in containers
                for key in (node if isinstance(node, dict) else range(len(node)))
                if not isinstance(node[key], dict | list)
            ]
            if scalars:
                node, key = rng.choice(scalars)
                node[key] = edit_scalar(rng, node[key])
            continue
        node = rng.choice(containers)
        keys: list[Any] = list(node) if isinstance(node, dict) else list(range(len(node)))
        key = rng.choice(keys) if keys else None
        kind = rng.randrange(6)
        if kind == 0 and isinstance(node, dict):
            node[rng.choice(KEYS)] = fresh(rng)
        elif key is None:
            continue
        elif kind in (1, 2):
            node[key] = fresh(rng)
        elif kind == 3:
            del node[key]
        elif kind == 4 and isinstance(node, list):
            copies = json.dumps(node[key])
            node += [json.loads(copies) for _ in range(rng.choice((1, 1, 63, 64)))]
        elif kind == 5:
            node[key] = json.loads(json.dumps(rng.choice(containers)))
        if len(json.dumps(value)) > 300_000:
            return


def dump(rng: random.Random, value: Any) -> bytes:
    """One of several JSON texts for the same value."""
    out = json.dumps(
        value,
        ensure_ascii=rng.random() < 0.5,
        indent=rng.choice((None, None, 1)),
        sort_keys=rng.random() < 0.5,
        separators=rng.choice(((",", ":"), (", ", ": "))),
    )
    return out.encode("utf-8", "surrogatepass")


def mutate_base64(rng: random.Random, value: str) -> str:
    at = rng.randrange(len(value) + 1)
    choices: list[Callable[[], str]] = [
        lambda: value.replace("+", "-").replace("/", "_"),
        lambda: value.rstrip("="),
        lambda: value + rng.choice(("=", "==", "\n", " ", "A", "AAAA", "\x00", "%3D")),
        lambda: (
            value[:at]
            + rng.choice(("\n", " ", "=", "-", "_", "+", "/", "\u2028", "A"))
            + value[at:]
        ),
        lambda: value[:at] + rng.choice("ABab01+/-_=") + value[at + 1 :],
        lambda: value[: at // 4 * 4],
        lambda: value[: max(0, len(value) - 1 - value.count("="))] + "/" + "=" * value.count("="),
    ]
    return rng.choice(choices)()


# --- one input --------------------------------------------------------------------------------


class Case:
    """An input, and what this script knows about it."""

    def __init__(self, data: Any, kind: str, *, signed: bytes | None = None) -> None:
        self.data = data
        self.kind = kind
        self.signed = signed  # the payload, if it was signed and the envelope around it left alone


class Fuzzer:
    def __init__(self, seed: int, scratch: Path) -> None:
        self.seed = seed
        self.seeds = [
            c["envelope"] for c in GEN.cases() if c["expect"].get("trust_status") == "TRUSTED"
        ]
        self.store = GEN.trust_store()
        # Checked and never recorded, so one valid input does not turn the next into a replay.
        cache = SqliteReplayCache(scratch / "replay.sqlite")
        common = {
            "trust_store": self.store,
            "verifier_id": GEN.VERIFIER,
            "max_age": timedelta(days=GEN.MAX_AGE_DAYS),
            "now": lambda: GEN.NOW,
        }
        self.policies = [
            VerificationPolicy(profile="development", **common),
            VerificationPolicy(
                profile="confidential", replay_mode="check", replay_cache=cache, **common
            ),
        ]
        rule = {
            "kind": "evaluation_metric",
            "metric": "accuracy",
            "comparison": ">=",
            "threshold": 0.5,
        }
        self.buyer = parse_policy({"policy_version": 1, "require": [rule]})
        self.counts: Counter[str] = Counter()

    def make(self, i: int) -> tuple[Case, set[bytes]]:
        """Iteration ``i``: the input, and every payload the vector key has signed for it."""
        rng = random.Random(f"{self.seed}:{i}")
        envelope = json.loads(json.dumps(rng.choice(self.seeds)))
        standard = envelope["payload"].replace("-", "+").replace("_", "/")
        payload = base64.b64decode(standard)
        ledger = {payload}
        kind = rng.choice(
            ("bytes", "envelope", "base64", "signed bytes", "signed json", "signed json", "mixed")
        )

        def sign(raw: bytes) -> None:
            ledger.add(raw)
            envelope["payload"] = base64.b64encode(raw).decode()
            envelope["signatures"][0]["sig"] = base64.b64encode(SIGNER.sign(pae(raw))).decode()

        if kind in ("signed json", "mixed"):
            statement = json.loads(payload)
            mutate_json(rng, statement)
            payload = dump(rng, statement)
            sign(payload)
        elif kind == "signed bytes":
            payload = mutate_bytes(rng, payload)
            if not payload:
                payload = b" "
            sign(payload)
        if kind.startswith("signed"):
            data: Any = dump(rng, envelope) if rng.random() < 0.7 else envelope
            return Case(data, kind, signed=payload), ledger
        if kind == "base64" or (kind == "mixed" and rng.random() < 0.5):
            target = rng.choice((envelope, envelope["signatures"][0]))
            field = "payload" if target is envelope else "sig"
            target[field] = mutate_base64(rng, target[field])
        elif kind == "envelope" or kind == "mixed":
            mutate_json(rng, envelope)
        if kind == "bytes":
            data = mutate_bytes(rng, dump(rng, envelope))
        else:
            data = dump(rng, envelope) if rng.random() < 0.7 else envelope
        return Case(data, kind), ledger

    def judge(self, case: Case, ledger: set[bytes]) -> str | None:
        """What is wrong with the library's answer to ``case``, or ``None``."""
        data = case.data
        try:
            parse_report_strict(data)
            parsed = True
        except (EnvelopeFormatError, CanonicalError):
            parsed = False
        verdicts = [verify_trusted(data, self.store, policy=p) for p in self.policies]
        decision = evaluate_evidence(
            data, self.store, self.buyer, verification_policy=self.policies[1], now=GEN.NOW
        )
        answers = [v.trusted for v in verdicts]
        self.counts[
            f"{case.kind}: {'trusted' if all(answers) else 'refused' if parsed else 'malformed'}"
        ] += 1
        if len(set(answers)) != 1:
            return f"the profiles disagree: {answers}"
        if any(v.trusted for v in verdicts) and not parsed:
            return "trusted but not parsed"
        if decision.accepted and not answers[1]:
            return "the buyer's policy accepted a report that is not trusted"
        if answers[0]:
            for verdict in verdicts:
                problem = self.check_trusted(data, ledger, verdict.result, decision.accepted)
                if problem is not None:
                    return problem
        elif case.signed is not None:
            size = len(data) if isinstance(data, bytes) else 0
            try:
                acceptable = may_be_trusted(check_payload(case.signed)) and size <= MAX_BYTES
            except Broken:
                acceptable = False
            if acceptable:
                return f"a valid signed statement was refused: {verdicts[0].reasons} {verdicts[0].detail[:200]}"
        return None

    def check_trusted(
        self, data: Any, ledger: set[bytes], result: Any, accepted: bool
    ) -> str | None:
        try:
            envelope = strict_json(data) if isinstance(data, bytes) else data
            need(envelope["payloadType"] == TYPE, "payload type")
            need(len(envelope["signatures"]) == 1, "one signature")
            raw = canonical_base64(envelope["payload"])
            signature = canonical_base64(envelope["signatures"][0]["sig"])
            need(raw in ledger, "these payload bytes were never signed")
            PUBLIC.verify(signature, pae(raw))
            statement = check_payload(raw)
            need(may_be_trusted(statement), "outside the trust store or policy")
        except InvalidSignature:
            return "trusted, and the signature does not verify"
        except (Broken, KeyError, TypeError, ValueError) as exc:
            return f"trusted, but: {exc!r}"
        pred = statement["predicate"]
        reported = (result.issuer, result.key_id, result.audit_run_id, result.issued_at)
        if reported != (pred["issuer"], pred["keyId"], pred["auditRunId"], pred["issuedAt"]):
            return f"the result names other values than the payload: {reported!r}"
        values = [c["value"] for c in pred["claims"] if c["metric"] == "accuracy"]
        if accepted is not (bool(values) and all(v >= 0.5 for v in values)):
            return f"the buyer's policy answered {accepted} for {values!r}"
        return None


# --- the run ------------------------------------------------------------------------------------


class TooSlow(BaseException):
    """Not an Exception, so nothing in the library can catch it."""


def _alarm(signum: int, frame: Any) -> None:
    raise TooSlow


def _write_failure(out: Path, number: int, i: int, seed: int, case: Case, why: str) -> None:
    data = case.data if isinstance(case.data, bytes) else json.dumps(case.data).encode()
    (out / f"fail-{number}.bin").write_bytes(data)
    record = {
        "seed": seed,
        "iteration": i,
        "kind": case.kind,
        "given_as": type(case.data).__name__,
        "sha256": hashlib.sha256(data).hexdigest(),
        "why": why,
    }
    (out / f"fail-{number}.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fuzz the ai_run v2 parser and verifier.")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--seconds", type=float, default=60.0)
    parser.add_argument("--out", type=Path, required=True, help="folder for progress and failures")
    parser.add_argument("--start", type=int, default=0, help="first iteration")
    parser.add_argument("--iterations", type=int, default=None, help="stop after this many")
    parser.add_argument("--max-failures", type=int, default=20)
    args = parser.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    signal.signal(signal.SIGVTALRM, _alarm)
    started, reported = time.monotonic(), 0.0
    failures, slowest, slowest_at, i = 0, 0.0, -1, args.start
    with (
        tempfile.TemporaryDirectory() as scratch,
        (args.out / "hang.txt").open("w", encoding="utf-8") as hang,
    ):
        fuzzer = Fuzzer(args.seed, Path(scratch))

        def progress(state: str) -> None:
            elapsed = time.monotonic() - started
            document = {
                "state": state,
                "seed": args.seed,
                "next_iteration": i,
                "seconds": round(elapsed, 1),
                "inputs": i - args.start,
                "failures": failures,
                "slowest_cpu_seconds": round(slowest, 4),
                "slowest_iteration": slowest_at,
                "outcomes": dict(sorted(fuzzer.counts.items())),
            }
            temporary = args.out / "progress.tmp"
            temporary.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
            temporary.replace(args.out / "progress.json")

        while time.monotonic() - started < args.seconds and failures < args.max_failures:
            if args.iterations is not None and i - args.start >= args.iterations:
                break
            if time.monotonic() - reported > 5:
                progress("running")
                reported = time.monotonic()
                # A hang inside C code does not see the alarm: this writes the stack and ends the process.
                faulthandler.dump_traceback_later(120, exit=True, file=hang)
            case, ledger = fuzzer.make(i)
            before = time.process_time()
            signal.setitimer(signal.ITIMER_VIRTUAL, CPU_LIMIT)
            try:
                why = fuzzer.judge(case, ledger)
            except TooSlow:
                why = f"more than {CPU_LIMIT} seconds of CPU time"
            except Exception:
                why = "an exception escaped:\n" + traceback.format_exc()
            finally:
                signal.setitimer(signal.ITIMER_VIRTUAL, 0)
            spent = time.process_time() - before
            if spent > slowest:
                slowest, slowest_at = spent, i
            if why is None and spent > CPU_LIMIT:
                why = f"{spent:.1f} seconds of CPU time"
            if why is not None:
                failures += 1
                _write_failure(args.out, failures, i, args.seed, case, why)
                print(f"FAIL iteration {i} ({case.kind}): {why.splitlines()[-1]}", file=sys.stderr)
            i += 1
        faulthandler.cancel_dump_traceback_later()
        progress("finished")
    print(f"{i - args.start} inputs, {failures} failures, slowest {slowest:.3f} s; see {args.out}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
