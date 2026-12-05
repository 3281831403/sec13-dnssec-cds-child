"""Child DS signalling: CDS records, CDNSKEY keys and parent comparison."""

from __future__ import annotations

import hashlib
import json

ERROR = "signal refused"
STAGES = ("child", "signal", "keys", "parent", "verdict")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
DIGEST_TYPES = {1: 40, 2: 64, 4: 96}
ALGORITHMS = (8, 13, 14, 15, 16)
MAX_CDS = 4
MAX_CDNSKEY = 4
MAX_PARENT = 4
KSK_FLAGS = 257
PROTOCOL = 3


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _digest(value, length):
    text = _text(value, length)
    if len(text) != length:
        raise ValueError(ERROR)
    if any(char not in "0123456789abcdef" for char in text):
        raise ValueError(ERROR)
    return text


def canonical_signal(raw):
    """Serialize a CDS signal into canonical bytes.

    Mapping keys are sorted and separators are compacted, so the bytes
    (and therefore ``digest_of``) do not depend on the order in which the
    caller wrote the document's keys.
    """
    return json.dumps(
        raw, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def digest_of(raw):
    """Derive the lowercase hexadecimal digest of a CDS signal."""
    return hashlib.sha256(canonical_signal(raw)).hexdigest()


def profile(policy=DEFAULT_POLICY):
    """Report the CDS vocabulary and the signal budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "digest_types": sorted(DIGEST_TYPES),
        "algorithms": list(ALGORITHMS),
        "max_cds": MAX_CDS,
        "max_cdnskey": MAX_CDNSKEY,
        "max_parent": MAX_PARENT,
        "ksk_flags": KSK_FLAGS,
        "protocol": PROTOCOL,
        "stages": list(STAGES),
    }


def parse_signal(raw):
    """Validate the child name and the record list envelopes."""
    if not isinstance(raw, dict) or set(raw) != {"child", "cds", "cdnskey", "parent_ds"}:
        raise ValueError(ERROR)
    child = _text(raw["child"], 96)
    if child != child.lower() or child.count(".") < 2:
        raise ValueError(ERROR)
    labels = child.split(".")
    for label in labels:
        if not label or len(label) > 63:
            raise ValueError(ERROR)
        if any(char not in "abcdefghijklmnopqrstuvwxyz0123456789-" for char in label):
            raise ValueError(ERROR)
    cds = raw["cds"]
    if not isinstance(cds, list) or not 1 <= len(cds) <= MAX_CDS:
        raise ValueError(ERROR)
    keys = raw["cdnskey"]
    if not isinstance(keys, list) or len(keys) > MAX_CDNSKEY:
        raise ValueError(ERROR)
    parent = raw["parent_ds"]
    if not isinstance(parent, list) or len(parent) > MAX_PARENT:
        raise ValueError(ERROR)
    return {
        "state": "child",
        "stage": "child",
        "stages": list(STAGES[:1]),
        "child": child,
        "parent": ".".join(labels[1:]),
        "source": raw,
        "cds": [],
        "keys": [],
        "parent_ds": [],
        "delete": False,
        "action": "",
        "weak": False,
        "policy": DEFAULT_POLICY,
    }


def check_signal(state):
    """Check the CDS records and recognise the delete signal."""
    if state.get("state") != "child":
        return state
    raw = state["source"]["cds"]
    for item in raw:
        if not isinstance(item, dict) or set(item) != {"keytag", "algorithm", "digest_type", "digest"}:
            raise ValueError(ERROR)
    keytags = []
    for item in raw:
        keytag = item["keytag"]
        if not isinstance(keytag, int) or isinstance(keytag, bool):
            raise ValueError(ERROR)
        keytags.append(keytag)
    if any(tag == 0 for tag in keytags):
        # Delete signal: the single CDS record must be 0/0/0 with the
        # zero (empty) digest, and it must be the only CDS record.
        if len(raw) != 1 or keytags[0] != 0:
            raise ValueError(ERROR)
        head = raw[0]
        if _int(head["algorithm"], 0, 255) != 0:
            raise ValueError(ERROR)
        if _int(head["digest_type"], 0, 255) != 0:
            raise ValueError(ERROR)
        if head["digest"] != "":
            raise ValueError(ERROR)
        out = dict(state)
        out["cds"] = []
        out["delete"] = True
        out["state"] = "signal"
        out["stage"] = "signal"
        out["stages"] = list(STAGES[:2])
        return out
    cds = []
    seen = set()
    for item in raw:
        keytag = _int(item["keytag"], 1, 65535)
        algorithm = _int(item["algorithm"], 0, 255)
        if algorithm not in ALGORITHMS:
            raise ValueError(ERROR)
        digest_type = _int(item["digest_type"], 0, 255)
        if digest_type not in DIGEST_TYPES:
            raise ValueError(ERROR)
        digest = _digest(item["digest"], DIGEST_TYPES[digest_type])
        key = (keytag, algorithm, digest_type, digest)
        if key in seen:
            raise ValueError(ERROR)
        seen.add(key)
        cds.append(
            {
                "keytag": keytag,
                "algorithm": algorithm,
                "digest_type": digest_type,
                "digest": digest,
            }
        )
    out = dict(state)
    out["cds"] = sorted(
        cds,
        key=lambda entry: (
            entry["keytag"],
            entry["algorithm"],
            entry["digest_type"],
            entry["digest"],
        ),
    )
    out["state"] = "signal"
    out["stage"] = "signal"
    out["stages"] = list(STAGES[:2])
    return out


def check_keys(state):
    """Check the CDNSKEY records and their algorithm coverage."""
    if state.get("state") != "signal":
        return state
    keys = []
    for item in state["source"]["cdnskey"]:
        if not isinstance(item, dict) or set(item) != {"flags", "protocol", "algorithm", "public_key"}:
            raise ValueError(ERROR)
        flags = _int(item["flags"], 0, 65535)
        if flags != KSK_FLAGS:
            raise ValueError(ERROR)
        protocol = _int(item["protocol"], 0, 255)
        if protocol != PROTOCOL:
            raise ValueError(ERROR)
        algorithm = _int(item["algorithm"], 0, 255)
        if algorithm not in ALGORITHMS:
            raise ValueError(ERROR)
        public_key = _text(item["public_key"], 256)
        if not 32 <= len(public_key) <= 256:
            raise ValueError(ERROR)
        keys.append(
            {
                "flags": flags,
                "protocol": protocol,
                "algorithm": algorithm,
                "public_key": public_key,
            }
        )
    if state["delete"]:
        if keys:
            raise ValueError(ERROR)
    else:
        if not keys:
            raise ValueError(ERROR)
        cds_algorithms = {entry["algorithm"] for entry in state["cds"]}
        key_algorithms = {entry["algorithm"] for entry in keys}
        if not key_algorithms <= cds_algorithms:
            raise ValueError(ERROR)
    out = dict(state)
    out["keys"] = sorted(keys, key=lambda entry: (entry["algorithm"], entry["public_key"]))
    out["state"] = "keys"
    out["stage"] = "keys"
    out["stages"] = list(STAGES[:3])
    return out


def check_parent(state, policy=DEFAULT_POLICY):
    """Compare the child set with the parent DS set under the policy."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "keys":
        return state
    parent = []
    for item in state["source"]["parent_ds"]:
        if not isinstance(item, dict) or set(item) != {"keytag", "algorithm", "digest_type", "digest"}:
            raise ValueError(ERROR)
        keytag = _int(item["keytag"], 1, 65535)
        algorithm = _int(item["algorithm"], 0, 255)
        if algorithm not in ALGORITHMS:
            raise ValueError(ERROR)
        digest_type = _int(item["digest_type"], 0, 255)
        if digest_type not in DIGEST_TYPES:
            raise ValueError(ERROR)
        parent.append(
            {
                "keytag": keytag,
                "algorithm": algorithm,
                "digest_type": digest_type,
                "digest": _digest(item["digest"], DIGEST_TYPES[digest_type]),
            }
        )
    if state["delete"]:
        # A delete signal settles directly: the action is "delete" and the
        # comparison against the parent's current DS set is skipped.
        weak = False
        action = "delete"
    else:
        cds_set = {
            (item["keytag"], item["algorithm"], item["digest_type"], item["digest"])
            for item in state["cds"]
        }
        parent_set = {
            (item["keytag"], item["algorithm"], item["digest_type"], item["digest"])
            for item in parent
        }
        if policy == "strict":
            # Strict mode: the two four-tuple sets must be exactly equal.
            if cds_set != parent_set:
                raise ValueError(ERROR)
        elif not cds_set <= parent_set:
            # Relaxed mode: every signalled tuple must exist in the
            # parent's list; a single missing record stops the run.
            raise ValueError(ERROR)
        # Digest type 1 is SHA-1, the weak first digest class.
        weak = any(item["digest_type"] == 1 for item in state["cds"])
        action = "publish"
    out = dict(state)
    out["parent_ds"] = sorted(
        parent,
        key=lambda entry: (
            entry["keytag"],
            entry["algorithm"],
            entry["digest_type"],
            entry["digest"],
        ),
    )
    out["weak"] = weak
    out["action"] = action
    out["policy"] = policy
    out["state"] = "parent"
    out["stage"] = "parent"
    out["stages"] = list(STAGES[:4])
    return out


def _refuse(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "child": "",
        "action": "hold",
        "weak": False,
    }


def run_signal(raw, policy=DEFAULT_POLICY):
    """Walk child, signal, keys, parent and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_signal(raw)
    except ValueError:
        return _refuse("child", "child_malformed")
    try:
        signalled = check_signal(parsed)
    except ValueError:
        return _refuse("signal", "signal_refused")
    try:
        keyed = check_keys(signalled)
    except ValueError:
        return _refuse("keys", "keys_refused")
    try:
        parent = check_parent(keyed, policy)
    except ValueError:
        return _refuse("parent", "parent_refused")
    return {
        "state": "accepted",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "child": parent["child"],
        "action": parent["action"],
        "weak": parent["weak"],
        "policy": policy,
    }