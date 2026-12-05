"""Public tests for CDS and CDNSKEY child signals."""

from __future__ import annotations

import hashlib

import pytest

from cdschild import (
    STAGES,
    canonical_signal,
    check_keys,
    check_parent,
    check_signal,
    digest_of,
    parse_signal,
    profile,
    run_signal,
)

CHILD = "sub.example.com"


def ds(keytag=12345, algorithm=13, digest_type=2, digest=None):
    if digest is None:
        digest = {1: "a" * 40, 2: "a" * 64, 4: "a" * 96}[digest_type]
    return {
        "keytag": keytag,
        "algorithm": algorithm,
        "digest_type": digest_type,
        "digest": digest,
    }


def keyrec(flags=257, protocol=3, algorithm=13, public_key=None):
    return {
        "flags": flags,
        "protocol": protocol,
        "algorithm": algorithm,
        "public_key": "k" * 64 if public_key is None else public_key,
    }


def deletion(digest=""):
    return {"keytag": 0, "algorithm": 0, "digest_type": 0, "digest": digest}


def document(child=CHILD, cds=None, cdnskey=None, parent_ds=None):
    return {
        "child": child,
        "cds": [ds()] if cds is None else list(cds),
        "cdnskey": [keyrec()] if cdnskey is None else list(cdnskey),
        "parent_ds": [ds()] if parent_ds is None else list(parent_ds),
    }


def signalled(raw):
    return check_signal(parse_signal(raw))


def keyed(raw):
    return check_keys(check_signal(parse_signal(raw)))


def parented(raw, policy="strict"):
    return check_parent(check_keys(check_signal(parse_signal(raw))), policy)


def test_profile_canonical_bytes_and_digest():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["digest_types"] == [1, 2, 4]
    assert front["algorithms"] == [8, 13, 14, 15, 16]
    assert front["ksk_flags"] == 257
    assert canonical_signal({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    parsed = parse_signal(document())
    assert parsed["state"] == "child" and parsed["stages"] == ["child"]
    assert parsed["parent"] == "example.com"
    assert digest_of(document()) == hashlib.sha256(canonical_signal(document())).hexdigest()
    with pytest.raises(ValueError):
        profile("lax")


def test_child_and_delete_signal():
    with pytest.raises(ValueError):
        parse_signal(document(child="Sub.example.com"))
    with pytest.raises(ValueError):
        parse_signal(document(child="example.com"))
    with pytest.raises(ValueError):
        signalled(document(cds=[deletion(), ds()]))
    with pytest.raises(ValueError):
        signalled(document(cds=[deletion(digest="00")]))
    with pytest.raises(ValueError):
        signalled(document(cds=[ds(digest_type=4, digest="a" * 64)]))
    with pytest.raises(ValueError):
        signalled(document(cds=[ds(algorithm=5)]))
    with pytest.raises(ValueError):
        signalled(document(cds=[ds(), ds()]))

    gone = signalled(document(cds=[deletion()], cdnskey=[]))
    assert gone["delete"] is True and gone["cds"] == []
    assert gone["stages"] == list(STAGES[:2])


def test_cdnskey_fields_and_algorithm_coverage():
    with pytest.raises(ValueError):
        keyed(document(cdnskey=[keyrec(flags=256)]))
    with pytest.raises(ValueError):
        keyed(document(cdnskey=[keyrec(protocol=2)]))
    with pytest.raises(ValueError):
        keyed(document(cdnskey=[keyrec(algorithm=8)]))
    with pytest.raises(ValueError):
        keyed(document(cdnskey=[keyrec(public_key="short")]))
    with pytest.raises(ValueError):
        keyed(document(cdnskey=[]))

    kept = keyed(document())
    assert kept["state"] == "keys" and kept["stages"] == list(STAGES[:3])
    assert kept["keys"][0]["flags"] == 257


def test_parent_comparison_policies():
    exact = parented(document(), "strict")
    assert exact["action"] == "publish" and exact["stages"] == list(STAGES[:4])

    extra = ds(keytag=222, digest="b" * 64)
    with pytest.raises(ValueError):
        parented(document(parent_ds=[ds(), extra]), "strict")
    soft = parented(document(parent_ds=[ds(), extra]), "relaxed")
    assert soft["action"] == "publish"

    with pytest.raises(ValueError):
        parented(document(parent_ds=[]), "relaxed")
    with pytest.raises(ValueError):
        parented(document(parent_ds=[ds(keytag=999)]), "relaxed")


def test_policy_weak_flag_and_run_paths():
    sha1 = document(cds=[ds(digest_type=1)], parent_ds=[ds(digest_type=1)])
    soft = run_signal(sha1, "relaxed")
    assert soft["action"] == "publish" and soft["weak"] is True
    assert soft["stages"] == list(STAGES)

    out = run_signal(document(child="example.com"), "relaxed")
    assert out["stage"] == "child" and out["stages"] == ["child"]
    out = run_signal(document(cds=[deletion(digest="00")]), "relaxed")
    assert out["stage"] == "signal" and out["stages"] == list(STAGES[:2])
    out = run_signal(document(cdnskey=[keyrec(flags=256)]), "relaxed")
    assert out["stage"] == "keys" and out["stages"] == list(STAGES[:3])
    out = run_signal(document(parent_ds=[ds(keytag=999)]), "strict")
    assert out["stage"] == "parent" and out["stages"] == list(STAGES[:4])
    assert out["child"] == "" and out["action"] == "hold"

    gone = run_signal(document(cds=[deletion()], cdnskey=[]), "strict")
    assert gone["state"] == "accepted" and gone["action"] == "delete"
    assert gone["weak"] is False