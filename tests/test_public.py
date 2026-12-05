"""Public checks for the Matter operational certificate walk."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from mattercert import (
    STAGES,
    canonical_body,
    cert_digest,
    check_chain,
    check_fabric,
    decode_certificate,
    privilege,
    profile,
    run_case,
)

ROOT = "aabbccdd"
ROOT_KEY = "aa" * 32
FABRIC = 7


def body(serial="0011223344556677", issuer=ROOT, subject="11223344", before=1000, after=2000,
         public_key="ab" * 64, usage=2, fabric=FABRIC, node=5):
    return "|".join([
        serial, issuer, subject, "%d" % before, "%d" % after, public_key,
        "%d" % usage, "%d" % fabric, "%d" % node,
    ])


def sign(text, key=ROOT_KEY):
    return hmac.new(bytes.fromhex(key), text.encode("ascii"), hashlib.sha256).hexdigest()[:64]


def certificate(**options):
    serial = options.get("serial", "0011223344556677")
    issuer = options.get("issuer", ROOT)
    subject = options.get("subject", "11223344")
    before = options.get("before", 1000)
    after = options.get("after", 2000)
    public_key = options.get("public_key", "ab" * 64)
    usage = options.get("usage", 2)
    fabric = options.get("fabric", FABRIC)
    node = options.get("node", 5)
    text = body(serial, issuer, subject, before, after, public_key, usage, fabric, node)
    return {
        "serial": serial,
        "issuer": issuer,
        "subject": subject,
        "not_before": before,
        "not_after": after,
        "public_key": public_key,
        "signature": options.get("signature", sign(text)),
        "key_usage": usage,
        "fabric_id": fabric,
        "node_id": node,
        "case_tags": options.get("tags", [3, 1]),
        "is_ca": options.get("is_ca", False),
    }


def ready(**options):
    return check_fabric(check_chain(decode_certificate(certificate(**options)), ROOT, ROOT_KEY), FABRIC)


def test_fields_sizes_and_windows():
    front = profile()
    assert front["roles"][2] == "admin" and front["max_tags"] == 3
    assert front["stages"] == list(STAGES) and "is_ca" in front["fields"]

    decoded = decode_certificate(certificate())
    assert decoded["state"] == "decoded" and decoded["stages"] == ["decode"]
    assert decoded["serial"] == "0011223344556677" and decoded["issuer"] == ROOT
    assert decoded["case_tags"] == [1, 3] and decoded["is_ca"] is False
    assert decoded["not_before"] == 1000 and decoded["not_after"] == 2000

    for bad in (
        certificate(serial="00"),
        certificate(serial="00112233445566778"),
        certificate(serial="001122334455667z"),
        certificate(after=1000),
        certificate(after=999),
        certificate(before=-1),
        certificate(usage=3),
        certificate(fabric=0),
        certificate(node=0),
        certificate(public_key="ab" * 63),
        certificate(signature="ab" * 31),
        certificate(is_ca="yes"),
        certificate(tags=[1, 1]),
        certificate(tags=[1, 2, 3, 4]),
    ):
        with pytest.raises(ValueError):
            decode_certificate(bad)

    extra = certificate()
    extra["vendor"] = "x"
    with pytest.raises(ValueError):
        decode_certificate(extra)
    missing = certificate()
    del missing["case_tags"]
    with pytest.raises(ValueError):
        decode_certificate(missing)


def test_chain_binds_issuer_and_signature():
    decoded = decode_certificate(certificate())
    assert canonical_body(decoded) == body()
    chained = check_chain(decoded, ROOT, ROOT_KEY)
    assert chained["state"] == "chained" and chained["stages"] == list(STAGES[:2])
    assert chained["root"] == ROOT

    with pytest.raises(ValueError):
        check_chain(decode_certificate(certificate(issuer="ffee0011")), ROOT, ROOT_KEY)
    with pytest.raises(ValueError):
        check_chain(decode_certificate(certificate(signature="0" * 64)), ROOT, ROOT_KEY)
    with pytest.raises(ValueError):
        check_chain(decode_certificate(certificate()), ROOT, "bb" * 32)
    with pytest.raises(ValueError):
        check_chain(decoded, "a", ROOT_KEY)
    with pytest.raises(ValueError):
        check_chain({"state": "other"}, ROOT, ROOT_KEY)


def test_fabric_pin_and_window_recheck():
    placed = ready()
    assert placed["state"] == "in_fabric" and placed["stages"] == list(STAGES[:3])
    with pytest.raises(ValueError):
        check_fabric(check_chain(decode_certificate(certificate()), ROOT, ROOT_KEY), 8)
    with pytest.raises(ValueError):
        check_fabric(placed, 0)
    with pytest.raises(ValueError):
        check_fabric({"state": "other"}, FABRIC)


def test_privilege_and_digest():
    judged = privilege(ready(), False)
    assert judged["state"] == "judged" and judged["stages"] == list(STAGES[:4])
    assert judged["role"] == "operate"
    assert privilege(ready(), True)["role"] == "admin"
    assert privilege(ready(usage=0), False)["role"] == "view"
    assert privilege(ready(usage=1), False)["role"] == "operate"
    with pytest.raises(ValueError):
        privilege(ready(), "yes")

    assert cert_digest(judged) == hashlib.sha256(body().encode("ascii")).hexdigest()
    with pytest.raises(ValueError):
        cert_digest(ready())


def test_full_case_and_refusals():
    report = run_case(certificate(), FABRIC, ROOT, ROOT_KEY)
    assert report["state"] == "accepted" and report["stages"] == list(STAGES)
    assert report["role"] == "operate" and report["tags"] == (1, 3)
    assert report["fabric_id"] == FABRIC and report["node_id"] == 5
    assert report["digest"] == hashlib.sha256(body().encode("ascii")).hexdigest()
    assert run_case(certificate(), FABRIC, ROOT, ROOT_KEY) == report
    assert run_case(certificate(usage=2, is_ca=True), FABRIC, ROOT, ROOT_KEY, True)["role"] == "admin"

    for document, stage, stages in (
        (certificate(serial="00"), "decode", []),
        (certificate(issuer="ffee0011"), "chain", list(STAGES[:1])),
        (certificate(fabric=9), "fabric", list(STAGES[:2])),
    ):
        refused = run_case(document, FABRIC, ROOT, ROOT_KEY)
        assert refused["state"] == "rejected" and refused["stage"] == stage
        assert refused["stages"] == stages and refused["role"] == ""
        assert refused["digest"] == "" and refused["tags"] == ()