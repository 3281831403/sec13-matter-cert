"""Matter operational certificates: fields, chain, fabric, privilege.

A certificate is a bag of typed fields: a serial of sixteen hex characters, the
issuer and subject tags, a validity window in seconds, a public key, a signature
of sixty four hex characters, a key usage code, a fabric identifier, a node
identifier, the case authenticated tags and the boolean issuer marker.  Every
hex field is lowercase and either pinned to its exact size (serial, public key
and signature) or at least an even number of characters; no unregistered field
may appear.

The validity window is measured in seconds, the end must be strictly after the
start and neither end may exceed one billion.  The node identifier must be
positive, the key usage code is between zero and two, the fabric identifier is
between one and 65535 and the case tags number at most three and never repeat.
The issuer must be the subject of the root that signed the certificate and the
signature must be the HMAC of the canonical body under the root key, cut to
sixty four characters; the canonical body is the fields joined by a vertical bar
in a fixed order, so the digest does not depend on dictionary order.  The fabric
identifier must equal the fabric the commissioner is working in.  Key usage zero
is view, one is operate and two is admin, but only an issuer certificate may hold
admin, and a leaf asking for admin is downgraded to operate.  The walk is decode,
chain, fabric, privilege and report, and a refusal hands back an empty role, an
empty digest and no tags.
"""

from __future__ import annotations

import hashlib
import hmac

ERROR = "invalid operational certificate"
STAGES = ("decode", "chain", "fabric", "privilege", "report")
ROLES = {0: "view", 1: "operate", 2: "admin"}
FIELDS = (
    "serial", "issuer", "subject", "not_before", "not_after", "public_key",
    "signature", "key_usage", "fabric_id", "node_id", "case_tags", "is_ca",
)
CANONICAL_FIELDS = (
    "serial", "issuer", "subject", "not_before", "not_after", "public_key",
    "key_usage", "fabric_id", "node_id",
)
MAX_TIME = 10**9
MAX_FABRIC = 0xFFFF
MAX_NODE = 0xFFFFFFFFFFFF
MAX_TAGS = 3
HEX_CHARS = "0123456789abcdef"


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hex(value, low, high=None):
    if not isinstance(value, str) or len(value) < low:
        raise ValueError(ERROR)
    if high is not None and len(value) > high:
        raise ValueError(ERROR)
    if len(value) % 2 or any(char not in HEX_CHARS for char in value):
        raise ValueError(ERROR)
    return value


def profile():
    """Report the roles, the field list and the stage list."""
    return {
        "roles": dict(ROLES),
        "fields": list(FIELDS),
        "max_fabric": MAX_FABRIC,
        "max_node": MAX_NODE,
        "max_tags": MAX_TAGS,
        "stages": list(STAGES),
    }


def decode_certificate(document):
    """Check every field, its size and its range."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != set(FIELDS):
        raise ValueError(ERROR)
    serial = _hex(document["serial"], 16, 16)
    issuer = _hex(document["issuer"], 2)
    subject = _hex(document["subject"], 2)
    not_before = _int(document["not_before"], 0, MAX_TIME)
    not_after = _int(document["not_after"], 0, MAX_TIME)
    if not_after <= not_before:
        raise ValueError(ERROR)
    public_key = _hex(document["public_key"], 128, 128)
    signature = _hex(document["signature"], 64, 64)
    usage = _int(document["key_usage"], 0, 2)
    fabric = _int(document["fabric_id"], 1, MAX_FABRIC)
    node = _int(document["node_id"], 1, MAX_NODE)
    tags = document["case_tags"]
    if not isinstance(tags, list) or len(tags) > MAX_TAGS:
        raise ValueError(ERROR)
    clean_tags = [_int(tag, 1, 255) for tag in tags]
    if len(set(clean_tags)) != len(clean_tags):
        raise ValueError(ERROR)
    is_ca = document["is_ca"]
    if not isinstance(is_ca, bool):
        raise ValueError(ERROR)
    return {
        "state": "decoded",
        "stage": "decode",
        "stages": list(STAGES[:1]),
        "serial": serial,
        "issuer": issuer,
        "subject": subject,
        "not_before": not_before,
        "not_after": not_after,
        "public_key": public_key,
        "signature": signature,
        "key_usage": usage,
        "fabric_id": fabric,
        "node_id": node,
        "case_tags": sorted(clean_tags),
        "is_ca": is_ca,
    }


def canonical_body(state):
    """Join the signed fields in one fixed order."""
    if not isinstance(state, dict):
        raise ValueError(ERROR)
    for key in CANONICAL_FIELDS:
        if key not in state:
            raise ValueError(ERROR)
    parts = [
        state["serial"],
        state["issuer"],
        state["subject"],
        "%d" % state["not_before"],
        "%d" % state["not_after"],
        state["public_key"],
        "%d" % state["key_usage"],
        "%d" % state["fabric_id"],
        "%d" % state["node_id"],
    ]
    return "|".join(parts)


def check_chain(state, root_subject, root_key):
    """Tie the issuing tag and the signature to the root that signed it."""
    if not isinstance(state, dict) or state.get("state") != "decoded":
        raise ValueError(ERROR)
    root_subject = _hex(root_subject, 2)
    root_key = _hex(root_key, 64, 64)
    if state["issuer"] != root_subject:
        raise ValueError(ERROR)
    expected = hmac.new(
        bytes.fromhex(root_key), canonical_body(state).encode("ascii"), hashlib.sha256
    ).hexdigest()[:64]
    if not hmac.compare_digest(state["signature"], expected):
        raise ValueError(ERROR)
    out = dict(state)
    out.update(state="chained", stage="chain", stages=list(STAGES[:2]), root=root_subject)
    return out


def check_fabric(state, fabric):
    """Pin the certificate to the fabric the commissioner works in."""
    if not isinstance(state, dict) or state.get("state") != "chained":
        raise ValueError(ERROR)
    fabric = _int(fabric, 1, MAX_FABRIC)
    if state["fabric_id"] != fabric:
        raise ValueError(ERROR)
    if state["not_after"] <= state["not_before"]:
        raise ValueError(ERROR)
    out = dict(state)
    out.update(state="in_fabric", stage="fabric", stages=list(STAGES[:3]))
    return out


def privilege(state, is_issuer=False):
    """Map the usage code to a role and refuse admin on a leaf."""
    if not isinstance(state, dict) or state.get("state") != "in_fabric":
        raise ValueError(ERROR)
    if not isinstance(is_issuer, bool):
        raise ValueError(ERROR)
    usage = state.get("key_usage")
    if not isinstance(usage, int) or isinstance(usage, bool) or usage not in ROLES:
        raise ValueError(ERROR)
    role = ROLES[usage]
    if role == "admin" and not is_issuer:
        role = "operate"
    out = dict(state)
    out.update(state="judged", stage="privilege", stages=list(STAGES[:4]), role=role, is_issuer=is_issuer)
    return out


def cert_digest(state):
    """Fold the canonical body into the digest the controller keeps."""
    if not isinstance(state, dict) or state.get("state") != "judged":
        raise ValueError(ERROR)
    return hashlib.sha256(canonical_body(state).encode("ascii")).hexdigest()


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage)]),
        "role": "",
        "digest": "",
        "tags": (),
        "fabric_id": 0,
    }


def run_case(document, fabric, root_subject, root_key, is_issuer=False):
    """Walk decode, chain, fabric, privilege and report."""
    try:
        decoded = decode_certificate(document)
    except ValueError:
        return _reject("decode", "malformed_certificate")
    try:
        chained = check_chain(decoded, root_subject, root_key)
    except ValueError:
        return _reject("chain", "chain_refused")
    try:
        placed = check_fabric(chained, fabric)
    except ValueError:
        return _reject("fabric", "fabric_refused")
    try:
        judged = privilege(placed, is_issuer)
    except ValueError:
        return _reject("privilege", "privilege_refused")
    return {
        "state": "accepted",
        "stage": "report",
        "reason": "",
        "stages": list(STAGES),
        "role": judged["role"],
        "digest": cert_digest(judged),
        "tags": tuple(judged["case_tags"]),
        "fabric_id": judged["fabric_id"],
        "node_id": judged["node_id"],
    }
