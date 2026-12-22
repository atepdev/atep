"""Domain records and the binding check (spec section 4 "Domain records", section 7 "Checking a domain binding").

Pure functions over what a fetcher answered, or over a fetcher the caller supplies; there is no network code.
`check_binding(fixture)` takes the fixture format of the `domain-binding` vectors and `check_bundle_fetch(fixture)`
that of the ones with `check: "bundle-fetch"` ("Fetching a listed bundle", section 4)."""
import hashlib
import json
import re

from . import cbor, identity
from .admission import valid_endpoint_url

MAX_DOC_BYTES = 65536
MAX_BUNDLE_BYTES = 8192
MAX_AGENTS = 1024
MAX_TXT_OCTETS = 1024
MAX_TXT_RECORDS = 16
_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?")


def valid_domain(d):
    if not (isinstance(d, str) and 1 <= len(d) <= 253):
        return False
    return all(len(l) <= 63 and _LABEL.fullmatch(l) for l in d.split("."))


def _no_repeat(pairs):
    # A member name that appears twice in one object (compared after
    # unescaping) makes the document invalid, at any depth.
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("repeated member name")
        out[k] = v
    return out


def _agent(text):
    try:
        return identity.parse_agent_id(text)
    except (ValueError, AttributeError):
        return None


def _no_constant(c):
    raise ValueError(c)


def _body_text(ans):
    f = ans.get("body_filler")
    if f is not None:
        fill_n = f["total_bytes"] - len(f["prefix"].encode("utf-8")) - len(f["suffix"].encode("utf-8"))
        return f["prefix"] + f["fill"] * (fill_n // max(len(f["fill"].encode("utf-8")), 1)) + f["suffix"]
    return ans.get("body", "")


def well_known_state(domain, agent_id, ans):
    """State of the well-known source from the fetcher's answer (None: the document does not exist)."""
    return _read_well_known(domain, agent_id, ans)[0]


def _read_well_known(domain, agent_id, ans):
    """(state, document); the document is None unless it was read and is valid."""
    if ans is None:
        return "absent", None
    if "unavailable" in ans:
        return "unavailable", None
    status = ans.get("status")
    if status == 429 or (isinstance(status, int) and 500 <= status <= 599):
        return "unavailable", None
    if status in (404, 410):
        return "absent", None
    if status != 200:
        return "invalid", None
    if not str(ans.get("final_url")).startswith("https://%s/" % domain):
        return "invalid", None
    ct = ans.get("content_type")
    if not isinstance(ct, str) or ct.split(";", 1)[0].strip().lower() != "application/json":
        return "invalid", None
    body = _body_text(ans)
    raw = body.encode("utf-8")
    if len(raw) > MAX_DOC_BYTES:
        return "invalid", None
    try:
        doc = json.loads(raw.decode("utf-8"), parse_constant=_no_constant,
                         object_pairs_hook=_no_repeat)
    except ValueError:
        return "invalid", None
    if not isinstance(doc, dict):
        return "invalid", None
    v = doc.get("version")
    if not (isinstance(v, int) and not isinstance(v, bool) and v == 1):
        return "invalid", None
    agents = doc.get("agents")
    if not isinstance(agents, list):
        return "invalid", None
    if "domain" in doc and doc["domain"] != domain:
        return "invalid", None
    want = _agent(agent_id)
    for e in agents[:MAX_AGENTS]:
        if isinstance(e, str) and want is not None and _agent(e) == want:
            return "listed", doc
    return "not-listed", doc


def txt_record_text(rec):
    return "".join(rec) if isinstance(rec, list) else rec


def txt_authorized_set(records):
    """(counting records exist, set of Agent IDs) from the TXT record texts."""
    counted = False
    ids = set()
    for rec in records[:MAX_TXT_RECORDS]:   # exactly the first 16, counting or not (section 4)
        t = txt_record_text(rec)
        if not isinstance(t, str) or any(ord(c) > 127 for c in t) or len(t) > MAX_TXT_OCTETS:
            continue
        if not (t.startswith("v=atep1") and (len(t) == 7 or t[7] == " ")):
            continue
        counted = True
        for term in t[7:].split(" "):
            if term.startswith("id="):
                a = _agent(term[3:])
                if a is not None:
                    ids.add(a)
    return counted, ids


def dns_state(agent_id, ans, require_dnssec=False):
    if ans is None:
        return "absent"
    if "unavailable" in ans:
        return "unavailable"
    counted, ids = txt_authorized_set(ans.get("records") or [])
    if not counted:
        return "absent"
    if require_dnssec and not ans.get("dnssec_validated"):
        return "invalid"            # Draft 09 decision: refused answer that has something to count
    want = _agent(agent_id)
    return "listed" if want is not None and want in ids else "not-listed"


def outcome(a, b, require_both=False):
    """Section 7, 'Checking a domain binding', step 3, with a the well-known state and b the DNS state."""
    if require_both:
        if a == b == "listed":
            return "bound"
        if a in ("absent", "invalid", "not-listed") or b in ("absent", "invalid", "not-listed"):
            return "not-bound"
        return "indeterminate"
    if (a == "listed" and b != "not-listed") or (b == "listed" and a != "not-listed"):
        return "bound"
    if "listed" in (a, b):
        return "not-bound"          # one lists, the other is valid and omits the Agent ID
    if "unavailable" in (a, b):
        return "indeterminate"
    return "not-bound"


def check_binding(fixture):
    domain = fixture["domain"]
    opts = fixture.get("options", {})
    if not valid_domain(domain):
        return {"well_known": "not-read", "dns": "not-read", "outcome": "not-bound",
                "queried": {"well_known": [], "txt": []}}
    name = "_atep." + domain
    a = well_known_state(domain, fixture["agent_id"], fixture.get("well_known", {}).get(domain))
    b = dns_state(fixture["agent_id"], fixture.get("txt", {}).get(name), bool(opts.get("require_dnssec")))
    return {"well_known": a, "dns": b, "outcome": outcome(a, b, bool(opts.get("require_both"))),
            "queried": {"well_known": [domain], "txt": [name]}}


def listed_bundle_url(domain, agent_id, ans):
    """The `bundle-urls` address that counts for `agent_id` in the answer for the well-known document of
    `domain`, or None (section 4, "Fetching a listed bundle")."""
    if not valid_domain(domain):
        return None
    state, doc = _read_well_known(domain, agent_id, ans)
    if state != "listed":       # not read, invalid, or the Agent ID is not an entry read from `agents`
        return None
    urls = doc.get("bundle-urls")
    if not isinstance(urls, dict):
        return None
    want = _agent(agent_id)
    values = [v for k, v in urls.items() if _agent(k) == want]
    if len(values) != 1:        # none, or two names for one Agent ID: neither counts
        return None
    return values[0] if valid_endpoint_url(values[0]) else None


def fetch_listed_bundle(url, agent_id, fetch):
    """The key bundle bytes of `agent_id` from `url`, or None if the fetch gave no acceptable answer.

    `fetch(url)` is supplied by the caller and answers one `GET`: None (nothing there),
    `{"unavailable": reason}`, or `{"status": int, "body": bytes}` with the status of the first response. It
    is the fetcher's duty to follow no redirect, to refuse non-public addresses, to send no cookies,
    credentials or `Referer`, and to stop reading after MAX_BUNDLE_BYTES + 1 octets. An OSError it raises
    counts as a failed fetch."""
    want = _agent(agent_id)
    if want is None or not valid_endpoint_url(url):
        return None
    try:
        ans = fetch(url)
    except OSError:
        return None
    if ans is None or "unavailable" in ans or ans.get("status") != 200:
        return None
    body = ans.get("body")
    if not isinstance(body, bytes) or len(body) > MAX_BUNDLE_BYTES:
        return None
    if hashlib.sha256(body).digest() != want:
        return None
    try:                        # the response is the deterministic CBOR key bundle and nothing else
        identity.parse_bundle_value(cbor.loads(body))
    except (cbor.CborError, identity.BundleError):
        return None
    return body


def check_bundle_fetch(fixture):
    """The domain check for `fixture["agent_id"]`, then the fetch of the bundle listed for it, if one counts.
    The fetch never changes the outcome of the check."""
    domain = fixture["domain"]
    agent_id = fixture["agent_id"]
    answers = fixture.get("bundles", {})
    queried = []

    def fetch(url):
        queried.append(url)
        ans = answers.get(url)
        if ans is None or "body_hex" not in ans:
            return ans
        return {"status": ans.get("status"), "body": bytes.fromhex(ans["body_hex"])}

    result = check_binding(fixture)
    url = listed_bundle_url(domain, agent_id, fixture.get("well_known", {}).get(domain))
    bundle = None if url is None else fetch_listed_bundle(url, agent_id, fetch)
    return {"outcome": result["outcome"], "bundle_url": url, "bundle_fetched": bundle is not None,
            "queried_bundles": queried}
