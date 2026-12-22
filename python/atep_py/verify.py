"""Top level verify(envelope, policy) returning the structured result of section 10."""
import hashlib

from . import cbor, identity
from . import envelope as E
from .core import Reject, Context, verify_signed
from . import srl as srlmod
from . import policy as pol
from .profiles import ProfileSet


def context_from_json(p):
    """Build a Context from the `policy` object of a verification vector."""
    recipient = identity.Identity(p["recipient_seeds"]) if p.get("recipient_seeds") else None
    known = {}
    for h in p.get("known_bundles", []):
        try:
            pub = identity.PublicIdentity(cbor.loads(bytes.fromhex(h)))
            known[pub.agent_id] = pub.bundle_value
        except Exception:
            pass
    revs = []
    for r in p.get("revocations", []):
        revs.append((identity.parse_agent_id(r["id"]), r["reason"], r["revoked_at"]))
    detached = bytes.fromhex(p["detached_payload_hex"]) if p.get("detached_payload_hex") else None
    ctx = Context(p["now"], p.get("max_skew_secs", 300), recipient, known,
                  set(bytes.fromhex(n) for n in p.get("seen_nonces", [])), revs, detached,
                  attestations=[bytes.fromhex(h) for h in p.get("attestations", [])])
    return ctx


def _active_profile(trust, profiles):
    """The installed profiles whose switch is `true` in the policy (section 17) as one profile that runs
    them in ascending order of their switch names, or None when none is on."""
    if isinstance(trust, dict):
        on = [pr for pr in profiles if trust.get(pr.switch) is True]
        if on:
            return ProfileSet(on)
    return None


def verify(data, ctx, trust=None, extra_attestations=(), srls=(), profiles=()):
    """Returns the ok result dict; raises Reject on failure. `profiles` are the installed profile
    objects (atep_py.profiles.Profile), for example (ATEP_N, ATEP_R); a profile acts only when the
    policy has its switch on, and several may be on at once."""
    profile = _active_profile(trust, profiles)
    ctx.profile = profile
    on_stale = (trust or {}).get("srl", {}).get("on_stale", "fail-closed")
    for raw in srls:
        try:
            srlmod.load_srl(raw, ctx, on_stale="fail-open")   # staleness is judged per lookup in step 9
        except Reject as r:
            # a configuration error, not a defect of the message (section 8, "Loading an SRL")
            raise Reject(9, "srl_load_failed", cause={"step": r.step, "error": r.error}, detail=r.detail)
    s = verify_signed(data, ctx)
    claims, cp, warnings, missing = [], None, [], []
    if trust is not None:
        claims, cp, warnings = pol.evaluate(s.signer, None, s, ctx, trust, extra_attestations, profile)
        installed = set(pr.switch for pr in profiles)
        missing = [n for n in pol.TrustPolicy(trust).switches if n not in installed]
    res = {
        "ok": True,
        "signer": identity.agent_id_text(s.signer),
        "content_type": s.content_type,
        "issued_at": s.issued_at,
        "expires_at": s.expires_at,
        "nonce_hex": s.nonce.hex(),
        "encrypted": s.encrypted,
        "claims": claims,
        "checkpoint": cp,
    }
    if warnings:
        res["warnings"] = warnings
    if getattr(s, "profile", None) is not None:
        res["profile"] = s.profile
    if profile is not None:
        res.update(profile.result_members(s))
    if trust is not None and missing:
        res["profile_not_implemented"] = missing
    res["payload_hex"] = s.payload_bytes.hex()
    return res


def verify_json(data, p, profiles=()):
    """Run verification with a vector `policy` object; never raises Reject."""
    try:
        ctx = context_from_json(p)
        return verify(data, ctx, p.get("trust"),
                      [bytes.fromhex(h) for h in p.get("attestations", [])],
                      [bytes.fromhex(h) for h in p.get("srls", [])], profiles)
    except Reject as r:
        return r.as_dict()
