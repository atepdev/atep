"""Step 9: trust policy evaluation, attestations, chain walking, ATEP-R command classes."""
import hashlib
from . import cbor, identity
from . import envelope as E
from .core import Reject, Context, verify_signed, _is_int
from . import srl as srlmod
from . import logs
from . import anchors

from .claims import (CLAIMS, ISSUER_AUTH, SUCCESSOR, MAX_LIFETIME, AUDIT_BACKED, expand_claim,
                     validate_attestation_payload, _bytes_n)


class AttInfo(object):
    pass


TRUST_MEMBERS = {"roots", "rules", "max_depth", "require_inclusion", "trusted_logs", "srl",
                 "follow_succession", "require_anchor"}


def _arr(v):
    if not isinstance(v, list):
        raise ValueError("not an array")
    return v


def _text(v):
    if not isinstance(v, str):
        raise ValueError("not text")
    return v


def _bool(v):
    if not isinstance(v, bool):
        raise ValueError("not a boolean")
    return v


class TrustPolicy(object):
    def __init__(self, d):
        self.raw = d
        if not isinstance(d, dict):
            raise Reject(9, "policy_invalid")
        self.switches = []                         # profile switches that are on (section 17)
        for k, v in d.items():
            if isinstance(k, str) and k.startswith("atep_") and k not in TRUST_MEMBERS:
                if not isinstance(v, bool):
                    raise Reject(9, "policy_invalid")
                if v:
                    self.switches.append(k)
            elif k not in TRUST_MEMBERS:
                raise Reject(9, "policy_invalid")  # an unknown member is a configuration error
        try:
            self.roots = [identity.parse_agent_id(_text(r)) for r in _arr(d.get("roots", []))]
            self.rules = []
            for r in _arr(d.get("rules", [])):
                if not isinstance(r, dict) or not set(r) <= {"claim", "root", "max_age_days"}:
                    raise ValueError("rule")
                root = identity.parse_agent_id(_text(r["root"])) if "root" in r else None
                age = r.get("max_age_days")
                if "max_age_days" in r and (not _is_int(age) or age < 0):
                    raise ValueError("max_age_days")
                self.rules.append({"claim": expand_claim(_text(r["claim"])), "root": root,
                                   "max_age_days": age})
            self.max_depth = d.get("max_depth", 5)
            if not _is_int(self.max_depth) or self.max_depth < 1:
                raise ValueError("max_depth")
            self.require_inclusion = _bool(d.get("require_inclusion", False))
            self.trusted_logs = [identity.parse_agent_id(_text(x)) for x in _arr(d.get("trusted_logs", []))]
            srl = d.get("srl", {})
            if not isinstance(srl, dict) or not set(srl) <= {"on_stale", "on_missing"}:
                raise ValueError("srl")
            self.on_stale = srl.get("on_stale", "fail-closed")
            self.on_missing = srl.get("on_missing", "fail-open")
            self.follow_succession = _bool(d.get("follow_succession", False))
            self.require_anchor = anchors.parse_require_anchor(d["require_anchor"]) \
                if "require_anchor" in d else []
        except (KeyError, ValueError, TypeError, AttributeError):
            raise Reject(9, "policy_invalid")
        if not isinstance(self.follow_succession, bool):
            raise Reject(9, "policy_invalid")
        if self.on_stale not in ("fail-closed", "fail-open") or self.on_missing not in ("fail-closed", "fail-open"):
            raise Reject(9, "policy_invalid")


POOL_CAP = 256
POOL_NEST_MAX = 8


class Evaluation(object):
    """State for one step 9 evaluation."""

    def __init__(self, signer, outer, inner, ctx, trust, pool_extra, profile=None):
        self.signer = signer
        self.ctx = ctx.derive(check_replay=False, recipient=None, detached_payload=None,
                              profile=None, ignore_expiry=False)
        self.profile = profile
        self.trust = trust
        self.receiver = ctx.recipient.agent_id if ctx.recipient is not None else None
        self.cache = {}
        self.checkpoints = []
        self.pool = []
        self.trace = []
        seen = set()

        def add(v, level):
            # Every entry counts toward the cap of 256 (attestation or not), deduplicated by
            # the SHA-256 of its encoding; nested entries follow their parent (depth first).
            if len(self.pool) >= POOL_CAP:
                return
            try:
                k = hashlib.sha256(cbor.dumps(v)).digest()
            except Exception:
                return
            if k in seen:
                return
            seen.add(k)
            self.pool.append(v)
            if level >= POOL_NEST_MAX:
                return
            if isinstance(v, cbor.Tag) and v.tag == 98 and isinstance(v.value, list) \
                    and len(v.value) == 4 and isinstance(v.value[1], dict):
                nested = v.value[1].get(E.U_ATTS)
                if isinstance(nested, list):
                    for n in nested:
                        add(n, level + 1)
        top = inner.unprot.get(E.U_ATTS, [])
        if isinstance(top, list):
            for v in top:
                add(v, 0)
        for raw in pool_extra:
            try:
                v = cbor.loads(raw)
            except cbor.CborError:
                continue
            add(v, 0)

    # -- helpers --

    @staticmethod
    def peek(v):
        """(subject, claim) from the payload of a pooled envelope, or None."""
        try:
            payload = v.value[2]
            if not isinstance(payload, bytes):
                return None
            p = cbor.loads(payload)
            if isinstance(p, dict):
                return p.get("subject"), p.get("claim")
        except Exception:
            pass
        return None

    def candidates(self, subject, claim):
        out = []
        for v in self.pool:
            if not (isinstance(v, cbor.Tag) and v.tag == 98 and isinstance(v.value, list)
                    and len(v.value) == 4):
                continue
            pk = self.peek(v)
            if pk is not None and pk[0] == subject and pk[1] == claim:
                out.append(v)
        return out

    def verify_attestation(self, v, srl_mode, ignore_expiry):
        """Envelope steps 1-8, schema, issuer, lifetime, SRL, inclusion. Returns (AttInfo, warnings)."""
        key = (cbor.dumps(v), ignore_expiry)
        if key in self.cache:
            info = self.cache[key]
        else:
            ctx = self.ctx.derive(ignore_expiry=ignore_expiry)
            try:
                s = verify_signed(v, ctx, allow_encrypted=False)
            except Reject as r:
                raise Reject(9, "attestation_invalid", cause={"step": r.step, "error": r.error})
            if s.content_type != E.CT_ATTESTATION:
                raise Reject(9, "attestation_schema_invalid", detail="content type")
            try:
                p = cbor.loads(s.payload_bytes)
            except cbor.CborError:
                raise Reject(9, "attestation_schema_invalid", detail="payload not CBOR")
            validate_attestation_payload(p)
            if self.profile is not None and not self.profile.check_attestation(p):
                raise Reject(9, "attestation_schema_invalid", detail="profile data check")
            if p["issuer"] != s.signer:
                raise Reject(9, "attestation_issuer_mismatch")
            if s.expires_at - s.issued_at > MAX_LIFETIME:
                raise Reject(9, "attestation_lifetime_exceeded")
            info = AttInfo()
            info.value = v
            info.signed = s
            info.payload = p
            info.id = p["id"]
            info.claim = p["claim"]
            info.subject = p["subject"]
            info.issuer = p["issuer"]
            info.issued_at = s.issued_at
            info.expires_at = s.expires_at
            self.cache[key] = info
        warnings = []
        self.check_srl(info, srl_mode, warnings)
        if self.trust.require_inclusion:
            cp = logs.check_inclusion(v, self.ctx, set(self.trust.trusted_logs))
            self.checkpoints.append(cp)
        return info, warnings

    def check_srl(self, info, srl_mode, warnings):
        on_stale, on_missing = srl_mode
        entry = self.ctx.srl_cache.get(info.issuer)
        who = identity.agent_id_text(info.issuer)
        if entry is None:
            if on_missing == "fail-closed":
                raise Reject(9, "srl_unavailable")
            w = "no SRL cached for issuer %s; revocation status unknown" % who
            if w not in warnings:
                warnings.append(w)
            self.trace.append(w)
            return
        if self.ctx.now >= entry["next_update"]:
            if on_stale == "fail-closed":
                raise Reject(9, "srl_stale")
            w = srlmod.stale_warning(info.issuer, entry["next_update"])
            if w not in warnings:
                warnings.append(w)
            self.trace.append(w)
        if info.id in entry["attestation_ids"]:
            raise Reject(9, "attestation_revoked")

    # -- chain --

    def authorize(self, issuer, needed, roots, chain, visited, srl_mode, ignore_expiry):
        """issuer must be authorized for every claim in `needed`.
        Returns (chain extension list of AttInfo, terminal root bytes, warnings)."""
        if issuer in roots:
            return [], issuer, []
        cands = self.candidates(issuer, ISSUER_AUTH)
        if not cands:
            raise Reject(9, "chain_broken")
        first_err = None
        for v in cands:
            try:
                info, warns = self.verify_attestation(v, srl_mode, ignore_expiry)
                if not set(needed) <= set(info.payload["data"]["claims"]):
                    raise Reject(9, "issuer_not_authorized")
                if info.issuer in visited or info.issuer == issuer:
                    raise Reject(9, "chain_cycle")
                if len(chain) + 1 > self.trust.max_depth:
                    raise Reject(9, "chain_depth_exceeded")
                ext, root, w2 = self.authorize(info.issuer, set(needed) | {ISSUER_AUTH}, roots,
                                               chain + [info], visited | {info.issuer},
                                               srl_mode, ignore_expiry)
                for w in w2:
                    if w not in warns:
                        warns.append(w)
                return [info] + ext, root, warns
            except Reject as r:
                if first_err is None:
                    first_err = r
        raise first_err

    def satisfy(self, claim, rule_root, max_age_days, srl_mode, ignore_expiry, data_check=None):
        """Satisfy one requirement. Returns a claim result dict plus warnings."""
        # section 7: a rule may only name a root of the root set, judged before its candidates are looked at
        if rule_root is not None and rule_root not in self.trust.roots:
            raise Reject(9, "policy_invalid")
        cands = self.candidates(self.signer, claim)
        if not cands:
            if self.trust.follow_succession:
                return self.satisfy_by_succession(claim, rule_root, max_age_days, srl_mode,
                                                  ignore_expiry, data_check)
            raise Reject(9, "claim_missing")
        roots = [rule_root] if rule_root is not None else list(self.trust.roots)
        first_err = None
        start = len(self.trace)
        for v in cands:
            try:
                info, warns = self.verify_attestation(v, srl_mode, ignore_expiry)
                if max_age_days is not None and self.ctx.now - info.issued_at > max_age_days * 86400:
                    raise Reject(9, "claim_too_old")
                if data_check is not None and not data_check(info.payload["data"]):
                    raise Reject(9, "claim_data_mismatch")
                ext, root, w2 = self.authorize(info.issuer, {claim}, roots, [info],
                                               {info.issuer}, srl_mode, ignore_expiry)
                for w in w2:
                    if w not in warns:
                        warns.append(w)
                chain = [info] + ext
                # warnings met by attempts that failed stay (spec section 8)
                warns = []
                for w in self.trace[start:]:
                    if w not in warns:
                        warns.append(w)
                res = {
                    "claim": claim,
                    "issuer": identity.agent_id_text(info.issuer),
                    "root": identity.agent_id_text(root),
                    "expires_at": min(a.expires_at for a in chain),
                    "chain": [{"id": a.id.hex(), "claim": a.claim,
                               "subject": identity.agent_id_text(a.subject),
                               "issuer": identity.agent_id_text(a.issuer),
                               "issued_at": a.issued_at, "expires_at": a.expires_at} for a in chain],
                }
                return res, warns
            except Reject as r:
                if first_err is None:
                    first_err = r
        raise first_err


    def satisfy_by_succession(self, claim, rule_root, max_age_days, srl_mode, ignore_expiry, data_check):
        """One hop of succession (section 7). Fails with claim_missing when no pair passes."""
        roots = [rule_root] if rule_root is not None else list(self.trust.roots)
        warnings = []

        def note(ws):
            for w in ws:
                if w not in warnings:
                    warnings.append(w)
        for sv in self.candidates(self.signer, SUCCESSOR):
            try:
                sinfo, sw = self.verify_attestation(sv, srl_mode, ignore_expiry)
            except Reject as r:
                continue
            note(sw)
            old = sinfo.issuer
            for cv in self.candidates(old, claim):
                try:
                    info, cw = self.verify_attestation(cv, srl_mode, ignore_expiry)
                    note(cw)
                    if max_age_days is not None and self.ctx.now - info.issued_at > max_age_days * 86400:
                        continue
                    if data_check is not None and not data_check(info.payload["data"]):
                        continue
                    ext, root, aw = self.authorize(info.issuer, {claim}, roots, [info, sinfo],
                                                   {info.issuer}, srl_mode, ignore_expiry)
                except Reject as r:
                    continue
                note(aw)
                chain = [info, sinfo] + ext
                res = {
                    "claim": claim,
                    "issuer": identity.agent_id_text(info.issuer),
                    "root": identity.agent_id_text(root),
                    "expires_at": min(a.expires_at for a in chain),
                    "chain": [self.link(a) for a in chain],
                }
                return res, warnings
        raise Reject(9, "claim_missing")

    @staticmethod
    def link(a):
        return {"id": a.id.hex(), "claim": a.claim, "subject": identity.agent_id_text(a.subject),
                "issuer": identity.agent_id_text(a.issuer), "issued_at": a.issued_at,
                "expires_at": a.expires_at}


def _satisfy_requirement(ev, req):
    """A requirement of a profile: its alternatives, with its own SRL behavior and expiry rule."""
    best = None
    best_n = -1
    best_err = None
    srl_err = None
    for alt in req.alternatives:
        got = []
        gw = []
        err = None
        for claim, chk in alt:
            try:
                res, ws = ev.satisfy(claim, None, None, req.srl_mode, req.ignore_expiry, chk)
            except Reject as r:
                err = r
                break
            got.append(res)
            for w in ws:
                if w not in gw:
                    gw.append(w)
        if err is None:
            return got, gw
        if srl_err is None and err.error in ("srl_stale", "srl_unavailable"):
            srl_err = err
        if len(got) > best_n:
            best_n = len(got)
            best_err = err
    # A stale or missing revocation list outranks the furthest alternative.
    raise srl_err if srl_err is not None else best_err


def evaluate(signer_id, outer, inner, ctx, trust_dict, extra_attestations, profile=None):
    """Returns (claims, checkpoint or None, warnings)."""
    trust = TrustPolicy(trust_dict)
    if trust.require_anchor:
        # Draft 05 section 7: rules cannot be evaluated here, so fail closed before any other rule
        raise Reject(9, "anchor_not_supported")
    ev = Evaluation(signer_id, outer, inner, ctx, trust, extra_attestations, profile)
    claims = []
    warnings = []

    def merge(ws):
        for w in ws:
            if w not in warnings:
                warnings.append(w)

    base_mode = (trust.on_stale, trust.on_missing)
    for rule in trust.rules:
        res, ws = ev.satisfy(rule["claim"], rule["root"], rule["max_age_days"], base_mode, False)
        claims.append(res)
        merge(ws)
    if profile is not None:
        for req in profile.requirements(inner, ev.receiver):
            got, ws = _satisfy_requirement(ev, req)
            claims.extend(got)
            merge(ws)
    cp = None
    for c in ev.checkpoints:
        if cp is None or c["timestamp"] > cp["timestamp"]:
            cp = c
    return claims, cp, warnings
