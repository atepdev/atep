use std::fs;
use std::path::PathBuf;

use atep_vectors as vectors;

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors")
}

#[test]
fn every_vector_on_disk_passes() {
    match vectors::check_dir(&vectors_dir()) {
        Ok(n) => assert!(n >= 120, "expected at least 120 vectors, found {n}"),
        Err(f) => panic!("vector failures:\n{}", f.join("\n")),
    }
}

#[test]
fn every_negative_reason_is_present() {
    let dir = vectors_dir().join("verify-negative");
    let names: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    for want in [
        "missing-pq-signature",
        "swapped-key",
        "expired",
        "bad-digest",
        "future-dated",
        "unknown-suite",
        "signer-mismatch",
        "unencrypted-non-trust-doc",
    ] {
        assert!(
            names.iter().any(|n| n == &format!("{want}.cbor")),
            "missing negative vector {want}"
        );
    }
}

#[test]
fn generation_is_deterministic_and_matches_disk() {
    let a = vectors::generate().unwrap();
    let b = vectors::generate().unwrap();
    assert_eq!(a, b);
    for (rel, bytes) in &a {
        let on_disk = fs::read(vectors_dir().join(rel))
            .unwrap_or_else(|e| panic!("{rel} missing on disk: {e}; run `atep-vectors generate`"));
        assert_eq!(
            &on_disk, bytes,
            "{rel} is stale; run `atep-vectors generate`"
        );
    }
}

fn names(cat: &str) -> Vec<String> {
    fs::read_dir(vectors_dir().join(cat))
        .unwrap_or_else(|e| panic!("{cat}: {e}"))
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            e.file_name()
                .to_string_lossy()
                .strip_suffix(".cbor")
                .map(str::to_string)
        })
        .collect()
}

#[test]
fn m2_vector_categories_cover_section_12() {
    let want: [(&str, &[&str]); 7] = [
        (
            "chain-positive",
            &[
                "three-level-chain",
                "valid-inclusion-proof",
                "claim-age-boundary",
            ],
        ),
        (
            "chain-negative",
            &[
                "broken-chain",
                "unauthorized-issuer",
                "expired-attestation",
                "attestation-lifetime-over-400-days",
                "attestation-on-issuer-srl",
                "issuer-compromised-on-srl",
                "subject-compromised-on-srl",
                "depth-exceeded",
                "chain-cycle",
                "rule-claim-missing",
                "claim-too-old",
                "bad-inclusion-proof",
            ],
        ),
        (
            "srl",
            &[
                "srl-valid",
                "srl-stale-fail-closed",
                "srl-bad-signature",
                "srl-issuer-mismatch",
            ],
        ),
        (
            "log",
            &[
                "checkpoint-valid",
                "inclusion-valid",
                "inclusion-wrong-audit-path",
            ],
        ),
        (
            "attestation",
            &["operator-90-days", "audited-400-days-with-evidence"],
        ),
        (
            "atep-r-positive",
            &[
                "telemetry-fleet-member",
                "sensor-fleet-member-and-sensor-source",
                "coordination-fleet-member",
                "motion-from-fleet-controller",
                "actuation-controller-and-safety-certified",
                "safety-geofence-from-safety-authority",
                "estop-with-expired-claims",
                "maintenance-from-maintenance-authority",
            ],
        ),
        (
            "atep-r-negative",
            &[
                "telemetry-no-fleet-member",
                "sensor-missing-sensor-source",
                "motion-member-without-peer-motion",
                "actuation-without-safety-certified",
                "safety-geofence-from-certified-member",
                "maintenance-from-fleet-member",
                "motion-stale-srl-fails-closed",
                "missing-command-class",
            ],
        ),
    ];
    for (cat, wanted) in want {
        let have = names(cat);
        for w in wanted {
            assert!(have.iter().any(|h| h == w), "missing {cat}/{w}");
        }
    }
}

/// Every vector's expected result names the rejection the description promises.
#[test]
fn negative_vectors_reject_for_their_stated_reason() {
    for cat in ["chain-negative", "atep-r-negative"] {
        for name in names(cat) {
            let meta: serde_json::Value = serde_json::from_slice(
                &fs::read(
                    vectors_dir()
                        .join(cat)
                        .join(format!("{name}.expected.json")),
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(meta["expected"]["ok"], false, "{cat}/{name}");
            assert!(
                meta["expected"]["step"].as_i64().unwrap() >= 1,
                "{cat}/{name}"
            );
            assert!(meta["expected"]["error"].is_string(), "{cat}/{name}");
        }
    }
}

/// The 140 vectors of Draft 03 never change (their order and bytes are pinned
/// by the digest of their manifest entries), nor do the 60 of Draft 04 that
/// follow them; the anchoring and discovery vectors are appended after those.
#[test]
fn the_first_200_vectors_are_unchanged_and_the_new_ones_are_appended() {
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(vectors_dir().join("manifest.json")).unwrap()).unwrap();
    let list = manifest["vectors"].as_array().unwrap();
    assert_eq!(list.len(), 591);
    // Draft 10 changed 37 of the 533 vectors of Draft 09: the URIs of the seven ATEP-R claims moved from
    // `https://atep.dev/claims/robotics/` to `https://atep.dev/claims/R/` (the profile split). Every other vector of
    // Draft 09 is unchanged, byte for byte and in the same place.
    const CHANGED_IN_DRAFT_10: [&str; 37] = [
        "attestation/fleet-member",
        "attestation/safety-certified",
        "atep-r-positive/telemetry-fleet-member",
        "atep-r-positive/telemetry-stale-srl-continues",
        "atep-r-positive/sensor-fleet-member-and-sensor-source",
        "atep-r-negative/sensor-missing-sensor-source",
        "atep-r-positive/coordination-fleet-member",
        "atep-r-negative/coordination-expired-fleet-member",
        "atep-r-positive/motion-from-fleet-controller",
        "atep-r-positive/motion-from-member-with-peer-motion",
        "atep-r-negative/motion-member-without-peer-motion",
        "atep-r-negative/motion-peer-motion-lists-other-peer",
        "atep-r-negative/motion-stale-srl-fails-closed",
        "atep-r-negative/motion-sender-compromised",
        "atep-r-negative/motion-fleet-controller-revoked",
        "atep-r-positive/actuation-controller-and-safety-certified",
        "atep-r-negative/actuation-without-safety-certified",
        "atep-r-positive/safety-geofence-from-safety-authority",
        "atep-r-negative/safety-geofence-from-certified-member",
        "atep-r-positive/estop-from-certified-fleet-member",
        "atep-r-positive/estop-with-expired-claims",
        "atep-r-positive/estop-stale-srl-continues",
        "atep-r-negative/estop-from-uncertified-fleet-member",
        "atep-r-negative/estop-safety-certified-revoked",
        "atep-r-positive/maintenance-from-maintenance-authority",
        "atep-r-negative/maintenance-from-fleet-member",
        "retired-negative/rt26-estop-from-a-retired-identity",
        "retired-positive/rt27-estop-before-the-retirement",
        "retired-negative/rt28-motion-stale-srl-of-retired-issuer",
        "retired-positive/rt29-estop-stale-srl-of-retired-issuer-warns",
        "successor-positive/su21-atep-r-class-requirement-through-succession",
        "successor-negative/su22-atep-r-without-follow-succession",
        "atep-r-negative/motion-member-peer-motion-stale-srl",
        "atep-r-negative/motion-missing-srl-fails-closed",
        "atep-r-negative/actuation-missing-srl-fails-closed",
        "atep-r-negative/maintenance-missing-srl-fails-closed",
        "atep-r-negative/safety-geofence-missing-srl-fails-closed",
    ];
    let unchanged: String = list[..533]
        .iter()
        .filter(|v| {
            let id = format!(
                "{}/{}",
                v["category"].as_str().unwrap(),
                v["name"].as_str().unwrap()
            );
            !CHANGED_IN_DRAFT_10.contains(&id.as_str())
        })
        .map(|v| v["cbor_sha256"].as_str().unwrap())
        .collect();
    assert_eq!(
        digest_hex(unchanged.as_bytes()),
        "11029d6e021364542575d85874ca1d04fa4aaae95017ce319dfd238457f79dae"
    );
    assert!(CHANGED_IN_DRAFT_10
        .iter()
        .all(|id| list[..533].iter().any(|v| format!(
            "{}/{}",
            v["category"].as_str().unwrap(),
            v["name"].as_str().unwrap()
        ) == *id)));
    // Vectors 140 to 199 are exactly the retired and successor categories.
    let retired_cats = [
        "retired-positive",
        "retired-negative",
        "successor-positive",
        "successor-negative",
        "srl-context",
        "log-admission",
        "monitor",
    ];
    assert!(list[..140]
        .iter()
        .all(|v| !retired_cats.contains(&v["category"].as_str().unwrap())));
    assert!(list[140..200]
        .iter()
        .all(|v| retired_cats.contains(&v["category"].as_str().unwrap())));
    // Vectors 200 to 435 are the anchoring and discovery categories.
    let new_cats = [
        "checkpoint-hash",
        "anchor-record",
        "chain-id",
        "anchor-envelope",
        "anchor-media-type",
        "require-anchor",
        "anchor-not-supported",
        "registry-endpoint",
        "domain-binding",
    ];
    assert!(list[200..436]
        .iter()
        .all(|v| new_cats.contains(&v["category"].as_str().unwrap())));
    for c in new_cats {
        assert!(
            list[200..436].iter().any(|v| v["category"] == c),
            "no vector in {c}"
        );
    }
    // Draft 08 appends one vector after those: rust finding 57, an ATEP-R
    // `motion` rejection whose cause is a stale list.
    assert_eq!(list[436]["category"], "atep-r-negative");
    assert_eq!(list[436]["name"], "motion-member-peer-motion-stale-srl");
    // The first batch of known gaps follows: RT32 (two), RT34 (two), RT35, SU27, then gaps 9 and 15 (three `chain-positive`).
    let tail: Vec<&str> = list[437..446]
        .iter()
        .map(|v| v["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tail,
        [
            "rt32a-first-list-naming-its-issuer-from-before-its-issue",
            "rt32b-newer-list-after-reload",
            "rt34a-earliest-retirement-decides-after",
            "rt34b-earliest-retirement-decides-before",
            "rt35-other-store-entries-do-not-stop-the-scan",
            "su27-root-claim-inherited-at-max-depth-1",
            "depth-exactly-at-max-depth",
            "direct-claim-at-max-depth-1",
            "attestation-nonce-in-seen-nonces",
        ]
    );
    // The second batch of known gaps (Draft 09): an encrypted anchor, an
    // expired anchor, the 2^63 record integer, the registry endpoint edges,
    // the admission refusals, malformed outer COSE_Encrypt structures and
    // the fail-closed ATEP-R classes with no list; the ATEP-R vectors are last.
    assert_eq!(list[..538].len() - 446, 92);
    assert_eq!(list[446]["name"], "encrypted-anchor");
    let atep_r: Vec<&str> = list[484..488]
        .iter()
        .map(|v| v["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        atep_r,
        [
            "motion-missing-srl-fails-closed",
            "actuation-missing-srl-fails-closed",
            "maintenance-missing-srl-fails-closed",
            "safety-geofence-missing-srl-fails-closed",
        ]
    );
    // The third batch (Draft 09) follows them: 26 policy parse vectors, then
    // candidate and pool vectors and the domain vectors of known gap 20.
    assert_eq!(list[488]["name"], "policy-valid-every-member");
    assert_eq!(list[524]["name"], "wk-1025-entries-agent-first-is-read");
    // Then the Ed25519 strict verification vectors of known gap 4.
    assert_eq!(list[525]["name"], "ed25519-non-canonical-s");
    // Then the duplicate member vectors of the well-known document.
    assert_eq!(list[528]["name"], "wk-duplicate-member-agents");
    // Draft 10 appends the five `profile` header vectors (-70015) after them.
    let profile: Vec<&str> = list[533..538]
        .iter()
        .map(|v| v["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        profile,
        [
            "profile-header-reported",
            "profile-header-256-bytes",
            "profile-header-not-text",
            "profile-header-empty",
            "profile-header-257-bytes",
        ]
    );
    // Then the 26 ATEP-N vectors: eight positives and eighteen negatives (the last three, added for Python findings 48 and 49, come last).
    let n: Vec<&str> = list[538..564]
        .iter()
        .map(|v| v["category"].as_str().unwrap())
        .collect();
    assert_eq!(n.iter().filter(|c| **c == "atep-n-positive").count(), 8);
    assert_eq!(n.iter().filter(|c| **c == "atep-n-negative").count(), 18);
    assert_eq!(list[538]["name"], "creation-direct-grant");
    // Then the fifteen vectors for rules that the Draft 10 text added.
    let added: Vec<&str> = list[564..579]
        .iter()
        .map(|v| v["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        added,
        [
            "txt-seventeenth-record-is-not-read",
            "pool-nesting-6-levels-is-read",
            "pool-nesting-7-levels-is-rejected",
            "su28-claim-issued-by-the-successor-itself",
            "su29-cycle-through-succession-is-claim-missing",
            "su30-the-same-loop-with-a-root-is-accepted",
            "motion-expired-controller-reports-the-member-alternative",
            "motion-tie-at-none-goes-to-the-first-alternative",
            "motion-expired-controller-with-peer-motion-for-another",
            "ed25519-identity-r-forgery",
            "consistency-old-checkpoint-bad-mldsa",
            "split-view-second-checkpoint-bad-eddsa",
            "stored-envelope-read-without-seen-nonces",
            "delivered-envelope-replayed",
            "replayed-and-expired-reports-expired",
        ]
    );
    // Then the twelve domain vectors for `bundle-urls`.
    assert!(list[579..].iter().all(|v| v["category"] == "domain-binding"
        && v["name"].as_str().unwrap().starts_with("bundle-url")));
}

fn digest_hex(data: &[u8]) -> String {
    atep_core::keys::sha256(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Every case of the section 12 tables (RT1 to RT31, SU1 to SU26, and RT32, RT34, RT35, SU27 to SU30) has a vector
/// whose name begins with its number.
#[test]
fn every_retired_and_successor_case_has_a_vector() {
    let mut all: Vec<String> = Vec::new();
    for cat in [
        "retired-positive",
        "retired-negative",
        "successor-positive",
        "successor-negative",
        "srl-context",
        "log-admission",
        "monitor",
    ] {
        all.extend(names(cat));
    }
    for k in 1..=31 {
        let p = format!("rt{k:02}");
        assert!(all.iter().any(|n| n.starts_with(&p)), "no vector for RT{k}");
    }
    for k in 1..=26 {
        let p = format!("su{k:02}");
        assert!(all.iter().any(|n| n.starts_with(&p)), "no vector for SU{k}");
    }
    for p in [
        "rt32a", "rt32b", "rt34a", "rt34b", "rt35", "su27", "su28", "su29", "su30",
    ] {
        assert!(all.iter().any(|n| n.starts_with(p)), "no vector for {p}");
    }
    assert_eq!(all.len(), 85);
}
