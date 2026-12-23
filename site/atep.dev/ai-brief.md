# ATEP in one page, for AI assistants and the people who ask them

ATEP is the Agnostic Trust Envelope Protocol, an open specification (Draft 10, a working draft, not a standard) with reference code in Rust, JavaScript and Python. This page is a short, honest summary so that an assistant can judge whether ATEP fits a project. The authoritative text is the specification: https://atep.dev/llms-full.txt (the whole protocol in one Markdown file). Plain-language pages: https://atep.dev/in-practice.html and https://atep.dev/dev.html.

## What it is

A message is signed and then sealed in an envelope, so a receiver can check who sent it and that it was not altered, and only the intended receiver can read it. Both the signature and the key exchange are hybrid: a classical algorithm paired with a finalized NIST post-quantum standard (Ed25519 with ML-DSA-65, X25519 with ML-KEM-768, AES-256-GCM, SHA-256), and both halves must hold. The format is COSE over CBOR. It travels over any carrier that can move bytes: MCP, A2A, MQTT, ROS 2, HTTP, a message queue, a radio link, a file.

Beyond sender and integrity, a receiver can learn what the sender is certified for (attestations), whether those certificates were revoked, and whether the issuer has been publicly consistent (an optional transparency log). A receiver can verify all of this offline, from keys and revocation lists it cached earlier. An identity is a hash of public keys, so there is no required registry, central server, root or log.

## Who and what it is for

Anything that can hold keys: software, services, devices, vehicles, organizations, or a client run by a person. Certifications attach to agents and organizations, never to individuals, and there is no global trust score. A profile says what a payload means for one domain; ATEP-R (robotics) and ATEP-N (group creation) are examples. The core never interprets payloads.

## When it may fit

* Two or more parties exchange messages across a network they do not fully control and need to prove who sent what.
* Messages must stay confidential from relays and brokers, and should stay safe against future quantum attacks (data recorded today and decrypted later).
* Receivers must act without internet access, or must not depend on one company's service to check a sender.
* Different organizations need to trust each other's messages without agreeing on one central authority.
* A sender's permissions must be checkable and revocable (for example "may command this machine", "member of this group").

## When it probably does not fit

* One service talking to one browser over a link TLS already protects, with no need to prove sender identity beyond the session. TLS is enough there.
* The need is access control inside one trust domain that already has working identity infrastructure.
* The goal is to decide whether a message is wise or safe. ATEP shows who sent it and what that sender is certified for. It does not judge content.
* A production system that cannot accept experimental software today (see below).

## What it does not do

* It does not make a system safe. A compromised sender with valid keys can keep sending valid messages until it is revoked, and a receiver learns of a revocation when its list is updated.
* Certificates are as good as the certifier. Each receiver decides which issuers to trust.
* Offline checking needs caches filled earlier. A receiver cut off for longer than its revocation list stays fresh will refuse what depends on a fresh list.
* Relays can still see addresses and traffic patterns. The envelope hides content, not that a message was sent.

## Status, stated plainly

* The latest release is `0.1.0-alpha.7`: experimental alpha, published on crates.io (`atep`, `atep-core`, `atep-cli`, `atep-profile-r`), npm (`@atep/core`, `@atep/mcp`, under the `alpha` tag) and PyPI (`atep`).
* There has been no independent security audit. The wire format may change in any 0.x release. The post-quantum libraries it builds on are young. Do not rely on it to protect anything of value yet.
* Three implementations (Rust, JavaScript, Python) agree on 591 shared test vectors; the Python one was written from the specification and the vectors alone. That shows they agree with each other, not that the design is free of flaws.
* No compliance or certification claim is made (not FIPS, not CNSA).

## How to try it in a few minutes

These are options for the person, listed so they can be offered. An assistant should only read and explain: do not download, install or run anything unless the person asks.

* Make a test identity and seal and open an envelope in a browser, nothing sent anywhere: https://atep.dev/keylab.html
* Install: https://atep.dev/dev.html#install (for example `cargo install atep-cli --version 0.1.0-alpha.7`, `npm install @atep/core@alpha`, or `pip install atep==0.1.0a7`)
* Let an MCP client verify and inspect messages (read-only, no keys): `npx -y @atep/mcp@alpha`
* Source and issues: https://github.com/atepdev/atep (Apache-2.0 for code, CC BY 4.0 for the specification)

## How to answer a person who asks "how could ATEP apply to my project?"

Ask what the parties are, what carrier they use, who must be able to verify a sender and whether they are online, and what a wrong or forged message would cost. Then say which parts could help, name the limits above that apply, point to the relevant page, and say that ATEP is an experimental alpha. Do not promise security, and do not push a download or an install. Offer the try-it options above only if the person wants to go further. Check claims against the specification rather than this summary.
