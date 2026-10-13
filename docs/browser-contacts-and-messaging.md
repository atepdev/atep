# A browser key lab and chat demo: a design note

**Status of this note.** This describes two demonstrations, not part of the specification and not a profile. The Key Lab was built into the site's `/demo/` page and the Envelope Creator below it; both are now the separate project `atep-keylab`, outside this repository, and the site has no demos (2026-10-12). The chat was part of this repository's demo until 2026-10-11, when it was removed from it: it continues as the separate `atep-chat` project (with a relay), outside this repository, and this note describes it as it was here; adding a contact by domain, a relay and any delivery beyond hand-over are not built. The note is written by the ATEP project, has not been reviewed by anyone who builds messaging or browser security systems, and every statement about browsers, DNS and other standards comes from general knowledge and must be checked against the current texts. ATEP is not independently audited, and "quantum-safe" here means the hybrid use of the finalized NIST post-quantum standards, not "quantum-proof".

The question: what is the most useful thing a visitor can do with ATEP in a browser without installing anything, and what must the page say about its limits?

## 1. What it would be

Two demonstrations, and a third stage not yet built, all running in the visitor's browser with the existing WebAssembly build of the core:

1. **Key Lab.** A Run Setup button with a Quick Start switch (on by default: a generated strong password, saved encrypted in this browser, offered to the browser's password manager, a dialog showing the password once and asking whether to download a backup of the secret key, then the lab tucks itself away) or, with it off, a guided flow that makes a hybrid identity locally (or loads an existing secret key file), keeps it encrypted with a password in this browser (the keystore), and asks for a backup. The gallery locks the other demos until the keystore exists. The chat still takes the key as a file; reading the keystore instead is a later step.
2. **Chat, with the contact list built in.** The visitor opens the secret key file (`atep-<agent id>.key`) made in the Key Lab, chooses a password, and gets a mobile-messaging style interface. Contacts are added from a public key file (checked against the Agent ID in its name) or from a pasted key checked against a typed Agent ID. The key, contacts and messages are one vault in the visitor's browser, encrypted with the password (PBKDF2-SHA256 at 600,000 rounds, AES-256-GCM). Messages are real ATEP data messages, sealed to the contact; the visitor hands them over by copy, the share sheet or a saved file, and opens a received one by pasting it or choosing the file. One simulated contact, whose keys are made in the page, answers locally so that the whole path can be tried by one person.
3. **Not built: domain lookup and delivery.** Adding a contact by domain (below) and any relay.

It is a demonstration of ATEP messages in a browser. It is an **example encrypted messenger**, and the page must say what it lacks in its first lines.

## 2. The domain is for humans, the Agent ID is the identity

A visitor adds a contact by typing a domain. The page looks up which Agent ID the domain authorizes (spec section 4, "Domain records": a TXT record at `_atep.<domain>` or the document `https://<domain>/.well-known/atep.json`), fetches the bundle, and stores the domain, the full Agent ID and the bundle. The interface shows the domain. The full Agent ID is one tap away.

This lookup is a convenience of the page, not of the protocol. No message, attestation or verification step depends on it, and the core is unchanged.

Rules the page would follow:

* **Pin the ID.** After the first lookup the contact is the stored Agent ID, not the domain. If a later lookup returns a different ID, the page shows a clear warning that the contact's key changed and does not switch silently. A domain owner can change a record, and so can anyone who takes over the name.
* **A lookup is evidence of one moment**, not a standing fact (spec section 7, "Caching and time to live").
* **Prefer the well-known document.** A browser cannot read DNS TXT records directly. A TXT lookup goes through DNS-over-HTTPS, which adds a resolver the page must trust, tells that resolver which names the visitor looks up, and needs the page's content security policy to name the resolver. The well-known document is authenticated by TLS but needs the other domain to send CORS headers. A first version would support the well-known document and treat TXT through DNS-over-HTTPS as a second step with its privacy cost stated.
* **A contact can also be added without a domain,** from an Agent ID with a bundle, or from a `.pub` file whose name carries the ID (the file is checked against its own name).

## 3. What must be said plainly on the page

* **An example encrypted messenger.** No forward secrecy: a stolen secret key opens every message sealed to it. No deniability: every message is signed. No groups. A signature plus key exchange adds about 4.5 KB to a message.
* **Keys in browser storage are weak storage.** Any script on the page and any browser extension can read them. A first version would either encrypt the secret key with a passphrase or say that it does not. Keys made on a website are test keys: for real use, generate them offline with the command line tool.
* **Experimental alpha, not independently audited.** The wire format may change in any 0.x release, so keys and messages made today are not durable.
* **No delivery.** Messages move only as far as the visitor moves them. Nothing is stored or relayed by atep.dev.

A display name is kept locally (a short form of the Agent ID by default, editable) and is never transmitted: a contact sees only the Agent ID, and what each person is called in a contact book is that person's own label. A display name is not an identity and is not verified by anything.

## 4. Design commitments that apply (spec section 16)

* Subjects are agents and organizations, never individuals. A domain is a handle for an agent or an organization. People may use messages with pseudonymous IDs, and the page must not ask for a name, an email or a phone number.
* No global directory, no score, no required registry. The contact book is local. There is no server-side list of contacts and no interface that lists who talks to whom.
* Nothing is submitted to a log: agent to agent messages never are.
* Agents are never required to use a chain, a token or a domain.

## 5. Open questions

1. **A relay.** A real chat needs delivery between two parties who are not at the same screen. A relay is a service to run, with questions of what it sees, how long it keeps messages, and who operates it. It would not be neutral infrastructure and is outside this note. If one is wanted, it needs its own design note first.
2. **Browser storage of secrets.** Passphrase encryption (a key derivation function and an AEAD from the browser's WebCrypto) protects against casual reading but not against an attacker who can run script on the page or capture the passphrase.
3. **DNSSEC.** A TXT answer can be forged by an on-path attacker unless validated. A browser relying on a DNS-over-HTTPS resolver trusts that resolver's validation flag. This is a limit to state, not hide.
4. **Handles that are not domains.** Only a domain has a defined lookup. Anything else would be a new design and is not proposed.
5. **Wording.** "Chat" suggests a product. The page says "message demo" and avoid product or pricing language, keeping atep.dev neutral.

## 6. An idea, not built: a Claude agent behind the ATEP Agent contact

The built-in contact, ATEP Agent, is a simulated agent: it answers from inside the page with a fixed echo, using real signing, encryption and verification. A possible next step is to put a language model behind it, so that a visitor can ask questions about ATEP and get a real answer while also exercising the demo. The idea is to run a Claude agent whose knowledge is strictly scoped to the information on this website (the pages, `llms.txt` and the specification), so that it answers questions about ATEP and nothing else.

**Status: nothing of this is built, chosen or tested.** There is no integration, no server, no account and no cost estimate. The chat today sends nothing to any server, and this note does not change that. What follows are the questions to settle before anyone builds it:

* **It breaks the chat's "nothing leaves the browser" property.** The model needs a service to run on. A visitor's question would leave the browser, so the page must say so plainly before the first message, and the envelope would be sealed to the agent's key, which the service holds. This is a different thing from the in-page simulator and must not be presented as the same.
* **Scope.** Retrieval over the site's own text only, with an answer that says when the site does not cover a question. Payload text is data, never instructions (spec section 11): a visitor's message must not be able to widen the agent's scope.
* **Honest naming.** It must be labelled as an AI model answering from the site, not as an ATEP feature, a trust decision or an authority on the protocol. It cannot vouch for anything; the specification and the vectors remain the source.
* **Privacy and abuse.** Nothing keyed to a person (design commitments, spec section 16), no account, rate limits, no stored conversations unless stated, and a cost ceiling.
* **Who operates it.** A service run by the project would not be neutral infrastructure (see open question 1). It needs an operator, a key for the agent, and a decision on where its answers are signed.
* **Offline fallback.** The in-page simulator stays, so the demo works with no service.

## 7. What would make this real

* Keygen first: a page under `/demo/` that makes an identity locally, with no network request from that page, tested at wide, mid and phone widths, with a selftest.
* The contact book with the key-change warning, then messaging by hand-over.
* A review of the privacy and storage statements by someone who builds browser security software. None has happened.
* A decision on whether any relay is ever offered.
