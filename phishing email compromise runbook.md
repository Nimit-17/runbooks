# Phishing triage

## Runbook details

Title: Phishing and email compromise triage  
Id: `phishing`  
Summary: Judge whether a reported/detected email was genuinely malicious (Question 1), whether any recipient fell for it (Question 2), and whether the account/mailbox was then taken over or tampered with (Questions 3–4). Clear proven-benign mail, contain proven-bad mail, and escalate proven compromise — without closing a real phish as innocent on weak evidence.  
Use when: An alert or case suggests phishing, a user-reported suspicious email, credential-harvest link, malicious attachment, or mailbox takeover that may have followed (MITRE ATT&CK T1566, T1078, T1114). Primary job is **malicious vs legitimate judgment** and **accurate false-positive elimination** — not rediscovering that “an email arrived.”  
Prerequisites: Mail delivery records, sign-in records, and — for compromise judgment — mailbox audit records, where the estate keeps them (see Evidence specification). Estate mappings for sender allowlists, authorised simulation rosters, and real rule IDs are maintained by the SOC content owner.  
Priority: 80  
Review every: 180 days
Owner: Nimit
Covers techniques: MITRE ATT&CK T1566, T1078, T1114  
Search phrases: phishing; reported phishing; mailbox forwarding rule; credential harvest login; MITRE T1566  
References:  
- https://attack.mitre.org/techniques/T1566/  
- https://attack.mitre.org/techniques/T1114/003/  
- https://attack.mitre.org/techniques/T1078/

### Applies when

1. Technique = MITRE ATT&CK T1566, T1114.003, or T1078 with mail/mailbox context  
2. Rule = add your real detection rule IDs here when you have them

### Evidence specification (read first — product names vary by company)

Log product names differ per estate, so this runbook names evidence **by the job it does**, with the Kavach reference source as a bracketed example. Any source that shows the must-show fields satisfies a step; a source with the right name but missing fields does not. Each Lookup/Check below names its evidence ID:

| ID | Evidence (by job) | Must show |
|----|-------------------|-----------|
| **E1** | Mail delivery record [e.g. `postfix`, `suricata_mail`] | Timestamp; sender address/domain; each recipient (`user.name`); delivery outcome (delivered / rejected / quarantined); subject or message-id if present; embedded `url.original` and/or attachment name+hash if present |
| **E2** | Sender / URL / attachment judgment [e.g. enrichment on sender `source.ip`, `url.original`, attachment hash; gateway verdict] | Which indicator was judged; judgment (hostile / clean / unknown); lookalike check vs the real brand domain; sender authentication result if carried |
| **E3** | Engagement record [e.g. proxy/DNS, webmail HTTP `mail_apache_access`, EDR] | Timestamp **after** that recipient's delivery; recipient (`user.name`) and/or host; destination domain/URL visited or attachment opened; outcome (allowed / blocked) |
| **E4** | Sign-in record [e.g. `mail_auth`, `roundcube_login`; or IdP sign-in] | `user.name`; timestamp; `source.ip`; `event.outcome`; MFA outcome/method, app/client, device/session ID **if carried** — if not carried, report the gap |
| **E5** | Mailbox tampering record [estate mailbox-audit source — placeholder; no Kavach starter source] | Mailbox owner; operation (rule/forwarding change, app consent, bulk read/search, send-as); timestamp; acting source/client; for rules: conditions + destination (internal vs external) |
| **E6** | Follow-on sending / data record [e.g. outbound `postfix`; app/API audit] | Acting `user.name`; action (mail sent as user, bulk read/download); recipients/destination; volume; timestamp |

**Three reporting rules for every step:**
1. **Name what was actually searched** — source kind, filter, time window, and which must-show fields were present. Never write just “checked sign-ins.”
2. **Searched-and-not-found ≠ cannot-search.** Not-found is weak negative evidence covering only the window/source searched (state both). Cannot-search (no such source/field) leaves the question **unanswered** → NEEDS_HUMAN whenever that question decides the verdict.
3. **Fixed meanings:** *delivered* = accepted for the mailbox (not read, not clicked); *engagement* = clicked / opened / replied (never inferred from delivery); *new/unexpected source* = no history for this user in the history actually searched (state that history window).

### Core judgment (read first)

Ask four questions **in order; never skip ahead**:

| # | Question | Branches |
|---|----------|----------|
| Q1 | Was the email itself actually bad? (E1+E2) | **Proven benign** → FALSE_POSITIVE (certainty gate below). **Proven bad** → continue (real phish; severity decided at Q2). **Unproven either way** → treat as possibly bad, continue; **never FP from Q1 uncertainty** |
| Q2 | Did anyone fall for it? (E3) | **No engagement / all blocked** → TRUE_POSITIVE, contained (purge mail; no account action). **Engaged** → Q3. **Unknown (cannot-search)** → NEEDS_HUMAN unless Q1 proved innocence |
| Q3 | Did the attacker get into the account? (E4) | **Bad sign-in** (new/unexpected source or token/session reuse, no consistent user story) → TRUE_POSITIVE, escalate. **Verifiably the real user** → Q4 before any FP |
| Q4 | Was the mailbox tampered with or used? (E5+E6) | **Tampering / use-as-user** → TRUE_POSITIVE, escalate, regardless of earlier ambiguity. **Positively clean, E5 actually searched** → FALSE_POSITIVE on compromise available. **E5 cannot-search on a suspected compromise** → NEEDS_HUMAN |

**Q1 certainty gate (prevents the worst false negative — closing a real phish as innocent):** FP at Q1 only when innocence is **positively proven, all aligned**: sender verified as the real sender (authentication aligned + exact real domain, not lookalike), **or** sender+recipients+window positively match an authorised simulation/test roster; **and** every link/attachment is positively benign; **and** no contradictory indicator exists. Checking a link/domain/sender/hash against known-bad lists is **mandatory where tooling exists** (threat intel, blocklists, gateway verdict, estate history; plus gateway/sandbox verdict on the *final* redirect destination). A hit proves badness; **no hit proves only “not known-bad yet” — never innocence.** New attacker domains are routinely on no list in their first hours.

**Dual-use stays suspicious by default:** mailbox rules, external forwarding, and logins from new countries can each be innocent. They become FP only when **telemetry identity** (source/device/session/client) **and** **workflow proof** (user attestation, ticket, simulation roster) both match. “The user probably created that rule” from the account name alone is never FP.

**No follow-on in a short window proves nothing.** BEC replies, rule abuse, and credential reuse are often delayed days–weeks. State the window searched; do not convert a short clean window into FP for a proven compromise.

## Outline

### Phase 1 — Was the email actually bad? (Q1)

#### Step 1 — Check
**Question:** What exactly was delivered, to whom, carrying what? (E1)

**Focus:**
1. From the alert/delivery record, record: sender address/domain (claimed sender **and**, separately, authenticated sending domain if shown — do not merge “claims to be” with “proven to be”), each recipient, delivery outcome per recipient, timestamp, subject/message-id if present.
2. Extract every indicator: each embedded URL (including the final destination after redirects if the gateway records it), each attachment name and hash if present. A shortener/redirector's first hop proves nothing about the destination.
3. Note reach so far: how many distinct recipients were delivered this message (one report often represents a campaign).

**Escalate if:** Message was delivered to one or more real mailboxes and carries a credential-harvest-style link, an executable/macro-capable attachment, or a payment-change request.

**Benign if:** Nothing at this step yet — delivery facts alone never prove innocence. Benign only via Step 3's certainty gate.

**Evidence before Done:** Sender (claimed + authenticated, separately), recipient list/count, delivery outcome, all URLs/attachment hashes, or state which must-show fields the record lacked.

---

#### Step 2 — Lookup
**Title:** Same campaign across all recipients

**Focus:** All mail matching this sender, URL, subject, or message-id — not only the reported copy. Group by recipient (`user.name`) to measure full reach, and note any recipient already flagged in related cases.

**Tool:** log search (E1 delivery records)
**Filters:** sender address/domain OR `url.original` OR subject OR message-id from Step 1
**Time window:** 24 hours before to 24 hours after the alert delivery time (widen if the campaign is older); record the window actually searched
**Limit:** 100
**When:** When the runbook starts

---

#### Step 3 — Check
**Question:** Is this email proven benign, proven bad, or unproven? (E2, Q1 certainty gate)

**Focus:** Judge each indicator from Step 1, and record which checks were actually done:
1. **Known-bad check (mandatory where tooling exists):** look up each URL, domain, sender address/domain, and attachment hash in known-suspicious sources — threat-intel feeds, blocklists, the mail gateway's own verdict, and this estate's prior cases. Record hit / no-hit per indicator.
2. **Scan verdict:** gateway/sandbox judgment on the URL (at its final redirect destination) and on each attachment, if available.
3. **Identity check:** is the sender domain an exact match for the brand it claims to be, or a lookalike (letter swapped/added, wrong TLD, brand name in a stranger domain)? Did sender authentication pass and align, if the record carries it? Is the domain newly registered, if enrichment provides age?
4. **Authorised-test check:** do sender + recipients + time window positively match a phishing-simulation / red-team roster? A campaign merely *resembling* a test is not a match.

**Escalate if:** Any indicator is known-bad, scan-hostile, lookalike with failed/misaligned authentication, or the message impersonates a trusted sender/process (password expiry, invoice/payment change, shared document) — treat the mail as proven bad and continue to Phase 2.

**Benign if:** **All** of: sender positively verified as the real sender (authentication aligned + exact real domain) **or** positive simulation/test roster match; **and** every link/attachment positively benign (checked, clean verdict, benign final destination); **and** no contradictory indicator. Absence from known-bad lists, “reputation unknown,” or an unchecked link **never** satisfies this.

**Evidence before Done:** Per indicator: checks performed, result (hostile / clean / unknown / cannot-check), lookalike + authentication result, simulation-roster match yes/no. Any “unknown/cannot-check” must be named, not omitted.

---

#### Step 4 — Decision
**Title:** Mail class

**Focus:** Pick one class from Step 3. Later phases depend on this branch.

**Escalate if:** Class is `proven_malicious`, or `unproven` with any hostile/contradictory indicator.

**Benign if:** Class is `proven_benign` under Step 3's gate — the only branch that may end as FALSE_POSITIVE here.

**Options:**
1. `proven_benign` — Innocence positively proven → go to final disposition as false positive (skip Phases 2–3; still purge nothing, still note the mis-report)  
2. `proven_malicious` — Bad mail confirmed → Phase 2  
3. `unproven` — Neither innocence nor badness proven → Phase 2, treating the mail as possibly bad; this branch can end TRUE_POSITIVE or NEEDS_HUMAN, **never FALSE_POSITIVE**

---

### Phase 2 — Did anyone fall for it? (Q2)

*Use when Step 4 = `proven_malicious` or `unproven`. Skip for `proven_benign`.*

#### Step 5 — Lookup
**Title:** Engagement per recipient

**Focus:** For **each** recipient from Step 2: visits to the lure domain/URL, attachment opens, or replies, after that recipient's delivery time (E3). A blocked visit still counts as an engagement attempt. Not-found here covers only managed/logged systems — a click on a personal/unmanaged device leaves no record; keep that limit explicit.

**Tool:** log search (E3 engagement records)
**Filters:** recipient `user.name` / recipient host; destination = lure domain or `url.original`; timestamp after delivery
**Time window:** delivery time to case-creation time, minimum 72 hours after delivery where records allow; record the window actually searched per recipient
**Limit:** 100
**When:** When Phase 2 starts

---

#### Step 6 — Check
**Question:** Who engaged, how, and who provably did not?

**Focus:**
1. Per recipient, classify: engaged-allowed, engaged-but-blocked, searched-and-not-found (state window + systems covered), or cannot-search (name the missing source).
2. For attachment lures, treat a confirmed open on a managed host the same as a click; note any host follow-on the case already shows.
3. Carry forward the exact engaged-recipient list — Phase 3 is run **per engaged recipient**, not for the whole recipient list.

**Escalate if:** Any recipient engaged-allowed (visited the lure or opened the attachment without blocking).

**Benign if:** No recipient engaged-allowed **and** engagement was actually searched for every recipient (not-found with stated windows, or blocked-only). This supports TRUE_POSITIVE-contained at disposition, not FALSE_POSITIVE — the mail was (or may be) real.

**Evidence before Done:** Per-recipient engagement class, window/systems searched, engaged-recipient list (or “none, searched” / “unknown, cannot-search: reason”).

---

#### Step 7 — Decision
**Title:** Engagement class

**Focus:** Pick one class from Step 6.

**Escalate if:** Class is `engaged`.

**Benign if:** Class is `none_or_blocked_only` **and** Step 4 was `proven_malicious` — disposition TRUE_POSITIVE-contained. (If Step 4 was `unproven` and nobody engaged, disposition is NEEDS_HUMAN, not FP: an unproven mail with no engagement cannot be proven innocent retroactively.)

**Options:**
1. `none_or_blocked_only` — No successful engagement, searched → final disposition (contained TP if mail proven bad; NEEDS_HUMAN if mail unproven)  
2. `engaged` — At least one recipient engaged-allowed → Phase 3 for each engaged recipient  
3. `engagement_unknown` — Cannot-search for one or more recipients → final disposition NEEDS_HUMAN, unless Phase 3 evidence independently proves compromise for an engaged-by-other-means recipient

---

### Phase 3 — Did the attacker get in, and was the mailbox tampered with? (Q3+Q4)

*Use when Step 7 = `engaged`. Run Steps 8–11 per engaged recipient.*

#### Step 8 — Lookup
**Title:** Sign-ins after engagement

**Focus:** Successful and failed sign-ins for the engaged recipient after delivery (E4), with `source.ip`, MFA outcome, app/client, and device/session identifiers where carried. Also pull the same user's sign-ins **before** delivery to establish their normal sources/devices — only as far back as the retained history actually goes (state that depth).

**Tool:** log search (E4 sign-in records)
**Filters:** `user.name` = engaged recipient; timestamp at/after delivery
**Time window:** delivery time to case-creation time, minimum 72 hours after delivery where records allow; baseline window: state the history depth actually available; record both windows
**Limit:** 100
**When:** When Phase 3 starts, per engaged recipient

---

#### Step 9 — Check
**Question:** Is any post-engagement sign-in the attacker rather than the user? (Q3)

**Focus:** Judge each successful sign-in after engagement against the user's baseline from Step 8:
- **Attacker pattern:** success minutes–hours after engagement from a source/device/client with no history for this user; MFA absent, failed-then-success from a new source, or “already satisfied” without a fresh MFA event (session/token reuse); the same session identifier appearing from two different sources; unusual app/client for this user (scripting/EWS/IMAP-style access where the user normally uses the standard mail app).
- **Real-user pattern:** known device, proper fresh MFA, source consistent with confirmed travel/VPN/mobile routing, user attests the sign-in, and nothing in Step 11 contradicts it.
- If E4 lacks MFA/device/session fields, say so — a source-only judgment is weaker and normally cannot carry an FP on its own.

**Escalate if:** Any successful sign-in matches the attacker pattern, or a session/token-reuse pattern appears.

**Benign if:** Every post-engagement success is verifiably the real user (device + MFA + attested story, consistent) **and** Step 11 is clean with E5 actually searched. No FP from this step alone.

**Evidence before Done:** Per success: source, device/client, MFA result, baseline match yes/no, attestation yes/no; E4 field gaps named.

---

#### Step 10 — Lookup
**Title:** Mailbox tampering and follow-on use

**Focus:** Two searches for the engaged recipient (E5+E6): (a) mailbox changes after delivery — inbox rules created/changed, forwarding set/changed, app consents granted, bulk read/search activity; for each rule record its conditions and destination (internal vs external) and the acting source/client. (b) Use-as-user after delivery — mail sent as this user (recipients, volume), bulk downloads/exports. **If the estate has no mailbox-audit source, record cannot-search here — do not substitute sign-in or delivery records as if they could prove no rule exists.**

**Tool:** log search (E5 mailbox audit; E6 outbound/app audit)
**Filters:** mailbox owner / acting `user.name` = engaged recipient; operations: rule create/change, forwarding change, consent, bulk access, send-as
**Time window:** delivery time to case-creation time (tampering and BEC use are often delayed — search to the present, not a fixed short window); record the window actually searched
**Limit:** 100
**When:** When Phase 3 starts, per engaged recipient

---

#### Step 11 — Check
**Question:** Was the mailbox tampered with, or is the mailbox activity positively the owner's own? (Q4)

**Focus:**
- **Tampering (smoking gun):** a rule that forwards/redirects to an **external** address, deletes or mark-as-read matching mail, hides itself (blank/ inconspicuous name, broad keyword conditions such as invoice/payment), created from the Step 9 suspect source/client; mailbox-level forwarding to an external address; an unknown app consented to mail read/send that then accesses the mailbox; mass search/read using money/secret keywords; mail sent as the user to colleagues or payment contacts from the suspect session.
- **Owner's own (dual-use, prove it):** rule created from the user's normal source/device and usual client, visible and narrow (filing to an internal folder/team mailbox), destination internal, user attests creating it; admin-set rules/forwarding with verified admin identity + change ticket + expected destination; consent to a verified-publisher app with proportionate permissions. Telemetry and workflow must **both** match — a ticket or attestation that contradicts the acting source/client proves nothing.
- **Personal-address forwarding by the user themselves** (attested, own device) is a policy matter to note, not by itself a compromise — but only after the acting source is verified as the user's own; the same forwarding set from a suspect session is tampering.

**Escalate if:** Any tampering pattern, any rule/forwarding/consent whose actor cannot be verified as owner/admin, or any sending-as-user from a suspect session.

**Benign if:** E5 was actually searched, every rule/consent/forwarding found is positively the owner's/admin's own under the test above, and no mass-access or suspect sending exists.

**Evidence before Done:** Each rule/consent/forwarding: operation, acting source/client, conditions, destination internal/external, owner/admin proof or “unverified”; E5 searched vs cannot-search stated explicitly.

---

#### Step 12 — Decision
**Title:** Compromise class (per engaged recipient, then for the case)

**Focus:** Combine Steps 9 and 11. Judge per recipient, then take the worst recipient as the case class — one compromised mailbox is a compromised case.

**Escalate if:** Class is `compromised` for any recipient.

**Benign if:** Class is `engaged_no_compromise` for every engaged recipient (Q3 verifiably real-user **and** Q4 positively clean with E5 searched).

**Options:**
1. `compromised` — Bad sign-in (Step 9) and/or tampering/use-as-user (Step 11) → final disposition TRUE_POSITIVE, escalate  
2. `engaged_no_compromise` — Engaged, but sign-ins verifiably the user and mailbox positively clean → final disposition FALSE_POSITIVE on compromise (mail itself still purged if proven bad)  
3. `compromise_unknown` — Sign-in or mailbox question cannot be answered (field gaps, E5 cannot-search, conflicting attestation vs telemetry) → final disposition NEEDS_HUMAN

---

### Phase 4 — Decide

#### Step 13 — Decision
**Title:** Disposition

**Focus:** Apply the branch rules from every phase. Prefer a confident **FALSE_POSITIVE** only where the rules below positively prove it. Prefer **TRUE_POSITIVE** for proven-bad mail and any proven compromise. Use **NEEDS_HUMAN** whenever a deciding question is unanswered — do not invent FP.

**FALSE_POSITIVE when any applies (with its proof complete):**
- Mail proven benign at Step 4 under the Q1 certainty gate (verified real sender or positive authorised-test match; all indicators positively benign; no contradiction).
- Compromise alleged but Step 12 = `engaged_no_compromise` for every engaged recipient (sign-ins verifiably the real user **and** mailbox positively clean with E5 actually searched).

**TRUE_POSITIVE when any applies:**
- Mail proven bad and engagement searched with none/blocked-only (Step 7 = `none_or_blocked_only`) — **contained TP**: real phish, attack failed; purge, no account reset.
- Step 12 = `compromised` for any recipient (bad sign-in and/or mailbox tampering/use-as-user) — **escalate TP**.
- Mail proven bad with internal sending-as-user or new recipients found (Step 10/Step 2 expansion) — escalate TP and re-run Phases 2–3 for every new recipient.

**NEEDS_HUMAN when:**
- Mail class `unproven` and follow-on evidence stays inconclusive (including `unproven` + no engagement).
- Engagement unknown (cannot-search) for any delivered recipient of a not-proven-benign mail.
- Step 12 = `compromise_unknown` for any engaged recipient — including **any suspected compromise where E5 cannot be searched** (no mailbox-audit source).
- Dual-use rule/forwarding/consent/login with partial proof, or workflow proof (ticket/attestation/roster) that telemetry contradicts.

**Escalate if:** TRUE_POSITIVE conditions above marked escalate (compromised; internal spread).

**Benign if:** FALSE_POSITIVE conditions above.

**Options:**
1. `true_positive` — Proven-bad mail (contained) or proven account/mailbox compromise (escalate)  
2. `false_positive` — Proven-benign mail, or engagement with compromise positively ruled out  
3. `needs_human` — Unproven mail, unknown engagement, unverifiable sign-in/mailbox actor, or deciding evidence unavailable  

---

### Phase 5 — Respond

#### Step 14 — Action
**Title:** Recommend containment by disposition

**Focus:** For escalate-TP: recommend password reset **and** session/token revocation for each compromised user (password alone does not evict a stolen session), removal of attacker rules/forwarding and malicious app consents, purge of the lure from all recipient mailboxes, scoping to every recipient and every internal recipient of sending-as-user, and preservation of delivery/sign-in/mailbox-audit evidence. For contained TP: recommend purge of the lure from all mailboxes and recipient warning only — no account action. Record recommendations only — do not claim containment was executed.

**Instructions:** Recommend containment proportionate to the disposition (see Focus), preserve evidence, and widen the hunt to all recipients. Record the recommendation only.

---

#### Step 15 — Record
**Title:** Write the triage note

**Focus:** Mail class + how proven (checks done per indicator); reach (recipient count); engagement per recipient with windows searched; sign-in judgment per engaged recipient; mailbox rules/consents found or “E5 searched, none” / “E5 cannot-search”; follow-on scope; disposition and its branch reason in one or two concrete sentences. Name every cannot-search gap explicitly.

**Instructions:** Short evidence-based note only. No passwords, tokens, or secrets.

---

## Appendix — explainable false negatives (for human reviewers; not investigator-facing)

*People only — not part of the agent's phases/steps or investigator prompt. This documents coverage limits for reviewers/owners.*

This runbook only judges cases that reach the investigator. These cases **never create (or never correctly escalate) a case**, so no runbook logic can catch them within this alert-driven architecture; do not overclaim coverage beyond them.

### Type A — malicious activity happens but no case is created

| # | Case | What it means, in plain terms |
|---|------|-------------------------------|
| A1 | **BEC with nothing to flag** | Payment-fraud mail with no link/attachment, from a lookalike that passes reputation and authentication-adjacent checks. Nothing known-bad exists for any list to hit. |
| A2 | **Unlogged engagement** | Recipient clicks and surrenders credentials on a personal/unmanaged device or network. E3/E4 records for the victim side never exist. |
| A3 | **Token theft without token telemetry** | Adversary-in-the-middle steals the session, but sign-in records carry no session/device detail to show reuse. The replay looks like an ordinary success. |
| A4 | **No mailbox auditing** | The mail system keeps no mailbox-audit records (or retention expired). Rules, forwarding, and mass reading happen unrecorded — E5 can never exist. |
| A5 | **Attacker is the device** | Attacker operates through the victim's own device/session (malware or remote access). No new source, device, or client ever appears to flag. |

### Type B — a case exists, but only correct routing saves it

These are **not** acceptable misses: the phases above route each to NEEDS_HUMAN (never FALSE_POSITIVE). They are listed so reviewers verify that routing holds:

| # | Case | Required routing |
|---|------|------|
| B1 | Real attack inside an authorised simulation window | FP only on positive roster match for **this** sender/recipients/window (Step 3); lookalike real attacks fail that match → proceed as possibly bad |
| B2 | Compromise with follow-on weeks later (delayed BEC/reuse) | Proven compromise is TP at Step 12 on sign-in/tampering alone; a short clean follow-on window never converts it to FP (Steps 10/13) |
| B3 | Hidden rule invisible in case evidence | Suspected compromise with E5 cannot-search → NEEDS_HUMAN (Step 12/13), never “user probably made a rule” FP |
| B4 | Delivery-only alert, engagement off-log | Engagement unknown → NEEDS_HUMAN (Step 7); only *searched* not-found supports contained TP |
