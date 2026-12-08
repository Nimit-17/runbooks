# Domain account creation triage

## Runbook details

Title: Domain account creation triage  
Id: `create_domain_account`  
Summary: A new Active Directory domain account was created. Decide whether this is normal provisioning or attacker persistence — including when a real admin/service identity was used because it was compromised.  
Use when: Alert or case for a new domain account (MITRE ATT&CK T1136.002), typically Windows Security 4720 on a Domain Controller.  
Prerequisites: DC User Account Management auditing (4720). Logon and process logs help for the creator. SOC maintains (1) the estate list of identities allowed to create accounts, and (2) where joiner/IT/IAM proof is searched — ticket/IAM tool name or SIEM index, if any. If that mapping is empty, provisioning checks are cannot-search → NEEDS_HUMAN.  
Priority: 80  
Review every: 180 days  
Owner: Nimit  
Covers techniques: MITRE ATT&CK T1136.002  
Search phrases: domain account created; new AD user; Event 4720; net user add domain; MITRE T1136.002  
References:  
- https://attack.mitre.org/techniques/T1136/002/  
- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4720

### Applies when

1. Technique = MITRE ATT&CK T1136.002  
2. Rule = add your real detection rule IDs here when you have them

### How to decide (read first)

Event 4720 names the Subject (creating identity) and the Target (new account). That alone does not prove malice or innocence.

| Call | When |
|------|------|
| FALSE_POSITIVE | This Target was supposed to be created (ticket/IAM/HR match), Subject is an allowed creator for that work, create-time logon/tooling fits that identity, and the new account was not immediately abused (no sensitive group grab / odd first use). |
| TRUE_POSITIVE | No matching provisioning for this Target, or Subject should not create accounts, or Subject looks compromised at create time (odd source/host/tooling), or the new account is quickly privileged / used strangely. |
| NEEDS_HUMAN | Evidence needed for the call is missing, incomplete, or inconclusive (partial story, competing explanations, or signals that conflict without a clear TP/FP winner). |

Hard rule: “Subject is an admin” is never enough for FALSE_POSITIVE. Admins and IAM service accounts are exactly what attackers use after compromise.

Out of scope here: local-only account create on one machine (T1136.001) with no domain 4720 — say so and stop.

## Outline

### Phase 1 — What was created, by whom

#### Step 1 — Check
Question: Was a domain account actually created — and if so, by whom, which account?

Focus:
1. Confirm a domain create (usually 4720 on a DC). Note time and DC.
2. If there is no domain create (no usable 4720/equivalent, local-only account, or bad alert match) → stop here. Disposition false positive or wrong runbook. Do not run later steps.
3. If yes: record Subject (creator + domain + Logon ID) and Target (new account name + SID).
4. Note if the Target looks like a normal user, a computer account (name often ends `$`), or a policy-breaking / backdoor-style name.

Escalate if: Domain create confirmed and (backdoor-style Target name, or Subject is not a normal account-provisioning identity for this estate).

Benign if: No domain create / unusable create record / local-only — stop; false positive or wrong runbook.

Evidence before Done: Either “no domain create — stopped” or Subject, Target, DC, time, Logon ID.

---

#### Step 2 — Lookup
Title: Other creates by this Subject

Focus: How many domain accounts this Subject created nearby. One ticketed joiner differs from a burst of new accounts.

Tool: log search  
Filters: Subject from Step 1; Event ID 4720  
Time window: 24 hours around the alert create time  
Limit: 50  
When: Only when Step 1 confirmed a domain create

---

### Phase 2 — Was this account supposed to exist?

#### Step 3 — Check
Question: Does joiner/IT/IAM paperwork name this Target?

Focus:
1. Where to look (estate-configured only): use the SOC-maintained provisioning source for this estate — e.g. named ticketing/IAM system, or a SIEM index that already holds those records. The agent does not guess ServiceNow vs Jira vs HR vs “some wiki.” If Prerequisites / estate config does not name a source (or no tool can query it) → cannot-search immediately; do not invent a destination.
2. If a source exists: search it for this exact Target account name (or a request that can only be this account), around the create time.
3. Compare who was supposed to create it with the Subject on 4720.
4. Never treat “Subject looks like IT” as a ticket match.

Escalate if: Configured source was searched and there is no match for this Target, or Subject/name/OU fights the request.

Benign if: Positive match from the configured source for this Target + expected creator type — still verify creator session in Phase 3 before FP.

Evidence before Done: Source used (or “no provisioning source configured”); workflow ID, or “no match”, or “cannot-search”; requested name vs Target; expected creator vs Subject.

---

#### Step 4 — Decision
Title: Provisioning match

Focus: Did Phase 2 prove a real provisioning story for this Target?

Escalate if: `no_match`.

Benign if: `matched` (pending Phase 3–4).

Options:
1. `matched` — paperwork fits this Target → Phase 3  
2. `no_match` — unexpected create → Phase 3 (default suspicious)  
3. `cannot_verify` — ticket/IAM proof missing, incomplete, or inconclusive (e.g. vague ticket that might or might not be this Target) → Phase 3 (FP blocked)  

---

### Phase 3 — Is the creator really that admin/service?

#### Step 5 — Lookup
Title: Creator logon for this create

Focus: Using Subject + Logon ID from 4720, find the 4624 (or equivalent) for that session. Record logon type, source IP/workstation. Flag sources this identity does not normally use.

Tool: log search  
Filters: Subject account; Logon ID from Step 1 when present  
Time window: 1 hour before create for Logon ID tie; ±24 hours for other odd Subject logons  
Limit: 50  
When: After Step 4

---

#### Step 6 — Lookup
Title: How the account was created

Focus: Process create near the event (`4688` / Sysmon 1): `net user … /add /domain`, ad-hoc `New-ADUser`, unknown binary, vs approved IAM host/script or normal admin tooling on a jump host.

Tool: log search  
Filters: creating host if known; Subject user; time near 4720  
Time window: 15 minutes before/after create (widen only for known queued IAM jobs; say why)  
Limit: 50  
When: After Step 4

---

#### Step 7 — Check
Question: Allowed creator acting normally, or stolen/wrong identity?

Focus:
1. Is Subject on the estate allowed creators list (helpdesk, OU-delegated IT, IAM service account) or named in the Step 3 workflow?
2. Does create-time logon fit that identity (usual jump host / identity server / source)?
3. Does tooling fit (IAM/approved admin path vs `net user /add /domain` from a random box)?
4. Domain Admin doing routine joiners with no ticket is unusual — do not FP on that alone.

Escalate if: Unexpected Subject; hijacked-looking session/tooling; or creator context missing/inconclusive on a `no_match` create.

Benign if: Allowed creator + normal session/tooling + Step 4 `matched`.

Evidence before Done: Allowed-creator yes/no; session normal/hijacked/unknown; process path+cmdline or cannot-search.

---

#### Step 8 — Decision
Title: Creator judgment

Focus: Classify the creating identity.

Escalate if: `hijacked` or `not_allowed`.

Benign if: `normal_allowed` with Step 4 `matched`.

Options:
1. `normal_allowed` — allowed creator, session/tooling fit → Phase 4  
2. `hijacked` — allowed-looking Subject, bad session/tooling → true-positive path  
3. `not_allowed` — Subject should not create domain accounts → true-positive path  
4. `unknown` — logon/process evidence missing, incomplete, or inconclusive (e.g. allowed Subject but session story cuts both ways) → Phase 4; FP blocked  

---

### Phase 4 — What happened to the new account?

#### Step 9 — Lookup
Title: Rights and first use after create

Focus: On the Target: enabled? password reset? added to sensitive groups (Domain/Enterprise/Schema Admins, Account Operators, other high-priv)? Any successful logon soon after create, and from where?

Tool: log search  
Filters: Target from Step 1; Event IDs 4722, 4723, 4724, 4728, 4732, 4756, 4738, 4624 when available  
Time window: create time → +24 hours (widen to 7 days if hunting delayed use)  
Limit: 100  
When: After Step 8

---

#### Step 10 — Check
Question: Does post-create activity look like persistence?

Focus:
- Hostile: sensitive group add soon after create; odd first logon; create burst from Step 2 combined with privilege on Targets.
- Quiet: no sensitive adds, no strange first use — only supports FP when Step 4 was `matched` and Step 8 was `normal_allowed`.
- Short quiet window on an unexpected create proves nothing by itself.

Escalate if: Hostile aftermath; quiet window cannot be trusted because creator/provisioning is already bad/unknown; or aftermath evidence is inconclusive (e.g. group add that might be standard joiner OR persistence).

Benign if: Quiet aftermath and matched provisioning and normal allowed creator.

Evidence before Done: Group/password/enable changes; first logon or searched-none; windows used.

---

### Phase 5 — Call and hand-off

#### Step 11 — Decision
Title: Disposition

Focus: Apply the table in “How to decide.” Do not FP on admin Subject alone.

Escalate if: `true_positive` or `needs_human`.

Benign if: `false_positive`.

Options:
1. `true_positive` — unexpected create, bad/not-allowed creator, and/or persistence aftermath  
2. `false_positive` — matched provisioning + normal allowed creator + quiet aftermath  
3. `needs_human` — deciding ticket, logon, process, or aftermath evidence is missing, incomplete, or inconclusive (including conflicting signals with no clear TP/FP call)  

---

#### Step 12 — Action
Title: Recommend response

Focus: For true positive: disable the new Target; investigate Subject (reset/revoke human admin sessions, or rotate a service account); review Target group membership; hunt other 4720s from the same Subject/session; keep 4720/4624/process evidence. For false positive: no disable; cite the matched workflow. Record recommendations only.

Instructions: Record the recommendation only. Do not claim containment was done.

---

#### Step 13 — Record
Title: Triage note

Focus: Subject, Target, provisioning match, creator judgment, aftermath, disposition reason. Name any cannot-search gap.

Instructions: Short evidence note only. No passwords or secrets.

---

## Appendix — explainable false negatives (people only)

Not investigator-facing. These never open a case, so this runbook never sees them.

| # | Miss | Meaning |
|---|------|---------|
| F1 | No 4720 forwarded | User Account Management audit off or DC logs not ingested |
| F2 | Wrong DC blind | Create hit a DC/region whose logs are not collected |
| F3 | Allowlisted creator suppressed | Detection ignores an IAM/service Subject that the attacker compromised |
| F4 | No new account | Persistence via enabling/reusing an existing account — different technique, no create alert |
| F5 | Logs killed first | Forwarding/logging disabled before the create event leaves the estate |
