# LSASS credential dump triage

## Runbook details

Title: LSASS credential dump triage  
Id: `lsass_credential_dump`  
Summary: Classify whether this alert has any LSASS-related activity (live access, new dump, or use of an existing dump), verify the acting process identity, clear confident false positives (especially AV/EDR/OS access and true false alarms), and treat dump activity as suspicious until a proven legitimate workflow exists. Then check for credential reuse.  
Use when: An alert or case suggests LSASS process access, LSASS memory dump, minidump of `lsass.exe`, use of an existing LSASS dump artifact, or credential dumping from LSASS (MITRE ATT&CK T1003.001). Primary job is **malicious vs legitimate judgment** and **accurate false-positive elimination** — not rediscovering that “something touched LSASS.”  
Prerequisites: Host telemetry for process access to LSASS and/or dump file creation (Sysmon, EDR, or equivalent). Process-create and auth logs help for identity and follow-on checks. Estate allowlists for AV/EDR paths are maintained by the SOC content owner.  
Priority: 80  
Review every: 180 days
Owner: Nimit
Covers techniques: MITRE ATT&CK T1003.001  
Search phrases: lsass dump; credential dump lsass; lsass process access; lsass memdump; MITRE T1003.001  
References:  
- https://attack.mitre.org/techniques/T1003/001/  
- https://car.mitre.org/analytics/CAR-2019-08-001/  
- https://car.mitre.org/analytics/CAR-2020-05-001/

### Applies when

1. Technique = MITRE ATT&CK T1003.001  
2. Rule = add your real detection rule IDs here when you have them

### Core judgment (read first)

| Branch | Meaning | Default posture |
|--------|---------|-----------------|
| **False alarm** | No LSASS-related activity at all for this alert: wrong target, and no live LSASS access, no new dump create/cmdline, and no use/access/copy of an existing LSASS dump artifact | **FALSE_POSITIVE** |
| **Access only** | Another process opened a handle to LSASS (e.g. Sysmon 10) and **no** LSASS dump artifact / MiniDump pattern / existing-dump use is present | Identify actor. Verified AV/EDR/OS → strong **FALSE_POSITIVE**. Unverified identity → **NEEDS_HUMAN** or **TRUE_POSITIVE** |
| **Dump** | LSASS memory was written to a dump file, clear MiniDump / dump cmdline against LSASS, **or** an existing LSASS dump artifact was accessed, copied, or used | **Suspicious by default.** **FALSE_POSITIVE** only with a proven legit workflow that matches telemetry. Otherwise **TRUE_POSITIVE** or **NEEDS_HUMAN** |

**Access ≠ dump.** Antivirus and EDR agents commonly **open and read** LSASS memory without creating a `.dmp`. Mentors may call that “AV dumping LSASS”; in telemetry it is usually **process access**, not a dump file.

**Never trust process name alone.** Require full path + trusted signature (and parent when available). A binary named like Defender under `Downloads` is not Defender.

**Dual-use dumpers** (`taskmgr.exe`, `procdump.exe`, `WerFault.exe`, Process Explorer, SQLDumper): signed Microsoft/admin tools can still be credential theft. Do **not** false-positive on “signed” or “built-in” alone.

## Outline

### Phase 1 — Classify: false alarm, access, or dump

#### Step 1 — Check
**Question:** Did this alert involve any LSASS-related activity — live access, a new dump, or use of an existing dump — or is there nothing LSASS-related at all?

**Focus:** Start from what the alert/case actually claims, then confirm in telemetry:  
1. Confirm whether the **target** is `lsass.exe` (full path under `Windows\System32` when present).  
2. Find **live process access** evidence if available: Sysmon Event ID **10** (ProcessAccess), or Windows Security **4656/4663** object access to LSASS. Note `SourceImage` / calling process, `GrantedAccess` (dump-relevant masks usually include `PROCESS_VM_READ` `0x10`, e.g. `0x1010`, `0x1410`, `0x1fffff`), and `CallTrace` when present (`dbgcore` / `dbghelp` often indicate a dump API path; `UNKNOWN` frames are more suspicious).  
3. Find **new dump** evidence if available: Sysmon Event ID **11** (or equivalent) for an LSASS-related dump file (names such as `lsass*.dmp`, `*.dmp` written right after LSASS access); process-create command lines that dump LSASS (e.g. `procdump` targeting `lsass`, `rundll32` + `comsvcs.dll` + `MiniDump`); Task Manager creating `lsass*.dmp`.  
4. Find **existing-dump use** if live LSASS was not opened: in the alert itself and nearby host logs, look for open/read/copy/archive/transfer of an existing LSASS dump artifact (e.g. `lsass*.dmp`, WER/IR dump paths naming LSASS). Access or use of a pre-existing dump **is dump-class activity** — investigate it; do not treat as false alarm.  
5. Record host, time, acting process, user, and which of the above (if any) matched.

**Escalate if:** Evidence shows live LSASS memory-read access, a new LSASS dump / dump cmdline, **or** access/copy/use of an existing LSASS dump artifact.

**Benign if:** No LSASS-related activity at all for this alert — wrong target / bad match, and no live LSASS access, no new dump create/cmdline, and no existing-dump use/access/copy (false alarm).

**Evidence before Done:** Cite the live-access event, new-dump / dump-cmdline event, and/or existing-dump use event — or state that none of these exist.

---

#### Step 2 — Decision
**Title:** Event class

**Focus:** Pick one class from Step 1. Later steps depend on this branch. Primary goal afterward is **accurate FP elimination** on verified access, and **strict proof** before FP on dumps.

**Escalate if:** Class is **Dump**, or **Access only** with an unverified / unexpected actor.

**Benign if:** Class is **False alarm**, or **Access only** with a verified security/OS actor (confirmed in the access phase).

**Options:**
1. `false_alarm` — No LSASS-related activity at all (no live access, no new dump/cmdline, no existing-dump use) → disposition as false positive after a short note  
2. `access_only` — Handle open / memory read; no dump artifact, dump cmdline, or existing-dump use → Phase 2  
3. `dump` — New dump file, clear LSASS dump technique, **or** use/access/copy of an existing LSASS dump → Phase 3  

---

### Phase 2 — Access only: eliminate false positives

*Use when Step 2 = `access_only`. Skip this phase for `dump` (still identify the actor inside Phase 3).*

#### Step 3 — Check
**Question:** Is the process that opened LSASS a verified AV, EDR, or OS component?

**Focus:** Recover actor identity from the access event and matching process-create if available:  
- Full **path** (expected product directory vs Desktop / Temp / Downloads / user profile / random folder)  
- **Code signature** subject and trusted status (not filename)  
- **Original filename** / hash when present  
- **Parent** process and how it was launched  
- **User** context (SYSTEM/service vs interactive user)  
- Whether this same identity routinely opens LSASS on this host role  

Typical **FALSE_POSITIVE** access actors when path + signer + parent match inventory: antivirus engine, EDR sensor, and normal OS components that query LSASS.  

**Not enough for FP:** process name equals a security product; unsigned copy; correct-looking name from a writable path; first-seen binary; missing signature metadata with no other corroboration.

**Escalate if:** Path, signer, parent, or user do not match a known security/OS inventory entry for this estate, or identity cannot be verified from telemetry.

**Benign if:** Full path + trusted signature (+ parent when available) match a known AV/EDR/OS component, access is consistent with that product’s normal behavior, and **no** LSASS dump file was created by this activity.

**Evidence before Done:** Path, signer, parent, user, and “verified inventory match: yes/no.”

---

#### Step 4 — Decision
**Title:** Access-only disposition lean

**Focus:** Access-only cases exist mainly so the agent can **clear FPs** when identity is solid. If identity is weak, do not guess “probably Defender.”

**Escalate if:** Actor is not verified → treat as suspicious access (continue to follow-on if dump may have been missed; else lean true positive / needs human at final disposition).

**Benign if:** Actor fully verified as AV/EDR/OS access with no dump artifact.

**Options:**
1. `verified_security_or_os_access` — strong false-positive candidate; still run a quick related-activity lookup if evidence is thin, then disposition  
2. `unverified_or_suspicious_access` — do not FP; continue enrichment / follow-on / needs human or true positive  
3. `access_may_be_dump_incomplete_telemetry` — dump file telemetry missing but CallTrace/cmdline suggests dump → treat under Phase 3 dump rules  

---

### Phase 3 — Dump: suspicious until proven

*Use when Step 2 = `dump`, or Step 4 selected dump-equivalent incomplete telemetry.*

#### Step 5 — Check
**Question:** What dump pattern and actor do the logs show?

**Focus:** Name the pattern concretely:  
- **Clear malicious / high-confidence abuse patterns:** `rundll32` loading `comsvcs.dll` with `MiniDump` and an LSASS PID; unsigned or user-writable dumper; known offensive dump tool names/paths; dump written from script hosts (`cmd`, PowerShell) with dump arguments; unexpected open/copy/transfer of an existing `lsass*.dmp` / LSASS WER dump.  
- **Dual-use patterns (suspicious by default):** `taskmgr.exe` creating `lsass*.dmp`; `procdump` / `procdump64` targeting `lsass`; Process Explorer dump of LSASS; `WerFault` / `WerFaultSecure` writing an LSASS dump; SQLDumper-style LSASS dump artifacts; approved-looking tools opening a pre-existing LSASS dump without IR context.  
- **Crash/IR-shaped patterns:** WerFault + dump under standard WER/Minidump locations **with** correlating LSASS crash/fault evidence; documented IR/forensic agent path writing to (or reading from) an approved acquisition location.  

Record: acting process full path, signature, command line, parent, user, dump file path (new or pre-existing), whether this was create vs use of an existing dump, host, time.

**Escalate if:** Any dump of LSASS (new or existing-dump use) by an unexpected actor, any clear abuse cmdline pattern, dual-use dumper without a matching approved workflow, or dump path under Temp / Desktop / Downloads / user profile / non-approved IR location.

**Benign if:** None yet at this step — dumps are not benign by pattern alone. Benign only after Step 6 proves workflow + identity alignment.

**Evidence before Done:** Pattern name, actor path/signer/cmdline/parent, dump path.

---

#### Step 6 — Check
**Question:** Is there a proven legitimate reason this LSASS dump was taken?

**Focus:** For dual-use or IR-shaped dumps (including use of an existing dump) only, require **telemetry and workflow to agree**:  
- Approved IR / forensic acquisition for this host and window (ticket/change) **and** tool identity matches the approved tool (path + signer + parent + dump destination / dump being read)  
- Vendor/Microsoft support request that specifically asked for an LSASS dump **and** interactive admin context matches  
- Real LSASS crash/fault correlating with WerFault **and** dump in a normal WER location (not an attacker-chosen folder)  
- Authorized red/purple team exercise covering this host/time  

**Do not FP if:** ticket exists but binary path/signer/parent/dump location contradict the claimed tool; “admin often troubleshoots” with no record; ProcDump/Taskmgr dumped LSASS with no IR/support case; WerFault dump with no crash evidence and unusual path; unexpected open/copy of a pre-existing LSASS dump with no IR/support reason.

**Escalate if:** No matching workflow, workflow conflicts with telemetry, or clear abuse pattern from Step 5.

**Benign if:** Workflow document/exercise roster **and** actor identity **and** dump path **and** user/host/time all align, with no contradictory exfil or follow-on (Step 8–9).

**Evidence before Done:** Ticket/exercise/support/crash reference or “none”; identity match yes/no; contradictions listed.

---

#### Step 7 — Lookup
**Title:** Related LSASS access, process create, and dump artifacts on the host

**Focus:** Same host near alert time: process access to `lsass.exe`, process creates for the acting tool, dump file creates/renames/copies, opens or transfers of existing LSASS dump artifacts, registry changes tied to Silent Process Exit / IFEO if visible, suspicious driver loads preceding the dump.

**Tool:** log search  
**Time window:** alert time ± 60 minutes  
**Limit:** 50  
**When:** When the runbook starts (or when dump class is selected)

---

#### Step 8 — Lookup
**Title:** Follow-on authentications after the dump

**Focus:** After dump time: successful logons or ticket use for users that were on the host; auth from new source hosts/IPs; related lateral-movement or credential-reuse alerts. Offline cracking means reuse may be delayed — absence in a short window does not prove safety if the dump itself is unapproved.

**Tool:** log search  
**Time window:** dump time to +24 hours (widen if case age requires)  
**Limit:** 50  
**When:** When dump class is selected

---

#### Step 9 — Check
**Question:** Were privileged credentials likely exposed, and is there reuse?

**Focus:** Who was logged on near dump time (especially admin/service accounts); whether those identities appear in post-dump auth from unexpected sources; whether the dump file was copied or archived oddly.

**Escalate if:** Unapproved dump (already) **or** privileged exposure with suspicious reuse **or** dump staging/exfil signs.

**Benign if:** Dump already proven approved in Step 6 **and** follow-on hunt is clean **and** no contradictory staging.

**Evidence before Done:** Account names (no secrets), reuse yes/no, staging yes/no.

---

### Phase 4 — Decide

#### Step 10 — Decision
**Title:** Disposition

**Focus:** Apply the branch rules. Prefer a confident **FALSE_POSITIVE** when evidence fully supports it. Prefer **TRUE_POSITIVE** for unapproved dumps and clear abuse patterns. Use **NEEDS_HUMAN** when identity or workflow cannot be verified — do not invent FP.

**FALSE_POSITIVE when all that apply for the branch:**  
- **False alarm:** no LSASS-related activity at all for this alert (no live access, no new dump/cmdline, no existing-dump use/access/copy).  
- **Access only:** verified AV/EDR/OS identity (path + trusted signer + expected parent/behavior) and no LSASS dump artifact / existing-dump use from this activity.  
- **Dump:** proven IR/support/crash/exercise workflow **and** telemetry identity/path/user/host/time match **and** follow-on/staging clean.

**TRUE_POSITIVE when any apply:**  
- Clear abuse pattern (e.g. `rundll32` + `comsvcs` MiniDump against LSASS; unsigned/user-writable dumper; offensive dump tooling).  
- LSASS dump (new or use of an existing dump artifact) by dual-use tool / unexpected actor without a proven matching workflow.  
- Access-only from an impersonation-shaped identity (security product name, wrong path/unsigned).  
- Unapproved dump or existing-dump use plus staging/exfil or suspicious post-dump credential use.

**NEEDS_HUMAN when:**  
- Signature/path/parent incomplete so actor cannot be verified.  
- Dual-use dump with partial ticket or conflicting telemetry.  
- Access-only from an unfamiliar but possibly legitimate agent not yet in inventory.  
- Crash vs WerFault-abuse story cannot be resolved from available logs.

**Escalate if:** TRUE_POSITIVE conditions above.

**Benign if:** FALSE_POSITIVE conditions above.

**Options:**
1. `true_positive` — Malicious or unapproved LSASS credential-dump activity  
2. `false_positive` — False alarm, verified security/OS access, or proven approved dump workflow  
3. `needs_human` — Missing, conflicting, or unverified identity/workflow evidence  

---

### Phase 5 — Respond

#### Step 11 — Action
**Title:** Recommend containment when true positive

**Focus:** Host isolation or heightened monitoring; reset/revoke exposed credentials and sessions; preserve acting-process, dump-file, and auth evidence; expand hunt to lateral movement. Record recommendations only — do not claim containment was executed.

**Instructions:** Recommend host isolation or close monitoring, reset or revoke exposed credentials and sessions, preserve process/dump/auth evidence, and widen the hunt. Record the recommendation only.

---

#### Step 12 — Record
**Title:** Write the triage note

**Focus:** Event class (false alarm / access only / dump); actor path, signer, parent, cmdline; dump path or “none”; workflow ticket/exercise/crash or “none”; FP/TP rationale in one or two concrete sentences; follow-on findings; disposition.

**Instructions:** Short evidence-based note only. No passwords, hashes, or secrets.

---

## Appendix — explainable false negatives (for human reviewers; not investigator-facing)

*People only — not part of the agent's phases/steps or investigator prompt. This documents coverage limits for reviewers/owners.*

This runbook only judges cases that reach the investigator. The five cases below **never create a case** — no alert is raised or forwarded, so the agent never runs and no human ever sees the activity. No runbook logic can catch them within this alert-driven architecture; do not overclaim coverage beyond them.

| # | Case | What it means, in plain terms |
|---|------|-------------------------------|
| F1 | **Blind host** | The host has no EDR/Sysmon coverage, or process-access to LSASS is not collected. LSASS is read or dumped, but nothing is recorded and no alert is sent. |
| F2 | **No new observable event** | Credentials are read in memory by reusing a handle already held inside a compromised legitimate process. No dump file is created, no new process opens LSASS, and no `MiniDumpWriteDump` / `dbgcore` pattern appears — so nothing distinct is forwarded to the SIEM. |
| F3 | **Telemetry blinded before ingestion** | The attacker disables the EDR/logging, or deletes events locally, *before* the first event leaves the host, and the dump completes inside that blind window. The events never reach the SIEM. |
| F4 | **Memory taken outside the guest** | LSASS memory is copied from a VM/hypervisor snapshot memory file, or a pre-existing WER/IR dump or backup is taken and parsed offline. No process inside Windows accesses `lsass.exe`, so no Windows LSASS event exists. |
| F5 | **Suppressed before case creation** | The SIEM auto-closes/suppresses activity under an allowlisted identity, and the attacker is genuinely operating under that compromised security product itself (not a renamed copy — a rename fails path/signature checks and must escalate). The case is never created. |

**Not false negatives:** any case that reaches the investigator and is escalated as `TRUE_POSITIVE` or `NEEDS_HUMAN` is caught (human review is assumed accurate). Ambiguous dual-use dumps, crash-vs-WerFault abuse, and unverified “AV did it” access must be escalated under Phase 3–4 — never written off as expected misses.
