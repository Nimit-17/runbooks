---
id: remote_access
title: Remote access 
summary: Decide illegitimate remote execution vs approved remote admin. Confirm real remote activity, read method from process hierarchy, verify actor, require positive proof before FP, then check follow-on.
use_when: Alert suggests remote logon or remote command execution (RDP, PsExec/service exec, WMI, WinRM/PowerShell remoting, SMB admin shares) — T1021 / related.
priority: 75
owner: Nimit
review_every_days: 180
mitre: [T1021, T1021.001, T1021.002, T1021.006, T1047, T1569.002]
retrieval_queries:
  - remote access
  - lateral movement
  - psexec
  - winrm
  - wmi remote
applies_when:
  mitre: [T1021, T1021.001, T1021.002, T1021.006, T1047, T1569.002]
references:
  - https://attack.mitre.org/techniques/T1021/
  - https://attack.mitre.org/techniques/T1047/
  - https://attack.mitre.org/techniques/T1569/002/
---

## Triage

### Real remote access or remote execution — or false alarm? {#remote-check kind=check}
Focus: Confirm usable evidence of remote activity to this host: auth from another source (4624 types 3/10 or equivalent) and/or remote-style process tree (parent WmiPrvSE, wsmprovhost, winrshost, PSEXESVC/renamed service, or RDP session activity). Record host, user, source, time, parent→child.
Escalate if: Remote auth and/or remote-style execution confirmed.
Benign if: No usable remote auth or remote execution for this alert — false alarm or wrong runbook.

### Activity class {#activity-class kind=decision}
Focus: false_alarm stops after a short note. remote_activity continues — hierarchy and actor next. Do not FP real remoting here.
Options:
- false_alarm: False alarm → FP note | skips: auth-lookup, process-lookup, method-check, workflow-check, workflow-class, aftermath-lookup, aftermath-check, disposition, contain
- remote_activity: Real remote activity → investigate

## Investigate

### Remote authentications for this host {#auth-lookup kind=lookup}
Focus: Nearby successful logons to the host; logon type; source IP/workstation; account. Prefer the logon tied to the alert time.
```lookup
tool: log_search
window: case_first_seen-1h..case_last_seen+1h
limit: 20
run: on_attach
filter:
  host.name: "{{entity.host}}"
```

### Process creates with parent on this host {#process-lookup kind=lookup}
Focus: Process create (Sysmon 1 / 4688 or EDR): image, parent, command line, user near alert. Hierarchy names the method.
```lookup
tool: log_search
window: case_first_seen-30m..case_last_seen+30m
limit: 20
run: on_attach
filter:
  host.name: "{{entity.host}}"
```

### Method and actor identity? {#method-check kind=check}
Focus: From parent→child + auth, name the method (RDP / WMI / WinRM / PsExec-or-service / other). Verify actor: user, source, full image path, signer if present, parent — never tool name alone. Note service install 7045 / share 5145 if present.
Escalate if: Unexpected user/source, unverified or odd-path binary, renamed/unknown service exec, or shell under WMI/WinRM/PsExec with no IT context yet.
Benign if: Not yet — need approved-workflow proof before FP.

### Approved remote-admin workflow with matching telemetry? {#workflow-check kind=check}
Focus: Expected admin/helpdesk/automation for this host+time? Ticket/change only if estate uses it — and telemetry must match (same user, source, tool identity). Ticket alone never overrides bad telemetry.
Escalate if: No approved story, story conflicts with logs, or dual-use remoting without positive proof.
Benign if: Approved workflow AND identity+source+tool all align.

### Workflow judgment {#workflow-class kind=decision}
Focus: approved blocks toward FP only if aftermath is clean. abuse → TP path. unknown → cannot FP.
Options:
- approved: Approved remote admin — check aftermath
- abuse: Abuse pattern — TP lean
- unknown: Missing/inconclusive — FP blocked

### Follow-on activity after remote access {#aftermath-lookup kind=lookup}
Focus: After remote time: more remote jumps, odd auth, privilege use, dumps/malware, staging. Quiet short window alone ≠ safe if workflow was unknown/abuse.
```lookup
tool: log_search
window: case_last_seen..case_last_seen+1d
limit: 20
run: on_attach
filter:
  host.name: "{{entity.host}}"
```

### Aftermath hostile or clean? {#aftermath-check kind=check}
Focus: Hostile = further lateral, credential theft, ransomware prep, unexpected privileged actions. Clean only helps FP when workflow was approved+identity matched.
Escalate if: Hostile aftermath, or clean window untrusted because workflow/actor already abuse/unknown.
Benign if: Clean aftermath AND approved workflow AND verified identity.

### Disposition {#disposition kind=decision}
Focus: FP only on positive proof (identity + approved workflow + no contradiction). TP on abuse or hostile aftermath. NEEDS_HUMAN when dual-use or evidence incomplete. Never invent FP.
Options:
- true_positive: True positive — illegitimate remote access/exec
- false_positive: False positive — false alarm or proven approved remoting
- needs_human: Needs human — dual-use or missing/conflicting evidence

## Contain

### Recommend response {#contain kind=action}
Focus: TP: isolate/monitor host; reset/revoke used creds/sessions; preserve auth+process evidence; hunt same user/source elsewhere. FP: cite workflow; no isolate.

Record recommendation only. Do not claim containment was done.

## Close and learn

### Write the triage note {#note kind=record}
Focus: Method (hierarchy), user, source, tool identity, workflow proof or gap, aftermath, disposition reason.

Short evidence note only. No secrets.
