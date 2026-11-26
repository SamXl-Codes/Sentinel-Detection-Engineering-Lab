# Detection triage and investigation workflow

These are **playbook templates**, not claims of incidents observed in a live customer or tenant.

## 1. Identify source and rule

Check the alert rule ID, time window, data connector health, account/device/IP entities and whether the upstream event timestamps have arrived late.

## 2. Validate the signal

Reproduce the query with a narrower time window. Compare normal workload baseline, recent approved administrative changes and expected automation. Gather relevant host, sign-in or firewall records.

## 3. Decide severity and scope

- **SENT-001/002:** assess failed authentication attempts, sign-in successes after failures, MFA, client IP and affected accounts.
- **SENT-003:** inspect parent process, script context, account privileges and downstream activity. Encoded commands alone are not proof of malware.
- **SENT-004:** verify role assignment is approved, inspect initiator privileges and change record.
- **SENT-005:** inspect binary path, signer, parent process and device timeline before classifying persistence.
- **SENT-006:** identify authorised scanners and repeated activity against a service range.

## 4. Respond only with approval

Document evidence first. Follow the organisation's access and incident response policies. Do not automatically disable users or isolate endpoints based on one unconfirmed alert.

## 5. Close and tune

Record false-positive context, evidence, query revision, escalation, owner and post-incident review. Tune based on observed benign events rather than suppressing whole accounts or ranges indiscriminately.
