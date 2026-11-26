# Sentinel lab setup and reproducibility

## Offline

```bash
python -m unittest discover -s tests -v
python -m sentinel_lab replay --events data/synthetic_events.jsonl
```

The replay uses 100% synthetic JSONL. It **does not** run Kusto Query Language and does **not** access Microsoft Sentinel or Defender.

## Optional connected lab (not performed)

1. Obtain a disposable Microsoft tenant and an Azure subscription, subject to licensing and budget. Enable Microsoft Sentinel for an approved Log Analytics workspace.
2. Connect Microsoft Entra sign-in and audit data if licensed and permitted, onboard Windows security events, and optionally a CEF firewall device.
3. For `DeviceProcessEvents` and `DeviceRegistryEvents`, use **Defender XDR Advanced Hunting** or validate the availability of those tables in the chosen environment; do not assume a Sentinel workspace contains them.
4. Copy each query into the appropriate query editor and review schema differences. Configure time windows and thresholds with real benign baselines.
5. Test with **authorised**, reversible events in a dedicated test tenant or VM. Record KQL output, query execution timestamps, false-positive and detection validation notes.
6. Translate validated queries into analytics rules through supported deployment methods. Configure incident mappings and automate responses only after approvals.

## Evidence checklist

- Screenshots of data connectors with secrets, tenant IDs and user identities redacted.
- Query editor results and detection tuning notes (include false positives, missed detections and sample sizes).
- Rule metadata and ATT&CK mapping rationale.
- Case study containing analyst reasoning, a timestamped investigation timeline and safe remediation recommendation.

## Data governance

Synthetic samples use documentation-only IP ranges and `.example` names. Do not commit production telemetry, confidential threat intelligence, API keys or real sign-in information.
