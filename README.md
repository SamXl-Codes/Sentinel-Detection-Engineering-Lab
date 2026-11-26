# Microsoft Sentinel Detection Engineering Lab

A documented detection engineering project with **six KQL hunting/detection queries**, a deterministic Python replay engine, synthetic events, unit tests and investigation playbooks.

> **Scope:** The supplied queries are designed for Microsoft Sentinel/Defender data sources. Python replay tests are implemented and can be executed offline; this is **not evidence of a connected Sentinel workspace or production detection coverage**. Live KQL and alert rule validation require a properly configured test tenant.

## Detection catalog

| ID | Purpose | Data table / platform | ATT&CK |
|---|---|---|---|
| SENT-001 | Burst of failed Entra sign-ins | `SigninLogs` / Sentinel | T1110 |
| SENT-002 | Repeated Windows logon failures | `SecurityEvent` / Sentinel | T1110 |
| SENT-003 | Encoded PowerShell launch | `DeviceProcessEvents` / Defender XDR | T1059.001 |
| SENT-004 | Directory privileged-role addition | `AuditLogs` / Sentinel | T1098 |
| SENT-005 | Registry Run key modification | `DeviceRegistryEvents` / Defender XDR | T1547.001 |
| SENT-006 | Multi-port network probe | `CommonSecurityLog` / Sentinel | T1046 |

The SQL-like KQL files in `queries/` contain evidence and entity projections. Thresholds are demonstrative and must be tuned against real traffic before enabling automated incidents. A detection event alone is not proof of compromise.

## Run locally

Python 3.10+ and the standard library are sufficient.

```bash
python -m unittest discover -s tests -v
python -m sentinel_lab replay --events data/synthetic_events.jsonl
python -m sentinel_lab replay --events data/synthetic_events.jsonl --output reports/synthetic-findings.json
```

Expected synthetic replay: **six rule findings**. This is based solely on intentionally crafted fictional events and does not establish a real-world true-positive rate.

## Architecture

```mermaid
flowchart TD
  A[Generated synthetic JSONL] --> B[Python replay engine]
  B --> C[Detections + evidence JSON]
  C --> D[Unit tests and investigation playbooks]
  E[Sentinel / Defender tables, optional] -. not connected .-> F[KQL queries requiring validation]
  F -. research and tuning .-> D
```

## Test coverage

- Known-positive events for six detection types and negatives for common benign patterns.
- Input validation and 15-minute/10-minute correlation windows.
- Multiple source tables and simple ATT&CK technique mapping.
- Explicit separation of synthetic replay from Sentinel query execution.

## Real lab verification needed

See [the setup and evidence checklist](docs/lab-setup.md), then [the incident investigation playbook](docs/triage-workflow.md). Only describe a detection as validated in Sentinel once the KQL has been executed on an authorised test workspace and results have been documented.

## Official references

- [KQL common tasks in Microsoft Sentinel](https://learn.microsoft.com/en-us/kusto/query/tutorials/common-tasks-microsoft-sentinel?view=microsoft-sentinel)
- [Log Analytics SecurityEvent examples](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/queries/securityevent)
- [Microsoft Sentinel data connector reference](https://learn.microsoft.com/en-us/azure/sentinel/data-connectors-reference)
