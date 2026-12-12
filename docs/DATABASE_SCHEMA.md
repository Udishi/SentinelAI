# Guardian database schema (migration 5)
Every organisation-owned table has `organization_id`; queries filter on it. Foreign keys are enforced.
Timestamps are UTC ISO text. Evidence is JSON text.

| Table | Purpose | Used now |
|---|---|---|
| organizations, memberships | Tenants, roles (owner, analyst, viewer) | Yes |
| assets | Registered domains, verification, monitoring settings | Yes |
| audit_logs | Who did what | Yes (asset actions) |
| scan_runs, scan_schedules | Scan history and persisted schedule | No |
| security_findings, remediation_tasks | Findings lifecycle and fixes | No |
| security_baselines, configuration_changes | Approved baselines and drift | No |
| notifications | Alerts with de-duplication key | No |

Unique: assets (organization_id, domain). Indexes: findings, scan runs, audit logs.
