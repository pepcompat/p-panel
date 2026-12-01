# Rollback plan — 20261201100000_p11_firewall

Expand-only: adds `firewall_backends`, `firewall_policies`, `firewall_policy_versions`, `firewall_assignments`,
`firewall_observations`, `firewall_rollouts`, `firewall_rollout_targets` (closed-enum CHECKs), the nullable
`servers.firewall_facts` column and `provider_integrations.firewall_write BOOLEAN NOT NULL DEFAULT false`.

The normal path is `rollback.sh` with the pre-upgrade dump (`docs/MIGRATION_RUNBOOK.md` §8). Use this file only
when no usable dump exists.

Rolling back the schema does not touch hosts or cloud firewalls: rules already applied stay as last rolled out
(pPanel's `inet ppanel` table / `ppanel:`-tagged UFW rules / DigitalOcean firewalls). Finish or roll back running
rollouts first; a pending host apply is restored by its watchdog at the deadline even without the Center.

Stop the Center first, then:

```sql
BEGIN;
DROP TABLE IF EXISTS "firewall_rollout_targets";
DROP TABLE IF EXISTS "firewall_rollouts";
DROP TABLE IF EXISTS "firewall_observations";
DROP TABLE IF EXISTS "firewall_assignments";
DROP TABLE IF EXISTS "firewall_policy_versions";
DROP TABLE IF EXISTS "firewall_policies";
DROP TABLE IF EXISTS "firewall_backends";
ALTER TABLE "servers" DROP COLUMN IF EXISTS "firewall_facts";
ALTER TABLE "provider_integrations" DROP COLUMN IF EXISTS "firewall_write";
DELETE FROM "_prisma_migrations" WHERE "migration_name" = '20261201100000_p11_firewall';
COMMIT;
```

Then deploy the previous Center image. Queued `firewall.*` jobs are unknown job types for an older Center and
expire.
