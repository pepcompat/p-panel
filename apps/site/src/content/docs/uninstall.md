---
title: Uninstall
description: Remove agents from servers and remove the Center, keeping or deleting its data.
section: Installation
order: 90
---

Remove the agents first, then the Center. Uninstalling pPanel never stops your applications: workloads,
Nginx configuration and containers on your servers stay as they are.

## 1. Remove the agents

For each server:

1. In the UI, open the server, go to **Settings → Revoke agent…** and confirm. Its certificate stops
   working at once.
2. On the server:

```bash
sudo bash install-agent.sh --uninstall           # stop, disable, remove binary and unit; keep identity
sudo bash install-agent.sh --uninstall --purge   # also delete /var/lib/ppanel-agent and /etc/ppanel-agent
```

If you no longer have `install-agent.sh` on the server, download it from the release page of your version
first. Agents of a Center that disappeared keep retrying with backoff until you remove them.

## 2. Keep a final backup

```bash
cd /opt/ppanel
sudo ./backup-center.sh dump /root/ppanel-final.sql.gz
```

Keep it together with the escrowed master key **only if** you may restore this Center later. Without the
key the dump's encrypted values are unreadable.

## 3. Stop the Center, keep the data

```bash
cd /opt/ppanel
sudo docker compose down
```

This removes the containers and keeps the Docker volumes (database, certificates). You can start it again
with `sudo docker compose up -d --wait`.

## 4. Remove everything

> **Warning** This permanently deletes the database, certificates and all Center configuration. It
> cannot be undone.

```bash
cd /opt/ppanel
sudo docker compose down -v
sudo rm -rf /opt/ppanel /opt/ppanel-installer
```

Optionally remove the images too:

```bash
sudo docker image ls 'ghcr.io/pepcompat/*'
sudo docker image rm <image ids>
```

Then remove any firewall rules, cron jobs or systemd timers you added for pPanel, and destroy the escrow
material once you are sure you will not restore.

## Related pages

- [Center backup](/docs/center-backup)
- [Enroll servers](/docs/enroll-servers)
