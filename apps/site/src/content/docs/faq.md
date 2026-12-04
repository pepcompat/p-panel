---
title: FAQ
description: Short answers to common questions about pPanel's design, safety, requirements and status.
section: Reference
order: 50
---

## Is pPanel ready for production?

Not yet certified. 0.9.0-rc.6 is a release candidate that passes every test suite in a lab, but installs
on real VMs, public ACME certificates for managed sites, the GitHub App and DigitalOcean have not been
verified, releases are unsigned and there is no high availability. Try it on non-critical servers first.
See [Known limitations](/docs/known-limitations).

## Do I have to open a port on my servers?

No. The agent connects outbound to the Center on 443 (enrollment) and 4443 (mutual TLS). It never listens.
See [Network and ports](/docs/network-and-ports).

## What happens to my sites if the Center goes down?

They keep serving. The agent never stops or reconfigures workloads because it lost the Center. You lose
the UI, deployments and approvals until the Center is back. Agents reconnect by themselves and buffer logs
meanwhile.

## Will importing my existing Nginx sites change them?

No. Discovery is read-only. A site stays observed until you explicitly adopt it, and every later change is
a revision that is validated, approved, applied and reverted automatically if its check fails. See
[Import Nginx sites](/docs/nginx-import).

## Can someone run arbitrary commands on my servers through pPanel?

No. There is no shell API. The agent runs a fixed set of typed jobs. The browser SSH terminal is for people
only, goes through the Center's SSH gateway with 2FA, and production sessions need approval. See
[SSH terminal](/docs/ssh-terminal).

## Can an AI client deploy to production?

It can request a production deployment, but only a person can approve it. AI clients' rights are limited to
their owner's rights and their granted scopes. See [AI and MCP](/docs/ai-mcp).

## Which Linux distributions are supported?

The Center needs Linux amd64 or arm64 with Docker 24+ and Compose 2.20+; Ubuntu 22.04 and 24.04 are tested.
Managed servers need Linux amd64 or arm64 with systemd. See [Requirements](/docs/requirements).

## Do I need a public domain?

No. Use `--tls internal` on a private network. Browsers then need to trust Caddy's root CA, and agents get
it with `--ca-file`. See [Install options](/docs/install-options).

## Where is my data stored?

Center state is in PostgreSQL in the `ppanel_pgdata` Docker volume on the Center host; configuration and
secrets are in `/opt/ppanel/.env`. Agent identity is in `/var/lib/ppanel-agent` on each server.

## What if I lose the master key?

Every encrypted value in the database and its backups becomes unreadable. You would set up a new CA,
re-enroll every server and re-enter every secret and 2FA factor. That is why you
[escrow it offline](/docs/install-center) right after installing.

## Can I run two Centers for redundancy?

No. One Center process is supported. Back it up and rehearse a recovery instead
([Center backup](/docs/center-backup)).

## How do I upgrade?

Center first with `upgrade.sh`, then the agents with `install-agent.sh --version <new>`. A pre-upgrade dump
lets you roll back. See [Upgrade and rollback](/docs/upgrade-rollback).

## Are there default accounts?

No. The installer creates none. You create the first owner with a one-time setup token. See
[First login](/docs/first-login).

## Which languages does the UI support?

English by default, with Thai as an option.

## Is there an API?

Yes, the same one the UI uses, under `/api/v1`. See [API](/docs/api).
