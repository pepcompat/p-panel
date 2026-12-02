# Docs content (pPanel site)

Each `*.md` file in this folder is one page at `/docs/<slug>`, where `<slug>` is the file name without `.md`. This
README itself is not a page.

## Front matter (required, YAML subset: `key: value` per line, strings may be quoted)

```md
---
title: Install the Center
description: One-line install with get-ppanel.sh, requirements and options.
section: Installation
order: 20
---
```

- `section`: one of, in sidebar order, `Getting started`, `Installation`, `Using pPanel`, `Reference`.
- `order`: number; pages sort by `order` inside a section (use steps of 10).
- `title`: sidebar label and page `<h1>`. Do not repeat it as a `# heading` in the body.
- `description`: one sentence, shown under the title and in search results.

## Body

- GitHub-flavoured Markdown: tables, fenced code blocks with a language (`bash`, `json`, `yaml`, `text`, `http`),
  `##` / `###` headings (they make the on-page table of contents), links, lists, inline code.
- Links to other pages: `/docs/<slug>` (for example `[enroll a server](/docs/enroll-servers)`). External links:
  full `https://` URLs.
- Callouts: a blockquote whose first word is bold `**Note**`, `**Warning**` or `**Tip**`, for example
  `> **Warning** Keep the escrow file off the Center host.`
- No raw HTML, no images (the site has none yet).

## Page list (slug → section, order)

| Slug                | Section         | Order |
| ------------------- | --------------- | ----- |
| `introduction`      | Getting started | 10    |
| `quick-start`       | Getting started | 20    |
| `concepts`          | Getting started | 30    |
| `requirements`      | Installation    | 10    |
| `install-center`    | Installation    | 20    |
| `install-options`   | Installation    | 30    |
| `network-and-ports` | Installation    | 40    |
| `first-login`       | Installation    | 50    |
| `enroll-servers`    | Installation    | 60    |
| `upgrade-rollback`  | Installation    | 70    |
| `center-backup`     | Installation    | 80    |
| `uninstall`         | Installation    | 90    |
| `servers`           | Using pPanel    | 10    |
| `nginx-import`      | Using pPanel    | 20    |
| `nginx-changes`     | Using pPanel    | 30    |
| `deploy-apps`       | Using pPanel    | 40    |
| `auto-deploy`       | Using pPanel    | 50    |
| `approvals`         | Using pPanel    | 60    |
| `logs`              | Using pPanel    | 70    |
| `monitoring-alerts` | Using pPanel    | 80    |
| `backups`           | Using pPanel    | 90    |
| `network-gateway`   | Using pPanel    | 100   |
| `ssh-terminal`      | Using pPanel    | 110   |
| `firewall`          | Using pPanel    | 120   |
| `plugins-databases` | Using pPanel    | 130   |
| `ai-mcp`            | Using pPanel    | 140   |
| `users-roles-audit` | Using pPanel    | 150   |
| `api`               | Reference       | 10    |
| `security`          | Reference       | 20    |
| `troubleshooting`   | Reference       | 30    |
| `known-limitations` | Reference       | 40    |
| `faq`               | Reference       | 50    |
