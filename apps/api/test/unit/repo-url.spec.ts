import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

// 0.9.0-rc.3: release downloads pointed at github.com/pepcompat/ppanel (404) instead of the real repository.
// Every file that builds a download or documentation URL must name the real repository.
const ROOT = path.resolve(__dirname, '../../../..');
const REPO = 'https://github.com/pepcompat/p-panel';
const FILES = [
  'apps/api/src/enrollments/enrollments.service.ts',
  'apps/api/Dockerfile',
  'apps/web/Dockerfile',
  'apps/mcp/Dockerfile',
  'infra/release/install-agent.sh',
  'infra/release/get-ppanel.sh',
  'infra/release/systemd/ppanel-agent.service',
  'docs/INSTALL.md',
];
const WRONG = /github\.com\/pepcompat\/(?!p-panel\b)[\w.-]+/g;

describe('release and documentation URLs name the real repository', () => {
  it.each(FILES)('%s', (rel) => {
    const text = readFileSync(path.join(ROOT, rel), 'utf8');
    expect(text.match(WRONG) ?? []).toEqual([]);
    expect(text).toContain(REPO);
  });
});
