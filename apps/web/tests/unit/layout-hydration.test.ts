import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

// Regression: a React-rendered inline <script> in <head> intermittently failed hydration (React #418) in
// production. React must match it at its exact position, and webpack appends chunk <script> tags to <head>
// before hydration on fast loads. The theme-init script therefore lives at the start of <body>.
describe('root layout hydration safety', () => {
  const layout = readFileSync(path.resolve(__dirname, '../../src/app/layout.tsx'), 'utf8');

  it('renders no children inside <head>', () => {
    expect(layout).toMatch(/<head\s*\/>/);
    expect(layout).not.toMatch(/<head>[\s\S]*<\/head>/);
  });

  it('runs the theme-init script before the app tree in <body>, with the CSP nonce', () => {
    const body = layout.slice(layout.indexOf('<body>'));
    const script = body.indexOf('themeInitScript');
    expect(script).toBeGreaterThan(-1);
    expect(script).toBeLessThan(body.indexOf('<AppProviders>'));
    expect(body.slice(0, script)).toMatch(/<script[\s\S]*nonce=\{nonce\}/);
  });
});
