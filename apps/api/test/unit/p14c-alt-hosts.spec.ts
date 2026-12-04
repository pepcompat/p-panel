import { describe, expect, it } from 'vitest';
import { altHosts, loadConfig } from '../../src/config/config';

// 0.9.0-rc.6: the Center is reachable at its domain and at extra hosts (e.g. the server IP)
const base = {
  DATABASE_URL: 'postgresql://x:y@127.0.0.1:5432/z',
  PPANEL_MASTER_KEY: Buffer.alloc(32, 1).toString('base64'),
  JWT_ACCESS_SECRET: 'x'.repeat(40),
  NODE_ENV: 'test',
  WEB_ORIGIN: 'https://panel.example.com',
  PPANEL_GATEWAY_HOSTNAMES: 'panel.example.com',
};

describe('PPANEL_ALT_HOSTS', () => {
  it('parses comma and/or whitespace separated hosts', () => {
    expect(altHosts('')).toEqual([]);
    expect(altHosts(' 203.0.113.10 ')).toEqual(['203.0.113.10']);
    expect(altHosts('203.0.113.10, alt.example.net  10.0.0.5')).toEqual([
      '203.0.113.10',
      'alt.example.net',
      '10.0.0.5',
    ]);
  });

  it('unset (compose passes an empty string) changes nothing', () => {
    const c = loadConfig({ ...base, PPANEL_ALT_HOSTS: '' });
    expect(c.webOrigins).toEqual(['https://panel.example.com']);
    expect(c.gatewayHostnames).toEqual(['panel.example.com']);
  });

  it('adds an https origin and a gateway SAN per host, without duplicates', () => {
    const c = loadConfig({
      ...base,
      PPANEL_ALT_HOSTS: '203.0.113.10 panel.example.com,2001:db8::1',
    });
    expect(c.webOrigins).toEqual([
      'https://panel.example.com',
      'https://203.0.113.10',
      'https://[2001:db8::1]',
    ]);
    expect(c.gatewayHostnames).toEqual(['panel.example.com', '203.0.113.10', '2001:db8::1']);
  });
});
