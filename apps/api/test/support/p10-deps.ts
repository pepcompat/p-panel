/**
 * Re-exports of API-only dependencies for specs outside apps/api (tests/security resolves bare
 * imports from its own directory, which has no node_modules).
 */
import { utils } from 'ssh2';

export { utils as sshUtils } from 'ssh2';
export { WebSocket } from 'ws';

/**
 * ssh2 1.16.0's generateKeyPairSync('ed25519') produces an unparsable key about 1 in 250 times (a
 * leading zero byte of the public key is dropped). Tests that need ssh2-generated (e.g. passphrase-
 * encrypted) ed25519 keys use this: it retries until the key parses.
 */
export function sshEd25519(opts?: { passphrase: string; cipher: string; rounds: number }) {
  for (let i = 0; i < 50; i++) {
    const kp = opts
      ? utils.generateKeyPairSync('ed25519', opts as never)
      : utils.generateKeyPairSync('ed25519');
    if (!(utils.parseKey(kp.private, opts?.passphrase) instanceof Error)) return kp;
  }
  throw new Error('could not generate a parsable ed25519 key');
}
