// pPanel LAB fake DigitalOcean (P9, docs/P9_NETWORK_CONTRACT.md §2/§6). LAB ONLY. No dependencies.
//
// API (bearer token = env PPANEL_LAB_DO_TOKEN = read-only; env LAB_DO_WRITE_TOKEN = read + firewall write):
//   GET /v2/account
//   GET /v2/droplets?page=N&per_page=M   (paginated; default per_page is 2 here so the Center MUST follow links.pages.next)
//   GET /v2/vpcs?page=N&per_page=M
//   P11 Cloud Firewalls (in-memory, reset on restart):
//   GET /v2/firewalls?page=N&per_page=M  (paginated, read token OR write token)
//   GET /v2/firewalls/:id
//   PUT /v2/firewalls/:id                ONLY with the separate write token (env LAB_DO_WRITE_TOKEN); the read
//                                        token gets 403 like a read-only DO token. Body = DO's firewall update
//                                        body {name, inbound_rules, outbound_rules, droplet_ids, tags}; validated.
// Lab-only inspection / control (no auth, lab network + Mac loopback only):
//   GET  /_lab/firewalls/:id/history     every accepted PUT (newest last) with the full rule sets
//   POST /_lab/firewalls/reset           restore the seeded firewalls
//   POST /_lab/firewalls/fail-next-put   the next PUT answers 500 (Center-side error path)
// Per-node droplet metadata (no auth, like the link-local service at 169.254.169.254/metadata/v1.json):
//   GET /metadata/<node>/v1.json         node = node-a | node-b | gateway | node-f1 | node-f2 (P11)
//   GET /healthz
//
// Lab truth (must match infra/compose/lab.yml + scripts/lab/p9-net.sh): ONE region `lab1`, TWO VPCs.
//   vpc-a 10.110.0.0/24: node-a 10.110.0.11, gateway 10.110.0.20
//   vpc-b 10.120.0.0/24: node-b 10.120.0.12
// Public IPv4s are TEST-NET-3 placeholders (203.0.113.0/24): the lab has no real public addresses.
import { createServer } from 'node:http';

const TOKEN = process.env.PPANEL_LAB_DO_TOKEN || 'lab-do-token-not-a-secret';
const PORT = Number(process.env.PORT || 8080);
const DEFAULT_PER_PAGE = 2;
const REGION = { slug: 'lab1', name: 'pPanel Lab 1', available: true };

const VPCS = [
  {
    id: '5a4c1d0e-0000-4000-8000-00000000a001',
    urn: 'do:vpc:5a4c1d0e-0000-4000-8000-00000000a001',
    name: 'ppanel-lab-vpc-a',
    description: 'lab VPC A',
    region: 'lab1',
    ip_range: '10.110.0.0/24',
    default: true,
    created_at: '2026-11-01T00:00:00Z',
  },
  {
    id: '5a4c1d0e-0000-4000-8000-00000000b002',
    urn: 'do:vpc:5a4c1d0e-0000-4000-8000-00000000b002',
    name: 'ppanel-lab-vpc-b',
    description: 'lab VPC B',
    region: 'lab1',
    ip_range: '10.120.0.0/24',
    default: false,
    created_at: '2026-11-01T00:00:00Z',
  },
];

// node key -> droplet
const NODES = {
  'node-a': { id: 910001, name: 'lab-node-a', vpc: 0, priv: '10.110.0.11', pub: '203.0.113.11' },
  'node-b': { id: 910002, name: 'lab-node-b', vpc: 1, priv: '10.120.0.12', pub: '203.0.113.12' },
  gateway: { id: 910003, name: 'lab-gateway', vpc: 0, priv: '10.110.0.20', pub: '203.0.113.20' },
  // a droplet that is NOT a pPanel server (sync must ignore it, not invent a server)
  spare: { id: 910004, name: 'lab-spare', vpc: 1, priv: '10.120.0.99', pub: '203.0.113.99' },
  // P11 firewall targets (lab-node-f1 / f2; agent provider.metadataUrl .../metadata/node-f1|node-f2/v1.json)
  'node-f1': { id: 910011, name: 'lab-node-f1', vpc: 0, priv: '10.110.0.31', pub: '203.0.113.31' },
  'node-f2': { id: 910012, name: 'lab-node-f2', vpc: 0, priv: '10.110.0.32', pub: '203.0.113.32' },
};

// ---------------- P11 Cloud Firewalls ----------------
const WRITE_TOKEN = process.env.LAB_DO_WRITE_TOKEN || 'lab-do-write-token-not-a-secret';

function seedFirewalls() {
  const allOut = [
    { protocol: 'tcp', ports: '0', destinations: { addresses: ['0.0.0.0/0', '::/0'] } },
    { protocol: 'udp', ports: '0', destinations: { addresses: ['0.0.0.0/0', '::/0'] } },
    { protocol: 'icmp', destinations: { addresses: ['0.0.0.0/0', '::/0'] } },
  ];
  const mk = (id, name, inbound, dropletIds, tags) => ({
    id,
    name,
    status: 'succeeded',
    created_at: '2026-11-01T00:00:00Z',
    inbound_rules: inbound,
    outbound_rules: structuredClone(allOut),
    droplet_ids: dropletIds,
    tags,
    pending_changes: [],
  });
  return [
    // the P11 target: web + SSH, applied to lab-node-f1 / f2
    mk(
      'fb6045f1-0000-4000-8000-00000000f001',
      'lab-p11-web',
      [
        { protocol: 'tcp', ports: '22', sources: { addresses: ['0.0.0.0/0', '::/0'] } },
        { protocol: 'tcp', ports: '80', sources: { addresses: ['0.0.0.0/0', '::/0'] } },
        { protocol: 'tcp', ports: '443', sources: { addresses: ['0.0.0.0/0', '::/0'] } },
      ],
      [NODES['node-f1'].id, NODES['node-f2'].id],
      [],
    ),
    // an unrelated firewall on the P9 nodes (must stay untouched / unmanaged)
    mk(
      'fb6045f1-0000-4000-8000-00000000f002',
      'lab-legacy-ssh',
      [{ protocol: 'tcp', ports: '22', sources: { addresses: ['10.110.0.0/24'] } }],
      [NODES['node-a'].id],
      [],
    ),
    // tag-based firewall without droplets (third item: forces pagination with per_page=2)
    mk(
      'fb6045f1-0000-4000-8000-00000000f003',
      'lab-db-by-tag',
      [{ protocol: 'tcp', ports: '5432', sources: { tags: ['ppanel-lab'] } }],
      [],
      ['ppanel-db'],
    ),
  ];
}
let FIREWALLS = seedFirewalls();
let HISTORY = {}; // id -> [{ at, firewall }]
let FAIL_NEXT_PUT = false;

const FW_NAME = /^[A-Za-z0-9][A-Za-z0-9.-]{0,254}$/;
const FW_PORTS = /^(0|all|[1-9][0-9]{0,4}(-[1-9][0-9]{0,4})?)$/;

function validTargets(t, label) {
  if (!t || typeof t !== 'object' || Array.isArray(t)) return `${label} must be an object`;
  for (const k of Object.keys(t)) {
    if (!['addresses', 'droplet_ids', 'load_balancer_uids', 'kubernetes_ids', 'tags'].includes(k))
      return `${label}.${k} is not allowed`;
    if (!Array.isArray(t[k])) return `${label}.${k} must be an array`;
  }
  return null;
}

function validRules(rules, dir) {
  if (!Array.isArray(rules)) return `${dir}_rules must be an array`;
  if (rules.length > 50) return `${dir}_rules: at most 50`;
  for (const r of rules) {
    if (!r || !['tcp', 'udp', 'icmp'].includes(r.protocol))
      return `${dir}_rules: protocol must be tcp, udp or icmp`;
    if (r.protocol !== 'icmp' && !FW_PORTS.test(String(r.ports ?? '')))
      return `${dir}_rules: invalid ports`;
    const t = dir === 'inbound' ? r.sources : r.destinations;
    const e = validTargets(t, `${dir}_rules.${dir === 'inbound' ? 'sources' : 'destinations'}`);
    if (e) return e;
  }
  return null;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let n = 0;
    const chunks = [];
    req.on('data', (c) => {
      n += c.length;
      if (n > 256 * 1024) {
        reject(new Error('body too large'));
        req.destroy();
      } else chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function droplet(n) {
  return {
    id: n.id,
    name: n.name,
    memory: 1024,
    vcpus: 1,
    disk: 25,
    locked: false,
    status: 'active',
    created_at: '2026-11-01T00:00:00Z',
    region: REGION,
    size_slug: 's-1vcpu-1gb',
    vpc_uuid: VPCS[n.vpc].id,
    networks: {
      v4: [
        { ip_address: n.priv, netmask: '255.255.255.0', gateway: '0.0.0.0', type: 'private' },
        { ip_address: n.pub, netmask: '255.255.255.0', gateway: '203.0.113.1', type: 'public' },
      ],
      v6: [],
    },
    tags: ['ppanel-lab'],
  };
}

function metadata(key, n) {
  return {
    droplet_id: n.id,
    hostname: n.name,
    vendor_data: '',
    public_keys: [],
    auth_key: '',
    region: 'lab1',
    interfaces: {
      private: [
        {
          ipv4: { ip_address: n.priv, netmask: '255.255.255.0', gateway: '0.0.0.0' },
          mac: macFor(n.id, 2),
          type: 'private',
        },
      ],
      public: [
        {
          ipv4: { ip_address: n.pub, netmask: '255.255.255.0', gateway: '203.0.113.1' },
          mac: macFor(n.id, 1),
          type: 'public',
        },
      ],
    },
    floating_ip: { ipv4: { active: false } },
    dns: { nameservers: ['127.0.0.11'] },
    tags: ['ppanel-lab'],
    features: { dhcp_enabled: false },
    _lab: { node: key },
  };
}

function macFor(id, k) {
  const h = (id + k).toString(16).padStart(6, '0').slice(-6);
  return `de:ad:be:${h.slice(0, 2)}:${h.slice(2, 4)}:${h.slice(4, 6)}`;
}

function send(res, status, body) {
  const b = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(b),
  });
  res.end(b);
}

function paginate(req, url, items, key) {
  const page = Math.max(1, parseInt(url.searchParams.get('page') || '1', 10) || 1);
  const per = Math.min(
    200,
    Math.max(
      1,
      parseInt(url.searchParams.get('per_page') || String(DEFAULT_PER_PAGE), 10) ||
        DEFAULT_PER_PAGE,
    ),
  );
  const last = Math.max(1, Math.ceil(items.length / per));
  const base = `http://${req.headers.host}${url.pathname}`;
  const pages = {};
  if (page < last) {
    pages.next = `${base}?page=${page + 1}&per_page=${per}`;
    pages.last = `${base}?page=${last}&per_page=${per}`;
  }
  if (page > 1) {
    pages.first = `${base}?page=1&per_page=${per}`;
    pages.prev = `${base}?page=${page - 1}&per_page=${per}`;
  }
  return {
    [key]: items.slice((page - 1) * per, page * per),
    links: { pages },
    meta: { total: items.length },
  };
}

async function firewallRoutes(req, url, done) {
  const auth = req.headers.authorization || '';
  const m = url.pathname.match(/^\/v2\/firewalls(?:\/([0-9a-f-]{36}))?$/);
  if (!m) return false;
  const canRead = auth === `Bearer ${TOKEN}` || auth === `Bearer ${WRITE_TOKEN}`;
  if (!canRead) {
    done(401, { id: 'Unauthorized', message: 'Unable to authenticate you' });
    return true;
  }
  const id = m[1];
  if (!id) {
    if (req.method !== 'GET') {
      done(405, {
        id: 'method_not_allowed',
        message: 'lab fake: firewall create is not implemented',
      });
      return true;
    }
    done(200, paginate(req, url, FIREWALLS, 'firewalls'));
    return true;
  }
  const idx = FIREWALLS.findIndex((f) => f.id === id);
  if (idx < 0) {
    done(404, { id: 'not_found', message: 'The resource you were accessing could not be found.' });
    return true;
  }
  if (req.method === 'GET') {
    done(200, { firewall: FIREWALLS[idx] });
    return true;
  }
  if (req.method !== 'PUT') {
    done(405, { id: 'method_not_allowed', message: 'lab fake: GET/PUT only' });
    return true;
  }
  if (auth !== `Bearer ${WRITE_TOKEN}`) {
    done(403, { id: 'forbidden', message: 'You do not have access for the attempted action.' });
    return true;
  }
  let body;
  try {
    body = JSON.parse(await readBody(req));
  } catch {
    done(400, { id: 'bad_request', message: 'invalid JSON body' });
    return true;
  }
  if (FAIL_NEXT_PUT) {
    FAIL_NEXT_PUT = false;
    done(500, { id: 'server_error', message: 'lab fake: injected failure' });
    return true;
  }
  const err =
    (typeof body?.name !== 'string' || !FW_NAME.test(body.name) ? 'name is invalid' : null) ||
    validRules(body.inbound_rules ?? [], 'inbound') ||
    validRules(body.outbound_rules ?? [], 'outbound') ||
    (!Array.isArray(body.droplet_ids ?? []) || !Array.isArray(body.tags ?? [])
      ? 'droplet_ids and tags must be arrays'
      : null);
  if (err) {
    done(422, { id: 'unprocessable_entity', message: err });
    return true;
  }
  const fw = {
    ...FIREWALLS[idx],
    name: body.name,
    inbound_rules: body.inbound_rules ?? [],
    outbound_rules: body.outbound_rules ?? [],
    droplet_ids: body.droplet_ids ?? [],
    tags: body.tags ?? [],
    status: 'succeeded',
  };
  FIREWALLS[idx] = fw;
  (HISTORY[id] ||= []).push({ at: new Date().toISOString(), firewall: structuredClone(fw) });
  done(200, { firewall: fw });
  return true;
}

function labRoutes(req, url, done) {
  if (!url.pathname.startsWith('/_lab/firewalls')) return false;
  const h = url.pathname.match(/^\/_lab\/firewalls\/([0-9a-f-]{36})\/history$/);
  if (req.method === 'GET' && h) {
    done(200, { history: HISTORY[h[1]] || [] });
  } else if (req.method === 'POST' && url.pathname === '/_lab/firewalls/reset') {
    FIREWALLS = seedFirewalls();
    HISTORY = {};
    FAIL_NEXT_PUT = false;
    done(200, { ok: true, firewalls: FIREWALLS.length });
  } else if (req.method === 'POST' && url.pathname === '/_lab/firewalls/fail-next-put') {
    FAIL_NEXT_PUT = true;
    done(200, { ok: true });
  } else {
    done(404, { id: 'not_found', message: 'no such lab route' });
  }
  return true;
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url, 'http://lab-do-fake');
  let status = 200;
  const done = (s, body) => {
    status = s;
    send(res, s, body);
    console.log(
      JSON.stringify({
        ts: new Date().toISOString(),
        method: req.method,
        path: url.pathname,
        query: url.search,
        status,
      }),
    );
  };
  if (url.pathname === '/healthz') return done(200, { ok: true });
  if (labRoutes(req, url, done)) return;
  if (await firewallRoutes(req, url, done)) return;
  if (req.method !== 'GET')
    return done(405, { id: 'method_not_allowed', message: 'lab fake: GET only' });
  const md = url.pathname.match(/^\/metadata\/([a-z0-9-]+)\/v1\.json$/);
  if (md) {
    const n = NODES[md[1]];
    return n
      ? done(200, metadata(md[1], n))
      : done(404, { id: 'not_found', message: 'no such lab node' });
  }
  if (!url.pathname.startsWith('/v2/')) return done(404, { id: 'not_found', message: 'not found' });
  // the write token (P11) is a full-access token: it can read everything too
  const auth = req.headers.authorization || '';
  if (auth !== `Bearer ${TOKEN}` && auth !== `Bearer ${WRITE_TOKEN}`)
    return done(401, { id: 'Unauthorized', message: 'Unable to authenticate you' });
  switch (url.pathname) {
    case '/v2/account':
      return done(200, {
        account: {
          uuid: '0c0ffee0-0000-4000-8000-0000000000aa',
          email: 'lab@ppanel.lab',
          email_verified: true,
          status: 'active',
          droplet_limit: 25,
          team: { uuid: '0c0ffee0-0000-4000-8000-0000000000ab', name: 'pPanel Lab' },
        },
      });
    case '/v2/droplets':
      return done(200, paginate(req, url, Object.values(NODES).map(droplet), 'droplets'));
    case '/v2/vpcs':
      return done(200, paginate(req, url, VPCS, 'vpcs'));
    default:
      return done(404, {
        id: 'not_found',
        message: 'The resource you were accessing could not be found.',
      });
  }
});

server.listen(PORT, '0.0.0.0', () =>
  console.log(JSON.stringify({ msg: 'lab-do-fake listening', port: PORT })),
);
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => server.close(() => process.exit(0)));
