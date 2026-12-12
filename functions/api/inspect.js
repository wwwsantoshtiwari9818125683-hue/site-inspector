const BLOCKED = /^(localhost$|127\.|0\.0\.0\.0|10\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|\[?::1\]?)/i;

const json = (data, status = 200) =>
  new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  });

async function doh(name, type) {
  try {
    const r = await fetch(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`,
      { headers: { accept: 'application/dns-json' } }
    );
    const j = await r.json();
    return (j.Answer || []).map((a) => a.data);
  } catch {
    return [];
  }
}

const API_DOC_PATHS = [
  '/openapi.json',
  '/openapi.yaml',
  '/swagger.json',
  '/swagger/v1/swagger.json',
  '/v3/api-docs',
  '/api-docs',
  '/api/docs',
  '/api/swagger.json',
  '/.well-known/openapi.json',
  '/graphql',
];

async function discoverApiDocs(origin) {
  const found = [];
  let spec = null;

  for (const path of API_DOC_PATHS) {
    const url = new URL(path, origin).href;
    try {
      const r = await fetch(url, {
        headers: {
          'user-agent': 'SiteInspector/1.0 (private and public-data-only)',
          accept: 'application/json, text/plain, */*',
        },
      });
      if (!r.ok) continue;

      const ct = r.headers.get('content-type') || '';
      const text = (await r.text()).slice(0, 500000);

      let parsed = null;
      try {
        parsed = JSON.parse(text);
      } catch {}

      const isSpec = parsed && (parsed.openapi || parsed.swagger || parsed.paths);
      const isGraphql = /graphql/i.test(text) && /(__schema|queryType|introspection)/i.test(text);

      if (isSpec) {
        found.push({
          url,
          kind: 'OpenAPI / Swagger',
          title: (parsed.info && parsed.info.title) || null,
          version: (parsed.info && parsed.info.version) || null,
        });
        if (!spec) {
          spec = {
            url,
            title: (parsed.info && parsed.info.title) || null,
            version: (parsed.info && parsed.info.version) || null,
            servers: (parsed.servers || []).map((s) => s.url).slice(0, 5),
            endpoints: Object.entries(parsed.paths || {})
              .slice(0, 60)
              .map(([p, ops]) => ({
                path: p,
                methods: Object.keys(ops || {})
                  .filter((m) => ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'].includes(m))
                  .map((m) => m.toUpperCase()),
              })),
          };
        }
      } else if (isGraphql) {
        found.push({ url, kind: 'GraphQL introspection', title: null, version: null });
      } else if (ct.includes('html') && /swagger|redoc|api docs/i.test(text)) {
        found.push({ url, kind: 'API docs page (HTML)', title: null, version: null });
      }
    } catch {}
  }

  return { found, spec };
}

function detectTech(h, body) {
  const t = new Set();
  if (h['cf-ray']) t.add('Cloudflare');
  if (h['x-vercel-id']) t.add('Vercel');
  if (h['x-amz-cf-id']) t.add('AWS CloudFront');
  if (h['x-nf-request-id']) t.add('Netlify');
  if (h['x-github-request-id']) t.add('GitHub Pages');
  if (h['x-powered-by']) t.add(h['x-powered-by']);
  if (h['server']) t.add(h['server']);

  const b = body || '';
  const gen = b.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)/i);
  if (gen) t.add(gen[1]);
  if (/wp-content|wp-includes/.test(b)) t.add('WordPress');
  if (/__NEXT_DATA__/.test(b)) t.add('Next.js');
  if (/ng-version/.test(b)) t.add('Angular');
  if (/astro-island/.test(b)) t.add('Astro');
  if (/vue(\.runtime)?\.(global|esm)/.test(b)) t.add('Vue');
  if (/react-dom|data-reactroot/.test(b)) t.add('React');
  if (/svelte/.test(b)) t.add('Svelte');
  if (/googletagmanager|gtag\(/.test(b)) t.add('Google Analytics');
  return [...t];
}

export async function onRequestGet({ request }) {
  const raw = new URL(request.url).searchParams.get('url');
  if (!raw) return json({ error: 'Missing ?url= parameter' }, 400);

  let target;
  try {
    target = new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`);
  } catch {
    return json({ error: 'Invalid URL' }, 400);
  }
  if (!/^https?:$/.test(target.protocol)) return json({ error: 'Only http and https are supported' }, 400);
  if (BLOCKED.test(target.hostname)) return json({ error: 'Private or internal hosts are not allowed' }, 400);

  const host = target.hostname;

  // Redirect chain + final response
  const redirects = [];
  let current = target.href;
  let res;
  const started = Date.now();

  try {
    for (let i = 0; i < 10; i++) {
      res = await fetch(current, {
        redirect: 'manual',
        headers: { 'user-agent': 'SiteInspector/1.0 (public-data-only)' },
      });
      if ([301, 302, 303, 307, 308].includes(res.status)) {
        const loc = res.headers.get('location');
        if (!loc) break;
        const next = new URL(loc, current).href;
        redirects.push({ status: res.status, from: current, to: next });
        current = next;
        continue;
      }
      break;
    }
  } catch (e) {
    return json({ error: 'Could not reach the site: ' + e.message }, 502);
  }

  const ttfbMs = Date.now() - started;

  const headers = {};
  res.headers.forEach((v, k) => {
    headers[k] = v;
  });

  let body = '';
  try {
    const buf = await res.arrayBuffer();
    body = new TextDecoder().decode(buf.slice(0, 200000));
  } catch {}

  const totalMs = Date.now() - started;

  // DNS
  const dns = {};
  for (const type of ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'CAA']) {
    dns[type] = await doh(host, type);
  }

  // TLS certificate history via crt.sh
  let tls = null;
  try {
    const r = await fetch(`https://crt.sh/?q=${encodeURIComponent(host)}&output=json`);
    if (r.ok) {
      const list = await r.json();
      if (Array.isArray(list) && list.length) {
        const latest = [...list].sort((a, b) => new Date(b.not_after) - new Date(a.not_after))[0];
        tls = {
          issuer: latest.issuer_name,
          notBefore: latest.not_before,
          notAfter: latest.not_after,
          totalCerts: list.length,
          names: [...new Set(list.flatMap((c) => c.name_value.split('\n')))].slice(0, 25),
        };
      }
    }
  } catch {}

  // Publicly published files
  const files = {};
  for (const [key, path] of [
    ['robots', '/robots.txt'],
    ['sitemap', '/sitemap.xml'],
    ['securityTxt', '/.well-known/security.txt'],
  ]) {
    try {
      const r = await fetch(new URL(path, target.origin).href, {
        headers: { 'user-agent': 'SiteInspector/1.0' },
      });
      files[key] = r.ok
        ? { found: true, status: r.status, preview: (await r.text()).slice(0, 400) }
        : { found: false, status: r.status };
    } catch {
      files[key] = { found: false, status: 0 };
    }
  }

  // Public API documentation (only what the site publishes openly)
  const apiDocs = await discoverApiDocs(new URL(current).origin);

  // Security header audit
  const headerChecks = {
    'strict-transport-security': 'HSTS',
    'content-security-policy': 'CSP',
    'x-frame-options': 'X-Frame-Options',
    'x-content-type-options': 'X-Content-Type-Options',
    'referrer-policy': 'Referrer-Policy',
    'permissions-policy': 'Permissions-Policy',
  };
  const securityChecks = Object.entries(headerChecks).map(([k, label]) => ({
    header: label,
    present: Boolean(headers[k]),
    value: headers[k] || null,
  }));
  const score = securityChecks.filter((s) => s.present).length;

  return json({
    target: target.href,
    finalUrl: current,
    status: res.status,
    timing: { ttfbMs, totalMs },
    redirects,
    headers,
    security: { score, max: securityChecks.length, checks: securityChecks },
    dns,
    tls,
    files,
    apiDocs,
    tech: detectTech(headers, body),
  });
}
