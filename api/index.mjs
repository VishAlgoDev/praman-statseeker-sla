import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runStatseekerAudit, buyTelegraphSignalViaEscrow } from '../lib/statseeker.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type'
  });
  res.end(JSON.stringify(data, null, 2));
}

async function readJson(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  return raw ? JSON.parse(raw) : {};
}

export default async function handler(req, res) {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type'
    });
    return res.end();
  }

  const url = new URL(req.url || '/', 'http://localhost');
  if (url.pathname === '/api/health') {
    return sendJson(res, 200, {
      ok: true,
      service: 'praman-statseeker-sla',
      useCases: ['#39 Retail Network SLA', '#40 Pharmacy Cold-Chain', '#41 Outage Root Cause', '#44 SLA Credit Audit'],
      wasmEngine: fs.existsSync(path.join(rootDir, 'lib', 'comparator.wasm')),
      escrowKeyConfigured: Boolean(process.env.ANJOMAN_API_KEY),
      as_of: new Date().toISOString()
    });
  }

  if (url.pathname === '/api/audit') {
    const params = req.method === 'POST' ? await readJson(req).catch(() => ({})) : Object.fromEntries(url.searchParams.entries());
    const result = await runStatseekerAudit(params);
    if (params.buyTelegraphSignal === true || params.buyTelegraphSignal === 'true') {
      result.telegraphEscrowReceipt = await buyTelegraphSignalViaEscrow({
        intent: params.telegraphIntent || 'DNS_RECORD_LOOKUP_GENERAL',
        query: `Verify A and MX DNS records for ${result.domain}`,
        params: { domain: result.domain }
      });
    }
    return sendJson(res, 200, result);
  }

  if (url.pathname === '/api/telegraph-receipts') {
    const p = path.join(rootDir, 'data', 'escrow-receipts.json');
    if (fs.existsSync(p)) {
      return sendJson(res, 200, JSON.parse(fs.readFileSync(p, 'utf8')));
    }
    return sendJson(res, 200, { ok: true, receipts: [] });
  }

  return sendJson(res, 404, { ok: false, error: 'Not found' });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT || 3944);
  http.createServer(async (req, res) => {
    const u = new URL(req.url || '/', 'http://localhost');
    if (u.pathname === '/' || u.pathname === '/index.html') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(fs.readFileSync(path.join(rootDir, 'public', 'index.html'), 'utf8'));
    }
    return handler(req, res);
  }).listen(port, () => console.log(`StatSeeker SLA auditor listening on :${port}`));
}
