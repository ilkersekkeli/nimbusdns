// Minimal stand-in for NimbusDNS' POST /api/ingest/client-queries, used only
// by the collector tests. Mirrors the real contract: Bearer key check (401),
// UNIQUE event id (duplicates skipped), per-request counts.
// Usage: node mock-ingest-server.js <port> <cert.pem> <key.pem> <ingest-key>
'use strict';
const https = require('https');
const fs = require('fs');

const [port, certPath, keyPath, ingestKey, pairingCode] = process.argv.slice(2);
const rows = new Map(); // id -> event
let down = false;
let codeUsed = false;

const send = (res, status, obj) => {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(obj));
};

https.createServer({ cert: fs.readFileSync(certPath), key: fs.readFileSync(keyPath) }, (req, res) => {
  let body = '';
  req.on('data', c => { body += c; });
  req.on('end', () => {
    if (req.url === '/__rows') return send(res, 200, [...rows.values()]);
    if (req.url === '/__down') { down = body === 'true'; return send(res, 200, { down }); }
    if (req.method === 'POST' && req.url === '/api/ingest/pair') {
      let code = '';
      try { code = JSON.parse(body).code; } catch {}
      if (!pairingCode || codeUsed || code !== pairingCode) return send(res, 401, { error: 'Invalid or expired pairing code' });
      codeUsed = true;
      return send(res, 200, { data: { key: ingestKey } });
    }
    if (req.method !== 'POST' || req.url !== '/api/ingest/client-queries') return send(res, 404, { error: 'not found' });
    if (down) return send(res, 503, { error: 'simulated outage' });
    if (req.headers.authorization !== `Bearer ${ingestKey}`) return send(res, 401, { error: 'Invalid ingest key' });
    let batch;
    try { batch = JSON.parse(body); } catch { return send(res, 400, { error: 'Invalid JSON' }); }
    let inserted = 0;
    for (const e of batch.events || []) {
      if (!rows.has(e.id)) { rows.set(e.id, { ...e, source: batch.source }); inserted++; }
    }
    const received = (batch.events || []).length;
    send(res, 200, { data: { received, inserted, duplicates: received - inserted, rejected: 0 } });
  });
}).listen(Number(port), '127.0.0.1', () => console.log(`listening ${port}`));
