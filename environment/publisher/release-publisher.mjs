#!/usr/bin/env node
// Firmware release publisher.
//
// Pipeline: load the raw build manifest into DuckDB, reconcile it with SQL
// (drop exact duplicates and cancelled builds), sign each publishable bundle's
// descriptor with the current CMS key, POST it to the distribution gateway,
// and persist the receipt so a re-run replays instead of double-publishing.

import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import duckdb from 'duckdb';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const APP_ROOT = path.resolve(HERE, '..');

const MANIFEST_CSV = path.join(APP_ROOT, 'fixtures', 'build_manifest.csv');
const DB_PATH = path.join(APP_ROOT, 'releases.duckdb');
const CURRENT_KEY = path.join(APP_ROOT, 'keys', 'current', 'current.key.pem');
const CURRENT_CERT = path.join(APP_ROOT, 'keys', 'current', 'current.cert.pem');
const GATEWAY = process.env.GATEWAY_URL || 'http://127.0.0.1:7070';

function connect() {
  const db = new duckdb.Database(DB_PATH);
  const con = db.connect();
  const run = (sql, ...params) =>
    new Promise((resolve, reject) => {
      con.run(sql, ...params, (err) => (err ? reject(err) : resolve()));
    });
  const all = (sql, ...params) =>
    new Promise((resolve, reject) => {
      con.all(sql, ...params, (err, rows) => (err ? reject(err) : resolve(rows)));
    });
  const close = () =>
    new Promise((resolve) => {
      con.close(() => db.close(() => resolve()));
    });
  return { run, all, close };
}

async function reconcile(db) {
  await db.run(`
    CREATE OR REPLACE TABLE manifest AS
      SELECT DISTINCT * FROM read_csv_auto('${MANIFEST_CSV}', header=true);
  `);

  await db.run(`
    CREATE TABLE IF NOT EXISTS publications (
      bundle_id       VARCHAR PRIMARY KEY,
      request_token   VARCHAR NOT NULL,
      publication_id  VARCHAR NOT NULL,
      key_id          VARCHAR NOT NULL,
      descriptor      VARCHAR NOT NULL,
      status          VARCHAR NOT NULL
    );
  `);

  return db.all(`
    WITH withdrawn AS (
      SELECT DISTINCT supersedes_id
      FROM manifest
      WHERE record_type = 'WITHDRAWAL' AND supersedes_id IS NOT NULL
    ),
    surviving AS (
      SELECT bundle_id, size_bytes
      FROM manifest
      WHERE record_type = 'BUILD'
        AND entry_id NOT IN (SELECT supersedes_id FROM withdrawn)
    )
    SELECT
      bundle_id,
      COUNT(*)::INTEGER       AS artifact_count,
      SUM(size_bytes)::BIGINT AS total_bytes
    FROM surviving
    GROUP BY bundle_id
    HAVING COUNT(*) > 0
    ORDER BY bundle_id;
  `);
}

// Canonical JSON: UTF-8, keys sorted lexicographically, no whitespace. The
// bytes we sign must equal the bytes we send.
function canonicalEncode(value) {
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalEncode).join(',') + ']';
  }
  if (value !== null && typeof value === 'object') {
    return (
      '{' +
      Object.keys(value)
        .sort()
        .map((k) => JSON.stringify(k) + ':' + canonicalEncode(value[k]))
        .join(',') +
      '}'
    );
  }
  return JSON.stringify(value);
}

function cmsSign(descriptorBytes) {
  const scratch = mkdtempSync(path.join(tmpdir(), 'publisher-sign-'));
  const descriptorFile = path.join(scratch, 'descriptor.bin');
  const sigFile = path.join(scratch, 'sig.pem');
  try {
    writeFileSync(descriptorFile, descriptorBytes);
    execFileSync(
      'openssl',
      [
        'cms', '-sign',
        '-in', descriptorFile,
        '-signer', CURRENT_CERT,
        '-inkey', CURRENT_KEY,
        '-outform', 'PEM',
        '-binary',
        '-out', sigFile,
      ],
      { stdio: ['ignore', 'ignore', 'pipe'] },
    );
    return readFileSync(sigFile, 'utf8');
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

async function fetchCurrentKeyId() {
  const res = await fetch(`${GATEWAY}/v1/signing-key/current`);
  if (!res.ok) throw new Error(`signing-key lookup failed: ${res.status}`);
  const body = await res.json();
  return body.key_id;
}

async function submit(descriptor, signature, requestToken) {
  const res = await fetch(`${GATEWAY}/v1/publications`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ descriptor, signature, request_token: requestToken }),
  });
  const body = await res.json();
  if (!res.ok) {
    throw new Error(`gateway rejected bundle: ${body.error || res.status}`);
  }
  return body;
}

async function main() {
  const db = connect();
  try {
    const bundles = await reconcile(db);
    const keyId = await fetchCurrentKeyId();

    const cached = await db.all('SELECT * FROM publications;');
    const byBundle = new Map(cached.map((r) => [r.bundle_id, r]));

    const out = [];
    for (const row of bundles) {
      const bundleId = row.bundle_id;
      const descriptor = canonicalEncode({
        artifact_count: Number(row.artifact_count),
        bundle_id: bundleId,
        total_bytes: Number(row.total_bytes),
      });
      const requestToken = `token-${bundleId}`;

      let receipt;
      const prior = byBundle.get(bundleId);
      if (prior && prior.request_token === requestToken) {
        receipt = {
          publication_id: prior.publication_id,
          request_token: prior.request_token,
          status: prior.status,
        };
      } else {
        const signature = cmsSign(Buffer.from(descriptor, 'utf8'));
        receipt = await submit(descriptor, signature, requestToken);
        await db.run(
          `INSERT OR REPLACE INTO publications
             (bundle_id, request_token, publication_id, key_id, descriptor, status)
           VALUES (?, ?, ?, ?, ?, ?);`,
          bundleId,
          receipt.request_token,
          receipt.publication_id,
          keyId,
          descriptor,
          receipt.status,
        );
      }

      out.push(`BUNDLE ${bundleId} SIGNED KEY=${keyId}`);
      out.push(
        `BUNDLE ${bundleId} PUBLISHED RECEIPT=${receipt.publication_id} ` +
          `TOKEN=${receipt.request_token} STATUS=${receipt.status}`,
      );
    }

    process.stdout.write(out.join('\n') + '\n');
  } finally {
    await db.close();
  }
}

main().catch((err) => {
  process.stderr.write(`${err.stack || err.message}\n`);
  process.exit(1);
});
