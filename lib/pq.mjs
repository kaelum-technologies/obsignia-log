// Post-quantum half of OBSIGNIA's hybrid signatures (ML-DSA-65, NIST FIPS 204).
// A post-quantum key is recorded in pq-keys/ only when an Ed25519 key already witnessed in keys/
// has endorsed it, and it may never change once recorded. A batch whose signed tree head names a
// post-quantum key (sth.pq) must carry a valid ML-DSA-65 signature from that recorded key.

// Records new post-quantum keys. Returns the recorded keys by kid.
export async function witnessPqKeys({ published = [], edKeys = [], v, canonical, readJson, writeJson, list, alarm, log = console.log }) {
  for (const k of [...published].sort((a, b) => String(a.activatedAt).localeCompare(String(b.activatedAt)))) {
    const f = `pq-keys/${k.kid}.json`; const seen = readJson(f, null);
    if (seen) {
      if (seen.publicKey !== k.publicKey) alarm(`Post-quantum key ${k.kid} changed after it was witnessed.`);
      else if (seen.status !== k.status) writeJson(f, { ...seen, status: k.status, retiredAt: k.retiredAt || null });
      continue;
    }
    const e = await v.verifyPqEndorsement(k, edKeys);
    if (!e.ok) { alarm(`New post-quantum key ${k.kid} is not endorsed by a witnessed key: ${e.note}`); continue; }
    writeJson(f, { kid: k.kid, alg: k.alg, publicKey: k.publicKey, status: k.status, activatedAt: k.activatedAt, retiredAt: k.retiredAt || null, ledgerSeq: k.ledgerSeq ?? null, endorsement: k.endorsement, firstWitnessedAt: new Date().toISOString() });
    log(`New post-quantum key witnessed: ${k.kid} (${e.note})`);
  }
  return Object.fromEntries(list('pq-keys').map((k) => [k.kid, k]));
}

// Checks the post-quantum signature on a signed tree head. Returns null when the batch
// declares no post-quantum key, otherwise true or false.
export async function checkPqSignature(v, sth, sthSignaturePq, pqKeys) {
  if (!sth.pq) return null;
  const key = pqKeys[sth.pq.kid];
  return Boolean(key) && sth.pq.alg === 'ML-DSA-65' && await v.verifySthPq(sth, sthSignaturePq, key.publicKey);
}
