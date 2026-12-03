import assert from 'node:assert/strict';
import test from 'node:test';
import { runStatseekerAudit } from '../lib/statseeker.mjs';

test('StatSeeker #44 breaches GOLD_99_9 above 43.2 minutes with deterministic WASM credit math', async () => {
  const res = await runStatseekerAudit({
    mode: 'sla_44',
    domain: 'example.com',
    location: 'Chicago',
    tier: 'GOLD_99_9',
    monthlyFeeUsd: 10000,
    downtimeMinutes: 86.4
  });
  assert.equal(res.ok, true);
  assert.equal(res.sla.breached, true);
  assert.equal(res.sla.creditUsd, 2500);
  assert.equal(res.auditVerdict, 'SLA_CREDIT_AUTHORIZED');
  assert.match(res.attestationSha256, /^0x[a-f0-9]{64}$/);
});

test('StatSeeker #40 checks cold-chain & within-SLA zero credit when downtime is 0', async () => {
  const res = await runStatseekerAudit({
    mode: 'pharmacy_40',
    domain: 'example.com',
    location: 'Boston',
    monthlyFeeUsd: 8500,
    downtimeMinutes: 0
  });
  assert.equal(res.ok, true);
  assert.equal(res.sla.breached, false);
  assert.equal(res.sla.creditUsd, 0);
});
