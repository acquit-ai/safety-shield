/**
 * Basic Safety Shield example.
 *
 * Run with:
 *   npx tsx examples/basic.ts
 */

import {
  computeSArpn,
  safetyTier,
  tierResponse,
  computeArpn,
  arpnTier,
  SafetyThreat,
  SafetyRegister,
} from '../src/index.js';

// 1. Score a threat with raw inputs.
const score = computeSArpn(7, 6, 5, 2.0, 3);
const tier = safetyTier(score);
console.log(`S-ARPN: ${score}  Tier: ${tier}`);
console.log(`Recommended response: ${tierResponse(tier)}`);

// 2. Score a litigation risk.
const litScore = computeArpn(7, 7, 3, 1.7, 3);
console.log(`ARPN: ${litScore}  Tier: ${arpnTier(litScore)}`);

// 3. Build a register, apply protective measures.
const threat = new SafetyThreat({
  threatId: 'ST-001',
  description: 'Coordinated intimidation campaign',
  ts: 7,
  p: 6,
  v: 5,
  bi: 2.0,
  ec: 3,
});

const reg = new SafetyRegister({
  threats: [threat],
  protectiveMeasures: [
    {
      pmId: 'PM-001',
      description: 'Security cameras installed',
      status: 'done',
      reducesV: 0.4,
      targets: ['ST-001'],
    },
    {
      pmId: 'PM-002',
      description: 'Trusted-person check-in protocol',
      status: 'not_started',
      reducesV: 0.2,
      targets: ['ST-001'],
    },
  ],
});

console.log(`Before measures: ${threat.sArpn} (${threat.tier})`);
reg.applyProtectiveMeasures();
console.log(`After active measures: ${threat.sArpn} (${threat.tier})`);
console.log('Summary:', reg.summary());
