import { describe, it, expect } from 'vitest';
import {
  SafetyThreat,
  SafetyRegister,
  type ProtectiveMeasure,
} from '../src/threats.js';

describe('SafetyThreat', () => {
  it('computes S-ARPN and tier on construction', () => {
    const t = new SafetyThreat({
      threatId: 'ST-001',
      description: 'test',
      ts: 7,
      p: 6,
      v: 5,
      bi: 2.0,
      ec: 3,
    });
    expect(t.sArpn).toBe(1260);
    expect(t.tier).toBe('HIGH');
  });

  it('uses defaults of 1.0 for unset dimensions', () => {
    const t = new SafetyThreat({ threatId: 'x', description: 'y' });
    expect(t.sArpn).toBe(1);
    expect(t.tier).toBe('LOW');
  });

  it('recomputes after dimension change', () => {
    const t = new SafetyThreat({
      threatId: 'ST-001',
      description: 'test',
      ts: 7,
      p: 6,
      v: 5,
      bi: 2.0,
      ec: 3,
    });
    t.ts = 10;
    t.recompute();
    expect(t.sArpn).toBe(10 * 6 * 5 * 2.0 * 3); // 1800
    expect(t.tier).toBe('CRITICAL');
  });
});

describe('SafetyRegister', () => {
  it('applies protective measures and reduces V', () => {
    const threat = new SafetyThreat({
      threatId: 'ST-001',
      description: 'coordinated intimidation',
      ts: 7,
      p: 6,
      v: 5,
      bi: 2.0,
      ec: 3,
    });
    expect(threat.sArpn).toBe(1260);

    const pm: ProtectiveMeasure = {
      pmId: 'PM-001',
      description: 'security cameras',
      status: 'done',
      reducesV: 0.4,
      targets: ['ST-001'],
    };

    const reg = new SafetyRegister({
      threats: [threat],
      protectiveMeasures: [pm],
    });
    reg.applyProtectiveMeasures();

    // V reduced 40%: 5 * 0.6 = 3.0
    expect(threat.v).toBeCloseTo(3.0, 5);
    expect(threat.sArpn).toBeCloseTo(7 * 6 * 3.0 * 2.0 * 3, 5);
  });

  it('apply is idempotent', () => {
    const threat = new SafetyThreat({
      threatId: 'ST-001',
      description: 'x',
      ts: 5,
      p: 5,
      v: 5,
      bi: 1.0,
      ec: 1,
    });
    const reg = new SafetyRegister({
      threats: [threat],
      protectiveMeasures: [
        {
          pmId: 'PM-001',
          description: 'x',
          status: 'done',
          reducesV: 0.5,
          targets: ['ST-001'],
        },
      ],
    });
    reg.applyProtectiveMeasures();
    const firstV = threat.v;
    reg.applyProtectiveMeasures();
    expect(threat.v).toBe(firstV);
  });

  it('clamps V to a minimum of 1.0 even with extreme reductions', () => {
    const threat = new SafetyThreat({
      threatId: 'ST-001',
      description: 'x',
      ts: 5,
      p: 5,
      v: 1.5,
      bi: 1.0,
      ec: 1,
    });
    const reg = new SafetyRegister({
      threats: [threat],
      protectiveMeasures: [
        {
          pmId: 'PM-001',
          description: 'x',
          status: 'done',
          reducesV: 0.99,
          targets: ['ST-001'],
        },
      ],
    });
    reg.applyProtectiveMeasures();
    expect(threat.v).toBe(1.0);
  });

  it('skips measures targeting other threats', () => {
    const threat = new SafetyThreat({
      threatId: 'ST-001',
      description: 'x',
      ts: 5,
      p: 5,
      v: 5,
      bi: 1.0,
      ec: 1,
    });
    const reg = new SafetyRegister({
      threats: [threat],
      protectiveMeasures: [
        {
          pmId: 'PM-001',
          description: 'x',
          status: 'done',
          reducesV: 0.5,
          targets: ['ST-999'],
        },
      ],
    });
    reg.applyProtectiveMeasures();
    expect(threat.v).toBe(5);
  });

  it('ignores not_started measures', () => {
    const threat = new SafetyThreat({
      threatId: 'ST-001',
      description: 'x',
      ts: 5,
      p: 5,
      v: 5,
      bi: 1.0,
      ec: 1,
    });
    const reg = new SafetyRegister({
      threats: [threat],
      protectiveMeasures: [
        {
          pmId: 'PM-001',
          description: 'x',
          status: 'not_started',
          reducesV: 0.5,
          targets: ['ST-001'],
        },
      ],
    });
    reg.applyProtectiveMeasures();
    expect(threat.v).toBe(5);
  });

  it('summary returns correct counts and tier breakdown', () => {
    const reg = new SafetyRegister({
      threats: [
        new SafetyThreat({
          threatId: 'a',
          description: 'x',
          ts: 10,
          p: 10,
          v: 10,
          bi: 3.0,
          ec: 5,
        }),
        new SafetyThreat({
          threatId: 'b',
          description: 'x',
          ts: 1,
          p: 1,
          v: 1,
          bi: 1.0,
          ec: 1,
        }),
      ],
      protectiveMeasures: [
        { pmId: 'pm1', description: 'x', status: 'done' },
        { pmId: 'pm2', description: 'x', status: 'not_started' },
      ],
    });
    const s = reg.summary();
    expect(s.totalThreats).toBe(2);
    expect(s.tiers.IMMEDIATE).toBe(1);
    expect(s.tiers.LOW).toBe(1);
    expect(s.pmsActive).toBe(1);
    expect(s.pmsTotal).toBe(2);
    expect(s.pmsGaps).toBe(1);
  });

  it('activeThreats includes all tiers >= MODERATE', () => {
    const reg = new SafetyRegister({
      threats: [
        new SafetyThreat({
          threatId: 'high',
          description: 'x',
          ts: 7,
          p: 6,
          v: 5,
          bi: 2.0,
          ec: 3,
        }), // 1260, HIGH
        new SafetyThreat({
          threatId: 'low',
          description: 'x',
          ts: 1,
          p: 1,
          v: 1,
          bi: 1.0,
          ec: 1,
        }), // 1, LOW
      ],
    });
    expect(reg.activeThreats()).toHaveLength(1);
    expect(reg.activeThreats()[0]?.threatId).toBe('high');
  });
});
