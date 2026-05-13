import { describe, it, expect } from 'vitest';
import {
  computeSArpn,
  safetyTier,
  tierResponse,
  MAX_S_ARPN,
  TIER_IMMEDIATE,
  TIER_CRITICAL,
  TIER_HIGH,
  TIER_MODERATE,
} from '../src/sarpn.js';

describe('computeSArpn', () => {
  it('computes the documented Quick Start example', () => {
    // ts=7, p=6, v=5, bi=2.0, ec=3 -> 7*6*5*2*3 = 1260
    expect(computeSArpn(7, 6, 5, 2.0, 3)).toBe(1260);
  });

  it('caps at MAX_S_ARPN', () => {
    expect(computeSArpn(10, 10, 10, 3.0, 5)).toBe(MAX_S_ARPN);
  });

  it('clamps BI above 3.0 down to 3.0', () => {
    expect(computeSArpn(2, 5, 2, 5.0, 2)).toBe(2 * 5 * 2 * 3.0 * 2);
  });

  it('clamps BI below 1.0 up to 1.0', () => {
    expect(computeSArpn(2, 5, 2, 0.5, 2)).toBe(2 * 5 * 2 * 1.0 * 2);
  });

  it('IFM-01: clamps BI to 1.5 when P < 3', () => {
    // P=2, BI=3.0 -> BI clamped to 1.5
    // Expected: 5 * 2 * 5 * 1.5 * 2 = 150
    expect(computeSArpn(5, 2, 5, 3.0, 2)).toBe(150);
  });

  it('IFM-01: does NOT clamp BI when P >= 3', () => {
    // P=3 is the threshold; BI stays at 3.0
    expect(computeSArpn(5, 3, 5, 3.0, 2)).toBe(5 * 3 * 5 * 3.0 * 2);
  });

  it('IFM-01: opt-out preserves full BI at low P', () => {
    // No clamp -> 5 * 2 * 5 * 3.0 * 2 = 300
    expect(
      computeSArpn(5, 2, 5, 3.0, 2, { clampBiWhenLowP: false }),
    ).toBe(300);
  });

  it('throws RangeError for TS out of range', () => {
    expect(() => computeSArpn(0, 5, 5, 1.0, 1)).toThrow(RangeError);
    expect(() => computeSArpn(11, 5, 5, 1.0, 1)).toThrow(RangeError);
  });

  it('throws RangeError for P out of range', () => {
    expect(() => computeSArpn(5, 0, 5, 1.0, 1)).toThrow(RangeError);
    expect(() => computeSArpn(5, 11, 5, 1.0, 1)).toThrow(RangeError);
  });

  it('throws RangeError for V out of range', () => {
    expect(() => computeSArpn(5, 5, 0, 1.0, 1)).toThrow(RangeError);
    expect(() => computeSArpn(5, 5, 11, 1.0, 1)).toThrow(RangeError);
  });

  it('throws RangeError for EC out of range', () => {
    expect(() => computeSArpn(5, 5, 5, 1.0, 0)).toThrow(RangeError);
    expect(() => computeSArpn(5, 5, 5, 1.0, 6)).toThrow(RangeError);
  });
});

describe('safetyTier', () => {
  it('classifies above TIER_IMMEDIATE as IMMEDIATE', () => {
    expect(safetyTier(TIER_IMMEDIATE + 1)).toBe('IMMEDIATE');
    expect(safetyTier(15000)).toBe('IMMEDIATE');
  });

  it('classifies exactly TIER_IMMEDIATE as CRITICAL (parity with Python)', () => {
    expect(safetyTier(TIER_IMMEDIATE)).toBe('CRITICAL');
  });

  it('classifies CRITICAL band correctly', () => {
    expect(safetyTier(TIER_CRITICAL)).toBe('CRITICAL');
    expect(safetyTier(2999)).toBe('CRITICAL');
  });

  it('classifies HIGH band correctly', () => {
    expect(safetyTier(TIER_HIGH)).toBe('HIGH');
    expect(safetyTier(1499)).toBe('HIGH');
  });

  it('classifies MODERATE band correctly', () => {
    expect(safetyTier(TIER_MODERATE)).toBe('MODERATE');
    expect(safetyTier(499)).toBe('MODERATE');
  });

  it('classifies below MODERATE as LOW', () => {
    expect(safetyTier(99)).toBe('LOW');
    expect(safetyTier(0)).toBe('LOW');
  });
});

describe('tierResponse', () => {
  it('returns a non-empty string for every tier', () => {
    expect(tierResponse('IMMEDIATE')).toContain('911');
    expect(tierResponse('CRITICAL')).toContain('LE report');
    expect(tierResponse('HIGH')).toContain('Protective');
    expect(tierResponse('MODERATE')).toContain('awareness');
    expect(tierResponse('LOW')).toContain('Monitor');
  });
});
