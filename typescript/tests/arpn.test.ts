import { describe, it, expect } from 'vitest';
import {
  computeArpn,
  arpnTier,
  criticalityCategory,
  MAX_ARPN,
} from '../src/arpn.js';

describe('computeArpn', () => {
  it('computes the documented example', () => {
    // s=7, o=7, d=3, ba=1.7, cr=3 -> 7*7*3*1.7*3 = 749.7
    expect(computeArpn(7, 7, 3, 1.7, 3)).toBeCloseTo(749.7, 5);
  });

  it('caps at MAX_ARPN', () => {
    expect(computeArpn(10, 10, 10, 2.0, 5)).toBe(MAX_ARPN);
  });

  it('clamps BA above 2.0 down to 2.0', () => {
    expect(computeArpn(2, 2, 2, 3.0, 2)).toBe(2 * 2 * 2 * 2.0 * 2);
  });

  it('clamps BA below 0.5 up to 0.5', () => {
    expect(computeArpn(2, 2, 2, 0.1, 2)).toBe(2 * 2 * 2 * 0.5 * 2);
  });

  it('throws RangeError for out-of-range values', () => {
    expect(() => computeArpn(0, 5, 5, 1.0, 1)).toThrow(RangeError);
    expect(() => computeArpn(11, 5, 5, 1.0, 1)).toThrow(RangeError);
    expect(() => computeArpn(5, 0, 5, 1.0, 1)).toThrow(RangeError);
    expect(() => computeArpn(5, 5, 11, 1.0, 1)).toThrow(RangeError);
    expect(() => computeArpn(5, 5, 5, 1.0, 6)).toThrow(RangeError);
  });
});

describe('arpnTier', () => {
  it('classifies CRITICAL band', () => {
    expect(arpnTier(2000)).toBe('CRITICAL');
    expect(arpnTier(10000)).toBe('CRITICAL');
  });

  it('classifies HIGH band', () => {
    expect(arpnTier(1000)).toBe('HIGH');
    expect(arpnTier(1999)).toBe('HIGH');
  });

  it('classifies MODERATE band', () => {
    expect(arpnTier(400)).toBe('MODERATE');
    expect(arpnTier(999)).toBe('MODERATE');
  });

  it('classifies LOW band', () => {
    expect(arpnTier(0)).toBe('LOW');
    expect(arpnTier(399)).toBe('LOW');
  });
});

describe('criticalityCategory', () => {
  it('returns Cat I for severity >= 8 and probability >= 0.6', () => {
    expect(criticalityCategory(8, 0.6)).toBe('Cat I');
    expect(criticalityCategory(10, 1.0)).toBe('Cat I');
  });

  it('returns Cat II for severity >= 6 and probability >= 0.4', () => {
    expect(criticalityCategory(6, 0.4)).toBe('Cat II');
    expect(criticalityCategory(7, 0.5)).toBe('Cat II');
  });

  it('returns Cat II for severity >= 8 and probability >= 0.3', () => {
    expect(criticalityCategory(8, 0.3)).toBe('Cat II');
  });

  it('returns Cat III for severity >= 4 and probability >= 0.2', () => {
    expect(criticalityCategory(4, 0.2)).toBe('Cat III');
  });

  it('returns Cat III for severity >= 6 regardless of low probability', () => {
    expect(criticalityCategory(6, 0.1)).toBe('Cat III');
  });

  it('returns Cat IV for low severity and low probability', () => {
    expect(criticalityCategory(2, 0.1)).toBe('Cat IV');
    expect(criticalityCategory(3, 0.1)).toBe('Cat IV');
  });
});
