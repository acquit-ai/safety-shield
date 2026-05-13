/**
 * S-ARPN: Safety-Adapted Risk Priority Number.
 *
 * Five-dimension physical safety scoring.
 *
 *     S-ARPN = TS x P x V x BI x EC
 *
 *     TS: Threat Severity (1-10)
 *     P:  Probability (1-10)
 *     V:  Vulnerability (1-10)
 *     BI: Behavioral Impairment (1.0-3.0)
 *     EC: Escalation Coupling (1-5)
 *
 *     Maximum: 10 x 10 x 10 x 3.0 x 5 = 15,000
 */

export const MAX_S_ARPN = 15_000;

export const TIER_IMMEDIATE = 3000;
export const TIER_CRITICAL = 1500;
export const TIER_HIGH = 500;
export const TIER_MODERATE = 100;

export type SafetyTier = 'IMMEDIATE' | 'CRITICAL' | 'HIGH' | 'MODERATE' | 'LOW';

export interface ComputeSArpnOptions {
  /**
   * If true, clamp BI to 1.5 when P < 3 (IFM-01 invariant).
   * Prevents low-probability threats from being inflated by high BI.
   * Defaults to true; matches the Python reference implementation.
   */
  clampBiWhenLowP?: boolean;
}

export function computeSArpn(
  ts: number,
  p: number,
  v: number,
  bi: number,
  ec: number,
  options: ComputeSArpnOptions = {},
): number {
  if (!(ts >= 1 && ts <= 10)) {
    throw new RangeError(`TS must be 1-10, got ${ts}`);
  }
  if (!(p >= 1 && p <= 10)) {
    throw new RangeError(`P must be 1-10, got ${p}`);
  }
  if (!(v >= 1 && v <= 10)) {
    throw new RangeError(`V must be 1-10, got ${v}`);
  }
  if (!(ec >= 1 && ec <= 5)) {
    throw new RangeError(`EC must be 1-5, got ${ec}`);
  }

  let biClamped = Math.max(1.0, Math.min(3.0, bi));

  const clamp = options.clampBiWhenLowP ?? true;
  if (clamp && p < 3) {
    biClamped = Math.min(biClamped, 1.5);
  }

  return Math.min(ts * p * v * biClamped * ec, MAX_S_ARPN);
}

export function safetyTier(sArpn: number): SafetyTier {
  if (sArpn > TIER_IMMEDIATE) return 'IMMEDIATE';
  if (sArpn >= TIER_CRITICAL) return 'CRITICAL';
  if (sArpn >= TIER_HIGH) return 'HIGH';
  if (sArpn >= TIER_MODERATE) return 'MODERATE';
  return 'LOW';
}

const TIER_RESPONSES: Record<SafetyTier, string> = {
  IMMEDIATE: 'Call 911. Leave location. Activate emergency contacts.',
  CRITICAL: 'File LE report within 24 hours. Activate protective measures.',
  HIGH: 'Protective measures review. Update LE documentation. Vary routine.',
  MODERATE: 'Maintain awareness. Monitor for escalation indicators.',
  LOW: 'Monitor. Log observations.',
};

export function tierResponse(tier: SafetyTier): string {
  return TIER_RESPONSES[tier];
}
