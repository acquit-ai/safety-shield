/**
 * ARPN: Adjusted Risk Priority Number for litigation risk.
 *
 *     ARPN = S x O x D x BA x CR
 *
 *     S:  Severity (1-10)
 *     O:  Occurrence (1-10)
 *     D:  Detectability (1-10, higher = harder to detect)
 *     BA: Behavioral Amplifier (0.5-2.0)
 *     CR: Cascade Reach (1-5)
 *
 *     Maximum: 10 x 10 x 10 x 2.0 x 5 = 10,000
 */

export const MAX_ARPN = 10_000;

export const ARPN_TIER_CRITICAL = 2000;
export const ARPN_TIER_HIGH = 1000;
export const ARPN_TIER_MODERATE = 400;

export type ArpnTier = 'CRITICAL' | 'HIGH' | 'MODERATE' | 'LOW';
export type CriticalityCategory = 'Cat I' | 'Cat II' | 'Cat III' | 'Cat IV';

export function computeArpn(
  s: number,
  o: number,
  d: number,
  ba: number,
  cr: number,
): number {
  if (!(s >= 1 && s <= 10)) {
    throw new RangeError(`S must be 1-10, got ${s}`);
  }
  if (!(o >= 1 && o <= 10)) {
    throw new RangeError(`O must be 1-10, got ${o}`);
  }
  if (!(d >= 1 && d <= 10)) {
    throw new RangeError(`D must be 1-10, got ${d}`);
  }
  if (!(cr >= 1 && cr <= 5)) {
    throw new RangeError(`CR must be 1-5, got ${cr}`);
  }

  const baClamped = Math.max(0.5, Math.min(2.0, ba));
  return Math.min(s * o * d * baClamped * cr, MAX_ARPN);
}

export function arpnTier(arpn: number): ArpnTier {
  if (arpn >= ARPN_TIER_CRITICAL) return 'CRITICAL';
  if (arpn >= ARPN_TIER_HIGH) return 'HIGH';
  if (arpn >= ARPN_TIER_MODERATE) return 'MODERATE';
  return 'LOW';
}

/**
 * Classify into MIL-STD-1629A Criticality Categories.
 *
 * @param severity S dimension (1-10)
 * @param probability beta = O/10 (0.1-1.0)
 */
export function criticalityCategory(
  severity: number,
  probability: number,
): CriticalityCategory {
  if (severity >= 8 && probability >= 0.6) return 'Cat I';
  if (
    (severity >= 6 && probability >= 0.4) ||
    (severity >= 8 && probability >= 0.3)
  ) {
    return 'Cat II';
  }
  if ((severity >= 4 && probability >= 0.2) || severity >= 6) return 'Cat III';
  return 'Cat IV';
}
