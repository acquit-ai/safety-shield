/**
 * Safety Shield -- S-ARPN and ARPN scoring for threat assessment.
 *
 * S-ARPN (Safety-Adapted Risk Priority Number) quantifies physical safety threats.
 * ARPN (Adjusted Risk Priority Number) quantifies litigation risk.
 *
 * Both derive from FMEA (Failure Mode and Effects Analysis) methodology,
 * adapted from aerospace and manufacturing.
 */

export {
  MAX_S_ARPN,
  TIER_IMMEDIATE,
  TIER_CRITICAL,
  TIER_HIGH,
  TIER_MODERATE,
  computeSArpn,
  safetyTier,
  tierResponse,
} from './sarpn.js';

export type { SafetyTier, ComputeSArpnOptions } from './sarpn.js';

export {
  MAX_ARPN,
  ARPN_TIER_CRITICAL,
  ARPN_TIER_HIGH,
  ARPN_TIER_MODERATE,
  computeArpn,
  arpnTier,
  criticalityCategory,
} from './arpn.js';

export type { ArpnTier, CriticalityCategory } from './arpn.js';

export { SafetyThreat, SafetyRegister } from './threats.js';

export type {
  ProtectiveMeasure,
  ProtectiveMeasureStatus,
  EscalationLevel,
  SafetyRegisterSummary,
  SafetyThreatInit,
  SafetyRegisterInit,
} from './threats.js';

export const VERSION = '0.1.0';
