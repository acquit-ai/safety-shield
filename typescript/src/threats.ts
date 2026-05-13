/**
 * Data structures for safety threats, protective measures, and escalation tracking.
 */

import { computeSArpn, safetyTier, type SafetyTier } from './sarpn.js';

export type ProtectiveMeasureStatus = 'done' | 'active' | 'not_started';

export interface ProtectiveMeasure {
  pmId: string;
  description: string;
  status: ProtectiveMeasureStatus;
  /** V reduction factor (0.0-1.0). */
  reducesV?: number;
  /** P reduction factor (0.0-1.0). */
  reducesP?: number;
  /** Threat IDs this PM applies to. */
  targets?: string[];
}

export interface SafetyThreatInit {
  threatId: string;
  description: string;
  ts?: number;
  p?: number;
  v?: number;
  bi?: number;
  ec?: number;
  mitigatedBy?: string[];
}

export class SafetyThreat {
  threatId: string;
  description: string;
  ts: number;
  p: number;
  v: number;
  bi: number;
  ec: number;
  mitigatedBy: string[];

  sArpn: number = 0;
  tier: SafetyTier = 'LOW';

  constructor(init: SafetyThreatInit) {
    this.threatId = init.threatId;
    this.description = init.description;
    this.ts = init.ts ?? 1.0;
    this.p = init.p ?? 1.0;
    this.v = init.v ?? 1.0;
    this.bi = init.bi ?? 1.0;
    this.ec = init.ec ?? 1.0;
    this.mitigatedBy = init.mitigatedBy ?? [];
    this.recompute();
  }

  recompute(): void {
    this.sArpn = computeSArpn(this.ts, this.p, this.v, this.bi, this.ec);
    this.tier = safetyTier(this.sArpn);
  }
}

export interface EscalationLevel {
  level: number;
  description?: string;
  observed?: boolean;
}

export interface SafetyRegisterSummary {
  totalThreats: number;
  tiers: Record<string, number>;
  pmsActive: number;
  pmsTotal: number;
  pmsGaps: number;
  escalationLevel: number;
}

export interface SafetyRegisterInit {
  threats?: SafetyThreat[];
  protectiveMeasures?: ProtectiveMeasure[];
  escalationLadder?: EscalationLevel[];
  currentEscalationLevel?: number;
}

export class SafetyRegister {
  threats: SafetyThreat[];
  protectiveMeasures: ProtectiveMeasure[];
  escalationLadder: EscalationLevel[];
  currentEscalationLevel: number;
  private pmsApplied: boolean = false;

  constructor(init: SafetyRegisterInit = {}) {
    this.threats = init.threats ?? [];
    this.protectiveMeasures = init.protectiveMeasures ?? [];
    this.escalationLadder = init.escalationLadder ?? [];
    this.currentEscalationLevel = init.currentEscalationLevel ?? 0;
  }

  /**
   * Adjust V/P on threats based on active/done protective measures.
   * Idempotent; subsequent calls are no-ops.
   */
  applyProtectiveMeasures(): void {
    if (this.pmsApplied) return;

    const activePms = this.protectiveMeasures.filter(
      (pm) => pm.status === 'done' || pm.status === 'active',
    );

    for (const pm of activePms) {
      if (!pm.targets) continue;
      for (const threat of this.threats) {
        if (!pm.targets.includes(threat.threatId)) continue;
        if (pm.reducesV && pm.reducesV > 0) {
          threat.v = Math.max(1.0, threat.v * (1.0 - pm.reducesV));
        }
        if (pm.reducesP && pm.reducesP > 0) {
          threat.p = Math.max(1.0, threat.p * (1.0 - pm.reducesP));
        }
        threat.recompute();
      }
    }

    this.pmsApplied = true;
  }

  activeThreats(): SafetyThreat[] {
    const active: SafetyTier[] = ['IMMEDIATE', 'CRITICAL', 'HIGH', 'MODERATE'];
    return this.threats.filter((t) => active.includes(t.tier));
  }

  immediateThreats(): SafetyThreat[] {
    return this.threats.filter((t) => t.tier === 'IMMEDIATE');
  }

  summary(): SafetyRegisterSummary {
    const tiers: Record<string, number> = {};
    for (const t of this.threats) {
      tiers[t.tier] = (tiers[t.tier] ?? 0) + 1;
    }
    const nDone = this.protectiveMeasures.filter(
      (pm) => pm.status === 'done' || pm.status === 'active',
    ).length;
    return {
      totalThreats: this.threats.length,
      tiers,
      pmsActive: nDone,
      pmsTotal: this.protectiveMeasures.length,
      pmsGaps: this.protectiveMeasures.length - nDone,
      escalationLevel: this.currentEscalationLevel,
    };
  }
}
