# safety-shield (TypeScript)

S-ARPN: Physical safety scoring as a continuous constraint on strategic decision systems.

TypeScript reference implementation of S-ARPN. API parity with the [Python package on PyPI](https://pypi.org/project/safety-shield/). Pure functions plus opt-in classes for threat registers and protective-measure tracking. Zero runtime dependencies.

## Install

```bash
npm install safety-shield
```

Requires Node 18 or later. ESM only.

## Quick start

```ts
import { computeSArpn, safetyTier, tierResponse } from 'safety-shield';

const score = computeSArpn(7, 6, 5, 2.0, 3);
const tier = safetyTier(score);

console.log(`S-ARPN: ${score}  Tier: ${tier}`);
// S-ARPN: 1260  Tier: HIGH

console.log(tierResponse(tier));
// Protective measures review. Update LE documentation. Vary routine.
```

## S-ARPN scoring

```
S-ARPN = TS x P x V x BI x EC
```

| Dimension | Scale | Meaning |
|-----------|-------|---------|
| **TS** Threat Severity | 1-10 | Worst-case physical outcome. 7 = injury, 9 = life-threatening, 10 = lethal. |
| **P** Probability | 1-10 | Likelihood given current conditions. |
| **V** Vulnerability | 1-10 | Target exposure. Protective measures reduce V. |
| **BI** Behavioral Impairment | 1.0-3.0 | Substance use, violence history, impulse control. Clamped to 1.5 when P < 3 (IFM-01 invariant). |
| **EC** Escalation Coupling | 1-5 | How many threat vectors activate simultaneously. |

Maximum: 15,000.

### Tier thresholds

| Tier | S-ARPN | Required response |
|------|--------|-------------------|
| **IMMEDIATE** | > 3,000 | Call 911. Leave location. |
| **CRITICAL** | 1,500 - 3,000 | LE report within 24 hours. |
| **HIGH** | 500 - 1,500 | Protective measures review. |
| **MODERATE** | 100 - 500 | Maintain awareness. |
| **LOW** | < 100 | Monitor. |

### IFM-01 BI clamp invariant

Behavioral Impairment is clamped to 1.5 when P < 3 to prevent low-probability threats from being inflated by high BI. This matches the Python reference. Override with `clampBiWhenLowP: false`:

```ts
computeSArpn(5, 2, 5, 3.0, 2);                              // 150 (BI clamped to 1.5)
computeSArpn(5, 2, 5, 3.0, 2, { clampBiWhenLowP: false });  // 300
```

## ARPN scoring (litigation risk)

```
ARPN = S x O x D x BA x CR
```

| Dimension | Scale | Meaning |
|-----------|-------|---------|
| **S** Severity | 1-10 | Case-level consequence if failure materializes. |
| **O** Occurrence | 1-10 | Probability of the failure mode. |
| **D** Detectability | 1-10 | Higher = harder to detect. |
| **BA** Behavioral Amplifier | 0.5-2.0 | Psychological distortion of rational play. |
| **CR** Cascade Reach | 1-5 | Cross-case impact. |

Maximum: 10,000. Tiers: CRITICAL (>= 2000), HIGH (>= 1000), MODERATE (>= 400), LOW (< 400).

```ts
import { computeArpn, arpnTier, criticalityCategory } from 'safety-shield';

const arpn = computeArpn(7, 7, 3, 1.7, 3);
console.log(arpnTier(arpn));                  // MODERATE
console.log(criticalityCategory(8, 0.6));     // 'Cat I' (MIL-STD-1629A)
```

## Threat registers

For richer use cases, build a register and apply protective measures:

```ts
import { SafetyThreat, SafetyRegister } from 'safety-shield';

const threat = new SafetyThreat({
  threatId: 'ST-001',
  description: 'Coordinated intimidation campaign',
  ts: 7, p: 6, v: 5, bi: 2.0, ec: 3,
});

const register = new SafetyRegister({
  threats: [threat],
  protectiveMeasures: [
    {
      pmId: 'PM-001',
      description: 'Security cameras',
      status: 'done',
      reducesV: 0.4,
      targets: ['ST-001'],
    },
  ],
});

register.applyProtectiveMeasures();
console.log(threat.sArpn, threat.tier);   // reduced score after V reduction
console.log(register.summary());
```

## Provenance

S-ARPN integrates failure-analysis methodology from aerospace (FMECA lineage of MIL-STD-1629A, now SAE J1739 / IEC 60812:2018), executive-protection vulnerability scoring, behavioral assessment, and constraint-envelope architecture from autonomous-vehicle safety (Shalev-Shwartz et al., RSS, 2017).

The TypeScript port is API-equivalent to the [Python reference implementation](https://pypi.org/project/safety-shield/). Both share the same dimension semantics, tier thresholds, and IFM-01 invariant.

## License

MIT (code). Methodology documentation: CC BY-NC 4.0. Commercial licensing: colin@acquit.ai.

## Citation

```bibtex
@misc{mcnamara2026sarpn,
  author = {McNamara, Colin},
  title = {S-ARPN: Safety-Adapted Risk Priority Number for Physical Threat Assessment},
  year = {2026},
  publisher = {Colin McNamara LLC},
  howpublished = {\url{https://github.com/acquit-ai/safety-shield}}
}
```
