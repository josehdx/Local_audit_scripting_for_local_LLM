# Stage 4B2 Audit (Aider): FX Modules (All 10 Effects)

Strictly follow all rules, proof standards, and **FP-01 through FP-06** in `AUDIT_RULES.md` and cross-check all hardware, power-rail, GPIO, and ESP-IDF v6.1.1 details against `HARDWARE_REF.md` (both attached read-only).

## Files in Scope
- `src/dsp/effects/FX_Capo.h`
- `src/dsp/effects/FX_Chorus.h`
- `src/dsp/effects/FX_Feedback.h`
- `src/dsp/effects/FX_Freeze.h`
- `src/dsp/effects/FX_Harmony.h`
- `src/dsp/effects/FX_Pad.h`
- `src/dsp/effects/FX_Swell.h`
- `src/dsp/effects/FX_Synth.h`
- `src/dsp/effects/FX_Vibrato.h`
- `src/dsp/effects/FX_Whammy.h`

## Audit Focus
- Check all 10 FX modules for OOB array/ring-buffer access, NaN/Inf propagation, division by zero, or unsafe pointer/buffer access.

## Required Output (Two Sections, Max 55 Lines)
### 1. Risk Touchpoints Checked
- Group verified DMA/ISR/spinlock/atomic/mutex/PSRAM/sleep/GPIO/flash operations concisely (max 18 bullets; `file` + exact symbol/macro + short verbatim snippet -> 1-line assessment).

### 2. Confirmed Live-Crash Bugs
- `- [P0-Crash|P1-Freeze|P2-Risk] <Defect Title> | <exact_repo_rel_path> (<symbol>) | <verbatim code quote> | <concrete live-rig trigger> | <exact ESP32-S3 crash/hardware mechanism> | <concrete 1-line C++ fix>`
- Only write `NONE CONFIRMED` if every touchpoint in Section 1 was proven safe.
- **ANTI-LOOP & NO-SAFE-TAGGING RULE:** Group related touchpoints into at most 12 concise bullets in Section 1 with NO `[P0-Crash|P1-Freeze|P2-Risk]` tags in Section 1. NEVER tag verified-safe items as bugs in Section 2. Report each distinct root-cause defect AT MOST ONCE per file (MAX 8 bullets in Section 2), and NEVER copy literal placeholders like `file` or `1-line Fix`.
