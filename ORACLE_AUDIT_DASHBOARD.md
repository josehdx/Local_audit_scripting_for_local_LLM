# MultiFX Oracle-Gated Audit & Telemetry Dashboard (v15)

- **Suite Version:** `v15` | **Updated:** `2026-12-10 12:22:31` | **Git Revision:** `38c0200` (7 dirty)
- **Active `TARGET_LILYGO` Coverage:** `41` files · `5,626` active lines audited (`94.6%`) · `324` dead/Banana/`#if 0` lines masked
- **AST-Hash Cache Bank:** `84` Mode A function seeds · `4` Mode B cross-file Skeptic proofs (cumulative hits: `588` Mode A, `28` Mode B)
- **Canary Regression Oracle:** `PASSED (100% recall, 0 FP)`
- **Next-Run Oracle Profile:** Mode A cap=`13200` tok (`reload=4`) · Mode B cap=`13000` tok (`reload=4`) · `freq_penalty=0.15`
  - *Oracle Note:* Telemetry healthy — parameters within optimal window

## Primary `run-chain` Telemetry & Signal-to-Noise Scorecard

| Suite | Runtime | Live vs. Cached Calls | Token Range | Throughput | Min Free RAM & Swap | Verified Output (100% Source-Gated) |
| :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| **Mode A (`static_triage`)** | `< 5s (cached)` | `0/42` live (`42` cached) | `0` (100% cache) | `cached` | `n/a` | **4** Confirmed, `0` Escalated, `80` FP |
| **Mode B (`adversarial`)** | `< 5s (cached)` | `0/4` live (`4` cached) | `0` (100% cache) | `cached` | `n/a` | **2** Confirmed, **0** Bench, `2` Falsified |

## Active Actionable Findings (Post-Skeptic & C++ Source Gatekeeper)

- **[P2-Risk] turnScreenOff() toggles GPIO 15 (PWR_EN) LOW instead of GPIO 38 (ESP_LCD_BLK)** | `src/core/SystemActions.h:L0241-L0246` (`turnScreenOff`) -> Fix: `Drive GPIO 38 (ESP_LCD_BLK / TFT_BL) LOW in turnScreenOff() and HIGH in turnScreenOn() while keeping GPIO 15 HIGH on battery.`
- **[P0-Crash] Unchecked nullptr on heap_caps_aligned_alloc in allocateAll (6 unguarded pointers)** | `src/dsp/LUTManager.h:L0026-L0037` (`allocateAll`) -> Fix: `if (!hannLUT || !lfoLUT || !synthLUT || !pitchSincLUT || !apf1Buffer || !apf2Buffer) { while (1) { vTaskDelay(pdMS_TO_TICKS(100)); } }`
