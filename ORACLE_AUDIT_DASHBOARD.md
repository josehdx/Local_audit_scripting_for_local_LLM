# MultiFX Oracle-Gated Audit & Telemetry Dashboard (v18)

- **Suite Version:** `v18` | **Updated:** `2026-12-10 19:51:30` | **Git Revision:** `38c0200` (7 dirty)
- **Active `TARGET_LILYGO` Coverage:** `41` files · `5,626` active lines audited (`94.6%`) · `324` dead/Banana/`#if 0` lines masked
- **AST-Hash Cache Bank:** `99` Mode A function seeds · `12` Mode B cross-file Skeptic proofs (cumulative hits: `816` Mode A, `36` Mode B)
- **Canary Regression Oracle:** `PASSED (100% recall, 0 FP)`
- **Next-Run Oracle Profile:** Mode A cap=`13200` tok (`reload=3`) · Mode B cap=`9600` tok (`reload=5`) · `freq_penalty=0.15`
  - *Oracle Note:* Telemetry healthy — parameters within optimal window

## Primary `run-chain` Telemetry & Signal-to-Noise Scorecard

| Suite | Runtime | Live vs. Cached Calls | Token Range | Throughput | Min Free RAM & Swap | Verified Output (100% Source-Gated) |
| :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| **Mode A (`static_triage`)** | `46m 28s` | `43/43` live (`0` CACHED) | `6,477`–`11,740` | `4.6` tok/s | `24%` (avg `57.3%`, L4:`0`, swap `+2674M`) | **4** Confirmed, `0` Escalated, `78` FP |
| **Mode B (`adversarial`)** | `3m 36s` | `4/4` live (`0` CACHED) | `7,840`–`9,439` | `3.4` tok/s | `18%` (avg `54.4%`, L4:`0`, swap `+2384M`) | **2** Confirmed, **0** Bench, `2` Falsified |

## Active Actionable Findings (Post-Skeptic & C++ Source Gatekeeper)

- **[P2-Risk] turnScreenOff() toggles GPIO 15 (PWR_EN) LOW instead of GPIO 38 (ESP_LCD_BLK)** | `src/core/SystemActions.h:L0241-L0246` (`turnScreenOff`) -> Fix: `Drive GPIO 38 (ESP_LCD_BLK / TFT_BL) LOW in turnScreenOff() and HIGH in turnScreenOn() while keeping GPIO 15 (PWR_EN) HIGH on battery.`
- **[P0-Crash] Unchecked nullptr on heap_caps_aligned_alloc in allocateAll (6 unguarded pointers)** | `src/dsp/LUTManager.h:L0026-L0037` (`allocateAll`) -> Fix: `if (!hannLUT || !lfoLUT || !synthLUT || !pitchSincLUT || !apf1Buffer || !apf2Buffer) { while (1) { vTaskDelay(pdMS_TO_TICKS(100)); } }`
