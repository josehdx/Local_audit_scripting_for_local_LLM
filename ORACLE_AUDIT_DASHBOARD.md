# MultiFX Oracle-Gated Audit & Telemetry Dashboard (v17)

- **Suite Version:** `v17` | **Updated:** `2026-12-10 15:13:08` | **Git Revision:** `38c0200` (7 dirty)
- **Active `TARGET_LILYGO` Coverage:** `41` files · `5,626` active lines audited (`94.6%`) · `324` dead/Banana/`#if 0` lines masked
- **AST-Hash Cache Bank:** `84` Mode A function seeds · `5` Mode B cross-file Skeptic proofs (cumulative hits: `672` Mode A, `32` Mode B)
- **Canary Regression Oracle:** `PASSED (100% recall, 0 FP)`
- **Next-Run Oracle Profile:** Mode A cap=`13200` tok (`reload=3`) · Mode B cap=`10000` tok (`reload=2`) · `freq_penalty=0.15`
  - *Oracle Note:* Mode A single VM pressure spike (min=16%, lvl4=1) -> reload_every=3; Mode B tight RAM (min=13%, lvl4=0) -> lowered token cap & reload=2

## Primary `run-chain` Telemetry & Signal-to-Noise Scorecard

| Suite | Runtime | Live vs. Cached Calls | Token Range | Throughput | Min Free RAM & Swap | Verified Output (100% Source-Gated) |
| :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| **Mode A (`static_triage`)** | `42m 23s` | `42/42` live (`0` CACHED) | `6,477`–`11,740` | `5.1` tok/s | `16%` (avg `52.5%`, L4:`1`, swap `+2857M`) | **4** Confirmed, `0` Escalated, `80` FP |
| **Mode B (`adversarial`)** | `4m 48s` | `4/4` live (`0` CACHED) | `9,318`–`11,043` | `2.8` tok/s | `13%` (avg `50.4%`, L4:`0`, swap `+2990M`) | **2** Confirmed, **0** Bench, `2` Falsified |

## Active Actionable Findings (Post-Skeptic & C++ Source Gatekeeper)

- **[P2-Risk] turnScreenOff() toggles GPIO 15 (PWR_EN) LOW instead of GPIO 38 (ESP_LCD_BLK)** | `src/core/SystemActions.h:L0241-L0246` (`turnScreenOff`) -> Fix: `Drive GPIO 38 (ESP_LCD_BLK / TFT_BL) LOW in turnScreenOff() and HIGH in turnScreenOn() while keeping GPIO 15 HIGH on battery.`
- **[P0-Crash] Unchecked nullptr on heap_caps_aligned_alloc in allocateAll (6 unguarded pointers)** | `src/dsp/LUTManager.h:L0026-L0037` (`allocateAll`) -> Fix: `if (!hannLUT || !lfoLUT || !synthLUT || !pitchSincLUT || !apf1Buffer || !apf2Buffer) { while (1) { vTaskDelay(pdMS_TO_TICKS(100)); } }`
