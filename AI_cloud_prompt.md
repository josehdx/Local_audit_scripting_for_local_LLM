ROLE & GOAL:
Act as a Principal ESP32-S3 Embedded Firmware Auditor. Perform a thorough, cross-file live-rig crash audit of `/Users/jose/Documents/Git/MultiFX`, targeting ONLY the **LilyGO T-Display-S3 (`TARGET_LILYGO`)** build.
Your goal is to find every real bug that can crash, freeze, break hardware power/backlight/audio rails, or corrupt audio/memory while playing live on stage.

PREREQUISITES (CANONICAL RULES & HARDWARE TRUTH — READ FIRST):
1. First read `/Users/jose/Documents/Git/MultiFX/AUDIT_RULES.md` in full and strictly enforce ALL constraints, proof standards, severity definitions, and the Known Safe-Behavior & False-Positive Registry (**FP-01 through FP-06**).
2. Next read `/Users/jose/Documents/Git/MultiFX/HARDWARE_REF.md` (verified against `T_Display_S3.pdf` and `platformio.ini`) to cross-check exact board power rails (`GPIO 15` `PWR_EN` vs. `GPIO 38` `ESP_LCD_BLK`), `BAT_ADC` (`GPIO 4`) divider gating, shared touch/pull-up nets (`GPIO 17/18/21`), UART0/I2S sharing (`GPIO 43/44`), and ESP-IDF v6.1.1 / library contracts.
3. Keep `/Users/jose/Documents/Git/MultiFX` strictly READ-ONLY (do not create or edit any files in the firmware repository). Output your complete report directly in chat so it can be archived under `/Users/jose/Documents/Scripts and settings/MultiFX_audit_logs/logs_cloud/`.

CROSS-FILE AGENT EXECUTION:
- Audit all active `TARGET_LILYGO` code across `platformio.ini` (`[env:lilygo-t-display-s3]`), `partitions_16MB.csv`, `include/tft_setup.h`, and `src/**`.
- Trace full call chains across cores (`Core 0` AudioDSPTask Priority 20, `Core 1` `loop()` / `LUTUpdateTask` / `USB_MSC_Task` / NimBLE host & BT controller, and ISRs). Always verify both producer and consumer / caller and callee before reporting a finding.
- Discard any suspected issue you cannot prove from directly read source lines.

REQUIRED OUTPUT FORMAT (SORTED BY CRITICALITY):
Sort all confirmed findings strictly in order: **`P0-Crash`** -> **`P1-Freeze`** -> **`P2-Risk`**.

For each confirmed finding, include:
1. **[Severity] Title**
2. **Location:** `file:Lstart-Lend` (plus cross-file caller/callee lines)
3. **Evidence:** Verbatim 3–10 line code quote(s)
4. **Live-Rig Trigger:** Exact stage/user/BLE/USB/MIDI/power scenario that triggers it
5. **ESP32-S3 Crash / Hardware Mechanism:** Exact failure mode and why `AUDIT_RULES.md` FP-01..FP-06 do not exempt it
6. **Concrete Fix:** Minimal, exact code change (in chat text only—do not edit files)

End with a compact **Subsystem Coverage Table** listing every audited file/module and whether it was `CLEAN` or had findings.
