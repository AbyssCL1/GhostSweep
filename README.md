# GhostSweep

All-in-one native Windows system maintenance, smart uninstaller, gaming performance auditor, and hardware diagnostics suite built with **100% native Rust (Tauri v2)** and **React 19 + Tailwind v4 + Motion**.

## Features

- **Forensic Leftover Scanner:** Detects orphaned folders, temp files, registry keys, and dead firewall rules with reversible Recycle Bin cleanup and automatic `.reg` backups.
- **Smart Uninstaller:** Batch multi-uninstall, silent mode support, post-uninstall leftover sweep, Windows Store apps, and an **Anti-Cheat Dependency Detector** showing which installed games use each anti-cheat.
- **Large Files (`$MFT`):** Instant NTFS Master File Table large file analyzer with authentic Windows Explorer file icons.
- **Startup & Scheduled Tasks Manager:** Native Registry Run, Startup Folder, and COM Task Scheduler 2.0 control with Anti-Cheat & Security protection.
- **Crash & Instability Decoder:** Native Windows Event Log (`wevtapi.dll`) + Minidump analyzer for BSOD, WHEA hardware faults, GPU TDRs, and app crashes.
- **DLSS / XeSS Swapper:** Auto-detects supported games, updates signed NVIDIA/Intel DLLs in 1 click with reversible `.orig` backups and automatic anti-cheat lock.
- **Drive Health & Speed Benchmark:** Native NVMe + SATA S.M.A.R.T. telemetry and unbuffered Direct-I/O CrystalDiskMark-class 4-profile benchmark.
- **Hardware Inspector:** Native read-only inspection of USB port/cable speed bottlenecks, PCIe/NVMe link widths & generations, physical RAM slots, and display connectors/Hz/HDR.
- **System Audit:** Evidence-based Windows gaming & latency checks (ReBAR, XMP/EXPO, HAGS, VBS/HVCI, NVIDIA Shader Cache, DISM WinSxS, Ethernet link speed, etc.) with 1-click reversible fixes.
- **Portable GitHub Auto-Updater:** Checks `AbyssCL1/GhostSweep` GitHub Releases automatically, verifies SHA-256 integrity, and updates `GhostSweep.exe` atomically in 1 click.

## Publishing a New Update

1. Ensure the GitHub repository `AbyssCL1/GhostSweep` is public.
2. Run the release helper from PowerShell:
   ```powershell
   .\scripts\release.ps1 0.2.0
   ```
3. GitHub Actions (`.github/workflows/release.yml`) automatically builds portable `GhostSweep.exe`, generates `SHA256SUMS.txt`, and publishes the GitHub Release so all users immediately see **`Update v0.2.0`** inside GhostSweep.
