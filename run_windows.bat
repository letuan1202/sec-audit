@echo off
chcp 65001 >nul
echo Dang chay Sec-Audit (100%% chi doc, khong can cai Python)...
echo Meo: Muon doc du BitLocker / WMI / Defender Exclusions, click chuot phai file nay chon "Run as administrator".
echo.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0sec_audit.ps1" -HtmlPath "%~dp0sec-report.html" -OpenReport
echo.
pause
