@echo off
chcp 65001 >nul
echo Dang chay Sec-Audit (100%% chi doc, chay xong tu mo bao cao HTML)...
echo Meo: Click chuot phai file nay chon "Run as administrator" de doc du BitLocker va Defender Exclusions.
echo.

where python >nul 2>&1
if %errorlevel%==0 (
    python "%~dp0sec_audit.py" %*
    goto :done
)

where py >nul 2>&1
if %errorlevel%==0 (
    py -3 "%~dp0sec_audit.py" %*
    goto :done
)

echo [!] Khong tim thay Python 3 tren may nay.
echo     Mo PowerShell va cai nhanh bang 1 lenh:
echo       winget install -e --id Python.Python.3.12
echo     Sau do dong/mo lai va chay lai file nay.

:done
echo.
pause
