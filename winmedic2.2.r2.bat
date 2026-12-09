@echo off
setlocal EnableExtensions DisableDelayedExpansion

:: ============================================================================
:: WinMedic v2.2 - CMD Baseliner, Signature Mapper, HUD, Codex & Pre-Flight
:: Praetorium Custom Defense 2026-present. All Creations Owned.
:: Supports native 64-bit (x64/AMD64) and 32-bit (x86) Windows systems.
:: Run from an elevated (Administrator) Command Prompt.
:: Signature DB format per line: SHA256_HEX|Malware_Name|Threat_Type
:: ============================================================================

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Administrator privileges are required.
    echo Right-click Command Prompt and select "Run as administrator".
    pause
    exit /b 1
)

call :DETECT_ARCH

set "ROOT_DIR=%~dp0WinMedic_Data"
set "BASE_DIR=%ROOT_DIR%\baseline"
set "SCAN_DIR=%ROOT_DIR%\scans"
set "CODEX_ROOT=%ROOT_DIR%\codex_backups"
set "LOG_DIR=%ROOT_DIR%\logs"
set "LOG_FILE=%LOG_DIR%\winmedic_sha256_audit.log"
set "SIG_DB=%~dp0signatures.sha256"
set "COPY_FILE=%~dp0COPYRIGHT.txt"
set "SCAN_TARGET=C:\Users\%USERNAME%\Downloads"
set "GATE_PHRASE=SCAN-NOW"
set "ALERT_PHRASE=Warning, Virus or Trojan detected. Purge it?"
set "COPYRIGHT_LINE=Praetorium Custom Defense 2026-present. All Creations Owned."
set "CLI_MODE=0"

if not exist "%BASE_DIR%" mkdir "%BASE_DIR%"
if not exist "%SCAN_DIR%" mkdir "%SCAN_DIR%"
if not exist "%CODEX_ROOT%" mkdir "%CODEX_ROOT%"
if not exist "%LOG_DIR%" mkdir "%LOG_DIR%"

if not exist "%SIG_DB%" (
    > "%SIG_DB%" (
        echo # Format: SHA256_HEX^|Malware_Name^|Threat_Type
        echo # Add verified 64-character SHA-256 hex hashes below, one per line.
    )
)

if not exist "%COPY_FILE%" (
    > "%COPY_FILE%" (
        echo %COPYRIGHT_LINE%
        echo Project: WinMedic
    )
)

if not exist "%LOG_FILE%" (
    > "%LOG_FILE%" (
        echo ============================================================================
        echo WINMEDIC SHA-256 DEFENSE AUDIT LOG
        echo %COPYRIGHT_LINE%
        echo ============================================================================
    )
)

:: --- CLI Automation Entry Points ---
if /i "%~1"=="--selftest" (
    set "CLI_MODE=1"
    goto SELF_TEST
)
if /i "%~1"=="--baseline" (
    set "CLI_MODE=1"
    if not "%~2"=="" if exist "%~2" set "SCAN_TARGET=%~2"
    goto CAPTURE_BASELINE
)
if /i "%~1"=="--scan" (
    set "CLI_MODE=1"
    if not "%~2"=="" if exist "%~2" set "SCAN_TARGET=%~2"
    goto PREFLIGHT_CHECK
)

:MENU
cls
call :COUNT_SIGS SIG_COUNT
if exist "%BASE_DIR%\processes.txt" (
    set "BASE_STATUS=READY"
) else (
    set "BASE_STATUS=NONE"
)

echo +==========================================================================+
echo ^| WINMEDIC HUD v2.2  ^|  ADMIN  ^|  ARCH: %SYS_ARCH% (%RAW_ARCH%)  ^|  BASE: %BASE_STATUS%
echo ^| SIGNATURES: %SIG_COUNT%      ^|  HOST: %COMPUTERNAME%
echo ^| TARGET: %SCAN_TARGET%
echo ^| %COPYRIGHT_LINE%
echo +==========================================================================+
echo   [1] Capture System Baseline (%SYS_ARCH% Aware)
echo   [2] Pre-Flight Check + Run Scan (DB Validator + Gate + Delta + Match)
echo   [3] Add Signature Entry to Database
echo   [4] Set Custom Scan Folder
echo   [5] Trigger Emergency Loss Codex (Backup + Recovery Guide)
echo   [6] View SHA-256 Audit Log Tail
echo   [7] Export SHA-256 Audit Log + Checksum
echo   [8] Run Built-In Self-Test Harness
echo   [9] Exit
echo +==========================================================================+
set /p "CHOICE=Select an option [1-9]: "

if "%CHOICE%"=="1" goto CAPTURE_BASELINE
if "%CHOICE%"=="2" goto PREFLIGHT_CHECK
if "%CHOICE%"=="3" goto ADD_SIG
if "%CHOICE%"=="4" goto SET_TARGET
if "%CHOICE%"=="5" goto CODEX_RECOVERY
if "%CHOICE%"=="6" goto VIEW_LOG
if "%CHOICE%"=="7" goto EXPORT_LOG
if "%CHOICE%"=="8" goto SELF_TEST
if "%CHOICE%"=="9" exit /b 0
goto MENU

:PREFLIGHT_CHECK
call :COUNT_SIGS SIG_COUNT
set "PRE_OK=1"
set "TARGET_FILES=0"
set "BAD_SIGS=0"

echo.
echo ============================================================================
echo WINMEDIC PRE-FLIGHT READINESS CHECK (%SYS_ARCH% / %RAW_ARCH%)
echo ============================================================================

:: 1. Architecture check
echo [PASS] Host architecture detected: %SYS_ARCH% (Native: %RAW_ARCH%).

:: 2. Baseline check
if exist "%BASE_DIR%\processes.txt" if exist "%BASE_DIR%\hashes.txt" (
    echo [PASS] Baseline files present in "%BASE_DIR%".
) else (
    echo [FAIL] Missing baseline files in "%BASE_DIR%". Capture baseline first [Option 1].
    set "PRE_OK=0"
)

:: 3. Signature DB existence & 64-char hex format validation
if exist "%SIG_DB%" (
    for /f %%B in ('powershell -NoProfile -Command "$bad = 0; $ln = 0; Get-Content -LiteralPath '%SIG_DB%' | ForEach-Object { $ln++; $t = $_.Trim(); if ($t -and -not $t.StartsWith('#')) { $p = $t -split '\|', 3; if ($p.Count -lt 2 -or $p[0].Trim() -notmatch '^[0-9A-Fa-f]{64}$' -or -not $p[1].Trim()) { Write-Host ('[WARN] Malformed signature on line ' + $ln + ': ' + $t) -ForegroundColor Yellow; $bad++ } } }; Write-Output $bad"') do set "BAD_SIGS=%%B"

    if not "%BAD_SIGS%"=="0" (
        echo [FAIL] Signature DB has %BAD_SIGS% malformed line(s). Fix non-64-char hex entries in "%SIG_DB%".
        set "PRE_OK=0"
    ) else if %SIG_COUNT% GTR 0 (
        echo [PASS] Signature DB validated: %SIG_COUNT% valid 64-char SHA-256 entries.
    ) else (
        echo [WARN] Signature DB valid but has 0 active entries (delta-only scan).
    )
) else (
    echo [FAIL] Signature DB not found at "%SIG_DB%".
    set "PRE_OK=0"
)

:: 4. Target folder check
if exist "%SCAN_TARGET%\" (
    for /f %%C in ('powershell -NoProfile -Command "(Get-ChildItem -LiteralPath '%SCAN_TARGET%' -Recurse -File -ErrorAction SilentlyContinue | Measure-Object).Count"') do set "TARGET_FILES=%%C"
    echo [PASS] Target folder verified: "%SCAN_TARGET%" (%TARGET_FILES% files found).
) else (
    echo [FAIL] Target folder not found: "%SCAN_TARGET%".
    set "PRE_OK=0"
)

:: 5. Log & Codex directories check
if exist "%LOG_DIR%\" if exist "%CODEX_ROOT%\" (
    echo [PASS] Log and Codex storage paths ready.
) else (
    echo [FAIL] Log or Codex storage directory unavailable.
    set "PRE_OK=0"
)

echo ============================================================================

if "%PRE_OK%"=="0" (
    call :WRITE_LOG "PREFLIGHT_FAIL" "ARCH=%SYS_ARCH% TARGET=%SCAN_TARGET% SIGS=%SIG_COUNT% BAD_SIGS=%BAD_SIGS%"
    echo [BLOCKED] Pre-flight check failed. Resolve [FAIL] items before scanning.
    if "%CLI_MODE%"=="1" exit /b 2
    pause
    goto MENU
)

call :WRITE_LOG "PREFLIGHT_PASS" "ARCH=%SYS_ARCH% TARGET=%SCAN_TARGET% FILES=%TARGET_FILES% SIGS=%SIG_COUNT%"

if "%CLI_MODE%"=="1" goto RUN_SCAN

set /p "PROCEED=Pre-flight passed. Proceed to confirmation gate? [Y/N]: "
if /i "%PROCEED%"=="Y" goto VERIFY_GATE

echo [CANCELLED] Scan aborted at pre-flight check.
pause
goto MENU

:VIEW_LOG
echo.
echo === RECENT SHA-256 AUDIT LOG ENTRIES ===
if exist "%LOG_FILE%" (
    powershell -NoProfile -Command "Get-Content -LiteralPath '%LOG_FILE%' -Tail 25"
) else (
    echo [INFO] Log file not found.
)
echo.
pause
goto MENU

:EXPORT_LOG
echo.
if not exist "%LOG_FILE%" (
    echo [WARN] No SHA-256 audit log exists yet to export.
    pause
    goto MENU
)
set /p "EXPORT_DIR=Enter destination folder path (e.g. D:\WinMedic_Logs): "
if "%EXPORT_DIR%"=="" (
    echo [WARN] No path entered. Export cancelled.
    pause
    goto MENU
)
if not exist "%EXPORT_DIR%" (
    mkdir "%EXPORT_DIR%" >nul 2>&1
    if not exist "%EXPORT_DIR%" (
        echo [ERROR] Could not access or create "%EXPORT_DIR%".
        pause
        goto MENU
    )
)
for /f %%T in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd_HHmmss"') do set "STAMP=%%T"
set "EXPORT_FILE=%EXPORT_DIR%\winmedic_sha256_audit_%STAMP%.log"
set "EXPORT_HASH=%EXPORT_FILE%.sha256"

copy /y "%LOG_FILE%" "%EXPORT_FILE%" >nul 2>&1
if %errorlevel% equ 0 (
    powershell -NoProfile -Command "(Get-FileHash -LiteralPath '%EXPORT_FILE%' -Algorithm SHA256).Hash + '  ' + '%EXPORT_FILE%' | Set-Content -LiteralPath '%EXPORT_HASH%'"
    call :WRITE_LOG "LOG_EXPORT" "ARCH=%SYS_ARCH% DEST=%EXPORT_FILE%"
    echo [OK] Audit log and checksum exported:
    echo   Log     : "%EXPORT_FILE%"
    echo   Checksum: "%EXPORT_HASH%"
) else (
    echo [ERROR] Failed to copy audit log to "%EXPORT_DIR%".
)
pause
goto MENU

:SET_TARGET
echo.
set /p "NEW_TARGET=Enter full path to scan: "
if exist "%NEW_TARGET%" (
    set "SCAN_TARGET=%NEW_TARGET%"
    echo [OK] Scan target updated.
) else (
    echo [WARN] Path not found. Keeping current target.
)
pause
goto MENU

:ADD_SIG
echo.
set /p "NEW_HASH=Enter 64-char SHA-256 hash: "
set /p "NEW_NAME=Enter malware/Trojan name (e.g. Trojan.GenericKD): "
set /p "NEW_TYPE=Enter threat type (e.g. Trojan, Worm, Ransomware): "
if not "%NEW_HASH%"=="" if not "%NEW_NAME%"=="" (
    >> "%SIG_DB%" echo %NEW_HASH%^|%NEW_NAME%^|%NEW_TYPE%
    call :WRITE_LOG "SIG_ADD" "ARCH=%SYS_ARCH% SHA256=%NEW_HASH% NAME=%NEW_NAME% TYPE=%NEW_TYPE%"
    echo [OK] Added signature to "%SIG_DB%" and audit log.
) else (
    echo [WARN] Hash and name are required. Entry skipped.
)
pause
goto MENU

:CAPTURE_BASELINE
echo.
echo [INFO] Capturing %SYS_ARCH% system baseline for "%SCAN_TARGET%"...
tasklist /v > "%BASE_DIR%\processes.txt"
netstat -ano > "%BASE_DIR%\netstat.txt"
sc query state= all > "%BASE_DIR%\services.txt"
schtasks /query /fo LIST /v > "%BASE_DIR%\tasks.txt" 2>nul
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" > "%BASE_DIR%\run_hklm.txt" 2>nul
reg query "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" > "%BASE_DIR%\run_hkcu.txt" 2>nul

if /i "%SYS_ARCH%"=="x64" (
    reg query "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run" > "%BASE_DIR%\run_hklm_wow64.txt" 2>nul
) else (
    > "%BASE_DIR%\run_hklm_wow64.txt" echo [N/A on native x86 architecture]
)

call :HASH_FOLDER "%SCAN_TARGET%" "%BASE_DIR%\hashes.txt"
call :WRITE_LOG "BASELINE" "ARCH=%SYS_ARCH% TARGET=%SCAN_TARGET% STATUS=CAPTURED"

echo [OK] Baseline saved to "%BASE_DIR%".
if "%CLI_MODE%"=="1" exit /b 0
pause
goto MENU

:VERIFY_GATE
if not exist "%BASE_DIR%\processes.txt" (
    echo.
    echo [WARN] No baseline found. Capture a baseline first [Option 1].
    pause
    goto MENU
)

echo.
echo [GATE] Type %GATE_PHRASE% to confirm and launch scan:
set /p "USER_PHRASE=> "
if /i not "%USER_PHRASE%"=="%GATE_PHRASE%" (
    echo [CANCELLED] Confirmation phrase did not match. Returning to HUD.
    pause
    goto MENU
)
goto RUN_SCAN

:RUN_SCAN
if not exist "%BASE_DIR%\processes.txt" (
    echo [ERROR] No baseline found. Run --baseline or Option [1] first.
    if "%CLI_MODE%"=="1" exit /b 2
    pause
    goto MENU
)

for /f %%T in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd_HHmmss"') do set "STAMP=%%T"
set "OUT=%SCAN_DIR%\scan_%STAMP%.txt"
set "CURR_HASHES=%SCAN_DIR%\curr_hashes_%STAMP%.txt"
set "MATCH_OUT=%SCAN_DIR%\matches_%STAMP%.txt"

echo.
echo [INFO] Collecting current %SYS_ARCH% system state...
tasklist /v > "%SCAN_DIR%\curr_processes_%STAMP%.txt"
netstat -ano > "%SCAN_DIR%\curr_netstat_%STAMP%.txt"
sc query state= all > "%SCAN_DIR%\curr_services_%STAMP%.txt"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" > "%SCAN_DIR%\curr_run_hklm_%STAMP%.txt" 2>nul
reg query "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" > "%SCAN_DIR%\curr_run_hkcu_%STAMP%.txt" 2>nul

if /i "%SYS_ARCH%"=="x64" (
    reg query "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run" > "%SCAN_DIR%\curr_run_hklm_wow64_%STAMP%.txt" 2>nul
) else (
    > "%SCAN_DIR%\curr_run_hklm_wow64_%STAMP%.txt" echo [N/A on native x86 architecture]
)

call :HASH_FOLDER "%SCAN_TARGET%" "%CURR_HASHES%"
call :COUNT_SIGS SIG_COUNT
call :WRITE_LOG "SCAN_START" "STAMP=%STAMP% ARCH=%SYS_ARCH% TARGET=%SCAN_TARGET% SIGS=%SIG_COUNT%"

echo [INFO] Matching SHA-256 hashes against signature database...
powershell -NoProfile -Command ^
  "$sigs = @{};" ^
  "Get-Content -LiteralPath '%SIG_DB%' | ForEach-Object {" ^
  "  if ($_ -and -not $_.StartsWith('#')) {" ^
  "    $p = $_ -split '\|', 3;" ^
  "    if ($p.Count -ge 2) { $sigs[$p[0].Trim().ToUpper()] = @{ Name=$p[1].Trim(); Type=($p[2] -as [string]).Trim() } }" ^
  "  }" ^
  "};" ^
  "$matchesFound = @();" ^
  "Get-Content -LiteralPath '%CURR_HASHES%' | ForEach-Object {" ^
  "  if ($_ -match '^([0-9A-Fa-f]{64})\s+(.+)$') {" ^
  "    $h = $matches[1].ToUpper(); $f = $matches[2];" ^
  "    Add-Content -LiteralPath '%LOG_FILE%' -Value ('[' + (Get-Date -Format o) + '] [SHA256_HASH] SCAN=%STAMP% ARCH=%SYS_ARCH% SHA256=' + $h + ' FILE=' + $f);" ^
  "    if ($sigs.ContainsKey($h)) {" ^
  "      $info = $sigs[$h];" ^
  "      $entry = '[ALERT] File: ' + $f + ' | SHA256: ' + $h + ' | Name: ' + $info.Name + ' | Type: ' + $info.Type;" ^
  "      $matchesFound += $entry;" ^
  "      Add-Content -LiteralPath '%LOG_FILE%' -Value ('[' + (Get-Date -Format o) + '] [SIG_MATCH] SCAN=%STAMP% ARCH=%SYS_ARCH% SHA256=' + $h + ' NAME=' + $info.Name + ' TYPE=' + $info.Type + ' FILE=' + $f);" ^
  "    }" ^
  "  }" ^
  "};" ^
  "if ($matchesFound.Count -eq 0) { '[CLEAR] No exact SHA-256 signature matches found.' | Set-Content -LiteralPath '%MATCH_OUT%' } else { $matchesFound | Set-Content -LiteralPath '%MATCH_OUT%' }"

> "%OUT%" (
    echo === WINMEDIC SCAN REPORT (%STAMP%) ===
    echo %COPYRIGHT_LINE%
    echo Architecture  : %SYS_ARCH% (%RAW_ARCH%)
    echo Target Folder : %SCAN_TARGET%
    echo Signature DB  : %SIG_DB%
    echo Audit Log     : %LOG_FILE%
    echo.
    echo --- EXACT SIGNATURE MATCHES ---
    type "%MATCH_OUT%"
    echo.
    echo --- NEW / CHANGED PROCESSES ---
    fc /n "%BASE_DIR%\processes.txt" "%SCAN_DIR%\curr_processes_%STAMP%.txt"
    echo.
    echo --- NETWORK CONNECTION DELTAS ---
    fc /n "%BASE_DIR%\netstat.txt" "%SCAN_DIR%\curr_netstat_%STAMP%.txt"
    echo.
    echo --- SERVICE STATE DELTAS ---
    fc /n "%BASE_DIR%\services.txt" "%SCAN_DIR%\curr_services_%STAMP%.txt"
    echo.
    echo --- HKLM RUN KEY DELTAS ---
    fc /n "%BASE_DIR%\run_hklm.txt" "%SCAN_DIR%\curr_run_hklm_%STAMP%.txt"
    echo.
    echo --- HKLM WOW6432NODE RUN KEY DELTAS (x86 ON x64) ---
    fc /n "%BASE_DIR%\run_hklm_wow64.txt" "%SCAN_DIR%\curr_run_hklm_wow64_%STAMP%.txt"
    echo.
    echo --- HKCU RUN KEY DELTAS ---
    fc /n "%BASE_DIR%\run_hkcu.txt" "%SCAN_DIR%\curr_run_hkcu_%STAMP%.txt"
    echo.
    echo --- FILE HASH DELTAS ---
    fc /n "%BASE_DIR%\hashes.txt" "%CURR_HASHES%"
    echo.
    echo %COPYRIGHT_LINE%
)

call :WRITE_LOG "SCAN_END" "STAMP=%STAMP% ARCH=%SYS_ARCH% REPORT=%OUT%"

findstr /b /c:"[ALERT]" "%MATCH_OUT%" >nul 2>&1
if %errorlevel% equ 0 (
    call :WRITE_LOG "VOICE_ALERT" "STAMP=%STAMP% ARCH=%SYS_ARCH% TRIGGERED=TRUE"
    call :SPEAK_ALERT "%ALERT_PHRASE%"
)

echo [DONE] Scan complete. Report written to:
echo   "%OUT%"
if "%CLI_MODE%"=="1" exit /b 0
pause
goto MENU

:SELF_TEST
echo.
echo [TEST] Starting WinMedic Self-Test Harness (%SYS_ARCH% / %RAW_ARCH%)...
set "TEST_DIR=%ROOT_DIR%\selftest_sandbox"
if exist "%TEST_DIR%" rmdir /s /q "%TEST_DIR%"
mkdir "%TEST_DIR%\target" >nul 2>&1

set "TEST_SAMPLE=%TEST_DIR%\target\benign_probe & test!.txt"
set "TEST_SIG_DB=%TEST_DIR%\test_signatures.sha256"
set "TEST_HASHES=%TEST_DIR%\test_hashes.txt"

> "%TEST_SAMPLE%" echo WINMEDIC_BENIGN_TEST_PAYLOAD_2026
for /f %%H in ('powershell -NoProfile -Command "(Get-FileHash -LiteralPath '%TEST_SAMPLE%' -Algorithm SHA256).Hash"') do set "PROBE_HASH=%%H"

> "%TEST_SIG_DB%" echo %PROBE_HASH%^|Test.Probe.Benign^|Verification
call :HASH_FOLDER "%TEST_DIR%\target" "%TEST_HASHES%"

findstr /i /b "%PROBE_HASH%" "%TEST_HASHES%" >nul 2>&1
if %errorlevel% equ 0 (
    echo [PASS] %SYS_ARCH% environment ^& special-character filename hashed cleanly: %PROBE_HASH%
    call :WRITE_LOG "SELF_TEST" "ARCH=%SYS_ARCH% STATUS=PASS SHA256=%PROBE_HASH%"
) else (
    echo [FAIL] Hash verification failed on sandbox probe.
    call :WRITE_LOG "SELF_TEST" "ARCH=%SYS_ARCH% STATUS=FAIL"
)

rmdir /s /q "%TEST_DIR%" >nul 2>&1
echo [TEST] Sandbox cleaned up. Self-test finished.
if "%CLI_MODE%"=="1" exit /b 0
pause
goto MENU

:CODEX_RECOVERY
for /f %%T in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd_HHmmss"') do set "STAMP=%%T"
set "BUNDLE_DIR=%CODEX_ROOT%\codex_%STAMP%"
mkdir "%BUNDLE_DIR%" >nul 2>&1
mkdir "%BUNDLE_DIR%\baseline" >nul 2>&1
mkdir "%BUNDLE_DIR%\scans" >nul 2>&1
mkdir "%BUNDLE_DIR%\logs" >nul 2>&1

echo.
echo [CODEX] Archiving baseline, signature DB, audit log, script, and recovery codex...
copy /y "%~f0" "%BUNDLE_DIR%\WinMedic.bat" >nul 2>&1
copy /y "%SIG_DB%" "%BUNDLE_DIR%\signatures.sha256" >nul 2>&1
copy /y "%COPY_FILE%" "%BUNDLE_DIR%\COPYRIGHT.txt" >nul 2>&1
copy /y "%LOG_FILE%" "%BUNDLE_DIR%\logs\winmedic_sha256_audit.log" >nul 2>&1
if exist "%BASE_DIR%\*" copy /y "%BASE_DIR%\*" "%BUNDLE_DIR%\baseline\" >nul 2>&1
if exist "%SCAN_DIR%\*.txt" copy /y "%SCAN_DIR%\*.txt" "%BUNDLE_DIR%\scans\" >nul 2>&1

> "%BUNDLE_DIR%\EMERGENCY_RECOVERY_CODEX.txt" (
    echo ============================================================================
    echo WINMEDIC EMERGENCY LOSS CODEX (%STAMP%)
    echo %COPYRIGHT_LINE%
    echo Architecture: %SYS_ARCH% (%RAW_ARCH%)
    echo ============================================================================
    echo 1. CONTAINMENT FIRST: Disconnect network/Wi-Fi if an active Trojan or
    echo    suspicious process is running and isolate affected storage.
    echo 2. RESTORE ARTIFACTS: Copy WinMedic.bat, signatures.sha256, COPYRIGHT.txt,
    echo    logs\winmedic_sha256_audit.log, and baseline\ back into your working
    echo    WinMedic directory.
    echo 3. RE-BASELINE CLEAN STATE: Once threats are cleared or restored from a
    echo    known-good backup, run Option [1] to capture a clean baseline.
    echo 4. VERIFY HASHES: Re-run Option [2] against your updated signature list
    echo    and review any process, network, service, Run key, or file hash deltas.
    echo ============================================================================
    echo %COPYRIGHT_LINE%
)

call :WRITE_LOG "CODEX_BACKUP" "STAMP=%STAMP% ARCH=%SYS_ARCH% BUNDLE=%BUNDLE_DIR%"
echo [OK] Emergency Loss Codex bundle saved to:
echo "%BUNDLE_DIR%"
pause
goto MENU

:DETECT_ARCH
set "RAW_ARCH=%PROCESSOR_ARCHITECTURE%"
if defined PROCESSOR_ARCHITEW6432 set "RAW_ARCH=%PROCESSOR_ARCHITEW6432%"

if /i "%RAW_ARCH%"=="AMD64" (
    set "SYS_ARCH=x64"
) else if /i "%RAW_ARCH%"=="x86" (
    set "SYS_ARCH=x86"
) else (
    set "SYS_ARCH=%RAW_ARCH%"
)
exit /b 0

:SPEAK_ALERT
set "SPOKEN_MSG=%~1"
if "%SPOKEN_MSG%"=="" set "SPOKEN_MSG=%ALERT_PHRASE%"
powershell -NoProfile -Command ^
  "Add-Type -AssemblyName System.Speech;" ^
  "$s = New-Object System.Speech.Synthesis.SpeechSynthesizer;" ^
  "$s.Rate = -1;" ^
  "$s.Volume = 100;" ^
  "$s.Speak('%SPOKEN_MSG%');"
exit /b 0

:WRITE_LOG
set "EV_TYPE=%~1"
set "EV_DETAILS=%~2"
for /f %%L in ('powershell -NoProfile -Command "Get-Date -Format o"') do set "ISO_TS=%%L"
>> "%LOG_FILE%" echo [%ISO_TS%] [%EV_TYPE%] %EV_DETAILS%
exit /b 0

:COUNT_SIGS
set "CNT=0"
if exist "%SIG_DB%" (
    for /f "usebackq tokens=1 delims=|" %%A in ("%SIG_DB%") do (
        set "LINE=%%A"
        if not "!LINE!"=="" if not "!LINE:~0,1!"=="#" (
            set /a CNT+=1
        )
    )
)
set "%~1=%CNT%"
exit /b 0

:HASH_FOLDER
set "TARGET_DIR=%~1"
set "OUT_FILE=%~2"
powershell -NoProfile -Command ^
  "Get-ChildItem -LiteralPath '%TARGET_DIR%' -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {" ^
  "  $h = Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue;" ^
  "  if ($h) { $h.Hash + '  ' + $_.FullName }" ^
  "} | Set-Content -LiteralPath '%OUT_FILE%' -Encoding UTF8"
exit /b 0