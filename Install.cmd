@echo off
setlocal
pushd "%~dp0" || exit /b 1
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\setup.ps1" %*
set "install_result=%errorlevel%"
set "apk_mcp_venv=%~dp0.venv"
if defined ANDROID_APK_MCP_VENV set "apk_mcp_venv=%ANDROID_APK_MCP_VENV%"
echo.
if not "%install_result%"=="0" (
    echo Setup stopped. Read the error above and rerun Install.cmd.
) else (
    echo Setup complete. To see the commands, run:
    echo "%apk_mcp_venv%\Scripts\android-apk-mcp.exe" --help
)
if not defined CI pause
popd
exit /b %install_result%
