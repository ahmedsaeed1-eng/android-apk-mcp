; Compile from a clean source export. Both directory and output definitions are absolute paths.
Unicode true
RequestExecutionLevel user
SetCompressor /SOLID lzma
!include LogicLib.nsh
!ifndef SOURCE_ROOT
    !error "Pass -DSOURCE_ROOT=<clean source export directory>"
!endif
!ifndef OUTPUT_FILE
    !error "Pass -DOUTPUT_FILE=<output installer.exe>"
!endif
!ifndef VERSION
    !error "Pass -DVERSION=<major.minor.patch>"
!endif
!if /FileExists "${SOURCE_ROOT}/.git/HEAD"
    !error "Use a clean source export instead of a Git working directory."
!endif
!if ! /FileExists "${SOURCE_ROOT}/scripts/bootstrap-python.ps1"
    !error "The staged source must include the Windows bootstrap."
!endif

Name "Android APK MCP ${VERSION}"
OutFile "${OUTPUT_FILE}"
InstallDir "$LOCALAPPDATA\Programs\Android APK MCP"
BrandingText "Android APK MCP"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "Android APK MCP"
VIAddVersionKey "FileDescription" "Android APK MCP per-user setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Android APK MCP contributors"
ShowInstDetails show
Page instfiles

Function .onInit
    SetShellVarContext current
    System::Call 'kernel32::CreateMutexW(p 0, i 0, w "Local\AndroidApkMcpUserInstall") p .r0 ?e'
    Pop $1
    ${If} $0 == 0
    ${OrIf} $1 == 183
        MessageBox MB_OK|MB_ICONSTOP "Another installation is running, or the setup lock could not be created." /SD IDOK
        SetErrorLevel 1
        Quit
    ${EndIf}
FunctionEnd

Section "Android APK MCP"
    SetOutPath "$INSTDIR"
    ; These exclusions cover local state if a source staging directory contains it.
    SetOverwrite on
    File /r /x ".git" /x ".venv" /x ".tools" /x "data" /x "__pycache__" /x ".ruff_cache" /x "*.egg-info" /x "dist" "${SOURCE_ROOT}/*"

    ; Keep both user-facing shortcuts and the client configuration bound to this install.
    System::Call 'kernel32::SetEnvironmentVariableW(w "ANDROID_APK_MCP_VENV", w "$INSTDIR\.venv") i.r0'
    ${If} $0 == 0
        DetailPrint "Could not prepare the project environment."
        Goto failed
    ${EndIf}
    StrCpy $1 "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe"
    IfFileExists "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" 0 +2
        StrCpy $1 "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
    DetailPrint "Preparing Python and the analysis engines. Initial setup needs internet access."
    nsExec::ExecToLog '"$1" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\scripts\setup.ps1"'
    Pop $0
    ${If} $0 != "0"
        DetailPrint "setup.ps1 failed (exit code: $0)."
        Goto failed
    ${EndIf}

    IfFileExists "$INSTDIR\.venv\Scripts\android-apk-mcp.exe" 0 failed
    IfFileExists "$INSTDIR\.venv\Scripts\android-apk-mcp-server.exe" 0 failed
    IfFileExists "$INSTDIR\mcp.local.json" 0 failed
    ClearErrors
    CreateDirectory "$SMPROGRAMS\Android APK MCP"
    CreateShortCut "$SMPROGRAMS\Android APK MCP\Android APK MCP CLI.lnk" "$SYSDIR\cmd.exe" '/D /K ""$INSTDIR\.venv\Scripts\activate.bat""'
    CreateShortCut "$SMPROGRAMS\Android APK MCP\Android APK MCP Server.lnk" "$INSTDIR\.venv\Scripts\android-apk-mcp-server.exe"
    CreateShortCut "$SMPROGRAMS\Android APK MCP\MCP Client Configuration.lnk" "$WINDIR\notepad.exe" '"$INSTDIR\mcp.local.json"'
    IfErrors failed
    DetailPrint "Open Android APK MCP CLI from Start, then run android-apk-mcp --help."
    DetailPrint "MCP client configuration: $INSTDIR\mcp.local.json"
    SetErrorLevel 0
    Goto finished

    failed:
        MessageBox MB_OK|MB_ICONSTOP "Android APK MCP setup did not finish. Review the installation details, then run the installer again." /SD IDOK
        SetErrorLevel 1
        Abort
    finished:
SectionEnd
