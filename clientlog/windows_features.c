#include "clientlog.h"

void clog_windows_features(clog_Arena scratch) {
    static const char script[] =
        "$ErrorActionPreference='Stop';"
        "try {"
        "Import-Module ServerManager -ErrorAction Stop;"
        "$features=@(Get-WindowsFeature -ErrorAction Stop | Sort-Object Name);"
        "if($features.Count -eq 0){'(No Windows Server features returned)'}"
        "foreach($f in $features){"
        "$state=$f.InstallState;"
        "if($null -eq $state -or '' -eq [string]$state){"
        "if($f.Installed){$state='Installed'}else{$state='NotInstalled'}"
        "};"
        "((''+$f.Name) -replace '[\\r\\n\\t]',' ') + [char]9 + "
        "((''+$state) -replace '[\\r\\n\\t]',' ')"
        "}"
        "} catch { 'Windows features error: ' + ($_.Exception.Message -replace '[\\r\\n\\t]',' ') }";
    char windows[MAX_PATH], command[4096];
    BOOL wow64 = FALSE;
    UINT len;

    clog_ArenaAppend(&scratch, "[windows_features]\nFeatureName\tState\n");
    len = GetWindowsDirectoryA(windows, sizeof(windows));
    if (!len || len >= sizeof(windows)) {
        clog_ArenaAppend(&scratch, "Windows features error: cannot locate Windows directory\n");
        return;
    }
    if (!IsWow64Process(GetCurrentProcess(), &wow64)) {
        clog_ArenaAppend(&scratch, "Windows features error: cannot determine process architecture\n");
        return;
    }
    int n = snprintf(command, sizeof(command),
                     "\"%s\\%s\\WindowsPowerShell\\v1.0\\powershell.exe\" "
                     "-NoProfile -NonInteractive -Command \"%s\"",
                     windows, wow64 ? "Sysnative" : "System32", script);
    if (n < 0 || (size_t)n >= sizeof(command)) {
        clog_ArenaAppend(&scratch, "Windows features error: command too long\n");
        return;
    }
    clog_utils_RunCmdSynchronouslyWithTimeout(command, scratch, 60000);
    clog_utils_TrimTrailingNewlines(&scratch, NULL);
    clog_ArenaAppend(&scratch, "\n");
}

#ifdef STANDALONE
int main(void) {
    clog_ArenaState *st = clog_ArenaMake(0x10000);
    clog_windows_features(st->Memory);
    printf("%s", st->Start);
    clog_ArenaFreeAll(st);
    return 0;
}
#endif
