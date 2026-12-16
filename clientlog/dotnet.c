#include "clientlog.h"

#define NDP_KEY "SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\"

static const char *dotnet_FrameworkRelease(DWORD release) {
    if (release >= 533320) return "4.8.1 or later";
    if (release >= 528040) return "4.8";
    if (release >= 461808) return "4.7.2";
    if (release >= 461308) return "4.7.1";
    if (release >= 460798) return "4.7";
    if (release >= 394802) return "4.6.2";
    if (release >= 394254) return "4.6.1";
    if (release >= 393295) return "4.6";
    if (release >= 379893) return "4.5.2";
    if (release >= 378675) return "4.5.1";
    if (release >= 378389) return "4.5";
    return NULL;
}

static void dotnet_Framework(clog_Arena *a, int *found) {
    static const struct {
        const char *key, *install, *label;
    } versions[] = {
        {NDP_KEY "v1.1.4322", "Install", "1.1"},
        {NDP_KEY "v2.0.50727", "Install", "2.0"},
        {NDP_KEY "v3.0\\Setup", "InstallSuccess", "3.0"},
        {NDP_KEY "v3.5", "Install", "3.5"},
        {NDP_KEY "v4\\Client", "Install", "4 Client"},
        {NDP_KEY "v4\\Full", "Install", "4 Full"}
    };
    DWORD size, installed, release;
    char version[128], install10[16];

    size = sizeof(install10);
    if (RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\.NETFramework\\Policy\\v1.0",
                     "3705", RRF_RT_REG_SZ | RRF_SUBKEY_WOW6432KEY, NULL,
                     install10, &size) == ERROR_SUCCESS && strcmp(install10, "1") == 0) {
        clog_ArenaAppend(a, ".NET Framework\t1.0\n");
        *found = 1;
    }

    for (size_t i = 0; i < lengthof(versions); i++) {
        size = sizeof(installed);
        if (RegGetValueA(HKEY_LOCAL_MACHINE, versions[i].key, versions[i].install,
                         RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6432KEY, NULL,
                         &installed, &size) != ERROR_SUCCESS || installed != 1)
            continue;

        size = sizeof(version);
        const char *versionKey = strcmp(versions[i].label, "3.0") == 0
                                     ? NDP_KEY "v3.0" : versions[i].key;
        if (RegGetValueA(HKEY_LOCAL_MACHINE, versionKey, "Version",
                         RRF_RT_REG_SZ | RRF_SUBKEY_WOW6432KEY, NULL,
                         version, &size) != ERROR_SUCCESS)
            version[0] = '\0';

        size = sizeof(release);
        if (strcmp(versions[i].label, "4 Full") == 0 &&
            RegGetValueA(HKEY_LOCAL_MACHINE, versions[i].key, "Release",
                         RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6432KEY, NULL,
                         &release, &size) == ERROR_SUCCESS) {
            const char *product = dotnet_FrameworkRelease(release);
            clog_ArenaAppend(a, ".NET Framework\t%s\t%s\tRelease %lu\n",
                             product ? product : "unknown", version[0] ? version : "-",
                             (unsigned long)release);
        } else {
            clog_ArenaAppend(a, ".NET Framework\t%s\t%s\n", versions[i].label,
                             version[0] ? version : "-");
        }
        *found = 1;
    }
}

static BOOL dotnet_IIS(clog_Arena *a) {
    const char *key = "SOFTWARE\\Microsoft\\InetStp";
    DWORD major, minor, size = sizeof(major);
    LONG status = RegGetValueA(HKEY_LOCAL_MACHINE, key, "MajorVersion",
                               RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY,
                               NULL, &major, &size);
    if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND)
        return FALSE;
    if (status != ERROR_SUCCESS) {
        clog_ArenaAppend(a, "Error: cannot read IIS version (%ld)\n", status);
        return FALSE;
    }

    size = sizeof(minor);
    status = RegGetValueA(HKEY_LOCAL_MACHINE, key, "MinorVersion",
                          RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY,
                          NULL, &minor, &size);
    if (status != ERROR_SUCCESS) {
        clog_ArenaAppend(a, "Error: cannot read IIS version (%ld)\n", status);
        return FALSE;
    }
    clog_ArenaAppend(a, "Product\tVersion\nIIS\t%lu.%lu\n",
                     (unsigned long)major, (unsigned long)minor);
    return major >= 7;
}

static void dotnet_IISModules(clog_Arena *a) {
    static const char script[] =
        "$ErrorActionPreference='Stop';"
        "$stage='loading IIS administration';"
        "try {"
        "$dll=Join-Path $env:windir 'System32\\inetsrv\\Microsoft.Web.Administration.dll';"
        "$null=[Reflection.Assembly]::LoadFrom($dll);"
        "$a=New-Object Microsoft.Web.Administration.ServerManager;"
        "$stage='reading IIS configuration';"
        "$config=$a.GetApplicationHostConfiguration();"
        "foreach($kind in 'globalModules','modules'){"
        "$stage='reading ' + $kind;"
        "try {"
        "$section=$config.GetSection('system.webServer/' + $kind);"
        "$collection=$section.GetCollection();"
        "foreach($m in $collection){"
        "$stage='reading ' + $kind + ' entry';"
        "try {"
        "$n=$m.GetAttributeValue('name');"
        "$stage='reading ' + $kind + ' entry ' + $n;"
        "$c=$m.GetAttributeValue('preCondition');"
        "$v='-';"
        "if($kind -eq 'globalModules'){"
        "$i=$m.GetAttributeValue('image');"
        "try {"
        "$f=[Environment]::ExpandEnvironmentVariables($i);"
        "if($env:PROCESSOR_ARCHITECTURE -ne 'x86' -and $c -match 'bitness32'){"
        "$f=$f -replace '(?i)\\\\system32\\\\','\\SysWOW64\\';"
        "}"
        "$fv=[Diagnostics.FileVersionInfo]::GetVersionInfo($f).FileVersion;"
        "if($fv){$v=$fv}"
        "} catch {};"
        "(('IIS module','native',$n,$v,$c,$i |"
        " ForEach-Object {(''+$_) -replace '[\\r\\n\\t]',' '}) -join [char]9)"
        "} else {"
        "$t=$m.GetAttributeValue('type');"
        "if($t){"
        "if($t -match '(?i)(?:^|,)\\s*Version\\s*=\\s*([^,]+)'){$v=$Matches[1].Trim()};"
        "(('IIS module','managed',$n,$v,$c,$t |"
        " ForEach-Object {(''+$_) -replace '[\\r\\n\\t]',' '}) -join [char]9)"
        "}"
        "}"
        "} catch { 'IIS modules error ' + $stage + ': ' + ($_.Exception.Message -replace '[\\r\\n\\t]',' ') }"
        "}"
        "} catch { 'IIS modules error ' + $stage + ': ' + ($_.Exception.Message -replace '[\\r\\n\\t]',' ') }"
        "}"
        "} catch { 'IIS modules error ' + $stage + ': ' + ($_.Exception.Message -replace '[\\r\\n\\t]',' ') }"
        " finally { if($a){$a.Dispose()} }";
    char windows[MAX_PATH], command[4096];
    BOOL wow64 = FALSE;
    UINT len = GetWindowsDirectoryA(windows, sizeof(windows));
    if (!len || len >= sizeof(windows)) {
        clog_ArenaAppend(a, "IIS modules error: cannot locate Windows directory\n");
        return;
    }
    if (!IsWow64Process(GetCurrentProcess(), &wow64)) {
        clog_ArenaAppend(a, "IIS modules error: cannot determine process architecture\n");
        return;
    }
    int n = snprintf(command, sizeof(command),
                     "\"%s\\%s\\WindowsPowerShell\\v1.0\\powershell.exe\" "
                     "-NoProfile -NonInteractive -Command \"%s\"",
                     windows, wow64 ? "Sysnative" : "System32", script);
    if (n < 0 || (size_t)n >= sizeof(command)) {
        clog_ArenaAppend(a, "IIS modules error: command too long\n");
        return;
    }
    clog_ArenaAppend(a, "IIS modules:\nType\tKind\tName\tVersion\tPrecondition\tImage or assembly\n");
    clog_utils_RunCmdSynchronouslyWithTimeout(command, *a, 15000);
    clog_ArenaAppend(a, "\n");
}

static void dotnet_Versions(clog_Arena *a, const char *root, const char *arch,
                            const char *directory, const char *label, int *found) {
    char pattern[MAX_PATH];
    WIN32_FIND_DATAA entry;
    int n = snprintf(pattern, sizeof(pattern), "%s\\%s\\*", root, directory);
    if (n < 0 || (size_t)n >= sizeof(pattern)) {
        clog_ArenaAppend(a, "Error: .NET version path too long (%s)\n", arch);
        return;
    }
    HANDLE search = FindFirstFileA(pattern, &entry);
    if (search == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND)
            clog_ArenaAppend(a, "Error: cannot enumerate %s (%lu)\n",
                             pattern, (unsigned long)error);
        return;
    }
    clog_Defer(a, search, RETURN_INT, &FindClose);
    do {
        if ((entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
            entry.cFileName[0] >= '0' && entry.cFileName[0] <= '9') {
            clog_ArenaAppend(a, "%s\t%s\t%s\t%s\n",
                             label, entry.cFileName, arch, root);
            *found = 1;
        }
    } while (FindNextFileA(search, &entry));
    DWORD error = GetLastError();
    if (error != ERROR_NO_MORE_FILES)
        clog_ArenaAppend(a, "Error: cannot enumerate %s (%lu)\n",
                         pattern, (unsigned long)error);
    clog_PopDefer(a);
}

static void dotnet_Runtimes(clog_Arena *a, const char *root, const char *arch,
                            int *found) {
    static const char *families[] = {
        "Microsoft.NETCore.App", "Microsoft.AspNetCore.App",
        "Microsoft.AspNetCore.All", "Microsoft.WindowsDesktop.App"
    };
    char directory[128];
    for (size_t i = 0; i < lengthof(families); i++) {
        snprintf(directory, sizeof(directory), "shared\\%s", families[i]);
        dotnet_Versions(a, root, arch, directory, families[i], found);
    }
    dotnet_Versions(a, root, arch, "sdk", ".NET SDK", found);
}

static void dotnet_Architecture(clog_Arena *a, const char *arch,
                                const char *fallback, int x64_on_arm64, int *found) {
    char key[128], root[MAX_PATH], base[MAX_PATH];
    DWORD size;
    LONG status;
    snprintf(key, sizeof(key), "SOFTWARE\\dotnet\\Setup\\InstalledVersions\\%s", arch);
    size = sizeof(root);
    status = RegGetValueA(HKEY_LOCAL_MACHINE, key, "InstallLocation",
                          RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_SUBKEY_WOW6432KEY,
                          NULL, root, &size);
    if (status != ERROR_SUCCESS || !root[0]) {
        size = sizeof(root);
        status = RegGetValueA(HKEY_LOCAL_MACHINE, key, "InstallLocation",
                              RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_SUBKEY_WOW6464KEY,
                              NULL, root, &size);
    }
    if (status != ERROR_SUCCESS || !root[0]) {
        DWORD len = GetEnvironmentVariableA(fallback, base, sizeof(base));
        if (!len && sizeof(void *) == 8 && strcmp(fallback, "ProgramW6432") == 0)
            len = GetEnvironmentVariableA("ProgramFiles", base, sizeof(base));
        if (!len || len >= sizeof(base)) return;
        int n = snprintf(root, sizeof(root), "%s\\dotnet%s", base,
                         x64_on_arm64 ? "\\x64" : "");
        if (n < 0 || (size_t)n >= sizeof(root)) {
            clog_ArenaAppend(a, "Error: .NET installation path too long (%s)\n", arch);
            return;
        }
    }
    dotnet_Runtimes(a, root, arch, found);
}

void clog_dotnet(clog_Arena scratch) {
    SYSTEM_INFO system;
    int found = 0;
    clog_ArenaAppend(&scratch, "[dotnet]\n");
    clog_ArenaAppend(&scratch, ".NET Framework:\nProduct\tVersion\tBuild\tRelease\n");
    dotnet_Framework(&scratch, &found);

    clog_ArenaAppend(&scratch, ".NET runtimes and SDKs:\nProduct\tVersion\tArchitecture\tPath\n");
    GetNativeSystemInfo(&system);
    if (system.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL) {
        dotnet_Architecture(&scratch, "x86", "ProgramFiles", 0, &found);
    } else {
        dotnet_Architecture(&scratch, "x86", "ProgramFiles(x86)", 0, &found);
        if (system.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64) {
            dotnet_Architecture(&scratch, "arm64", "ProgramW6432", 0, &found);
            dotnet_Architecture(&scratch, "x64", "ProgramW6432", 1, &found);
        } else {
            dotnet_Architecture(&scratch, "x64", "ProgramW6432", 0, &found);
        }
    }
    if (!found) clog_ArenaAppend(&scratch, "(No .NET versions found)\n");
    if (dotnet_IIS(&scratch)) dotnet_IISModules(&scratch);
    clog_utils_TrimTrailingNewlines(&scratch, NULL);
    clog_ArenaAppend(&scratch, "\n");
}

#ifdef STANDALONE
int main(void) {
    clog_ArenaState *st = clog_ArenaMake(0x10000);
    clog_dotnet(st->Memory);
    printf("%s", st->Start);
    clog_ArenaFreeAll(st);
    return 0;
}
#endif
