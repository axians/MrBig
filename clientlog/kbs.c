#include "arena.h"
#include "clientlog.h"
#include <winevt.h>
#include <ctype.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <wctype.h>

#define KBS_CBS_PACKAGES \
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages"
#define KBS_UNINSTALL \
    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"
#define KBS_UNINSTALL_32 \
    L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall"
#define KBS_FALLBACK_DATE "1970-01-01"

enum {
    KBS_SOURCE_CBS,
    KBS_SOURCE_MUM,
    KBS_SOURCE_SETUP,
    KBS_SOURCE_WUEVT,
    KBS_SOURCE_WUREP,
    KBS_SOURCE_REGISTRY,
    KBS_SOURCE_POWERSHELL,
    KBS_SOURCE_COUNT
};

typedef unsigned long long KbsFileTime;

typedef struct {
    char kb[16];
    int source;
    KbsFileTime time;
} KbsObservation;

typedef struct {
    char kb[16];
    char package[512];
} KbsPackageMap;

typedef struct {
    char kb[16];
    int installed;
} KbsEntry;

static KbsObservation *kbs_observations;
static size_t kbs_observation_count;
static size_t kbs_observation_capacity;

static KbsEntry *kbs_entries;
static size_t kbs_entry_count;
static size_t kbs_entry_capacity;

static KbsPackageMap *kbs_package_maps;
static size_t kbs_package_map_count;
static size_t kbs_package_map_capacity;

static void *kbs_grow(void *pointer, size_t *capacity, size_t count,
                      size_t itemSize) {
    if (count < *capacity)
        return pointer;
    *capacity = *capacity ? *capacity * 2 : 256;
    pointer = realloc(pointer, *capacity * itemSize);
    if (!pointer) {
        LOG_DEBUG("\tkbs.c: Out of memory.");
        return NULL;
    }
    return pointer;
}

static KbsEntry *kbs_getEntry(const char *kb) {
    for (size_t i = 0; i < kbs_entry_count; i++) {
        if (!strcmp(kbs_entries[i].kb, kb))
            return &kbs_entries[i];
    }

    kbs_entries = kbs_grow(kbs_entries, &kbs_entry_capacity, kbs_entry_count,
                           sizeof(*kbs_entries));
    if (!kbs_entries)
        return NULL;
    snprintf(kbs_entries[kbs_entry_count].kb,
             sizeof(kbs_entries[kbs_entry_count].kb), "%s", kb);
    kbs_entries[kbs_entry_count].installed = 0;
    return &kbs_entries[kbs_entry_count++];
}

static void kbs_add(const char *kb, int source, KbsFileTime time,
                    int installed) {
    if (!kb || !kb[0])
        return;
    KbsEntry *entry = kbs_getEntry(kb);
    if (!entry)
        return;
    if (installed)
        entry->installed = 1;
    if (!time)
        return;

    kbs_observations =
        kbs_grow(kbs_observations, &kbs_observation_capacity,
                 kbs_observation_count, sizeof(*kbs_observations));
    if (!kbs_observations)
        return;
    snprintf(kbs_observations[kbs_observation_count].kb,
             sizeof(kbs_observations[kbs_observation_count].kb), "%s", kb);
    kbs_observations[kbs_observation_count].source = source;
    kbs_observations[kbs_observation_count].time = time;
    kbs_observation_count++;
}

static int kbs_findKB(const char *text, char *output, size_t outputSize) {
    for (const char *p = text; (p = strstr(p, "KB")) != NULL; p += 2) {
        size_t i = 2;
        while (isdigit((unsigned char)p[i]))
            i++;
        if (i >= 8 && i <= 9) {
            snprintf(output, outputSize, "%.*s", (int)i, p);
            return 1;
        }
    }
    return 0;
}

static DWORD kbs_extractRegistryKB(const wchar_t *text) {
    DWORD result = 0;
    for (const wchar_t *p = text; p && *p; p++) {
        if (towupper(p[0]) == L'K' && towupper(p[1]) == L'B') {
            p += 2;
            if (*p < L'0' || *p > L'9')
                continue;
            while (*p >= L'0' && *p <= L'9') {
                result = result * 10 + (DWORD)(*p - L'0');
                p++;
            }
            return result;
        }
    }
    return 0;
}

static KbsFileTime kbs_fileTimeToUint64(FILETIME time) {
    return ((KbsFileTime)time.dwHighDateTime << 32) | time.dwLowDateTime;
}

static KbsFileTime kbs_systemTimeToUint64(const SYSTEMTIME *time) {
    FILETIME fileTime;
    return SystemTimeToFileTime(time, &fileTime)
               ? kbs_fileTimeToUint64(fileTime)
               : 0;
}

static void kbs_dayOf(KbsFileTime time, char *output, size_t outputSize) {
    FILETIME fileTime = {(DWORD)time, (DWORD)(time >> 32)};
    SYSTEMTIME utcTime, localTime;
    if (!FileTimeToSystemTime(&fileTime, &utcTime) ||
        !SystemTimeToTzSpecificLocalTime(NULL, &utcTime, &localTime)) {
        snprintf(output, outputSize, "%s", KBS_FALLBACK_DATE);
        return;
    }
    char date[32];
    snprintf(date, sizeof(date), "%04u-%02u-%02u",
             (unsigned int)localTime.wYear,
             (unsigned int)localTime.wMonth,
             (unsigned int)localTime.wDay);
    if (outputSize >= 11) {
        memcpy(output, date, 10);
        output[10] = '\0';
    }
}

static void kbs_scanCBS(void) {
    HKEY root;
    LONG status = RegOpenKeyExA(HKEY_LOCAL_MACHINE, KBS_CBS_PACKAGES, 0,
                                KEY_READ | KEY_WOW64_64KEY, &root);
    if (status != ERROR_SUCCESS) {
        if (status != ERROR_ACCESS_DENIED)
            LOG_DEBUG("\tkbs.c: Could not open CBS package registry key.");
        return;
    }

    char packageName[512];
    for (DWORD i = 0;; i++) {
        DWORD length = sizeof(packageName);
        LONG result =
            RegEnumKeyExA(root, i, packageName, &length, NULL, NULL, NULL, NULL);
        if (result == ERROR_NO_MORE_ITEMS)
            break;
        if (result != ERROR_SUCCESS)
            continue;

        char kb[16] = "";
        int fromName = kbs_findKB(packageName, kb, sizeof(kb));
        int rollup =
            strstr(packageName, "RollupFix") || strstr(packageName, "DotNetRollup") ||
            strstr(packageName, "ServicingStack_") || strstr(packageName, "Package_for_");
        if (!fromName && !rollup)
            continue;

        char mumPath[MAX_PATH + 600];
        snprintf(mumPath, sizeof(mumPath),
                 "C:\\Windows\\servicing\\Packages\\%s.mum", packageName);
        KbsFileTime mumTime = 0;
        WIN32_FILE_ATTRIBUTE_DATA attributes;
        if (GetFileAttributesExA(mumPath, GetFileExInfoStandard, &attributes))
            mumTime = kbs_fileTimeToUint64(attributes.ftCreationTime);

        if (!fromName) {
            HANDLE mum =
                CreateFileA(mumPath, GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                            OPEN_EXISTING, 0, NULL);
            if (mum == INVALID_HANDLE_VALUE)
                continue;
            char *mumText = malloc(1024 * 1024);
            if (!mumText) {
                CloseHandle(mum);
                continue;
            }
            DWORD bytesRead = 0;
            ReadFile(mum, mumText, 1024 * 1024 - 1, &bytesRead, NULL);
            CloseHandle(mum);
            mumText[bytesRead] = '\0';
            if (!kbs_findKB(mumText, kb, sizeof(kb))) {
                free(mumText);
                continue;
            }
            free(mumText);

            kbs_package_maps =
                kbs_grow(kbs_package_maps, &kbs_package_map_capacity,
                         kbs_package_map_count, sizeof(*kbs_package_maps));
            if (kbs_package_maps) {
                snprintf(kbs_package_maps[kbs_package_map_count].package,
                         sizeof(kbs_package_maps[kbs_package_map_count].package),
                         "%s", packageName);
                snprintf(kbs_package_maps[kbs_package_map_count].kb,
                         sizeof(kbs_package_maps[kbs_package_map_count].kb),
                         "%s", kb);
                kbs_package_map_count++;
            }
        }

        HKEY packageKey;
        if (RegOpenKeyExA(root, packageName, 0,
                          KEY_READ | KEY_WOW64_64KEY, &packageKey) !=
            ERROR_SUCCESS)
            continue;
        DWORD state = 0, high = 0, low = 0, size = sizeof(DWORD);
        RegQueryValueExA(packageKey, "CurrentState", NULL, NULL,
                         (BYTE *)&state, &size);
        size = sizeof(DWORD);
        LONG highStatus =
            RegQueryValueExA(packageKey, "InstallTimeHigh", NULL, NULL,
                             (BYTE *)&high, &size);
        size = sizeof(DWORD);
        LONG lowStatus =
            RegQueryValueExA(packageKey, "InstallTimeLow", NULL, NULL,
                             (BYTE *)&low, &size);
        RegCloseKey(packageKey);

        int installed = state == 112;
        KbsFileTime cbsTime =
            installed && highStatus == ERROR_SUCCESS && lowStatus == ERROR_SUCCESS
                ? ((KbsFileTime)high << 32) | low
                : 0;
        kbs_add(kb, KBS_SOURCE_CBS, cbsTime, installed);
        if (installed && mumTime)
            kbs_add(kb, KBS_SOURCE_MUM, mumTime, 0);
    }
    RegCloseKey(root);
}

static char *kbs_wideToUtf8(const WCHAR *wide) {
    int length =
        WideCharToMultiByte(CP_UTF8, 0, wide, -1, NULL, 0, NULL, NULL);
    char *text = malloc(length);
    if (!text)
        return NULL;
    WideCharToMultiByte(CP_UTF8, 0, wide, -1, text, length, NULL, NULL);
    return text;
}

static KbsFileTime kbs_parseIso(const char *text) {
    SYSTEMTIME time = {0};
    unsigned year, month, day, hour, minute, second;
    if (sscanf(text, "%4u-%2u-%2uT%2u:%2u:%2u", &year, &month, &day,
               &hour, &minute, &second) != 6)
        return 0;
    time.wYear = year;
    time.wMonth = month;
    time.wDay = day;
    time.wHour = hour;
    time.wMinute = minute;
    time.wSecond = second;
    return kbs_systemTimeToUint64(&time);
}

static void kbs_scanEvents(const WCHAR *channel, const WCHAR *query,
                           int source) {
    EVT_HANDLE eventQuery =
        EvtQuery(NULL, channel, query,
                 EvtQueryChannelPath | EvtQueryForwardDirection);
    if (!eventQuery) {
        if (GetLastError() != ERROR_ACCESS_DENIED)
            LOG_DEBUG("\tkbs.c: Could not query event channel '%ls'.", channel);
        return;
    }

    EVT_HANDLE events[64];
    DWORD returned;
    WCHAR *buffer = NULL;
    DWORD bufferCapacity = 0;
    while (EvtNext(eventQuery, 64, events, INFINITE, 0, &returned)) {
        for (DWORD i = 0; i < returned; i++) {
            DWORD used = 0, propertyCount = 0;
            if (!EvtRender(NULL, events[i], EvtRenderEventXml,
                           bufferCapacity, buffer, &used, &propertyCount) &&
                GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
                bufferCapacity = used;
                buffer = realloc(buffer, bufferCapacity);
                if (buffer)
                    EvtRender(NULL, events[i], EvtRenderEventXml,
                              bufferCapacity, buffer, &used, &propertyCount);
            }
            EvtClose(events[i]);
            if (!buffer)
                continue;

            char *xml = kbs_wideToUtf8(buffer);
            if (!xml)
                continue;
            char *timeStart = strstr(xml, "SystemTime=");
            KbsFileTime time =
                timeStart ? kbs_parseIso(timeStart + 12) : 0;
            char *data = strstr(xml, "<EventData");
            if (!data)
                data = strstr(xml, "<UserData");

            if (data && time) {
                char kb[16];
                if (source == KBS_SOURCE_SETUP) {
                    char *stateStart =
                        strstr(data, "<IntendedPackageStateTextized>");
                    if (stateStart && !strncmp(stateStart + 30, "Installed", 9)) {
                        char *identifier = strstr(data, "<PackageIdentifier>");
                        char package[512] = "";
                        if (identifier) {
                            identifier += 19;
                            size_t length = strcspn(identifier, "<");
                            snprintf(package, sizeof(package), "%.*s",
                                     (int)(length < 511 ? length : 511),
                                     identifier);
                        }
                        if (kbs_findKB(package, kb, sizeof(kb))) {
                            kbs_add(kb, source, time, 1);
                        } else {
                            for (size_t j = 0; j < kbs_package_map_count;
                                 j++) {
                                if (!strcmp(kbs_package_maps[j].package,
                                            package)) {
                                    kbs_add(kbs_package_maps[j].kb, source,
                                            time, 1);
                                    break;
                                }
                            }
                        }
                    }
                } else if (kbs_findKB(data, kb, sizeof(kb))) {
                    kbs_add(kb, source, time, 1);
                }
            }
            free(xml);
        }
    }
    free(buffer);
    EvtClose(eventQuery);
}

static void kbs_scanReportingEvents(void) {
    FILE *file =
        fopen("C:\\Windows\\SoftwareDistribution\\ReportingEvents.log", "rb");
    if (!file)
        return;
    fseek(file, 0, SEEK_END);
    long length = ftell(file);
    fseek(file, 0, SEEK_SET);
    unsigned char *raw = malloc(length + 2);
    if (!raw) {
        fclose(file);
        return;
    }
    length = (long)fread(raw, 1, length, file);
    fclose(file);
    raw[length] = raw[length + 1] = 0;

    char *text;
    if (length >= 2 && raw[0] == 0xff && raw[1] == 0xfe) {
        int words = (int)((length - 2) / 2);
        int utfLength = WideCharToMultiByte(
            CP_UTF8, 0, (WCHAR *)(raw + 2), words, NULL, 0, NULL, NULL);
        text = calloc(utfLength + 1, 1);
        if (!text) {
            free(raw);
            return;
        }
        WideCharToMultiByte(CP_UTF8, 0, (WCHAR *)(raw + 2), words,
                            text, utfLength, NULL, NULL);
        for (int i = 0; i < utfLength; i++)
            if (!text[i])
                text[i] = ' ';
    } else {
        text = (char *)raw;
        raw = NULL;
    }

    for (char *line = strtok(text, "\r\n"); line;
         line = strtok(NULL, "\r\n")) {
        if (!strstr(line, "Installation Successful"))
            continue;
        char kb[16];
        if (!kbs_findKB(line, kb, sizeof(kb)))
            continue;
        char *tab = strchr(line, '\t');
        if (!tab)
            continue;
        unsigned year, month, day, hour, minute, second, milliseconds, offset;
        char sign;
        if (sscanf(tab + 1, "%4u-%2u-%2u %2u:%2u:%2u:%3u%c%4u",
                   &year, &month, &day, &hour, &minute, &second,
                   &milliseconds, &sign, &offset) != 9)
            continue;
        SYSTEMTIME time = {year, month, 0, day, hour, minute, second, 0};
        KbsFileTime fileTime = kbs_systemTimeToUint64(&time);
        KbsFileTime delta =
            ((KbsFileTime)(offset / 100) * 3600 +
             (KbsFileTime)(offset % 100) * 60) *
            10000000ULL;
        fileTime = sign == '-' ? fileTime + delta : fileTime - delta;
        kbs_add(kb, KBS_SOURCE_WUREP, fileTime, 1);
    }
    free(text);
    free(raw);
}

static void kbs_scanRegistryUninstall(clog_Arena *scratch,
                                      const wchar_t *path,
                                      REGSAM samDesired) {
    HKEY root;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0,
                      KEY_READ | samDesired, &root) != ERROR_SUCCESS)
        return;

    WCHAR subkeyName[256];
    for (DWORD index = 0;; index++) {
        DWORD subkeyLength = 256;
        if (RegEnumKeyExW(root, index, subkeyName, &subkeyLength,
                          NULL, NULL, NULL, NULL) == ERROR_NO_MORE_ITEMS)
            break;

        HKEY entry;
        if (RegOpenKeyExW(root, subkeyName, 0,
                          KEY_READ | samDesired, &entry) != ERROR_SUCCESS)
            continue;

        DWORD kb = kbs_extractRegistryKB(subkeyName);
        if (!kb) {
            WCHAR displayName[512] = {0};
            DWORD displayLength = sizeof(displayName) - sizeof(WCHAR);
            DWORD type = 0;
            if (RegQueryValueExW(entry, L"DisplayName", NULL, &type,
                                 (LPBYTE)displayName, &displayLength) ==
                    ERROR_SUCCESS &&
                (type == REG_SZ || type == REG_EXPAND_SZ)) {
                displayName[lengthof(displayName) - 1] = L'\0';
                kb = kbs_extractRegistryKB(displayName);
            }
        }

        if (kb) {
            WCHAR installDate[16] = {0};
            DWORD dateLength = sizeof(installDate) - sizeof(WCHAR);
            DWORD type = 0;
            char date[11] = KBS_FALLBACK_DATE;
            if (RegQueryValueExW(entry, L"InstallDate", NULL, &type,
                                 (LPBYTE)installDate, &dateLength) ==
                    ERROR_SUCCESS &&
                (type == REG_SZ || type == REG_EXPAND_SZ)) {
                installDate[lengthof(installDate) - 1] = L'\0';
                int year = 0, month = 0, day = 0;
                if (swscanf(installDate, L"%4d%2d%2d", &year, &month, &day) ==
                        3 &&
                    month >= 1 && month <= 12 && day >= 1 && day <= 31 &&
                    year >= 1971 && year <= 9999)
                    snprintf(date, sizeof(date), "%04d-%02d-%02d", year,
                             month, day);
            }

            char kbText[16];
            snprintf(kbText, sizeof(kbText), "KB%lu", (unsigned long)kb);
            KbsEntry *existing = kbs_getEntry(kbText);
            if (existing)
                existing->installed = 1;

            if (strcmp(date, KBS_FALLBACK_DATE)) {
                SYSTEMTIME time = {0};
                if (sscanf(date, "%hu-%hu-%hu", &time.wYear, &time.wMonth,
                           &time.wDay) == 3) {
                    kbs_add(kbText, KBS_SOURCE_REGISTRY,
                            kbs_systemTimeToUint64(&time), 1);
                }
            } else {
                kbs_add(kbText, KBS_SOURCE_REGISTRY, 0, 1);
            }
        }
        RegCloseKey(entry);
    }
    RegCloseKey(root);
}

static int kbs_compareEntries(const void *leftPtr, const void *rightPtr) {
    const KbsEntry *left = *(const KbsEntry *const *)leftPtr;
    const KbsEntry *right = *(const KbsEntry *const *)rightPtr;
    char leftDate[11], rightDate[11];
    KbsFileTime leftTime = 0, rightTime = 0;

    for (size_t i = 0; i < kbs_observation_count; i++) {
        if (!strcmp(kbs_observations[i].kb, left->kb) &&
            kbs_observations[i].time > leftTime)
            leftTime = kbs_observations[i].time;
    }
    for (size_t i = 0; i < kbs_observation_count; i++) {
        if (!strcmp(kbs_observations[i].kb, right->kb) &&
            kbs_observations[i].time > rightTime)
            rightTime = kbs_observations[i].time;
    }
    kbs_dayOf(leftTime, leftDate, sizeof(leftDate));
    kbs_dayOf(rightTime, rightDate, sizeof(rightDate));
    int dateComparison = strcmp(leftDate, rightDate);
    if (dateComparison)
        return dateComparison;
    return strcmp(left->kb, right->kb);
}

static int kbs_parsePowershellLine(const char *line, DWORD *kb,
                                   char *date) {
    if (line[0] != 'K' || line[1] != 'B')
        return 0;
    const char *p = line + 2;
    if (*p < '0' || *p > '9')
        return 0;
    DWORD value = 0;
    while (*p >= '0' && *p <= '9') {
        value = value * 10 + (DWORD)(*p - '0');
        p++;
    }
    if (*p != ' ' || value == 0)
        return 0;
    p++;
    int year, month, day, scanned;
    if (sscanf(p, "%4d-%2d-%2d%n", &year, &month, &day, &scanned) != 3 ||
        scanned != 10 || year < 1970 || year > 9999 || month < 1 ||
        month > 12 || day < 1 || day > 31)
        return 0;
    *kb = value;
    memcpy(date, p, 10);
    date[10] = '\0';
    return 1;
}

static void kbs_scanPowershell(clog_Arena *scratch) {
    static const char script[] =
        "Get-HotFix | ForEach-Object { if ($_.HotFixID) { $d='1970-01-01'; "
        "if ($_.InstalledOn) { $d=$_.InstalledOn.ToString('yyyy-MM-dd',"
        "[Globalization.CultureInfo]::InvariantCulture) }; "
        "$_.HotFixID+' '+$d } }";
    char executable[MAX_PATH], command[1024];
    if (!clog_utils_GetPowershellPath(executable, sizeof(executable)) ||
        GetFileAttributesA(executable) == INVALID_FILE_ATTRIBUTES)
        return;

    snprintf(command, sizeof(command),
             "\"%s\" -NoProfile -NonInteractive -Command \"%s\"", executable,
             script);
    clog_ArenaState *state = (clog_ArenaState *)scratch->State;
    BYTE *outputStart = state->CurrentStart;
    DWORD status = clog_utils_RunCmdSynchronouslyWithTimeout(
        command, *scratch, 10000);
    if (status == ERROR_SUCCESS) {
        char *line = (char *)outputStart;
        while (*line) {
            char *next = strchr(line, '\n');
            if (next)
                *next = '\0';
            char *carriageReturn = strchr(line, '\r');
            if (carriageReturn)
                *carriageReturn = '\0';
            DWORD kb;
            char date[11];
            if (kbs_parsePowershellLine(line, &kb, date)) {
                char kbText[16];
                snprintf(kbText, sizeof(kbText), "KB%lu",
                         (unsigned long)kb);
                if (strcmp(date, KBS_FALLBACK_DATE)) {
                    SYSTEMTIME time = {0};
                    if (sscanf(date, "%hu-%hu-%hu", &time.wYear,
                               &time.wMonth, &time.wDay) == 3)
                        kbs_add(kbText, KBS_SOURCE_POWERSHELL,
                                kbs_systemTimeToUint64(&time), 1);
                } else {
                    kbs_add(kbText, KBS_SOURCE_POWERSHELL, 0, 1);
                }
            }
            if (!next)
                break;
            line = next + 1;
        }
    }
    state->CurrentStart = outputStart;
}

void clog_kbs(clog_Arena scratch) {
    kbs_observations = NULL;
    kbs_observation_count = kbs_observation_capacity = 0;
    kbs_entries = NULL;
    kbs_entry_count = kbs_entry_capacity = 0;
    kbs_package_maps = NULL;
    kbs_package_map_count = kbs_package_map_capacity = 0;

    clog_ArenaAppend(&scratch, "[kbs]\nKB Number\tInstalledOn\n");

    kbs_scanCBS();
    kbs_scanEvents(L"Setup", L"*[System[EventID=2]]", KBS_SOURCE_SETUP);
    kbs_scanEvents(
        L"System",
        L"*[System[Provider[@Name='Microsoft-Windows-WindowsUpdateClient'] and (EventID=19)]]",
        KBS_SOURCE_WUEVT);
    kbs_scanReportingEvents();
    kbs_scanRegistryUninstall(&scratch, KBS_UNINSTALL, KEY_WOW64_64KEY);
    kbs_scanRegistryUninstall(&scratch, KBS_UNINSTALL_32, KEY_WOW64_64KEY);
    kbs_scanPowershell(&scratch);

    if (!kbs_entry_count) {
        clog_ArenaAppend(&scratch, "(No KBs found)\n");
        return;
    }

    KbsEntry **sorted = calloc(kbs_entry_count, sizeof(*sorted));
    if (!sorted) {
        clog_ArenaAppend(&scratch, "(No KBs found)\n");
        return;
    }
    size_t sortedCount = 0;
    for (size_t i = 0; i < kbs_entry_count; i++) {
        if (kbs_entries[i].installed)
            sorted[sortedCount++] = &kbs_entries[i];
    }
    qsort(sorted, sortedCount, sizeof(*sorted), kbs_compareEntries);
    for (size_t i = 0; i < sortedCount; i++) {
        KbsFileTime latest = 0;
        for (size_t j = 0; j < kbs_observation_count; j++) {
            if (!strcmp(kbs_observations[j].kb, sorted[i]->kb) &&
                kbs_observations[j].time > latest)
                latest = kbs_observations[j].time;
        }
        char date[11];
        kbs_dayOf(latest, date, sizeof(date));
        if (!latest)
            snprintf(date, sizeof(date), "%s", KBS_FALLBACK_DATE);
        clog_ArenaAppend(&scratch, "%s\t%s\n", sorted[i]->kb, date);
    }
    free(sorted);
    free(kbs_observations);
    free(kbs_entries);
    free(kbs_package_maps);

    clog_utils_TrimTrailingNewlines(&scratch, NULL);
    clog_ArenaAppend(&scratch, "\n");

}

#ifdef STANDALONE
void (*clog_mrlog)(char *fmt, ...) = NULL;

int main(int argc, CHAR *argv[]) {
    clog_ArenaState *state = clog_ArenaMake(0x40000);
    clog_kbs(state->Memory);
    printf("%s", state->Start);
    clog_ArenaFreeAll(state);
}
#endif
