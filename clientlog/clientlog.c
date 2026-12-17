#include "clientlog.h"

static int clog_start_argc = 0;
static char **clog_start_argv = NULL;

void (*clog_mrlog)(char *fmt, ...) = NULL;

static const char *clog_cfgCachePath = NULL;

typedef struct {
    BOOL Disabled;
    DWORD TimeoutMs; // CLOG_TIMEOUT_UNSET unless a "timeout <seconds>" line was found
} clog_SectionConfig;

// A bare "disable" line under [clientlog:<section>] turns the section off.
// "timeout <seconds>" sets how long the section may run (0 = no limit).
static BOOL clog_SectionLine(const CHAR *path, DWORD lineNo, const CHAR *line,
                             void *ctx) {
    clog_SectionConfig *cfg = (clog_SectionConfig *)ctx;
    CHAR command[16], extra[2];
    unsigned long seconds;

    if (sscanf(line, "%15s %1s", command, extra) == 1 &&
        _stricmp(command, "disable") == 0) {
        LOG_DEBUG("\tclientlog.c: Section disabled by %s:%lu.", path, lineNo);
        cfg->Disabled = TRUE;
    } else if (sscanf(line, "%15s %lu %1s", command, &seconds, extra) == 2 &&
               _stricmp(command, "timeout") == 0) {
        LOG_DEBUG("\tclientlog.c: Section timeout %lus set by %s:%lu.", seconds, path, lineNo);
        cfg->TimeoutMs = seconds > MAXDWORD / 1000 ? 0 : (DWORD)seconds * 1000;
    }
    return TRUE;
}

static clog_SectionConfig clog_read_section_config(const char *name) {
    CHAR localPath[MAX_PATH];
    clog_SectionConfig cfg = {FALSE, CLOG_TIMEOUT_UNSET};

    if (clog_cfgCachePath)
        clog_utils_ReadConfigSection(clog_cfgCachePath, name, clog_SectionLine, &cfg);
    if (clog_utils_BuildLocalConfigPath(localPath, sizeof(localPath)))
        clog_utils_ReadConfigSection(localPath, name, clog_SectionLine, &cfg);
    if (cfg.Disabled)
        LOG_DEBUG("Clientlog section %s disabled", name);
    return cfg;
}

static DWORD clog_section_timeout_ms(const clog_SectionConfig *cfg, const char *name) {
    DWORD ms = cfg->TimeoutMs;

    if (ms == CLOG_TIMEOUT_UNSET && clog_timeout_lookup)
        ms = clog_timeout_lookup("clientlog"); // [clientlog] / top-level default
    if (ms == CLOG_TIMEOUT_UNSET)
        ms = CLOG_DEFAULT_TIMEOUT_S * 1000;
    return ms;
}

typedef struct {
    clog_Arena *Arena;
    clog_TaskFn Fn;
    int Overflowed;
} clog_SectionRun;

// Runs on the worker thread. A full arena longjmps, so the jump target must live on this thread.
static void clog_section_trampoline(void *p) {
    clog_SectionRun *run = (clog_SectionRun *)p;
    clog_ArenaState *state = (clog_ArenaState *)run->Arena->State;

    if (setjmp(state->MemoryErrorHandler)) {
        run->Overflowed = 1;
        return;
    }
    run->Fn(run->Arena);
}

// Runs a section so that a hang, crash or buffer overflow in it only costs that section.
static void clog_run_section(const char *name, const char *loopName, DWORD timeoutMs,
                             clog_TaskFn fn, clog_Arena *arena) {
    clog_ArenaState *state = (clog_ArenaState *)arena->State;
    clog_SectionRun run = {arena, fn, 0};
    jmp_buf savedJmp;
    BYTE *savedStart = state->CurrentStart;
    BYTE *savedEnd = arena->End;
    DWORD savedHandles = state->NumHandles;
    DWORD detail = 0;
    DWORD t0 = GetTickCount();
    int result;

    if (clog_mrlog) clog_mrlog("\nClientlog running %s", name);

    memcpy(&savedJmp, &state->MemoryErrorHandler, sizeof(jmp_buf));
    result = clog_RunWithTimeout(name, timeoutMs, clog_section_trampoline, &run, &detail);
    memcpy(&state->MemoryErrorHandler, &savedJmp, sizeof(jmp_buf));

    clog_looptime_record(loopName, GetTickCount() - t0);

    if (result == CLOG_TASK_OK && !run.Overflowed)
        return;

    // Drop whatever the section half-wrote, release what it left open, and report instead.
    state->CurrentStart = savedStart;
    arena->End = savedEnd;
    while (state->NumHandles > savedHandles)
        clog_PopDefer(arena);

    if (clog_errlog) clog_errlog("clientlog section %s failed (result %d)", name, result);
    clog_ArenaAppend(arena, "[%s]\n", name);
    switch (result) {
    case CLOG_TASK_TIMEOUT:
        clog_ArenaAppend(arena, "(Section timed out after %lu s and was skipped)", (unsigned long)(detail / 1000));
        break;
    case CLOG_TASK_CRASHED:
        clog_ArenaAppend(arena, "(Section crashed, exception code 0x%08lX, and was skipped)\n%s", (unsigned long)detail, clog_LastCrashInfo);
        break;
    case CLOG_TASK_STARTFAIL:
        clog_ArenaAppend(arena, "(Section could not be started, error %lu)", (unsigned long)detail);
        break;
    default:
        clog_ArenaAppend(arena, "(Section output did not fit in the report buffer and was skipped)");
        break;
    }
    clog_ArenaAppend(arena, "\n");
}

void clog_set_start_args(int argc, char **argv) {
    clog_start_argc = argc;
    clog_start_argv = argv;
}

int clog_get_start_argc(void) {
    return clog_start_argc;
}

char **clog_get_start_argv(void) {
    return clog_start_argv;
}

// Each section function takes the arena by value; the worker receives a pointer to it.
#define THUNK(name, call)                              \
    static void clog_thunk_##name(void *p) {           \
        clog_Arena arena = *(clog_Arena *)p;           \
        call;                                          \
    }
THUNK(date, clog_date(arena))
THUNK(startargs, clog_startargs(arena))
THUNK(osversion, clog_osversion(arena))
THUNK(winuptime, clog_winuptime(arena))
THUNK(bios, clog_bios(arena))
THUNK(domain, clog_domain(arena))
THUNK(who, clog_who(10, arena))
THUNK(cpuinfo, clog_cpuinfo(arena))
THUNK(diskinfo, clog_diskinfo(arena))
THUNK(winmemory, clog_winmemory(arena))
THUNK(ipconfig, clog_ipconfig(arena))
THUNK(winroute, clog_winroute(arena))
THUNK(winports, clog_winports(arena))
THUNK(tcp_connections, clog_tcp_connections(arena))
THUNK(runningservices, clog_runningservices(arena))
THUNK(eventlog, clog_eventlog(5, arena))
THUNK(applications, clog_applications(arena))
THUNK(kbs, clog_kbs(arena))
THUNK(certificates, clog_certificates(arena))
THUNK(registry, clog_registry(clog_cfgCachePath, arena))
THUNK(reboots, clog_reboots(5, arena))
THUNK(looptimes, clog_looptimes(arena))
THUNK(clientversion, clog_clientversion(arena))
THUNK(clock, clog_clock(arena))
#undef THUNK

// Unlike the others this one works on the real arena: the query state is allocated from it.
static void clog_thunk_processes(void *p) {
    clog_Arena *arena = (clog_Arena *)p;
    processes_Handle hProcesses = clog_processes_StartQuery(arena);
    clog_processes_EndAppendQuery(hProcesses, arena);
}

void clientlog(char *mrmachine, void (*mrsend)(char *machine, char *message),
               void (*mrlog)(char *fmt, ...), const char *cfgCachePath) {
    clog_mrlog = mrlog;
    LOG_DEBUG("Clientlog start");
    clog_ArenaState *arenaState = clog_ArenaMake(0x100000); // 1 MB
    clog_Arena arena = arenaState->Memory;

    LOG_DEBUG("Clientlog setup");
    clog_DeferError(&arena, errorcode) {
        LOG_DEBUG("Clientlog error, code %d", errorcode);
        LPSTR errormessage = "\n(Clientlog ran into a problem, error code %d)";
        sprintf((char *)arenaState->CurrentStart - 1 - strlen(errormessage), errormessage, errorcode);

        LOG_DEBUG("Clientlog error mrsend");
        mrsend(mrmachine, (char *)arenaState->Start);

        LOG_DEBUG("Clientlog error teardown");
        clog_PopDeferAll(&arena);
        clog_ArenaFreeAll(arenaState);

        LOG_DEBUG("Clientlog error end");
        return;
    }

    LOG_DEBUG("Clientlog start message");
    clog_ArenaAppend(&arena, "client %s.windows windows\n", mrmachine);
    clog_ArenaAppend(&arena, "\n");

    // Each test must run clog_utils_TrimTrailingNewlines and append a newline after,
    // to ensure that the output is well-formed and does not have trailing newlines before the next section.
    // We want to have a single newline between sections, and no trailing newlines at the end of the output.

    clog_cfgCachePath = cfgCachePath;

    // Sections are separated by a single newline, written before each section
    // except the first, so that disabled sections leave no stray blank lines.
    int first = 1;
#define SECTION(name, thunk)                                                      \
    do {                                                                          \
        clog_SectionConfig cfg_ = clog_read_section_config(name);                 \
        if (cfg_.Disabled) break;                                                 \
        if (!first) clog_ArenaAppend(&arena, "\n");                               \
        first = 0;                                                                \
        clog_run_section(name, "clog_" name, clog_section_timeout_ms(&cfg_, name), \
                         thunk, &arena);                                          \
    } while (0)

    SECTION("date", clog_thunk_date);
    SECTION("startargs", clog_thunk_startargs);
    SECTION("osversion", clog_thunk_osversion);
    SECTION("winuptime", clog_thunk_winuptime);
    SECTION("bios", clog_thunk_bios);
    SECTION("domain", clog_thunk_domain);
    SECTION("who", clog_thunk_who);
    SECTION("cpuinfo", clog_thunk_cpuinfo);
    SECTION("diskinfo", clog_thunk_diskinfo);
    SECTION("winmemory", clog_thunk_winmemory);
    SECTION("ipconfig", clog_thunk_ipconfig);
    SECTION("winroute", clog_thunk_winroute);
    SECTION("winports", clog_thunk_winports);
    SECTION("tcp_connections", clog_thunk_tcp_connections);

    // The CPU sample window must not overlap other collection, or MrBig would
    // measure its own work as high CPU usage. The window is spent idle instead.
    {
        clog_SectionConfig cfg_ = clog_read_section_config("processes");
        if (!cfg_.Disabled) {
            LOG_DEBUG("Clientlog start processes query");
            if (!first) clog_ArenaAppend(&arena, "\n");
            first = 0;
            clog_run_section("processes", "clog_processes_EndAppendQuery",
                             clog_section_timeout_ms(&cfg_, "processes"), clog_thunk_processes, &arena);
        }
    }

    SECTION("runningservices", clog_thunk_runningservices);
    SECTION("eventlog", clog_thunk_eventlog);
    SECTION("applications", clog_thunk_applications);
    SECTION("kbs", clog_thunk_kbs);
    SECTION("certificates", clog_thunk_certificates);
    SECTION("registry", clog_thunk_registry);
    SECTION("reboots", clog_thunk_reboots);
    SECTION("looptimes", clog_thunk_looptimes);
    SECTION("clientversion", clog_thunk_clientversion);
    SECTION("clock", clog_thunk_clock);
#undef SECTION

    LOG_DEBUG("Clientlog mrsend\n");
    mrsend(mrmachine, (char *)arenaState->Start);

    LOG_DEBUG("Clientlog teardown");
    clog_PopDeferAll(&arena);
    clog_ArenaFreeAll(arenaState);

    LOG_DEBUG("Clientlog end");
}

#ifdef CLIENTLOGEXE
void sendfn(char *machine, char *message) {
    printf("%s", message);
}

void logfn(char *fmt, ...) {
    va_list vargs;
    va_start(vargs, fmt);
    vprintf(fmt, vargs);
    va_end(vargs);
}

int main(int argc, char *argv[]) {
    clientlog("test", &sendfn, &logfn, NULL);
    return 0;
}
#endif
