#include "clientlog.h"

static int clog_start_argc = 0;
static char **clog_start_argv = NULL;

#define RUN(f, args...)                                            \
    do {                                                           \
        if (clog_mrlog) clog_mrlog("\nClientlog running " #f "(" #args ")"); \
        DWORD clog_t0_ = GetTickCount();                           \
        f(args);                                                   \
        clog_looptime_record(#f, GetTickCount() - clog_t0_);       \
    } while (0)

void (*clog_mrlog)(char *fmt, ...) = NULL;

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

    RUN(clog_date, arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_startargs, arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_osversion, arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_winuptime, arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_bios, arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_domain, arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_who, 10, arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_cpuinfo, arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_diskinfo, arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_winmemory, arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_ipconfig, arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_winroute, arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_winports, arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_tcp_connections, arena);
    clog_ArenaAppend(&arena, "\n");

    // The CPU sample window must not overlap other collection, or MrBig would
    // measure its own work as high CPU usage. The window is spent idle instead.
    LOG_DEBUG("Clientlog start processes query");
    processes_Handle hProcesses = clog_processes_StartQuery(&arena);
    RUN(clog_processes_EndAppendQuery, hProcesses, &arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_runningservices, arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_eventlog, 5, arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_applications, arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_kbs, arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_certificates, arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_registry, cfgCachePath, arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_reboots, 5, arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_clientversion, arena);
    clog_ArenaAppend(&arena, "\n");


    RUN(clog_looptimes, arena);
    clog_ArenaAppend(&arena, "\n");

    RUN(clog_clock, arena);
    // No newline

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
