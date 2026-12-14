#include "clientlog.h"
#include <errno.h>
#include <process.h>
#include <signal.h>

/*
 * Runs a function on a worker thread so that a hang or a crash in it cannot take
 * down the main loop.
 *  - Timeout: the worker is terminated and the caller carries on.
 *  - Crash:   an unhandled exception (or abort) in a worker ends only that thread.
 */

#define WATCHDOG_STACK_SIZE (4 * 1024 * 1024)
#define WATCHDOG_EXIT_TIMEOUT 0xDEAD0001
#define WATCHDOG_EXIT_CRASH 0xDEAD0002

DWORD (*clog_timeout_lookup)(const char *name) = NULL;
void (*clog_errlog)(char *fmt, ...) = NULL;

typedef struct {
    clog_TaskFn Fn;
    void *Ctx;
    volatile DWORD ExceptionCode;
} watchdog_Task;

static DWORD watchdog_tls = TLS_OUT_OF_INDEXES;
static LPTOP_LEVEL_EXCEPTION_FILTER watchdog_prevFilter = NULL;
static volatile LONG watchdog_installed = 0;

static LONG WINAPI watchdog_UnhandledFilter(EXCEPTION_POINTERS *ep) {
    watchdog_Task *task = watchdog_tls == TLS_OUT_OF_INDEXES ? NULL : (watchdog_Task *)TlsGetValue(watchdog_tls);

    if (task == NULL)
        return watchdog_prevFilter ? watchdog_prevFilter(ep) : EXCEPTION_CONTINUE_SEARCH;

    task->ExceptionCode = ep->ExceptionRecord->ExceptionCode;
    _endthreadex(WATCHDOG_EXIT_CRASH);
    return EXCEPTION_EXECUTE_HANDLER;
}

static void watchdog_AbortHandler(int sig) {
    watchdog_Task *task = watchdog_tls == TLS_OUT_OF_INDEXES ? NULL : (watchdog_Task *)TlsGetValue(watchdog_tls);

    if (task != NULL) {
        task->ExceptionCode = (DWORD)sig;
        _endthreadex(WATCHDOG_EXIT_CRASH);
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

void clog_WatchdogInstall(void) {
    if (InterlockedExchange(&watchdog_installed, 1))
        return;

    watchdog_tls = TlsAlloc();
    watchdog_prevFilter = SetUnhandledExceptionFilter(watchdog_UnhandledFilter);
    signal(SIGABRT, watchdog_AbortHandler);
}

static unsigned __stdcall watchdog_ThreadMain(void *p) {
    watchdog_Task *task = (watchdog_Task *)p;

    if (watchdog_tls != TLS_OUT_OF_INDEXES)
        TlsSetValue(watchdog_tls, task);
    task->Fn(task->Ctx);
    return 0;
}

int clog_RunWithTimeout(const char *name, DWORD timeoutMs, clog_TaskFn fn, void *ctx, DWORD *detail) {
    watchdog_Task task = {fn, ctx, 0};
    HANDLE thread;
    DWORD wait, exitCode = 0;
    int result;

    if (detail)
        *detail = 0;

    clog_WatchdogInstall();

    thread = (HANDLE)_beginthreadex(NULL, WATCHDOG_STACK_SIZE, watchdog_ThreadMain, &task, 0, NULL);
    if (thread == NULL) {
        if (clog_errlog)
            clog_errlog("watchdog: could not start thread for %s (errno %d)", name, errno);
        if (detail)
            *detail = (DWORD)errno;
        return CLOG_TASK_STARTFAIL;
    }

    wait = WaitForSingleObject(thread, timeoutMs == 0 ? INFINITE : timeoutMs);
    if (wait == WAIT_OBJECT_0) {
        GetExitCodeThread(thread, &exitCode);
        if (exitCode == WATCHDOG_EXIT_CRASH) {
            result = CLOG_TASK_CRASHED;
            if (detail)
                *detail = task.ExceptionCode;
            if (clog_errlog)
                clog_errlog("watchdog: %s crashed (exception 0x%08lX), skipping it", name, (unsigned long)task.ExceptionCode);
        } else {
            result = CLOG_TASK_OK;
        }
    } else {
        // WAIT_TIMEOUT (or a failed wait): never block on the worker again, just stop it.
        TerminateThread(thread, WATCHDOG_EXIT_TIMEOUT);
        WaitForSingleObject(thread, 1000);
        result = CLOG_TASK_TIMEOUT;
        if (detail)
            *detail = timeoutMs;
        if (clog_errlog)
            clog_errlog("watchdog: %s did not finish within %lu ms, terminated it", name, (unsigned long)timeoutMs);
    }

    CloseHandle(thread);
    return result;
}
