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
char clog_LastCrashInfo[640] = "";

#define WATCHDOG_MAX_FRAMES 12

typedef struct {
    clog_TaskFn Fn;
    void *Ctx;
    volatile DWORD ExceptionCode;
    char Info[640];
} watchdog_Task;

static DWORD watchdog_tls = TLS_OUT_OF_INDEXES;
static LPTOP_LEVEL_EXCEPTION_FILTER watchdog_prevFilter = NULL;
static volatile LONG watchdog_installed = 0;

const char *clog_ExceptionName(DWORD code) {
    switch (code) {
    case EXCEPTION_ACCESS_VIOLATION: return "ACCESS_VIOLATION";
    case EXCEPTION_IN_PAGE_ERROR: return "IN_PAGE_ERROR";
    case EXCEPTION_ARRAY_BOUNDS_EXCEEDED: return "ARRAY_BOUNDS_EXCEEDED";
    case EXCEPTION_DATATYPE_MISALIGNMENT: return "DATATYPE_MISALIGNMENT";
    case EXCEPTION_FLT_DIVIDE_BY_ZERO: return "FLT_DIVIDE_BY_ZERO";
    case EXCEPTION_INT_DIVIDE_BY_ZERO: return "INT_DIVIDE_BY_ZERO";
    case EXCEPTION_ILLEGAL_INSTRUCTION: return "ILLEGAL_INSTRUCTION";
    case EXCEPTION_PRIV_INSTRUCTION: return "PRIV_INSTRUCTION";
    case EXCEPTION_STACK_OVERFLOW: return "STACK_OVERFLOW";
    case EXCEPTION_BREAKPOINT: return "BREAKPOINT";
    case 0xC0000374: return "HEAP_CORRUPTION";
    case 0xC0000409: return "STACK_BUFFER_OVERRUN/FAST_FAIL";
    default: return NULL;
    }
}

// Formats an address as "module+0xOFFSET (0xVMA)". VMA is the address as recorded in
// the file (preferred image base + offset), which is what addr2line expects.
int clog_FormatAddr(char *buf, size_t size, void *addr) {
    HMODULE mod = NULL;
    char path[MAX_PATH];
    const char *base;
    ULONG_PTR off, vma;
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS *nt;

    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCSTR)addr, &mod) &&
        GetModuleFileNameA(mod, path, sizeof(path)) > 0) {
        base = strrchr(path, '\\');
        base = base ? base + 1 : path;
        off = (ULONG_PTR)addr - (ULONG_PTR)mod;
        dos = (IMAGE_DOS_HEADER *)mod;
        nt = (IMAGE_NT_HEADERS *)((BYTE *)mod + dos->e_lfanew);
        vma = (ULONG_PTR)nt->OptionalHeader.ImageBase + off;
        return snprintf(buf, size, "%s+0x%lX (0x%llX)", base, (unsigned long)off, (unsigned long long)vma);
    }
    return snprintf(buf, size, "0x%p", addr);
}

static void watchdog_Describe(watchdog_Task *task, DWORD code, EXCEPTION_RECORD *er) {
    char *p = task->Info, *end = task->Info + sizeof(task->Info);
    void *frames[WATCHDOG_MAX_FRAMES];
    const char *name = clog_ExceptionName(code);
    USHORT n, i;
    char addr[MAX_PATH + 32];
    int w;

    task->Info[0] = '\0';
    if (er != NULL) {
        clog_FormatAddr(addr, sizeof(addr), er->ExceptionAddress);
        w = snprintf(p, end - p, "%s (0x%08lX) at %s", name ? name : "exception", (unsigned long)code, addr);
        p += w > 0 ? w : 0;
        if ((code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_IN_PAGE_ERROR) && er->NumberParameters >= 2 && p < end) {
            ULONG_PTR kind = er->ExceptionInformation[0];
            w = snprintf(p, end - p, ", %s address 0x%p", kind == 0 ? "reading" : kind == 1 ? "writing" : "executing",
                         (void *)er->ExceptionInformation[1]);
            p += w > 0 ? w : 0;
        }
    } else {
        w = snprintf(p, end - p, "signal %lu", (unsigned long)code);
        p += w > 0 ? w : 0;
    }

    n = CaptureStackBackTrace(0, WATCHDOG_MAX_FRAMES, frames, NULL);
    if (n > 0 && p < end) {
        w = snprintf(p, end - p, "; stack:");
        p += w > 0 ? w : 0;
    }
    for (i = 0; i < n && p < end; i++) {
        clog_FormatAddr(addr, sizeof(addr), frames[i]);
        w = snprintf(p, end - p, " %s", addr);
        p += w > 0 ? w : 0;
    }
    task->Info[sizeof(task->Info) - 1] = '\0';
}

static LONG WINAPI watchdog_UnhandledFilter(EXCEPTION_POINTERS *ep) {
    watchdog_Task *task = watchdog_tls == TLS_OUT_OF_INDEXES ? NULL : (watchdog_Task *)TlsGetValue(watchdog_tls);

    if (task == NULL)
        return watchdog_prevFilter ? watchdog_prevFilter(ep) : EXCEPTION_CONTINUE_SEARCH;

    task->ExceptionCode = ep->ExceptionRecord->ExceptionCode;
    watchdog_Describe(task, task->ExceptionCode, ep->ExceptionRecord);
    _endthreadex(WATCHDOG_EXIT_CRASH);
    return EXCEPTION_EXECUTE_HANDLER;
}

static void watchdog_AbortHandler(int sig) {
    watchdog_Task *task = watchdog_tls == TLS_OUT_OF_INDEXES ? NULL : (watchdog_Task *)TlsGetValue(watchdog_tls);

    if (task != NULL) {
        task->ExceptionCode = (DWORD)sig;
        watchdog_Describe(task, (DWORD)sig, NULL);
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
                clog_errlog("watchdog: %s crashed (exception 0x%08lX), skipping it: %s", name, (unsigned long)task.ExceptionCode, task.Info);
            strncpy(clog_LastCrashInfo, task.Info, sizeof(clog_LastCrashInfo) - 1);
            clog_LastCrashInfo[sizeof(clog_LastCrashInfo) - 1] = '\0';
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
