#include "WinFailToHell_ServiceMain.h"
#include "WinFailToHell_ServiceTools.h"
#include "WinFailToHell_ServiceWork.h"

static SERVICE_STATUS_HANDLE g_status = nullptr;
static HANDLE g_stop = nullptr;
static SRWLOCK g_lock = SRWLOCK_INIT;

static void ReportStatus(DWORD state, DWORD error) {
    SERVICE_STATUS status = {};
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState = state;
    status.dwWin32ExitCode = error;
    if (state == SERVICE_RUNNING) {
        status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    } else if (state == SERVICE_STOP_PENDING || state == SERVICE_START_PENDING) {
        status.dwWaitHint = 10000;
        status.dwCheckPoint = 1;
    }
    SetServiceStatus(g_status, &status);
}

static DWORD WINAPI ServiceHandlerEx(DWORD control, DWORD, LPVOID, LPVOID) {
    if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
        AcquireSRWLockExclusive(&g_lock);
        if (g_stop) {
            ReportStatus(SERVICE_STOP_PENDING, 0);
            SetEvent(g_stop);
        }
        ReleaseSRWLockExclusive(&g_lock);
    } else if (control != SERVICE_CONTROL_INTERROGATE) {
        return ERROR_CALL_NOT_IMPLEMENTED;
    }
    return ERROR_SUCCESS;
}

VOID WINAPI WinFailToHell_ServiceMainProc(DWORD, LPWSTR*) {
    g_status = RegisterServiceCtrlHandlerExW(_SERVER_SERVICE_NAME, ServiceHandlerEx, nullptr);
    if (!g_status) {
        return;
    }
    ReportStatus(SERVICE_START_PENDING, 0);
    g_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_stop) {
        ReportStatus(SERVICE_STOPPED, GetLastError());
        return;
    }
    ReportStatus(SERVICE_RUNNING, 0);
    DWORD error = WinFailToHellWorkProc(g_stop);
    AcquireSRWLockExclusive(&g_lock);
    CloseHandle(g_stop);
    g_stop = nullptr;
    ReleaseSRWLockExclusive(&g_lock);
    ReportStatus(SERVICE_STOPPED, error);
}
