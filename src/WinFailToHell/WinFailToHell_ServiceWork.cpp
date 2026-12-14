#include "NetworkAddress.h"
#include <windows.h>
#include <initguid.h>
#include <fwpmu.h>
#include <winevt.h>
#include <vector>
#include <algorithm>
#include "WinFailToHell_ServiceWork.h"
#include "Protection.h"

#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "wevtapi.lib")

namespace {
using namespace Protection;
using std::wstring;
using std::to_wstring;

Seconds Now() {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    return ((static_cast<Seconds>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime) / 10000000;
}

using Sources = std::map<wstring, Source>;

class Filters {
    HANDLE engine = nullptr;
    std::map<wstring, UINT64> ids;

    DWORD Add(const wstring& ip, UINT64& id) {
        FWPM_FILTER_CONDITION0 condition = {};
        condition.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        condition.matchType = FWP_MATCH_EQUAL;
        FWPM_FILTER0 filter = {};
        IN_ADDR v4 = {};
        FWP_BYTE_ARRAY16 v6 = {};
        if (InetPtonW(AF_INET, ip.c_str(), &v4) == 1) {
            filter.layerKey = FWPM_LAYER_INBOUND_IPPACKET_V4;
            condition.conditionValue.type = FWP_UINT32;
            condition.conditionValue.uint32 = ntohl(v4.s_addr);
        } else if (InetPtonW(AF_INET6, ip.c_str(), &v6) == 1) {
            filter.layerKey = FWPM_LAYER_INBOUND_IPPACKET_V6;
            condition.conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
            condition.conditionValue.byteArray16 = &v6;
        } else {
            return ERROR_INVALID_ADDRESS;
        }
        wstring name = L"WinFailToHell / " + ip;
        filter.displayData.name = &name[0];
        filter.subLayerKey = FWPM_SUBLAYER_UNIVERSAL;
        filter.action.type = FWP_ACTION_BLOCK;
        filter.weight.type = FWP_EMPTY;
        filter.numFilterConditions = 1;
        filter.filterCondition = &condition;
        return FwpmFilterAdd0(engine, &filter, nullptr, &id);
    }

public:
    ~Filters() {
        if (engine) {
            FwpmEngineClose0(engine);
        }
    }

    DWORD Sync(const Sources& sources, Seconds now) {
        if (!engine) {
            FWPM_SESSION0 session = {};
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            DWORD err = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine);
            if (err) {
                return err;
            }
        }
        DWORD error = 0;
        for (std::map<wstring, UINT64>::iterator i = ids.begin(); i != ids.end();) {
            Sources::const_iterator found = sources.find(i->first);
            if (found == sources.end() || found->second.until <= now) {
                DWORD err = FwpmFilterDeleteById0(engine, i->second);
                if (!err || err == static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND)) {
                    i = ids.erase(i);
                    continue;
                }
                error = err;
            }
            ++i;
        }
        for (const Sources::value_type& pair : sources) {
            if (pair.second.until > now && !ids.count(pair.first)) {
                UINT64 id = 0;
                DWORD err = Add(pair.first, id);
                if (err) {
                    error = err;
                } else {
                    ids[pair.first] = id;
                }
            }
        }
        if (error == RPC_S_SERVER_UNAVAILABLE || error == RPC_S_INVALID_BINDING ||
            error == ERROR_INVALID_HANDLE || error == static_cast<DWORD>(FWP_E_SESSION_ABORTED)) {
            FwpmEngineClose0(engine);
            engine = nullptr;
            ids.clear();
        }
        return error;
    }

    wstring Summary(const Sources& sources, Seconds now) const {
        wstring result = L"当前封禁 " + to_wstring(ids.size()) + L" 个来源\r\n";
        for (const std::map<wstring, UINT64>::value_type& pair : ids) {
            Sources::const_iterator i = sources.find(pair.first);
            if (i != sources.end() && i->second.until > now) {
                result += pair.first + L"    " + i->second.lastUser + L"    剩余 " +
                    to_wstring((i->second.until - now + 59) / 60) + L" 分钟\r\n";
            }
            if (result.size() > 12000) {
                result += L"…\r\n";
                break;
            }
        }
        return result;
    }
};

struct EventHandle {
    EVT_HANDLE value;
    ~EventHandle() {
        if (value) {
            EvtClose(value);
        }
    }
};

struct Failure {
    Seconds time;
    wstring ip;
    wstring user;
    bool lan;
};

struct Monitor {
    Policy policy;
    Sources sources;
    UINT64 cursor = 0;
    wstring latest;

    DWORD Scan(HANDLE stop, HANDLE changed) {
        const Settings& s = policy.settings;
        wstring query = L"*[System[Provider[@Name='Microsoft-Windows-Security-Auditing']"
            L" and EventID=4625 and TimeCreated[timediff(@SystemTime) <= " +
            to_wstring((s.window + s.duration) * 60000ULL) + L"]]]";
        EventHandle events = { EvtQuery(nullptr, L"Security", query.c_str(),
            EvtQueryChannelPath | EvtQueryReverseDirection) };
        if (!events.value) {
            return GetLastError();
        }
        LPCWSTR paths[] = { L"Event/System/EventRecordID", L"Event/System/TimeCreated/@SystemTime",
            L"Event/EventData/Data[@Name='LogonType']", L"Event/EventData/Data[@Name='IpAddress']",
            L"Event/EventData/Data[@Name='TargetUserName']" };
        EventHandle context = { EvtCreateRenderContext(_countof(paths), paths, EvtRenderContextValues) };
        if (!context.value) {
            return GetLastError();
        }
        std::vector<Failure> pending;
        std::vector<EVT_VARIANT> buffer(128);
        UINT64 newest = 0;
        while (true) {
            if (WaitForSingleObject(stop, 0) == WAIT_OBJECT_0 ||
                WaitForSingleObject(changed, 0) == WAIT_OBJECT_0) {
                return ERROR_CANCELLED;
            }
            EventHandle event = {};
            DWORD returned = 0;
            if (!EvtNext(events.value, 1, &event.value, 1000, 0, &returned)) {
                DWORD err = GetLastError();
                if (err != ERROR_NO_MORE_ITEMS) {
                    return err;
                }
                break;
            }
            DWORD used = 0, count = 0;
            while (!EvtRender(context.value, event.value, EvtRenderEventValues,
                static_cast<DWORD>(buffer.size() * sizeof(EVT_VARIANT)), buffer.data(), &used, &count)) {
                DWORD err = GetLastError();
                if (err != ERROR_INSUFFICIENT_BUFFER) {
                    return err;
                }
                buffer.resize(used / sizeof(EVT_VARIANT) + 1);
            }
            if (count != _countof(paths) || buffer[0].Type != EvtVarTypeUInt64 ||
                buffer[1].Type != EvtVarTypeFileTime) {
                return ERROR_INVALID_DATA;
            }
            UINT64 id = buffer[0].UInt64Val;
            if (!newest) {
                newest = id;
            }
            if (newest >= cursor && id <= cursor) {
                break;
            }
            DWORD type = 0;
            if (buffer[2].Type == EvtVarTypeUInt32) {
                type = buffer[2].UInt32Val;
            } else if (buffer[2].Type == EvtVarTypeString) {
                type = wcstoul(buffer[2].StringVal, nullptr, 10);
            }
            if ((type != 3 && type != 8 && type != 10) || buffer[3].Type != EvtVarTypeString) {
                continue;
            }
            Failure failure = {};
            if (!ParseAddress(buffer[3].StringVal, failure.ip, failure.lan)) {
                continue;
            }
            failure.time = buffer[1].FileTimeVal / 10000000;
            failure.user = buffer[4].Type == EvtVarTypeString ? buffer[4].StringVal : L"-";
            failure.user.resize((std::min)(failure.user.size(), size_t(128)));
            for (wchar_t& c : failure.user) {
                if (c < 32) {
                    c = L' ';
                }
            }
            pending.push_back(failure);
        }
        // Replay in chronological order only after a complete, successful read.
        cursor = newest;
        for (std::vector<Failure>::reverse_iterator i = pending.rbegin(); i != pending.rend(); ++i) {
            bool exempt = policy.Exempt(i->ip, i->lan);
            if (!exempt) {
                sources[i->ip].Fail(policy, i->user, i->lan, i->time);
            }
            if (i + 1 != pending.rend()) {
                continue;
            }
            ULARGE_INTEGER ticks;
            ticks.QuadPart = i->time * 10000000ULL;
            FILETIME utc = {ticks.LowPart, ticks.HighPart};
            SYSTEMTIME system = {}, local = {};
            FileTimeToSystemTime(&utc, &system);
            SystemTimeToTzSpecificLocalTime(nullptr, &system, &local);
            wchar_t stamp[32];
            swprintf_s(stamp, L"%02u-%02u %02u:%02u:%02u    ", local.wMonth, local.wDay,
                local.wHour, local.wMinute, local.wSecond);
            latest = stamp + i->ip + L"    " + i->user;
            latest += exempt ? L"    已豁免" : L"    失败 " + to_wstring(sources[i->ip].count) + L" 次";
        }
        return ERROR_SUCCESS;
    }
};
}

namespace {
void Publish(HKEY key, const wstring& text) {
    RegSetValueExW(key, L"Status", 0, REG_SZ, reinterpret_cast<const BYTE*>(text.c_str()),
        static_cast<DWORD>((text.size() + 1) * sizeof(wchar_t)));
}

DWORD Run(HANDLE stop, HANDLE changed, HKEY key, HKEY status) {
    Filters filters;
    Monitor monitor;
    bool reload = true;
    bool initialized = false;
    HANDLE waits[] = {stop, changed};
    while (WaitForSingleObject(stop, 0) == WAIT_TIMEOUT) {
        DWORD error = 0;
        wstring stage;
        if (reload) {
            ResetEvent(changed);
            error = RegNotifyChangeKeyValue(key, FALSE, REG_NOTIFY_CHANGE_LAST_SET, changed, TRUE);
            if (error) {
                return error;
            }
            reload = false;
        }
        Settings settings;
        stage = L"读取配置";
        error = Load(key, settings);
        if (!error) {
            stage = L"读取安全日志 4625";
            if (!initialized || memcmp(&settings, &monitor.policy.settings, sizeof(settings)) != 0) {
                Monitor replacement;
                if (!replacement.policy.Parse(settings)) {
                    stage = L"校验配置";
                    error = ERROR_INVALID_DATA;
                } else {
                    error = replacement.Scan(stop, changed);
                    if (!error) {
                        monitor = std::move(replacement);
                        initialized = true;
                    }
                }
            } else {
                error = monitor.Scan(stop, changed);
            }
        }
        if (error == ERROR_CANCELLED) {
            reload = true;
            continue;
        }
        Seconds now = Now();
        DWORD delay = monitor.policy.settings.interval;
        for (Sources::iterator i = monitor.sources.begin(); i != monitor.sources.end();) {
            if (i->second.Expired(now, monitor.policy.settings.window)) {
                i = monitor.sources.erase(i);
            } else {
                if (i->second.until > now && i->second.until - now < delay) {
                    delay = static_cast<DWORD>(i->second.until - now);
                }
                ++i;
            }
        }
        DWORD wfp = filters.Sync(monitor.sources, now);
        SYSTEMTIME local;
        GetLocalTime(&local);
        wchar_t clock[32];
        swprintf_s(clock, L"%02u:%02u:%02u", local.wHour, local.wMinute, local.wSecond);
        wstring text = wstring(clock) + L"    ";
        if (error) {
            text += stage + L"失败，错误码 " + to_wstring(error);
        } else {
            text += L"已扫描    统计中的来源 " + to_wstring(monitor.sources.size());
        }
        if (wfp) {
            text += L"\r\nWFP 操作失败，错误码 " + to_wstring(wfp);
        }
        text += L"\r\n最近失败    " + (monitor.latest.empty() ? wstring(L"暂无记录") : monitor.latest);
        Publish(status, text + L"\r\n\r\n" + filters.Summary(monitor.sources, now));
        DWORD wait = WaitForMultipleObjects(2, waits, FALSE, (error || wfp ? (std::min)(delay, 5UL) : delay) * 1000);
        if (wait == WAIT_OBJECT_0) {
            break;
        }
        if (wait == WAIT_FAILED) {
            return GetLastError();
        }
        reload = wait == WAIT_OBJECT_0 + 1;
    }
    return 0;
}
}

DWORD CALLBACK WinFailToHellWorkProc(LPVOID lpParam) {
    HANDLE instance = CreateMutexW(nullptr, FALSE, L"Global\\WinFailToHell.Monitor");
    DWORD error = GetLastError();
    if (!instance) {
        return error;
    }
    if (error == ERROR_ALREADY_EXISTS) {
        CloseHandle(instance);
        return error;
    }
    HANDLE changed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HKEY key = nullptr, status = nullptr;
    error = changed ? OpenKey(SettingsKey, &key) : GetLastError();
    if (!error) {
        error = OpenKey(StatusKey, &status);
    }
    if (!error) {
        Publish(status, L"正在读取安全日志…");
        error = Run(lpParam, changed, key, status);
        Publish(status, L"监测已停止");
    }
    if (status) {
        RegCloseKey(status);
    }
    if (key) {
        RegCloseKey(key);
    }
    if (changed) {
        CloseHandle(changed);
    }
    CloseHandle(instance);
    return error;
}
