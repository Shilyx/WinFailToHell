#pragma once
#include "NetworkAddress.h"
#include <sddl.h>
#include <set>
#include <string>
#include <map>
#include <deque>
#include <cwctype>

namespace Protection {
const wchar_t SettingsKey[] = L"SOFTWARE\\WinFailToHell\\Settings";
const wchar_t StatusKey[] = L"SOFTWARE\\WinFailToHell\\Runtime";

struct Settings {
    DWORD interval = 10;
    DWORD window = 10;
    DWORD duration = 60;
    DWORD threshold = 5;
    DWORD lanFactor = 0;
    wchar_t trusted[1024] = {};
    wchar_t accounts[2048] = L"Administrator=1";
};

inline LONG OpenKey(const wchar_t* path, HKEY* key) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"D:P(A;;KA;;;SY)(A;;KA;;;BA)", SDDL_REVISION_1, &descriptor, nullptr)) {
        return GetLastError();
    }
    SECURITY_ATTRIBUTES security = {sizeof(security), descriptor, FALSE};
    LONG error = RegCreateKeyExW(HKEY_LOCAL_MACHINE, path, 0, nullptr, 0,
        KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &security, key, nullptr);
    LocalFree(descriptor);
    return error;
}

inline LONG Load(HKEY key, Settings& settings) {
    Settings value;
    DWORD size = sizeof(value);
    LONG error = RegGetValueW(key, nullptr, L"RulesV1", RRF_RT_REG_BINARY, nullptr, &value, &size);
    if (error == ERROR_FILE_NOT_FOUND) {
        settings = Settings();
        return ERROR_SUCCESS;
    }
    if (error != ERROR_SUCCESS) {
        return error;
    }
    if (size != sizeof(value) || value.trusted[_countof(value.trusted)-1] != 0 || value.accounts[_countof(value.accounts)-1] != 0) {
        return ERROR_INVALID_DATA;
    }
    settings = value;
    return ERROR_SUCCESS;
}

inline std::wstring Account(std::wstring name) {
    size_t slash = name.rfind(L'\\');
    if (slash != std::wstring::npos) {
        name.erase(0, slash + 1);
    }
    size_t at = name.find(L'@');
    if (at != std::wstring::npos) {
        name.resize(at);
    }
    if (!name.empty()) {
        CharLowerBuffW(&name[0], static_cast<DWORD>(name.size()));
    }
    return name;
}

struct Policy {
    Settings settings;
    std::map<std::wstring, DWORD> limits;

    std::set<std::wstring> trusted;

    bool Exempt(const std::wstring& ip, bool lan) const {
        return (lan && !settings.lanFactor) || trusted.count(ip) != 0;
    }

    bool Parse(const Settings& value) {
        if (!value.interval || value.interval > 300 || !value.window || value.window > 1440 ||
            !value.duration || value.duration > 10080 || !value.threshold ||
            value.threshold > 10000 || value.lanFactor > 100) {
            return false;
        }
        settings = value;
        trusted.clear();
        std::wstring addresses(value.trusted);
        const wchar_t separators[] = L" ,;\t\r\n";
        size_t pos = addresses.find_first_not_of(separators);
        while (pos != std::wstring::npos) {
            size_t end = addresses.find_first_of(separators, pos);
            std::wstring ip;
            bool lan = false;
            if (!ParseAddress(addresses.substr(pos, end - pos).c_str(), ip, lan)) {
                return false;
            }
            trusted.insert(ip);
            pos = addresses.find_first_not_of(separators, end);
        }
        limits.clear();
        std::wstring rules(value.accounts);
        size_t begin = rules.find_first_not_of(L" \t\r\n");
        while (begin != std::wstring::npos) {
            size_t end = rules.find_first_of(L"\r\n", begin);
            std::wstring line = rules.substr(begin, end - begin);
            size_t equal = line.rfind(L'=');
            if (equal == std::wstring::npos) {
                return false;
            }
            std::wstring name = line.substr(0, equal);
            name.resize(name.find_last_not_of(L" \t") + 1);
            if (name.empty() || name.find_first_of(L"\\@=") != std::wstring::npos) {
                return false;
            }
            wchar_t* tail = nullptr;
            long n = wcstol(line.c_str() + equal + 1, &tail, 10);
            while (*tail == L' ' || *tail == L'\t') {
                ++tail;
            }
            if (*tail || n < 1 || n > 10000 || !limits.emplace(Account(name), n).second) {
                return false;
            }
            begin = rules.find_first_not_of(L" \t\r\n", end);
        }
        return true;
    }
};

using Seconds = unsigned long long;
struct Source {
    std::map<std::wstring, std::deque<Seconds>> attempts;
    Seconds until = 0;
    std::wstring lastUser;
    DWORD count = 0;

    void Fail(const Policy& policy, const std::wstring& user, bool lan, Seconds time) {
        const Settings& s = policy.settings;
        if ((lan && !s.lanFactor) || time < until) {
            return;
        }
        // Unlisted accounts share one bucket so rotating names does not reset the count.
        std::map<std::wstring, DWORD>::const_iterator it = policy.limits.find(Account(user));
        bool special = it != policy.limits.end();
        DWORD threshold = (special ? it->second : s.threshold) * (lan ? s.lanFactor : 1);
        std::deque<Seconds>& times = attempts[special ? it->first : L""];
        while (!times.empty() && times.front() + s.window * 60 <= time) {
            times.pop_front();
        }
        times.push_back(time);
        lastUser = user;
        count = static_cast<DWORD>(times.size());
        if (count >= threshold) {
            until = time + s.duration * 60;
            attempts.clear();
        }
    }

    bool Expired(Seconds now, DWORD window) {
        for (std::map<std::wstring, std::deque<Seconds>>::iterator i = attempts.begin(); i != attempts.end();) {
            if (i->second.back() + window * 60 <= now) {
                i = attempts.erase(i);
            } else {
                ++i;
            }
        }
        return until <= now && attempts.empty();
    }
};
}
