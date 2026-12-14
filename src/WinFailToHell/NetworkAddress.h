#pragma once
#include <winsock2.h>
#include <ws2tcpip.h>
#include <string>

namespace Protection {
inline bool ParseAddress(const wchar_t* text, std::wstring& ip, bool& lan) {
    IN_ADDR v4 = {};
    IN6_ADDR v6 = {};
    wchar_t buffer[INET6_ADDRSTRLEN];
    if (InetPtonW(AF_INET6, text, &v6) == 1) {
        if (!IN6_IS_ADDR_V4MAPPED(&v6)) {
            if (IN6_IS_ADDR_UNSPECIFIED(&v6) || IN6_IS_ADDR_LOOPBACK(&v6) ||
                IN6_IS_ADDR_MULTICAST(&v6)) {
                return false;
            }
            lan = IN6_IS_ADDR_LINKLOCAL(&v6) || (v6.s6_addr[0] & 0xfe) == 0xfc;
            ip = InetNtopW(AF_INET6, &v6, buffer, _countof(buffer));
            return true;
        }
        memcpy(&v4, v6.s6_addr + 12, 4);
    } else if (InetPtonW(AF_INET, text, &v4) != 1) {
        return false;
    }
    const BYTE* b = reinterpret_cast<const BYTE*>(&v4);
    if (!b[0] || b[0] == 127 || b[0] >= 224) {
        return false;
    }
    lan = b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
        (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254);
    ip = InetNtopW(AF_INET, &v4, buffer, _countof(buffer));
    return true;
}

}
