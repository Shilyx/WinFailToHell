#include "../src/WinFailToHell/NetworkAddress.h"
#include "../src/WinFailToHell/Protection.h"
#include <cassert>

int main() {
    using namespace Protection;
    Settings settings;
    Policy policy;
    assert(policy.Parse(settings));
    wcscpy_s(settings.trusted, L"203.0.113.1, 2001:db8::1");
    assert(policy.Parse(settings));
    assert(policy.Exempt(L"203.0.113.1", false));
    assert(policy.Exempt(L"2001:db8::1", false));
    assert(!policy.Exempt(L"203.0.113.2", false));
    wcscpy_s(settings.trusted, L"10.0.0.0/8");
    assert(!policy.Parse(settings));
    settings.trusted[0] = 0;
    assert(policy.Parse(settings));
    Source admin;
    admin.Fail(policy, L"DOMAIN\\ADMINISTRATOR", false, 100);
    assert(admin.until == 3700 && !admin.Expired(3699, 10) && admin.Expired(3700, 10));
    // The attempted names come directly from 4625, even for nonexistent accounts.
    Source rotating;
    for (DWORD i = 0; i < settings.threshold; ++i) {
        assert(!rotating.until);
        rotating.Fail(policy, L"unknown_" + std::to_wstring(i), false, 100);
    }
    assert(rotating.count == settings.threshold && rotating.until == 3700);
    Settings noExceptions = settings;
    noExceptions.accounts[0] = 0;
    Policy shared;
    assert(shared.Parse(noExceptions));
    Source mixed;
    mixed.Fail(shared, L"Administrator", false, 100);
    assert(!mixed.until);
    for (DWORD i = 1; i < settings.threshold; ++i) {
        mixed.Fail(shared, L"unknown_" + std::to_wstring(i), false, 101);
    }
    assert(mixed.count == settings.threshold && mixed.until == 3701);
    Source other;
    for (int i = 0; i < 4; ++i) {
        other.Fail(policy, L"user", false, 100);
    }
    assert(!other.until);
    other.Fail(policy, L"other", false, 700);
    assert(!other.until && other.count == 1);
    for (int i = 0; i < 4; ++i) {
        other.Fail(policy, L"user", false, 701);
    }
    assert(other.until == 4301);
    Source lan;
    lan.Fail(policy, L"Administrator", true, 1);
    assert(!lan.until && lan.attempts.empty());
    settings.lanFactor = 2;
    wcscpy_s(settings.accounts, L"admin = 1\r\nbackup=3");
    assert(policy.Parse(settings));
    lan.Fail(policy, L"Admin@example.org", true, 2);
    assert(!lan.until);
    lan.Fail(policy, L"admin", true, 3);
    assert(lan.until == 3603);
    wcscpy_s(settings.accounts, L"Admin=2\r\nadmin=3");
    assert(!policy.Parse(settings));
    wcscpy_s(settings.accounts, L"user=0");
    assert(!policy.Parse(settings));
    wcscpy_s(settings.accounts, L"user=1x");
    assert(!policy.Parse(settings));
    std::wstring ip;
    bool local = false;
    assert(ParseAddress(L"::ffff:192.168.1.1", ip, local) && local && ip == L"192.168.1.1");
    assert(ParseAddress(L"172.31.255.255", ip, local) && local);
    assert(ParseAddress(L"172.32.0.1", ip, local) && !local);
    assert(ParseAddress(L"fd00::5", ip, local) && local);
    assert(ParseAddress(L"2001:db8::5", ip, local) && !local);
    assert(!ParseAddress(L"::1", ip, local));
    assert(!ParseAddress(L"127.0.0.2", ip, local));
    assert(!ParseAddress(L"-", ip, local));
    return 0;
}
