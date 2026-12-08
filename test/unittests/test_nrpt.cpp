//    OpenVPN -- An application to securely tunnel IP networks
//               over a single port, with support for SSL/TLS-based
//               session authentication and key exchange,
//               packet encryption, packet authentication, and
//               packet compression.
//
//    Copyright (C) 2012- OpenVPN Inc.
//
//    SPDX-License-Identifier: MPL-2.0 OR AGPL-3.0-only WITH openvpn3-openssl-exception
//

// NRPT rules (openvpn/tun/win/nrpt.hpp) against an in-memory registry and interface table.

#include "test_common.hpp"

#include <map>
#include <set>

// nrpt.hpp and netutil.hpp rely on these coming first, as tunutil.hpp does in the engine
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <objbase.h>

// In the engine nrpt.hpp finds check_reg_error, interface_dns_domain and dhcp_enabled_on_itf
// through winproxy.hpp's global "using namespace openvpn::Win", included before it
#include <openvpn/common/wstring.hpp>
#include <openvpn/win/netutil.hpp>
using namespace openvpn::Win;

#include <openvpn/tun/win/nrpt.hpp>

using namespace openvpn;

namespace {

// An in-memory HKLM: key path -> (value name -> value). A key exists if it is in the map.
struct FakeValue
{
    std::wstring str; // REG_SZ, REG_MULTI_SZ (with its NULs)
    DWORD dword = 0;
    std::string binary;
};
using FakeKeys = std::map<std::wstring, std::map<std::wstring, FakeValue>>;

FakeKeys &fake_keys()
{
    static FakeKeys keys;
    return keys;
}

struct FakeReg
{
    class Key
    {
      public:
        Key() = default;
        Key(const std::wstring &path, bool create = false)
        {
            if (create)
                fake_keys()[path];
            if (fake_keys().count(path))
                path_ = path;
        }
        Key(const std::wstring &parent, const std::wstring &subkey, bool create = false)
            : Key(parent + L"\\" + subkey, create)
        {
        }
        Key(Key &parent, const std::wstring &subkey, bool create = false)
            : Key(parent(), subkey, create)
        {
        }
        bool defined() const
        {
            return !path_.empty();
        }
        std::wstring operator()()
        {
            return path_;
        }

      private:
        std::wstring path_;
    };

    class KeyEnumerator : public std::vector<std::wstring>
    {
      public:
        KeyEnumerator(Key &key)
        {
            if (!key.defined())
                return;
            const std::wstring prefix = key() + L"\\";
            for (const auto &[path, values] : fake_keys())
            {
                if (path.compare(0, prefix.size(), prefix) == 0
                    && path.find(L'\\', prefix.size()) == std::wstring::npos)
                    push_back(path.substr(prefix.size()));
            }
        }
    };

    static constexpr PCWSTR gpol_nrpt_subkey = Win::Reg::gpol_nrpt_subkey;
    static constexpr PCWSTR local_nrpt_subkey = Win::Reg::local_nrpt_subkey;
    static constexpr PCWSTR subkey_ipv4_itfs = Win::Reg::subkey_ipv4_itfs;
    static constexpr PCWSTR subkey_ipv6_itfs = Win::Reg::subkey_ipv6_itfs;

    static const FakeValue *find(Key &key, PCWSTR name)
    {
        if (!key.defined())
            return nullptr;
        const auto &values = fake_keys()[key()];
        const auto v = values.find(name);
        return v == values.end() ? nullptr : &v->second;
    }
    static std::pair<DWORD, LSTATUS> get_dword(Key &key, PCWSTR name)
    {
        const auto v = find(key, name);
        return v ? std::make_pair(v->dword, LSTATUS(ERROR_SUCCESS)) : std::make_pair(DWORD(0), LSTATUS(ERROR_FILE_NOT_FOUND));
    }
    static std::pair<std::wstring, LSTATUS> get_string(Key &key, PCWSTR name)
    {
        const auto v = find(key, name);
        return v ? std::make_pair(v->str, LSTATUS(ERROR_SUCCESS)) : std::make_pair(std::wstring(), LSTATUS(ERROR_FILE_NOT_FOUND));
    }
    static std::pair<std::string, LSTATUS> get_binary(Key &key, PCWSTR name)
    {
        const auto v = find(key, name);
        return v ? std::make_pair(v->binary, LSTATUS(ERROR_SUCCESS)) : std::make_pair(std::string(), LSTATUS(ERROR_FILE_NOT_FOUND));
    }
    static LSTATUS set_dword(Key &key, PCWSTR name, DWORD value)
    {
        fake_keys()[key()][name].dword = value;
        return ERROR_SUCCESS;
    }
    static LSTATUS set_string(Key &key, PCWSTR name, const std::wstring &value)
    {
        fake_keys()[key()][name].str = value;
        return ERROR_SUCCESS;
    }
    static LSTATUS set_multi_string(Key &key, PCWSTR name, const std::wstring &value)
    {
        return set_string(key, name, value);
    }
    static LSTATUS delete_subkey(const std::wstring &subkey)
    {
        return fake_keys().erase(subkey) ? ERROR_SUCCESS : ERROR_FILE_NOT_FOUND;
    }
};

std::set<std::wstring> &connected()
{
    static std::set<std::wstring> c;
    return c;
}

struct FakeNetApi
{
    static bool interface_connected(const std::wstring &itf_guid)
    {
        return connected().count(itf_guid) > 0;
    }
};

using TestNrpt = openvpn::TunWin::Nrpt<FakeReg, FakeNetApi>;

const std::wstring nrpt_base = FakeReg::local_nrpt_subkey;

// A process id that is never a running process (Windows process ids stay well below it).
constexpr DWORD dead_pid = 0xFFFFFFF8;

class NrptTest : public testing::Test
{
  protected:
    void SetUp() override
    {
        fake_keys().clear();
        connected().clear();
        fake_keys()[nrpt_base];
        fake_keys()[FakeReg::subkey_ipv4_itfs];
        fake_keys()[FakeReg::subkey_ipv6_itfs];
        // A DHCP adapter with a DHCP suffix and an IPv6 server, a static one, and a
        // disconnected one that must never get a rule.
        add_itf(L"{A}", L"DhcpDomain", L"corp.example", L"DhcpNameServer", L"192.168.1.1 192.168.1.2");
        add_ipv6_server(L"{A}");
        add_itf(L"{B}", L"Domain", L"home.lan", L"NameServer", L"10.0.0.1");
        add_itf(L"{C}", L"DhcpDomain", L"gone.example", L"DhcpNameServer", L"172.16.0.1", false);
    }

    void TearDown() override
    {
        fake_keys().clear();
        connected().clear();
    }

    static void add_itf(const std::wstring &guid,
                        PCWSTR domain_value,
                        const std::wstring &domain,
                        PCWSTR server_value,
                        const std::wstring &servers,
                        bool up = true)
    {
        auto &v = fake_keys()[std::wstring(FakeReg::subkey_ipv4_itfs) + L"\\" + guid];
        v[domain_value].str = domain;
        v[server_value].str = servers;
        v[L"EnableDHCP"].dword = std::wstring(server_value) == L"DhcpNameServer" ? 1 : 0;
        if (up)
            connected().insert(guid);
    }

    static void add_ipv6_server(const std::wstring &guid)
    {
        auto &v = fake_keys()[std::wstring(FakeReg::subkey_ipv6_itfs) + L"\\" + guid];
        v[L"NameServer"].str = L"fd00::53";
    }

    // Our rules: rule id -> the first name in its Name (MULTI_SZ)
    static std::map<std::string, std::wstring> rules()
    {
        std::map<std::string, std::wstring> r;
        const std::wstring prefix = nrpt_base + L"\\";
        for (const auto &[path, values] : fake_keys())
        {
            if (path.compare(0, prefix.size(), prefix) != 0)
                continue;
            const auto name = values.find(L"Name");
            r[wstring::to_utf8(path.substr(prefix.size()))] = name == values.end() ? L"" : name->second.str.c_str();
        }
        return r;
    }

    static std::wstring servers(const std::string &rule_id)
    {
        return fake_keys()[nrpt_base + L"\\" + wstring::from_utf8(rule_id)][L"GenericDNSServers"].str;
    }

    static void create(const std::vector<std::string> &split_domains,
                       bool no_exclude_rules,
                       const std::vector<std::string> &dns_servers = {"10.8.0.1"})
    {
        std::ostringstream log;
        TestNrpt::ActionCreate(pid, split_domains, dns_servers, {}, false, no_exclude_rules).execute(log);
    }

    static bool nrpt_no_exclude_rules_split()
    {
        return openvpn::TunWin::nrpt_no_exclude_rules(true, false);
    }

    static inline const DWORD pid = ::GetCurrentProcessId();
};

} // namespace

TEST_F(NrptTest, ExcludeRulesByDefault)
{
    create({}, false);
    const auto r = rules();
    ASSERT_EQ(r.size(), 3u);
    EXPECT_EQ(r.at(TestNrpt::rule_id(pid)), L".");
    EXPECT_EQ(servers(TestNrpt::rule_id(pid)), L"10.8.0.1");
    EXPECT_EQ(r.at(TestNrpt::exclude_rule_id(pid, 0)), L".corp.example");
    EXPECT_EQ(servers(TestNrpt::exclude_rule_id(pid, 0)), L"192.168.1.1;192.168.1.2;fd00::53");
    EXPECT_EQ(r.at(TestNrpt::exclude_rule_id(pid, 1)), L".home.lan");
    EXPECT_EQ(servers(TestNrpt::exclude_rule_id(pid, 1)), L"10.0.0.1");
}

TEST_F(NrptTest, NoExcludeRulesWithTheFlag)
{
    for (const auto &dns : std::vector<std::vector<std::string>>{{"10.8.0.1"}, {"fd00:8::1"}, {"10.8.0.1", "fd00:8::1"}})
    {
        fake_keys().erase(nrpt_base + L"\\" + wstring::from_utf8(TestNrpt::rule_id(pid)));
        create({}, true, dns);
        const auto r = rules();
        ASSERT_EQ(r.size(), 1u);
        EXPECT_EQ(r.at(TestNrpt::rule_id(pid)), L".");
        EXPECT_EQ(servers(TestNrpt::rule_id(pid)), wstring::from_utf8(openvpn::string::join(dns, ";")));
    }
}

TEST_F(NrptTest, OneLabelSuffixMakesNoRuleWithTheFlag)
{
    add_itf(L"{D}", L"DhcpDomain", L"com", L"DhcpNameServer", L"192.168.9.1");

    create({}, false);
    EXPECT_EQ(rules().at(TestNrpt::exclude_rule_id(pid, 2)), L".com");
    TestNrpt::delete_rules(pid);
    EXPECT_TRUE(rules().empty());

    create({}, true);
    const auto r = rules();
    ASSERT_EQ(r.size(), 1u);
    EXPECT_EQ(r.at(TestNrpt::rule_id(pid)), L".");
}

TEST_F(NrptTest, SplitDnsUnchangedByTheFlag)
{
    for (bool flag : {false, true})
    {
        create({".corp.vpn", ".example.org"}, flag);
        const auto r = rules();
        ASSERT_EQ(r.size(), 1u);
        EXPECT_EQ(r.at(TestNrpt::rule_id(pid)), L".corp.vpn");
        EXPECT_EQ(TestNrpt::delete_rules(pid), 1u);
    }
}

TEST_F(NrptTest, FlagHoldsAtEachConnect)
{
    for (int connect = 0; connect < 3; ++connect)
    {
        create({}, true);
        EXPECT_EQ(rules().size(), 1u);
        std::ostringstream log;
        TestNrpt::ActionDelete(pid).execute(log);
        EXPECT_TRUE(rules().empty());
    }
}

TEST_F(NrptTest, StaleExcludeRulesStillRemoved)
{
    // Left by an earlier build (no Comment) or a crashed session (with one), both of a
    // process that has ended.
    const std::wstring old_id = wstring::from_utf8(TestNrpt::exclude_rule_id(dead_pid, 0));
    const std::wstring crash_id = wstring::from_utf8(TestNrpt::exclude_rule_id(dead_pid, 1));
    fake_keys()[nrpt_base + L"\\" + old_id][L"Name"].str = L".corp.example";
    fake_keys()[nrpt_base + L"\\" + crash_id][L"Comment"].str = L"UH VPN owner " + std::to_wstring(dead_pid) + L":1000";
    // Someone else's rule
    fake_keys()[nrpt_base + L"\\OtherProduct-1"][L"Name"].str = L".other";

    create({}, true);
    ASSERT_EQ(rules().size(), 4u);

    EXPECT_EQ(TestNrpt::delete_stale_rules(pid), 2u);
    const auto r = rules();
    ASSERT_EQ(r.size(), 2u);
    EXPECT_EQ(r.count(TestNrpt::rule_id(pid)), 1u);
    EXPECT_EQ(r.count("OtherProduct-1"), 1u);
}

TEST_F(NrptTest, LogSaysNoExcludeRules)
{
    EXPECT_NE(TestNrpt::ActionCreate(pid, {}, {"10.8.0.1"}, {}, false, true).to_string().find("exclude_rules=[none]"), std::string::npos);
    EXPECT_EQ(TestNrpt::ActionCreate(pid, {}, {"10.8.0.1"}, {}, false, false).to_string().find("exclude_rules"), std::string::npos);
    EXPECT_EQ(TestNrpt::ActionCreate(pid, {".corp.vpn"}, {"10.8.0.1"}, {}, false, true).to_string().find("exclude_rules"), std::string::npos);
}

TEST(NrptGate, OnlyInAFullTunnel)
{
    using openvpn::TunWin::nrpt_no_exclude_rules;
    // full tunnel: IPv4 redirected
    EXPECT_TRUE(nrpt_no_exclude_rules(true, true));
    // split tunnel: the rules as with the option off
    EXPECT_FALSE(nrpt_no_exclude_rules(true, false));
    // option off
    EXPECT_FALSE(nrpt_no_exclude_rules(false, true));
    EXPECT_FALSE(nrpt_no_exclude_rules(false, false));
}

TEST_F(NrptTest, Ipv6RedirectedOnlyRulesKept)
{
    // redirect-gateway for IPv6 only (pull.reroute_gw.ipv4 false): a split session for the
    // application's traffic guard, so "." plus the exclude rules, option or not
    const bool reroute_ipv4 = false;
    create({}, openvpn::TunWin::nrpt_no_exclude_rules(true, reroute_ipv4));
    EXPECT_EQ(rules().size(), 3u);
}

TEST_F(NrptTest, SplitTunnelWithoutDomainsKeepsExcludeRules)
{
    // A split tunnel whose server pushes DNS servers but no domains: "." plus the exclude
    // rules, option or not.
    create({}, nrpt_no_exclude_rules_split());
    EXPECT_EQ(rules().size(), 3u);
}

