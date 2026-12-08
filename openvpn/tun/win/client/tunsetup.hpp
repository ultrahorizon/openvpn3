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
//

// Client tun setup for Windows

#pragma once

#include <string>
#include <sstream>
#include <ostream>
#include <memory>
#include <utility>
#include <thread>
#include <algorithm>

#include <openvpn/common/exception.hpp>
#include <openvpn/common/rc.hpp>
#include <openvpn/common/string.hpp>
#include <openvpn/common/wstring.hpp>
#include <openvpn/common/size.hpp>
#include <openvpn/common/arraysize.hpp>
#include <openvpn/error/excode.hpp>
#include <openvpn/time/time.hpp>
#include <openvpn/tun/proxy.hpp>
#include <openvpn/tun/win/tunutil.hpp>
#include <openvpn/tun/win/winproxy.hpp>
#include <openvpn/tun/win/ipcfg.hpp>
#include <openvpn/tun/win/tunutil.hpp>
#include <openvpn/tun/win/client/setupbase.hpp>
#include <openvpn/win/scoped_handle.hpp>
#include <openvpn/win/cmd.hpp>

#if _WIN32_WINNT >= 0x0600 // Vista+
#include <openvpn/tun/win/nrpt.hpp>
#include <openvpn/tun/win/dns.hpp>
#include <openvpn/tun/win/wfp.hpp>
#endif

#include <versionhelpers.h>

#include <chrono>
#include <deque>
#include <iterator>
#include <mutex>

// use IP Helper on Windows by default
#ifdef OPENVPN_USE_NETSH
#define TUNWINDOWS Util::TunNETSH
#else
#define TUNWINDOWS Util::TunIPHELPER
#endif

namespace openvpn::TunWin {

#ifndef OPENVPN_USE_NETSH
/**
 * @brief Puts our block-ipv6 routes back when someone else removes them
 *
 * Stock openvpn3 clients add the same block-ipv6 routes (prefix, interface and next hop) and
 * delete them when they disconnect, and a delete does not look at the metric. While a session
 * of ours has block-ipv6 in force, this watches IPv6 route changes (NotifyRouteChange2) and,
 * when one of the three block-ipv6 routes is deleted, adds ours again. Our own teardown stops
 * the guard before it removes the routes. At most max_readds re-adds per window: a client that
 * keeps deleting them gets the last word (and a log line) instead of a loop.
 */
class BlockIpv6Guard : public RC<thread_safe_refcount>
{
  public:
    using Ptr = RCPtr<BlockIpv6Guard>;
    static constexpr std::size_t max_readds = 10;
    static constexpr std::chrono::seconds window{60};
    static constexpr DWORD NOT_STARTED = 0xFFFFFFFF;

    // UH VPN: the two notification calls, as one value so that unit checks can give fakes
    struct Api
    {
        DWORD(WINAPI *notify)(ADDRESS_FAMILY, PIPFORWARD_CHANGE_CALLBACK, PVOID, BOOLEAN, HANDLE *);
        DWORD(WINAPI *cancel)(HANDLE);
    };

    static const Api &system_api()
    {
        static const Api api{&::NotifyRouteChange2, &::CancelMibChangeNotify2};
        return api;
    }

    explicit BlockIpv6Guard(const Api &api = system_api(), const IpCfg::RouteApi &routes = IpCfg::system_route_api())
        : api_(api), routes_(routes)
    {
    }

    // UH VPN: the ownership state shared by block route n's add and its delete. A row the guard
    // puts back is this session's, so the teardown removes it; set before start().
    void own(const IpCfg::BlockIpv6Net &n, IpCfg::RouteState::Ptr state)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        owned_[&n - IpCfg::block_ipv6_nets] = std::move(state);
    }

    void start(std::ostream &os)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (handle_)
            return;
        logwrap_ = Log::Context::Wrapper();
        active_ = true;
        const DWORD err = api_.notify(AF_INET6, &BlockIpv6Guard::on_change, this, FALSE, &handle_);
        start_error_ = err;
        if (err != NO_ERROR)
        {
            handle_ = nullptr;
            active_ = false;
            os << "block-ipv6 guard: NotifyRouteChange2 error " << err << ", routes not watched\n";
            return;
        }
        os << "block-ipv6 guard: watching the block-ipv6 routes\n";
    }

    // Must not be called from the notification callback (CancelMibChangeNotify2 waits for it).
    void stop(std::ostream &os)
    {
        HANDLE h = nullptr;
        std::size_t readded = 0;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            active_ = false;
            h = handle_;
            handle_ = nullptr;
            readded = readded_total_;
        }
        if (h)
        {
            api_.cancel(h);
            os << "block-ipv6 guard: stopped (" << readded << " route(s) put back)\n";
        }
    }

    // Why the guard is not watching, or "" while it is: the end of setup requires it
    // (RequiredRoutes::add_check), since the block rows can be taken away at any time after.
    std::string problem()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (handle_ && active_)
            return std::string();
        if (start_error_ == NOT_STARTED)
            return "not started";
        if (start_error_ != NO_ERROR)
            return "NotifyRouteChange2 error " + std::to_string(start_error_);
        return "no longer watching";
    }

    ~BlockIpv6Guard()
    {
        std::ostringstream os;
        stop(os);
    }

  private:
    static VOID WINAPI on_change(PVOID ctx, PMIB_IPFORWARD_ROW2 row, MIB_NOTIFICATION_TYPE type)
    {
        if (type == MibDeleteInstance && row)
            static_cast<BlockIpv6Guard *>(ctx)->deleted(*row);
    }

    void deleted(const MIB_IPFORWARD_ROW2 &row)
    {
        const IpCfg::BlockIpv6Net *n = IpCfg::block_ipv6_net_of(row);
        if (!n)
            return;
        std::lock_guard<std::mutex> lock(mutex_);
        if (!active_)
            return;
        Log::Context logctx(logwrap_);
        const auto now = std::chrono::steady_clock::now();
        while (!readds_.empty() && now - readds_.front() > window)
            readds_.pop_front();
        if (readds_.size() >= max_readds)
        {
            active_ = false;
            OPENVPN_LOG("block-ipv6 guard: routes removed " << max_readds << " times within " << window.count()
                                                            << " s by another program; no longer putting them back");
            return;
        }
        readds_.push_back(now);
        MIB_IPFORWARD_ROW2 ours = IpCfg::block_ipv6_row(n->net, n->prefix_len);
        const DWORD err = routes_.create(&ours);
        if (err == NO_ERROR)
        {
            ++readded_total_;
            if (const auto &state = owned_[n - IpCfg::block_ipv6_nets])
                state->created = true;
        }
        OPENVPN_LOG("block-ipv6 guard: route " << n->net << '/' << n->prefix_len << " was removed by another program; "
                                               << (err == NO_ERROR || err == ERROR_OBJECT_ALREADY_EXISTS ? "put back" : "could not put it back, error " + std::to_string(err)));
    }

    const Api &api_;
    const IpCfg::RouteApi &routes_;
    std::mutex mutex_;
    HANDLE handle_ = nullptr;
    bool active_ = false;
    DWORD start_error_ = NOT_STARTED;
    std::deque<std::chrono::steady_clock::time_point> readds_;
    std::size_t readded_total_ = 0;
    IpCfg::RouteState::Ptr owned_[std::size(IpCfg::block_ipv6_nets)];
    Log::Context::Wrapper logwrap_;
};

class ActionBlockIpv6Guard : public Action
{
  public:
    ActionBlockIpv6Guard(BlockIpv6Guard::Ptr guard, const bool start)
        : guard_(std::move(guard)), start_(start)
    {
    }

    void execute(std::ostream &os) override
    {
        if (start_)
            guard_->start(os);
        else
            guard_->stop(os);
    }

    std::string to_string() const override
    {
        return start_ ? "block-ipv6 guard start" : "block-ipv6 guard stop";
    }

  private:
    BlockIpv6Guard::Ptr guard_;
    const bool start_;
};
#endif

/**
 * @brief UH VPN: a file listing the routes a session adds on a physical interface
 *
 * The bypass route to the server and pushed net_gateway (exclude) routes go on the physical
 * interface, where nothing marks them as a VPN's: a session that never reaches its teardown
 * (crash, killed process) leaves them, and crash cleanup of the VPN adapter cannot find them.
 * When the client names a file (ClientAPI::Config::windowsRouteRecordFile), the session keeps
 * in it what it is adding and what it added there, so that the application can remove exactly
 * those after a crash, and nothing else:
 *   - before anything is changed, each route is written as pending: about to be added, not
 *     known to be ours. Crash cleanup never deletes a pending route (a crash right after our
 *     add leaves that one route, rather than risk another program's).
 *   - right after each add, the file is rewritten: a route whose add created it (its
 *     RouteState says created) is confirmed (a "route" line); one whose add failed, for
 *     example because another program had put the same route in first, is dropped.
 *   - at teardown the file is deleted, or, if a route this session made could not be removed
 *     (still created), rewritten with only those, confirmed, for the application's crash
 *     cleanup to settle.
 * A route that exists already before setup is another program's and is not written as
 * pending (logged); one whose lookup fails otherwise is not written either: the add's own
 * result decides whether it is confirmed.
 *
 * Format (UTF-8 text, written to a temporary file and moved over the old one):
 *   uhvpn-route-record 2
 *   boot <seconds since 1970 at which this boot started, from GetTickCount64>
 *   pid <process id>
 *   pending <network>/<prefix length> <interface LUID> <next hop, or - for on-link> <metric> <protocol>
 *   route <network>/<prefix length> <interface LUID> <next hop, or - for on-link> <metric> <protocol>
 *
 * The protocol is 3 (MIB_IPPROTO_NETMGMT), as IpCfg::ActionRoute creates the row: the
 * application removes a confirmed route only if the row still has its interface, next hop,
 * metric and protocol. A confirmed line carries the values the add submitted.
 */
class RouteRecord : public RC<thread_unsafe_refcount>
{
  public:
    using Ptr = RCPtr<RouteRecord>;

    explicit RouteRecord(std::string path, const IpCfg::RouteApi &api = IpCfg::system_route_api())
        : path_(std::move(path)), api_(api)
    {
    }

    // metric: as the route is added (IpCfg::ActionRoute gives -1 as 256). owner: the
    // RouteState its add and owned delete share.
    void add(const std::string &dest, const unsigned int prefix_len, const DWORD if_index, const std::string &nexthop, const int metric,
             IpCfg::RouteState::Ptr owner)
    {
        entries_.push_back({dest, prefix_len, if_index, nexthop, metric >= 0 ? static_cast<ULONG>(metric) : 256u, std::move(owner)});
    }

    bool empty() const
    {
        return entries_.empty();
    }

    // Before anything is changed: every route not yet there, as pending.
    void write(std::ostream &os)
    {
        std::size_t n = 0;
        for (auto &e : entries_)
        {
            const IP::Addr net = IP::Addr::from_string(e.dest).network_addr(e.prefix_len);
            const std::string desc = net.to_string() + '/' + std::to_string(e.prefix_len) + " if=" + std::to_string(e.if_index);
            NET_LUID luid{};
            const DWORD lerr = api_.luid(e.if_index, &luid);
            if (lerr != NO_ERROR)
            {
                os << "route record: no LUID for interface " << e.if_index << " (error " << lerr << "), " << desc << " not written as pending\n";
                continue;
            }
            MIB_IPFORWARD_ROW2 row;
            ::InitializeIpForwardEntry(&row);
            row.InterfaceLuid = luid;
            row.InterfaceIndex = 0;
            row.DestinationPrefix.Prefix = IpCfg::detail::sockaddr_inet(net);
            row.DestinationPrefix.PrefixLength = static_cast<UINT8>(e.prefix_len);
            row.NextHop = e.nexthop.empty() ? IpCfg::detail::unspecified(row.DestinationPrefix.Prefix.si_family)
                                            : IpCfg::detail::sockaddr_inet(IP::Addr::from_string(e.nexthop));
            const DWORD found = api_.get(&row);
            if (found == NO_ERROR)
            {
                os << "route record: " << desc << " exists already (another program's), not written as pending\n";
                continue;
            }
            if (found != ERROR_NOT_FOUND && found != ERROR_FILE_NOT_FOUND)
            {
                os << "route record: " << desc << " cannot be looked up (error " << found << "), not written as pending\n";
                continue;
            }
            e.luid = luid;
            e.pending = true;
            ++n;
        }
        const DWORD err = write_file(render(false));
        if (err == NO_ERROR)
            os << "route record: " << n << " route(s) on the physical interface pending, recorded for crash cleanup once added\n";
        else
            os << "route record: cannot write " << path_ << ", error " << err << "\n";
    }

    // Right after a route's add: routes this session created confirmed, failed adds dropped.
    void confirm(std::ostream &os) const
    {
        const DWORD err = write_file(render(false));
        if (err != NO_ERROR)
            os << "route record: cannot rewrite " << path_ << ", error " << err << "\n";
    }

    // At teardown: deleted, or, if a route this session made could not be removed, rewritten
    // with only those routes.
    void remove(std::ostream &os) const
    {
        std::size_t left = 0;
        for (const auto &e : entries_)
            if (e.owner && e.owner->created)
                ++left;
        if (left)
        {
            const DWORD err = write_file(render(true));
            if (err == NO_ERROR)
                os << "route record: " << left << " route(s) of this session could not be removed: kept recorded for crash cleanup\n";
            else
                os << "route record: cannot rewrite " << path_ << ", error " << err << "\n";
            return;
        }
        const std::wstring w = wstring::from_utf8(path_);
        if (::DeleteFileW(w.c_str()))
            os << "route record: removed\n";
        else if (::GetLastError() != ERROR_FILE_NOT_FOUND)
            os << "route record: cannot delete " << path_ << ", error " << ::GetLastError() << "\n";
    }

  private:
    struct Entry
    {
        std::string dest;
        unsigned int prefix_len;
        DWORD if_index;
        std::string nexthop;
        ULONG metric;
        IpCfg::RouteState::Ptr owner;
        NET_LUID luid{};      // set by write
        bool pending = false; // written as pending by write
    };

    // confirmed: created by this session (the row its add submitted); pending: written as
    // pending and not yet added (teardown: none)
    std::string render(const bool teardown) const
    {
        std::ostringstream text;
        text << "uhvpn-route-record 2\n";
        text << "boot " << (static_cast<long long>(::time(nullptr)) - static_cast<long long>(::GetTickCount64() / 1000)) << "\n";
        text << "pid " << ::GetCurrentProcessId() << "\n";
        for (const auto &e : entries_)
        {
            if (e.owner && e.owner->created)
            {
                const MIB_IPFORWARD_ROW2 &r = e.owner->row;
                text << "route " << line(e, r.InterfaceLuid.Value, r.Metric, static_cast<unsigned int>(r.Protocol));
            }
            else if (!teardown && e.pending && e.owner && e.owner->add_result == IpCfg::RouteState::NOT_RUN)
                text << "pending " << line(e, e.luid.Value, e.metric, static_cast<unsigned int>(MIB_IPPROTO_NETMGMT));
        }
        return text.str();
    }

    static std::string line(const Entry &e, const ULONG64 luid, const ULONG metric, const unsigned int protocol)
    {
        const IP::Addr net = IP::Addr::from_string(e.dest).network_addr(e.prefix_len);
        std::ostringstream text;
        text << net.to_string() << '/' << e.prefix_len << ' ' << luid << ' '
             << (e.nexthop.empty() ? std::string("-") : IP::Addr::from_string(e.nexthop).to_string()) << ' '
             << metric << ' ' << protocol << "\n";
        return text.str();
    }

    DWORD write_file(const std::string &data) const
    {
        const std::wstring final_path = wstring::from_utf8(path_);
        const std::wstring tmp = final_path + L".tmp";
        HANDLE h = ::CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE)
            return ::GetLastError();
        DWORD written = 0;
        const BOOL ok = ::WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr)
                        && written == data.size() && ::FlushFileBuffers(h);
        const DWORD err = ok ? NO_ERROR : ::GetLastError();
        ::CloseHandle(h);
        if (!ok)
        {
            ::DeleteFileW(tmp.c_str());
            return err ? err : ERROR_WRITE_FAULT;
        }
        if (!::MoveFileExW(tmp.c_str(), final_path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        {
            const DWORD e = ::GetLastError();
            ::DeleteFileW(tmp.c_str());
            return e;
        }
        return NO_ERROR;
    }

    const std::string path_;
    const IpCfg::RouteApi &api_;
    std::vector<Entry> entries_;
};

class ActionRouteRecord : public Action
{
  public:
    enum Step
    {
        WRITE,   // setup, before anything is changed
        CONFIRM, // setup, right after a route's add
        REMOVE,  // teardown, after everything else is undone
    };

    ActionRouteRecord(RouteRecord::Ptr record, const Step step)
        : record_(std::move(record)), step_(step)
    {
    }

    void execute(std::ostream &os) override
    {
        switch (step_)
        {
        case WRITE:
            record_->write(os);
            break;
        case CONFIRM:
            record_->confirm(os);
            break;
        case REMOVE:
            record_->remove(os);
            break;
        }
    }

    std::string to_string() const override
    {
        return step_ == WRITE ? "route record write" : step_ == CONFIRM ? "route record confirm" : "route record remove";
    }

  private:
    RouteRecord::Ptr record_;
    const Step step_;
};

class Setup : public SetupBase
{
  public:
    typedef RCPtr<Setup> Ptr;

    Setup(openvpn_io::io_context &io_context_arg,
          const Type tun_type,
          bool allow_local_dns_resolvers_arg,
          const std::string &adapter_guid = "",
          const std::string &route_record_file = "",
          bool no_nrpt_exclude_rules = false)
        : delete_route_timer(io_context_arg),
          tun_type_(tun_type),
          adapter_guid_(adapter_guid),
          route_record_file_(route_record_file),
          no_nrpt_exclude_rules_(no_nrpt_exclude_rules),
          allow_local_dns_resolvers(allow_local_dns_resolvers_arg)
    {
    }

    Util::TapNameGuidPair get_adapter_state() override
    {
        return tap_;
    }

    void set_adapter_state(const Util::TapNameGuidPair &tap) override
    {
        tap_ = tap;
    }

    /**
     * @brief Set the process id to be used with the NPRT rules
     *
     * The NRPT c'tor expects a process id parameter, which is used
     * internally. This function can be used if you want that pid to
     * be different from the current process id, e.g. if you are doing
     * the setup for a different process, like in the agent.
     *
     * @param process_id    The process id used with the NRPT class
     */
    void set_process_id(DWORD process_id)
    {
        process_id_ = process_id;
    }

    HANDLE get_handle(std::ostream &os) override
    {
        if (tap_.index_defined())
            // tap has already been opened
            return INVALID_HANDLE_VALUE;

        // enumerate available TAP adapters
        Util::TapNameGuidPairList guids(tun_type_, adapter_guid_);
        if (!adapter_guid_.empty())
            os << "Requested adapter: " << adapter_guid_ << "\n";
        os << "TAP ADAPTERS:\n"
           << guids.to_string() << "\n";

        // open TAP device handle
        std::string path_opened;
        Win::ScopedHANDLE th(Util::tap_open(tun_type_, guids, path_opened, tap_));
        os << "Open TAP device \"" + tap_.name + "\" PATH=\"" + path_opened + '\"';
        if (!th.defined())
        {
            os << " FAILED\n";
            if (!adapter_guid_.empty())
                throw ErrorCode(Error::TUN_IFACE_CREATE,
                                true,
                                "cannot open the requested adapter " + adapter_guid_
                                    + " (missing, not marked as a UH VPN adapter, or in use)");
            throw ErrorCode(Error::TUN_IFACE_CREATE, true, "cannot acquire TAP handle");
        }

        os << " SUCCEEDED\n";
        if (tun_type_ == TapWindows6)
        {
            Util::TAPDriverVersion version(th());
            os << version.to_string() << "\n";
        }

        return th.release();
    }

    // Set up the TAP device
    HANDLE establish(const TunBuilderCapture &pull,
                     const std::wstring &openvpn_app_path,
                     Stop *stop,
                     std::ostream &os,
                     RingBuffer::Ptr ring_buffer) override // defined by SetupBase
    {
        // close out old remove cmds, if they exist
        destroy(os);

        ScopedHANDLE adapter_handle;
        if (tun_type_ != OvpnDco)
            adapter_handle.replace(get_handle(os));
        vpn_interface_index_ = tap_.index;

        // create ActionLists for setting up and removing adapter properties
        ActionList::Ptr add_cmds(new ActionList());
        remove_cmds.reset(new ActionList());
        required_.reset(new IpCfg::RequiredRoutes());

        // populate add/remove lists with actions
        switch (pull.layer())
        {
        case Layer::OSI_LAYER_3:
            adapter_config(adapter_handle(), openvpn_app_path, tap_, pull, false, *add_cmds, *remove_cmds, os);
            break;
        case Layer::OSI_LAYER_2:
            adapter_config_l2(adapter_handle(), openvpn_app_path, tap_, pull, *add_cmds, *remove_cmds, os);
            break;
        default:
            throw tun_win_setup("layer undefined");
        }
        // execute the add actions
        add_cmds->execute(os);

        // now that the add actions have succeeded,
        // enable the remove actions
        remove_cmds->enable_destroy(true);

#ifndef OPENVPN_USE_NETSH
        // UH VPN: the session is never Connected without the routes it cannot do without
        // (IpCfg::RequiredRoutes): if one is missing after setup, everything set up is undone
        // and setup fails, fatally (an ErrorCode, so that ovpn-dco reports it like wintun).
        if (pull.layer() == Layer::OSI_LAYER_3 && !required_->empty())
        {
            const std::string missing = required_->check(os);
            if (!missing.empty())
            {
                os << "tun setup failed: " << missing << "; undoing the setup" << std::endl;
                destroy(os);
                throw ErrorCode(Error::TUN_SETUP_FAILED, true, missing);
            }
        }
#endif

        // if layer 2, save state
        if (pull.layer() == Layer::OSI_LAYER_2)
            l2_state.reset(new L2State(tap_, openvpn_app_path));

        if (ring_buffer)
            register_rings(adapter_handle(), ring_buffer);

        if (tun_type_ == Type::TapWindows6 && tap_.index_defined())
            Util::flush_arp(tap_.index, os);

        return adapter_handle.release();
    }

    // In layer 2 mode, return true route_delay seconds after
    // the adapter properties matches the data given in pull.
    // This method is usually called once per second until it
    // returns true.
    bool l2_ready(const TunBuilderCapture &pull) override
    {
        const unsigned int route_delay = 5;
        if (l2_state)
        {
            if (l2_state->props_ready.defined())
            {
                if (Time::now() >= l2_state->props_ready)
                    return true;
            }
            else
            {
                const Util::IPNetmask4 vpn_addr(pull, "VPN IP");
                const Util::IPAdaptersInfo ai;
                if (ai.is_up(l2_state->tap.index, vpn_addr))
                    l2_state->props_ready = Time::now() + Time::Duration::seconds(route_delay);
            }
        }
        return false;
    }

    // Finish the layer 2 configuration, should be called
    // after l2_ready() returns true.
    void l2_finish(const TunBuilderCapture &pull,
                   Stop *stop,
                   std::ostream &os) override
    {
        std::unique_ptr<L2State> l2s(std::move(l2_state));
        if (l2s)
        {
            Win::ScopedHANDLE nh;
            ActionList::Ptr add_cmds(new ActionList());
            adapter_config(nh(), l2s->openvpn_app_path, l2s->tap, pull, true, *add_cmds, *remove_cmds, os);
            add_cmds->execute(os);
        }
    }

    void destroy(std::ostream &os) override // defined by DestructorBase
    {
        // l2_state
        l2_state.reset();

        // l2_thread
        if (l2_thread)
        {
            try
            {
                l2_thread->join();
            }
            catch (...)
            {
            }
            l2_thread.reset();
        }

        // remove_cmds
        if (remove_cmds)
        {
            remove_cmds->destroy(os);
            remove_cmds.reset();
        }

        delete_route_timer.cancel();

        vpn_interface_index_ = INVALID_ADAPTER_INDEX;
    }

    virtual ~Setup()
    {
        std::ostringstream os;
        destroy(os);
    }

    DWORD vpn_interface_index() const override
    {
        return vpn_interface_index_;
    }

    // UH VPN: a route this session cannot do without (metric as netsh's default), as an add
    // and its delete sharing one RouteState: the add records its result and the row joins
    // those read back at the end of setup (establish); the delete (rollback or disconnect)
    // removes the row only if this session made it, so a half another program put in first
    // (ERROR_OBJECT_ALREADY_EXISTS) stays. The netsh build only runs the commands, as before.
    // Static for unit checks.
    static void add_required_route(ActionList &create, ActionList &destroy, IpCfg::RequiredRoutes *required,
                                   const std::string &dest, const unsigned int prefix_len, const DWORD iface_index,
                                   const std::string &iface_arg, const std::string &nexthop,
                                   const IpCfg::RouteApi &api = IpCfg::system_route_api())
    {
#ifndef OPENVPN_USE_NETSH
        IpCfg::RouteState::Ptr state(new IpCfg::RouteState());
        RCPtr<IpCfg::ActionRoute> add(new IpCfg::ActionRoute(dest, prefix_len, iface_index, nexthop, -1, true, state, true, api));
        if (required)
            required->add(add->row(), dest + '/' + std::to_string(prefix_len) + " if=" + std::to_string(iface_index), state);
        create.add(Action::Ptr(add));
        destroy.add(new IpCfg::ActionRoute(dest, prefix_len, iface_index, nexthop, -1, false, state, true, api));
#else
        create.add(IpCfg::route(dest, prefix_len, iface_index, iface_arg, nexthop, -1, true));
        destroy.add(IpCfg::route(dest, prefix_len, iface_index, iface_arg, nexthop, -1, false));
#endif
    }

    // UH VPN: the block-ipv6 routes, each a required route (RequiredRoutes: present with any
    // metric, so a stock client's identical route counts). Static for unit checks.
    static void add_block_ipv6_routes(ActionList &create, ActionList &destroy, IpCfg::RequiredRoutes *required,
                                      const IpCfg::RouteApi &api = IpCfg::system_route_api(),
                                      const BlockIpv6Guard::Api &guard_api = BlockIpv6Guard::system_api())
    {
#ifndef OPENVPN_USE_NETSH
        // The guard starts before the routes are added, so that a route another client deletes
        // at any time after our add is put back (RequiredRoutes then reads all three back at the
        // end of setup), and stops first in teardown, so that it never fights our own deletes.
        // It is required too: a guard that could not subscribe fails setup like a missing row
        // (rows another client supplies now would go when it disconnects, with nobody to put
        // them back).
        BlockIpv6Guard::Ptr guard(new BlockIpv6Guard(guard_api, api));
        create.add(new ActionBlockIpv6Guard(guard, true));
        destroy.add(new ActionBlockIpv6Guard(guard, false));
        if (required)
            required->add_check("block-ipv6 guard", [guard]()
                                { return guard->problem(); });
#endif
        for (const auto &n : IpCfg::block_ipv6_nets)
        {
#ifndef OPENVPN_USE_NETSH
            // One state for the add, the guard and the delete: the rollback and the teardown
            // remove only rows this session created, never a row another client had there.
            IpCfg::RouteState::Ptr state(new IpCfg::RouteState());
            guard->own(n, state);
            RCPtr<IpCfg::ActionBlockIpv6Route> add(new IpCfg::ActionBlockIpv6Route(n.net, n.prefix_len, true, state, api));
            if (required)
                required->add(add->row(), std::string(n.net) + '/' + std::to_string(n.prefix_len) + " if=" + std::to_string(IpCfg::BLOCK_IPV6_IFINDEX) + " (block-ipv6)", state);
            create.add(Action::Ptr(add));
            destroy.add(new IpCfg::ActionBlockIpv6Route(n.net, n.prefix_len, false, state, api));
#else
            create.add(IpCfg::block_ipv6_route(n, true));
            destroy.add(IpCfg::block_ipv6_route(n, false));
#endif
        }
    }

    // UH VPN: returns the route's RouteState (null if none is added), for the route record
    static IpCfg::RouteState::Ptr add_bypass_route(const Util::BestGateway &gw,
                                                   const std::string &route,
                                                   bool ipv6,
                                                   ActionList &add_cmds,
                                                   ActionList &remove_cmds_bypass_gw)
    {
        // UH VPN: IPv6 too, as a /128 (upstream added IPv4 bypass routes only)
        const unsigned int host = ipv6 ? 128 : 32;
        if (!gw.local_route())
        {
            const std::string gw_index = to_string(gw.interface_index());
            // UH VPN: one ownership flag for the add and the delete: a host route to the server
            // that exists already is another program's, and the disconnect leaves it
            IpCfg::RouteState::Ptr owner(new IpCfg::RouteState());
            add_cmds.add(IpCfg::route(route, host, gw.interface_index(), gw_index, gw.gateway_address(), -1, true, owner, true));
            remove_cmds_bypass_gw.add(IpCfg::route(route, host, gw.interface_index(), gw_index, gw.gateway_address(), -1, false, owner, true));
            return owner;
        }
        OPENVPN_LOG("Skip bypass route to " << route << ", route is local");
        return IpCfg::RouteState::Ptr();
    }

    // UH VPN: whether a pushed include route would take the server's own address: one of the
    // same family that contains it and, when a host bypass route to it is in place, is a host
    // route too (anything shorter loses to the bypass route by prefix length; a host route
    // competes by metric, and a pushed one can be lower).
    static bool captures_server(const TunBuilderCapture::Route &route, const IP::Addr &server, const bool bypassed)
    {
        if (!server.defined() || route.ipv6 != server.is_ipv6())
            return false;
        const unsigned int host = server.is_ipv6() ? 128 : 32;
        if (bypassed && route.prefix_length < host)
            return false;
        return IP::Addr::from_string(route.address).network_addr(route.prefix_length)
               == server.network_addr(route.prefix_length);
    }

  private:
    struct L2State
    {
        L2State(const Util::TapNameGuidPair &tap_arg,
                const std::wstring &openvpn_app_path_arg)
            : tap(tap_arg),
              openvpn_app_path(openvpn_app_path_arg)
        {
        }

        Util::TapNameGuidPair tap;
        std::wstring openvpn_app_path;
        Time props_ready;
    };

    class UseDNS
    {
      public:
        UseDNS() = default;

        // block_ipv6: IPv6 blocked for this session (pushed, or see Setup::block_ipv6_)
        UseDNS(const TunBuilderCapture &pull, const bool block_ipv6)
        {
            if (pull.dns_options.servers.empty())
                return;
            for (const auto &ip : pull.dns_options.servers.begin()->second.addresses)
                add(ip.address, block_ipv6);
        }

        static bool enabled(const std::string &address,
                            const bool block_ipv6)
        {
            return IP::Addr(address).is_ipv6() && block_ipv6 ? false : true;
        }

        int add(const std::string &address,
                const bool block_ipv6)
        {
            if (enabled(address, block_ipv6))
                return indices[IP::Addr(address).is_ipv6() ? 1 : 0]++;
            else
                return -1;
        }

        int ipv4() const
        {
            return indices[0];
        }
        int ipv6() const
        {
            return indices[1];
        }

      private:
        int indices[2] = {0, 0};
    };

    /**
     * @brief Set the DNS server addresses with the VPN adapter
     *
     * @param create            reference to create ActionList
     * @param destroy           reference to destroy ActionList
     * @param itf_index_name    VPN interface index or name string ref
     * @param addresses         vector of server address strings
     * @param pull              reference to tunbuilder capture
     */
    void set_adapter_dns(ActionList &create,
                         ActionList &destroy,
                         const Util::TapNameGuidPair &tap,
                         const std::string &itf_index_name,
                         const std::vector<std::string> &addresses,
                         const TunBuilderCapture &pull)
    {
        // Usage: set dnsservers [name=]<string> [source=]dhcp|static
        //  [[address=]<IP address>|none]
        //  [[register=]none|primary|both]
        //  [[validate=]yes|no]
        // Usage: add dnsservers [name=]<string> [address=]<IPv4 address>
        //  [[index=]<integer>] [[validate=]yes|no]
        // Usage: delete dnsservers [name=]<string> [[address=]<IP address>|all] [[validate=]yes|no]
        //
        // Usage: set dnsservers [name=]<string> [source=]dhcp|static
        //  [[address=]<IPv6 address>|none]
        //  [[register=]none|primary|both]
        //  [[validate=]yes|no]
        // Usage: add dnsservers [name=]<string> [address=]<IPv6 address>
        //  [[index=]<integer>] [[validate=]yes|no]
        // Usage: delete dnsservers [name=]<string> [[address=]<IPv6 address>|all] [[validate=]yes|no]

#ifndef OPENVPN_USE_NETSH
        // one SetInterfaceDnsSettings call per address family
        GUID guid;
        // Fatal, not a fallback: without it the pushed DNS servers cannot be set (DNS would
        // leak), and an ErrorCode so that ovpn-dco reports it like wintun does instead of
        // reconnecting for ever.
        if (tap.guid.empty() || ::IIDFromString(wstring::from_utf8(tap.guid).c_str(), &guid) != S_OK)
            throw ErrorCode(Error::TUN_SETUP_FAILED,
                            true,
                            "adapter \"" + tap.name + "\" has no usable interface GUID ('" + tap.guid
                                + "'): cannot set its DNS servers");
        for (const bool ipv6 : {false, true})
        {
            std::vector<std::string> family;
            for (const auto &address : addresses)
                if (UseDNS::enabled(address, block_ipv6_) && IP::Addr(address).is_ipv6() == ipv6)
                    family.push_back(address);
            if (family.empty())
                continue;
            create.add(new IpCfg::ActionDnsServers(guid, itf_index_name, ipv6, family));
            destroy.add(new IpCfg::ActionDnsServers(guid, itf_index_name, ipv6, {}));
        }
#else
        // fix for vista and dnsserver vs win7+ dnsservers
        std::string dns_servers_cmd = "dnsservers";
        std::string validate_cmd = " validate=no";
        if (IsWindowsVistaOrGreater() && !IsWindows7OrGreater())
        {
            dns_servers_cmd = "dnsserver";
            validate_cmd = "";
        }

        UseDNS dc;
        for (const auto &address : addresses)
        {
            // 0-based index for specific IPv4/IPv6 protocol, or -1 if disabled
            const int count = dc.add(address, block_ipv6_);
            if (count >= 0)
            {
                const std::string proto = IP::Addr(address).is_ipv6() ? "ipv6" : "ip";
                if (count)
                    create.add(new WinCmd("netsh interface " + proto + " add " + dns_servers_cmd + " " + itf_index_name + ' ' + address + " " + to_string(count + 1) + validate_cmd));
                else
                {
                    create.add(new WinCmd("netsh interface " + proto + " set " + dns_servers_cmd + " " + itf_index_name + " static " + address + " register=primary" + validate_cmd));
                    destroy.add(new WinCmd("netsh interface " + proto + " delete " + dns_servers_cmd + " " + itf_index_name + " all" + validate_cmd));
                }
            }
        }
#endif
    }

    void register_rings(HANDLE handle, RingBuffer::Ptr ring_buffer)
    {
        TUN_REGISTER_RINGS rings;

        ZeroMemory(&rings, sizeof(rings));

        rings.receive.ring = ring_buffer->receive_ring();
        rings.receive.tail_moved = ring_buffer->receive_ring_tail_moved();
        rings.receive.ring_size = sizeof(rings.receive.ring->data);

        rings.send.ring = ring_buffer->send_ring();
        rings.send.tail_moved = ring_buffer->send_ring_tail_moved();
        rings.send.ring_size = sizeof(rings.send.ring->data);

        {
            Win::Impersonate imp(true);

            DWORD len;
            if (!DeviceIoControl(handle, TUN_IOCTL_REGISTER_RINGS, &rings, sizeof(rings), NULL, 0, &len, NULL))
            {
                const Win::LastError err;
                throw ErrorCode(Error::TUN_REGISTER_RINGS_ERROR, true, "Error registering ring buffers: " + err.message());
            }
        }
    }

    // Configure TAP adapter on Vista and higher
    void adapter_config(HANDLE th,
                        const std::wstring &openvpn_app_path,
                        const Util::TapNameGuidPair &tap,
                        const TunBuilderCapture &pull,
                        const bool l2_post,
                        ActionList &create,
                        ActionList &destroy,
                        std::ostream &os)
    {
        // Windows interface index
        const std::string tap_index_name = tap.index_or_name();

        // special IPv6 next-hop recognized by TAP driver (magic)
        const std::string ipv6_next_hop = "fe80::8";

        // set local4 and local6 to point to IPv4/6 route configurations
        const TunBuilderCapture::RouteAddress *local4 = pull.vpn_ipv4();
        const TunBuilderCapture::RouteAddress *local6 = pull.vpn_ipv6();

        // UH VPN: a tunnel that takes the IPv4 default route but gives no IPv6 address would
        // leave the native IPv6 default route in place, so dual-stack sites would be reached
        // from the user's real address. IPv6 is then blocked for the session as if the server
        // had pushed block-ipv6 (same routes, metric and guard). A server that gives IPv6
        // (ifconfig-ipv6) is not affected.
        block_ipv6_ = pull.block_ipv6 || (pull.reroute_gw.ipv4 && !local6);

        // UH VPN: routes this session puts on a physical interface, for crash cleanup
        RouteRecord::Ptr record;
        if (!route_record_file_.empty() && !l2_post)
            record.reset(new RouteRecord(route_record_file_));
        if (block_ipv6_ && !pull.block_ipv6)
            os << "IPv4 default route through the tunnel and no IPv6 address in it: blocking IPv6 for this session\n";

        if (!l2_post)
        {
            // set TAP media status to CONNECTED
            if (tun_type_ == TapWindows6)
                Util::tap_set_media_status(th, true);

#ifndef OPENVPN_USE_NETSH
            // undo what a session that never reached its teardown left on this adapter (DNS
            // servers of both families, addresses, DNS suffix), and its NRPT rules
            create.add(new IpCfg::ActionResetInterface(tap.index, tap.guid));
            create.add(new NRPT::ActionDeleteStale(process_id_ ? process_id_ : ::GetCurrentProcessId()));
#endif
            // try to delete any stale routes on interface left over from previous session
            create.add(new Util::ActionDeleteAllRoutesOnInterface(tap.index));
        }

        // Set IPv4 Interface
        //
        // Usage: set address [name=]<string>
        //  [[source=]dhcp|static]
        //  [[address=]<IPv4 address>[/<integer>] [[mask=]<IPv4 mask>]
        //  [[gateway=]<IPv4 address>|none [gwmetric=]<integer>]
        //  [[type=]unicast|anycast]
        //  [[subinterface=]<string>]
        //  [[store=]active|persistent]
        // Usage: delete address [name=]<string> [[address=]<IPv4 address>]
        //  [[gateway=]<IPv4 address>|all]
        //  [[store=]active|persistent]
        if (local4)
        {
            // Process ifconfig and topology
            if (!l2_post)
            {
                // set high metric on interface so that rogue route which Windows creates (0.0.0.0/0)
                // won't affect anything
                create.add(IpCfg::interface_metric4(tap.index, tap_index_name, 9000));

                const int gwmetric = route_metric(pull, *local4);
                const IP::Addr localaddr = IP::Addr::from_string(local4->address);
                const IP::Addr remoteaddr = IP::Addr::from_string(local4->gateway);
                if (tun_type_ == TapWindows6)
                {
                    if (local4->net30)
                        Util::tap_configure_topology_net30(th, localaddr, remoteaddr);
                    else
                        Util::tap_configure_topology_subnet(th, localaddr, local4->prefix_length);
                }
                IpCfg::set_address4(create, tap.index, tap_index_name, local4->address, local4->prefix_length, local4->gateway, gwmetric);
                IpCfg::delete_address4(destroy, tap.index, tap_index_name, local4->address, local4->prefix_length, local4->gateway);

                // specifying 'gateway' when setting ip address makes Windows add unnecessary route 0.0.0.0/0,
                // which might cause routing conflicts, so we have to delete it after a small delay.
                // If route is deleted before profile is created, then profile won't be created at all (OVPN-135)
                Action::Ptr cmd_delroute = IpCfg::route("0.0.0.0", 0, tap.index, tap_index_name, local4->gateway, -1, false);

                // set lowest interface metric to make Windows use pushed DNS search domain
                Action::Ptr cmd_setmetric = IpCfg::interface_metric4(tap.index, tap_index_name, 1);

                delete_route_timer.expires_after(Time::Duration::seconds(5));
                delete_route_timer.async_wait([self = Ptr(this),
                                               cmd_delroute = std::move(cmd_delroute),
                                               cmd_setmetric = std::move(cmd_setmetric)](const openvpn_io::error_code &error)
                                              {
                        if (!error)
                        {
                            std::ostringstream os;
                            cmd_delroute->execute(os);
                            cmd_setmetric->execute(os);
                        } });
            }
        }

        // Should we block IPv6?
        if (block_ipv6_)
        {
            add_block_ipv6_routes(create, destroy, required_.get());
        }

        // Set IPv6 Interface
        //
        // Usage: set address [interface=]<string> [address=]<IPv6 address>
        //  [[type=]unicast|anycast]
        //  [[validlifetime=]<integer>|infinite]
        //  [[preferredlifetime=]<integer>|infinite]
        //  [[store=]active|persistent]
        // Usage: delete address [interface=]<string> [address=]<IPv6 address>
        //  [[store=]active|persistent]
        if (local6 && !block_ipv6_ && !l2_post)
        {
            // netsh gives an address without a prefix length a /64, whatever the pushed prefix
            create.add(IpCfg::address6(tap.index, tap_index_name, local6->address, 64, true));
            destroy.add(IpCfg::address6(tap.index, tap_index_name, local6->address, 64, false));

            create.add(IpCfg::route(local6->gateway, local6->prefix_length, tap.index, tap_index_name, ipv6_next_hop, -1, true));
            destroy.add(IpCfg::route(local6->gateway, local6->prefix_length, tap.index, tap_index_name, ipv6_next_hop, -1, false));
        }

        // Process Routes
        //
        // Usage: add route [prefix=]<IPv4 address>/<integer> [interface=]<string>
        //  [[nexthop=]<IPv4 address>] [[siteprefixlength=]<integer>]
        //  [[metric=]<integer>] [[publish=]no|age|yes]
        //  [[validlifetime=]<integer>|infinite]
        //  [[preferredlifetime=]<integer>|infinite]
        //  [[store=]active|persistent]
        // Usage: delete route [prefix=]<IPv4 address>/<integer> [interface=]<string>
        //  [[nexthop=]<IPv4 address>]
        //  [[store=]active|persistent]
        //
        // Usage: add route [prefix=]<IPv6 address>/<integer> [interface=]<string>
        //  [[nexthop=]<IPv6 address>] [[siteprefixlength=]<integer>]
        //  [[metric=]<integer>] [[publish=]no|age|yes]
        //  [[validlifetime=]<integer>|infinite]
        //  [[preferredlifetime=]<integer>|infinite]
        //  [[store=]active|persistent]
        // Usage: delete route [prefix=]<IPv6 address>/<integer> [interface=]<string>
        //  [[nexthop=]<IPv6 address>]
        //  [[store=]active|persistent]

        // Add Bypass Route
        // UH VPN: for an IPv6 server too (a /128), so that neither redirect-gateway ipv6 nor
        // block-ipv6 takes the session's own packets into the tunnel or the blackhole.
        bool bypassed = false; // a host route to the server via the physical gateway is in place
        {
            // get default gateway
            ADDRESS_FAMILY af = pull.remote_address.ipv6 ? AF_INET6 : AF_INET;
            const Util::BestGateway gw{af, pull.remote_address.address, tap.index};

            if (!gw.local_route())
            {
                // add server bypass route
                if (gw.defined())
                {
                    if (!(pull.reroute_gw.flags & RedirectGatewayFlags::RG_LOCAL))
                    {
                        const IpCfg::RouteState::Ptr owner = add_bypass_route(gw, pull.remote_address.address, pull.remote_address.ipv6, create, destroy);
                        if (record && owner)
                        {
                            record->add(pull.remote_address.address, pull.remote_address.ipv6 ? 128 : 32, gw.interface_index(), gw.gateway_address(), -1, owner);
                            create.add(new ActionRouteRecord(record, ActionRouteRecord::CONFIRM));
                        }
                        bypassed = true;
                    }
                }
                else
                    throw tun_win_setup("redirect-gateway error: cannot find gateway for bypass route");
            }
        }

        // Process include routes
        {
            const IP::Addr server = IP::Addr::from_string(pull.remote_address.address);
            for (auto &route : pull.add_routes)
            {
                // UH VPN: a pushed route that would win over the way to the server (a host route
                // to it, which can carry a lower metric than our bypass route, or with no bypass
                // route any route containing it) would send the session's own packets into the
                // tunnel: a loop. Dropped.
                if (captures_server(route, server, bypassed))
                {
                    os << "NOTE: pushed route " << route.to_string()
                       << " would take the VPN server's own address into the tunnel; ignored\n";
                    continue;
                }
                if (route.ipv6)
                {
                    if (!block_ipv6_)
                    {
                        const int metric = route_metric(pull, route);
                        create.add(IpCfg::route(route.address, route.prefix_length, tap.index, tap_index_name, ipv6_next_hop, metric, true));
                        destroy.add(IpCfg::route(route.address, route.prefix_length, tap.index, tap_index_name, ipv6_next_hop, -1, false));
                    }
                }
                else
                {
                    if (local4)
                    {
                        int metric = pull.route_metric_default;
                        if (route.metric >= 0)
                            metric = route.metric;
                        create.add(new TUNWINDOWS::AddRoute4Cmd(route.address, route.prefix_length, tap.index, tap.name, local4->gateway, metric, true));
                        destroy.add(new TUNWINDOWS::AddRoute4Cmd(route.address, route.prefix_length, tap.index, tap.name, local4->gateway, metric, false));
                    }
                    else
                        throw tun_win_setup("IPv4 routes pushed without IPv4 ifconfig");
                }
            }
        }

        // Process exclude routes
        if (!pull.exclude_routes.empty())
        {
            const Util::BestGateway gw{AF_INET};
            if (gw.defined())
            {
                bool ipv6_error = false;
                for (auto &route : pull.exclude_routes)
                {
                    int metric = pull.route_metric_default;
                    if (route.metric >= 0)
                        metric = route.metric;

                    if (route.ipv6)
                    {
                        ipv6_error = true;
                    }
                    else
                    {
                        // UH VPN: owned, as the bypass route (IpCfg::RouteState): the delete
                        // removes only a row this session's add created, and the route record
                        // confirms only such a row
                        const IpCfg::RouteState::Ptr owner(new IpCfg::RouteState());
                        const std::string gw_index = to_string(gw.interface_index());
                        create.add(IpCfg::route(route.address, route.prefix_length, gw.interface_index(), gw_index, gw.gateway_address(), metric, true, owner, true));
                        destroy.add(IpCfg::route(route.address, route.prefix_length, gw.interface_index(), gw_index, gw.gateway_address(), metric, false, owner, true));
                        if (record)
                        {
                            record->add(route.address, route.prefix_length, gw.interface_index(), gw.gateway_address(), metric, owner);
                            create.add(new ActionRouteRecord(record, ActionRouteRecord::CONFIRM));
                        }
                    }
                }
                if (ipv6_error)
                    os << "NOTE: exclude IPv6 routes not currently supported\n";
            }
            else
                os << "NOTE: exclude routes error: cannot detect default gateway\n";
        }

        // Process IPv4 redirect-gateway
        if (pull.reroute_gw.ipv4)
        {
            add_required_route(create, destroy, required_.get(), "0.0.0.0", 1, tap.index, tap_index_name, local4->gateway);
            add_required_route(create, destroy, required_.get(), "128.0.0.0", 1, tap.index, tap_index_name, local4->gateway);
        }

        // Process IPv6 redirect-gateway
        if (pull.reroute_gw.ipv6 && !block_ipv6_)
        {
            add_required_route(create, destroy, required_.get(), "0::", 1, tap.index, tap_index_name, ipv6_next_hop);
            add_required_route(create, destroy, required_.get(), "8000::", 1, tap.index, tap_index_name, ipv6_next_hop);
        }

        // Process redirect-gateway "block-local" flag:
        // Block traffic on all interfaces but VPN and loopback
        const bool use_wfp = IsWindows8OrGreater();
        const bool block_local_traffic = (pull.reroute_gw.flags & RedirectGatewayFlags::RG_BLOCK_LOCAL) != 0;
        if (use_wfp && block_local_traffic && !openvpn_app_path.empty())
        {
            WFP::Block block_type = (allow_local_dns_resolvers ? WFP::Block::AllButLocalDns : WFP::Block::All);
            create.add(new WFP::ActionBlock(openvpn_app_path, tap.index, block_type, wfp));
            destroy.add(new WFP::ActionUnblock(openvpn_app_path, tap.index, block_type, wfp));
        }

        // The process id for NRPT rules
        DWORD pid = process_id_ ? process_id_ : ::GetCurrentProcessId();

        // Process DNS related settings
        {
            if (!pull.dns_options.from_dhcp_options)
            {
                // apply DNS settings from --dns options
                std::vector<std::string> addresses;
                std::vector<std::string> split_domains;
                std::vector<std::wstring> wide_search_domains;
                std::string search_domains;
                bool dnssec = false;

                for (const auto &[priority, server] : pull.dns_options.servers)
                {
                    bool secure_transport = server.transport == DnsServer::Transport::HTTPS
                                            || server.transport == DnsServer::Transport::TLS;
                    bool custom_port = std::any_of(server.addresses.begin(),
                                                   server.addresses.end(),
                                                   [&](const DnsAddress &a)
                                                   { return a.port != 0 && a.port != 53; });
                    if (secure_transport || custom_port)
                    {
                        continue; // unsupported, try next server
                    }

                    // DNS server address(es)
                    for (const auto &addr : server.addresses)
                    {
                        addresses.push_back(addr.address);
                    }

                    // DNS server split domain(s)
                    for (const auto &dom : server.domains)
                    {
                        split_domains.push_back("." + dom.domain);
                    }

                    std::string delimiter;
                    for (const auto &domain : pull.dns_options.search_domains)
                    {
                        wide_search_domains.emplace_back(wstring::from_utf8(domain.to_string()));
                        search_domains.append(delimiter + domain.to_string());
                        delimiter = ",";
                    }

                    dnssec = server.dnssec == DnsServer::Security::Yes;
                    break;
                }

                // disconnect if we didn't find a compatible DNS server profile
                if (!pull.dns_options.servers.empty() && addresses.empty())
                {
                    throw tun_win_setup("no applicable DNS server config found");
                }

                // To keep resolvers on loopback working, only split NRPT rules can be created
                if (!allow_local_dns_resolvers || !split_domains.empty())
                {
                    create.add(new NRPT::ActionCreate(pid, split_domains, addresses, wide_search_domains, dnssec, nrpt_no_exclude_rules(no_nrpt_exclude_rules_, pull.reroute_gw.ipv4, pull.reroute_gw.ipv6)));
                    destroy.add(new NRPT::ActionDelete(pid));
                }
                else if (allow_local_dns_resolvers && pull.block_outside_dns)
                {
                    // Set pushed DNS servers with the adapter. In case the local resolver
                    // doesn't work the VPN DNS resolvers will serve as a fallback
                    set_adapter_dns(create, destroy, tap, tap_index_name, addresses, pull);
                }

                create.add(new DNS::ActionCreate(tap.name, search_domains));
                destroy.add(new DNS::ActionDelete(tap.name, search_domains));

                // Apply changes to DNS settings
                create.add(new DNS::ActionApply());
                destroy.add(new DNS::ActionApply());

                // flush DNS cache
                create.add(IpCfg::flush_dns());
                destroy.add(IpCfg::flush_dns());

                // Use WFP for DNS leak protection unless local traffic is blocked already.
                // Block DNS on all interfaces except the TAP adapter.
                if (use_wfp && pull.block_outside_dns && !block_local_traffic && !openvpn_app_path.empty())
                {
                    WFP::Block block_type = (allow_local_dns_resolvers ? WFP::Block::DnsButAllowLocal : WFP::Block::Dns);
                    create.add(new WFP::ActionBlock(openvpn_app_path, tap.index, block_type, wfp));
                    destroy.add(new WFP::ActionUnblock(openvpn_app_path, tap.index, block_type, wfp));
                }
            }
            else
            {
                // apply DNS settings from --dhcp-options
                const bool use_nrpt = IsWindows8OrGreater();

                // count IPv4/IPv6 DNS servers
                const UseDNS dns(pull, block_ipv6_);
                const DnsServer &server = pull.dns_options.servers.begin()->second;

                // will DNS requests be split between VPN DNS server and local?
                const bool split_dns = (!server.domains.empty()
                                        && !(pull.reroute_gw.ipv4 && dns.ipv4())
                                        && !(pull.reroute_gw.ipv6 && dns.ipv6()));

                // add DNS servers via netsh
                if (!(use_nrpt && split_dns) && !l2_post)
                {
                    std::vector<std::string> addresses;
                    std::for_each(server.addresses.begin(), server.addresses.end(), [&addresses](const DnsAddress &ip)
                                  { addresses.push_back(ip.address); });
                    set_adapter_dns(create, destroy, tap, tap_index_name, addresses, pull);
                }

                // If NRPT enabled and at least one IPv4 or IPv6 DNS
                // server was added, add NRPT registry entries to
                // route DNS through the tunnel.
                // Also consider selective DNS routing using domain
                // suffix list from pull.search_domains as set by
                // "dhcp-option DOMAIN ..." directives.
                if (use_nrpt && (dns.ipv4() || dns.ipv6()))
                {
                    // domain suffix list
                    std::vector<std::string> split_domains;

                    // Only add DNS routing suffixes if not rerouting gateway.
                    // Otherwise, route all DNS requests with wildcard (".").
                    if (split_dns)
                    {
                        for (const auto &sd : server.domains)
                        {
                            std::string dom = sd.domain;
                            if (!dom.empty())
                            {
                                // each DNS suffix must begin with '.'
                                if (dom[0] != '.')
                                    dom = "." + dom;
                                split_domains.push_back(std::move(dom));
                            }
                        }
                    }

                    // DNS server list
                    std::vector<std::string> dserv;
                    for (const auto &ip : server.addresses)
                        dserv.push_back(IP::Addr(ip.address).to_string());

                    // To keep local resolvers working, only split rules must be created
                    if (!allow_local_dns_resolvers || !split_domains.empty())
                    {
                        std::vector<std::wstring> wide_search_domains;
                        for (const auto &domain : pull.dns_options.search_domains)
                        {
                            wide_search_domains.emplace_back(wstring::from_utf8(domain.to_string()));
                        }
                        create.add(new NRPT::ActionCreate(pid, split_domains, dserv, wide_search_domains, false, nrpt_no_exclude_rules(no_nrpt_exclude_rules_, pull.reroute_gw.ipv4, pull.reroute_gw.ipv6)));
                        destroy.add(new NRPT::ActionDelete(pid));

                        // Apply changes to DNS settings
                        create.add(new DNS::ActionApply());
                        destroy.add(new DNS::ActionApply());
                    }
                }

                // Set a default TAP-adapter domain suffix using
                // "dhcp-option ADAPTER_DOMAIN_SUFFIX mycompany.com" directive.
                if (!pull.dns_options.search_domains.empty())
                {
                    // Only the first search domain is used
                    const std::string adapter_domain_suffix = pull.dns_options.search_domains[0].domain;
                    create.add(new Util::ActionSetAdapterDomainSuffix(adapter_domain_suffix, tap.guid));
                    destroy.add(new Util::ActionSetAdapterDomainSuffix("", tap.guid));
                }


                // Use WFP for DNS leak protection unless local traffic is blocked already.
                // Block DNS on all interfaces except the TAP adapter.
                if (use_wfp && !split_dns && !block_local_traffic
                    && !openvpn_app_path.empty() && (dns.ipv4() || dns.ipv6()))
                {
                    WFP::Block block_type = (allow_local_dns_resolvers ? WFP::Block::DnsButAllowLocal : WFP::Block::Dns);
                    create.add(new WFP::ActionBlock(openvpn_app_path, tap.index, block_type, wfp));
                    destroy.add(new WFP::ActionUnblock(openvpn_app_path, tap.index, block_type, wfp));
                }

                // flush DNS cache
                create.add(IpCfg::flush_dns());
                destroy.add(IpCfg::flush_dns());
            }
        }

        // Process WINS Servers
        //
        // Usage: set winsservers [name=]<string> [source=]dhcp|static
        //  [[address=]<IP address>|none]
        // Usage: add winsservers [name=]<string> [address=]<IP address> [[index=]<integer>]
        // Usage: delete winsservers [name=]<string> [[address=]<IP address>|all]
        {
            for (size_t i = 0; i < pull.wins_servers.size(); ++i)
            {
                const TunBuilderCapture::WINSServer &ws = pull.wins_servers[i];
                if (i)
                    create.add(new WinCmd("netsh interface ip add winsservers " + tap_index_name + ' ' + ws.address + ' ' + to_string(i + 1)));
                else
                {
                    create.add(new WinCmd("netsh interface ip set winsservers " + tap_index_name + " static " + ws.address));
                    destroy.add(new WinCmd("netsh interface ip delete winsservers " + tap_index_name + " all"));
                }
            }
        }

        // UH VPN: a proxy the server pushes (dhcp-option PROXY_AUTO_CONFIG_URL) is never
        // applied. openvpn3 writes it into the Internet settings of whoever holds the console
        // (Win::Impersonate), where it outlives a crash, and over Remote Desktop or after a user
        // switch it lands in another user's profile. UH servers push none.
        if (pull.proxy_auto_config_url.defined())
            os << "NOTE: the server pushed a proxy auto-config URL; ignored (UH VPN applies no pushed proxy)\n";

        // UH VPN: the record is written before anything else is changed, and removed after
        // everything else is undone
        if (record && !record->empty())
        {
            create.insert(create.begin(), Action::Ptr(new ActionRouteRecord(record, ActionRouteRecord::WRITE)));
            destroy.add(new ActionRouteRecord(record, ActionRouteRecord::REMOVE));
        }
    }

    void adapter_config_l2(HANDLE th,
                           const std::wstring &openvpn_app_path,
                           const Util::TapNameGuidPair &tap,
                           const TunBuilderCapture &pull,
                           ActionList &create,
                           ActionList &destroy,
                           std::ostream &os)
    {
        // Make sure the TAP adapter is set for DHCP
        {
            const Util::IPAdaptersInfo ai;
            if (!ai.is_dhcp_enabled(tap.index))
            {
                os << "TAP: DHCP is disabled, attempting to enable\n";
                ActionList::Ptr cmds(new ActionList());
                cmds->add(new Util::ActionEnableDHCP(tap));
                cmds->execute(os);
            }
        }

        // set TAP media status to CONNECTED
        Util::tap_set_media_status(th, true);

        // ARP
        Util::flush_arp(tap.index, os);

        // We must do DHCP release/renew in a background thread
        // so the foreground can forward the DHCP negotiation packets
        // over the tunnel.
        l2_thread.reset(new std::thread([tap, logwrap = Log::Context::Wrapper()]()
                                        {
	      Log::Context logctx(logwrap);
	      ::Sleep(250);
	      const Util::InterfaceInfoList ii;
	      {
		std::ostringstream os;
		Util::dhcp_release(ii, tap.index, os);
		OPENVPN_LOG_STRING(os.str());
	      }
	      ::Sleep(250);
	      {
		std::ostringstream os;
		Util::dhcp_renew(ii, tap.index, os);
		OPENVPN_LOG_STRING(os.str());
	      } }));
    }

    enum MetricType
    {
        MT_ROUTE,
        MT_NETSH,
        MT_IFACE,
    };

    // the route's metric, else route-metric, else -1 (none)
    static int route_metric(const TunBuilderCapture &pull, const TunBuilderCapture::RouteBase &route)
    {
        return route.metric >= 0 ? route.metric : pull.route_metric_default;
    }

    static std::string route_metric_opt(const TunBuilderCapture &pull,
                                        const TunBuilderCapture::RouteBase &route,
                                        const MetricType mt)
    {
        int metric = pull.route_metric_default;
        if (route.metric >= 0)
            metric = route.metric;
        if (metric >= 0)
        {
            switch (mt)
            {
            case MT_ROUTE:
                return " METRIC " + std::to_string(metric); // route command form
            case MT_NETSH:
                return " metric=" + std::to_string(metric); // "netsh interface ip[v6] add route" form
            case MT_IFACE:
                return " gwmetric=" + std::to_string(metric); // "netsh interface ip set address" form
            }
        }
        return "";
    }

#if _WIN32_WINNT >= 0x0600 // Vista+
    WFP::Context::Ptr wfp{new WFP::Context};
#endif

    std::unique_ptr<std::thread> l2_thread;
    std::unique_ptr<L2State> l2_state;

    DWORD vpn_interface_index_ = INVALID_ADAPTER_INDEX;
    ActionList::Ptr remove_cmds;

    AsioTimer delete_route_timer;

    const Type tun_type_;
    const std::string adapter_guid_;
    const std::string route_record_file_; // empty: no route record (see RouteRecord)
    const bool no_nrpt_exclude_rules_; // no NRPT exclude rules in a full tunnel (redirect-gateway)
    Util::TapNameGuidPair tap_;
    // UH VPN: rows read back at the end of setup (made per establish)
    IpCfg::RequiredRoutes::Ptr required_;
    bool allow_local_dns_resolvers = false;
    DWORD process_id_ = 0;
    // IPv6 blocked for the current session: pushed block-ipv6, or IPv4 redirected with no
    // IPv6 address in the tunnel (set by adapter_config)
    bool block_ipv6_ = false;
};
} // namespace openvpn::TunWin
