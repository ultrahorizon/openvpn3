//    OpenVPN -- An application to securely tunnel IP networks
//               over a single TCP/UDP port, with support for SSL/TLS-based
//               session authentication and key exchange,
//               packet encryption, packet authentication, and
//               packet compression.
//
//    Copyright (C) 2012- OpenVPN Inc.
//
//    SPDX-License-Identifier: MPL-2.0 OR AGPL-3.0-only WITH openvpn3-openssl-exception
//

// UH VPN: session counters for callers on other threads, for a session with DCO.
//
// The session thread refreshes the DCO counters (SessionStats::dco_update()) and writes the
// counters, the error counts and the last-packet time without a lock. A caller on another
// thread therefore never reads them: it asks the session thread for a refresh and reads the
// snapshot the session thread publishes when the refresh is done. On timeout, or when another
// caller's refresh is already queued and does not finish in time, it gets the last published
// snapshot (all zero and no last-packet time before the first one).

#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>

#include <openvpn/common/count.hpp>
#include <openvpn/error/error.hpp>
#include <openvpn/log/sessionstats.hpp>
#include <openvpn/time/time.hpp>

namespace openvpn {

struct SessionStatsValues
{
    count_t stats[SessionStats::N_STATS] = {};
    count_t errors[Error::N_ERRORS] = {};
    Time last_packet_received; // undefined: no packet yet
};

// Shared (std::shared_ptr) between the client and the refreshes it posts, so a refresh that
// runs late never touches the client itself.
class SessionStatsSnapshot
{
  public:
    using Ptr = std::shared_ptr<SessionStatsSnapshot>;

    // Session thread: publish a completed set of values and wake the waiting callers.
    // ends_refresh: this is the queued refresh itself (posted by fetch()), which alone ends
    // it; a read on the session thread publishes too but leaves a queued refresh outstanding,
    // so that there is never more than one.
    void publish(const SessionStatsValues &values, const bool ends_refresh)
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            values_ = values;
            ++generation_;
            if (ends_refresh)
                queued_ = false;
        }
        published_.notify_all();
    }

    // Another thread: queue a refresh with post_refresh() unless one is already queued, wait
    // up to `timeout` for it to be published, then return the last published values.
    // post_refresh() must lead to publish() on the session thread; it is called with the
    // lock held, so it must only queue the work (asio post never runs it inline).
    // A caller that finds a refresh queued waits for that one, but never past the deadline
    // of the caller that queued it: once that has passed (a busy or stopped loop), callers
    // get the last published values at once, and no new refresh is queued while it is
    // outstanding.
    template <typename POST>
    SessionStatsValues fetch(POST &&post_refresh, const std::chrono::milliseconds timeout)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        const auto now = std::chrono::steady_clock::now();
        auto until = now + timeout;
        if (queued_)
        {
            if (now >= deadline_)
                return values_;
            if (deadline_ < until)
                until = deadline_;
        }
        else
        {
            post_refresh();
            queued_ = true;
            deadline_ = until;
        }
        const std::uint64_t want = generation_ + 1;
        published_.wait_until(lock, until, [&]()
                              { return generation_ >= want; });
        return values_;
    }

    // Any thread: the last published values, without a refresh.
    SessionStatsValues last() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return values_;
    }

  private:
    mutable std::mutex mutex_;
    std::condition_variable published_;
    SessionStatsValues values_;
    std::uint64_t generation_ = 0;
    bool queued_ = false;
    std::chrono::steady_clock::time_point deadline_; // of the caller that queued the refresh
};

} // namespace openvpn
