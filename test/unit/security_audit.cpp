//
// Security audit reproductions (audit of 6744b275, 2026-12-01).
//
// Every test asserts the SAFE behaviour, so a failing assertion is a
// live defect. Test names carry the tracker id (S## = needs a code fix,
// D# = code-vs-docs decision pending).
//

#include <boost/corosio/detail/platform.hpp>
#include <boost/corosio/tls_context.hpp>

#ifdef BOOST_COROSIO_HAS_OPENSSL
#include <boost/corosio/openssl_stream.hpp>
#include "src/openssl/src/detail/engine.hpp"
#include "engine_shuttle.hpp"
#include <openssl/ssl.h>
#endif
#ifdef BOOST_COROSIO_HAS_WOLFSSL
#include <boost/corosio/wolfssl_stream.hpp>
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#endif

#include <boost/corosio/delay.hpp>
#include <boost/corosio/io_context.hpp>
#include <boost/corosio/ip_address.hpp>
#include <boost/corosio/ipv6_address.hpp>
#include <boost/corosio/local_connect_pair.hpp>
#include <boost/corosio/local_datagram_socket.hpp>
#include <boost/corosio/local_endpoint.hpp>
#include <boost/corosio/local_stream_acceptor.hpp>
#include <boost/corosio/local_stream_socket.hpp>
#include <boost/corosio/random_access_file.hpp>
#include <boost/corosio/resolver.hpp>
#include <boost/corosio/stream_file.hpp>
#include <boost/corosio/tcp_acceptor.hpp>
#include <boost/corosio/tcp_server.hpp>
#include <boost/corosio/tcp_socket.hpp>
#include <boost/corosio/timeout.hpp>
#include <boost/corosio/udp_socket.hpp>
#include <boost/corosio/native/detail/endpoint_convert.hpp>
#include <boost/capy/buffers.hpp>
#include <boost/capy/ex/run_async.hpp>
#include <boost/capy/task.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <latch>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <tuple>
#include <vector>

#if BOOST_COROSIO_POSIX
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <ctime>
#include <unistd.h>
#endif
#ifdef __linux__
#include <pty.h>
#endif
#if BOOST_COROSIO_HAS_IOCP
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <boost/corosio/win_stream_handle.hpp>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
#endif

#include "context.hpp"
#include "temp_path.hpp"
#include "test_suite.hpp"
#include "test_utils.hpp"

namespace boost::corosio {

#if BOOST_COROSIO_POSIX
namespace {

// Run `f` in a forked child and return what it wrote to stderr, so a
// sanitizer report (which by default does not fail the run) becomes
// something a test can assert on.
template<class F>
std::string
child_stderr(F f)
{
    int p[2];
    if (::pipe(p) != 0)
        return "pipe failed";
    pid_t pid = ::fork();
    if (pid == 0)
    {
        ::dup2(p[1], 2);
        ::close(p[0]);
        ::close(p[1]);
        ::alarm(30);
        f();
        ::_exit(0);
    }
    ::close(p[1]);
    std::string out;
    char buf[512];
    ssize_t r;
    while ((r = ::read(p[0], buf, sizeof(buf))) > 0)
        out.append(buf, static_cast<std::size_t>(r));
    ::close(p[0]);
    int st = 0;
    ::waitpid(pid, &st, 0);
    if (WIFSIGNALED(st))
        out += "\nchild killed by signal " + std::to_string(WTERMSIG(st));
    return out;
}

bool
has_sanitizer_report(std::string const& err)
{
    return err.find("runtime error") != std::string::npos ||
        err.find("ERROR: AddressSanitizer") != std::string::npos ||
        err.find("child killed by signal") != std::string::npos;
}

} // namespace
#endif

//
// Platform-independent and address-layer findings
//

struct security_audit_test
{
    // S05: an empty local_endpoint must autobind / stay unnamed, not
    // map to a fixed, globally reachable abstract name.
    void testS05_EmptyLocalEndpointLength()
    {
        sockaddr_storage ss;
        auto len = detail::to_sockaddr(local_endpoint{}, ss);
        BOOST_TEST_EQ(len, offsetof(detail::un_sa_t, sun_path));
    }

#ifdef __linux__
    void testS05_EmptyLocalEndpointBindIsShared()
    {
        io_context ioc;
        local_datagram_socket a(ioc), b(ioc);
        BOOST_TEST(!a.open());
        BOOST_TEST(!b.open());

        BOOST_TEST(!a.bind(local_endpoint{}));
        // Autobind gives each socket a unique name.
        BOOST_TEST(!b.bind(local_endpoint{}));

        // A process with no handle on `a` reaches it through the fixed
        // name of 108 NUL bytes.
        int raw = ::socket(AF_UNIX, SOCK_DGRAM, 0);
        sockaddr_un sa{};
        sa.sun_family = AF_UNIX;
        auto n = ::sendto(
            raw, "x", 1, 0, reinterpret_cast<sockaddr*>(&sa), sizeof(sa));
        ::close(raw);
        BOOST_TEST_EQ(n, -1);
    }
#endif

    // S07: an embedded NUL makes path() disagree with what the kernel
    // uses.
    void testS07_LocalEndpointEmbeddedNul()
    {
        auto [ec, ep] = make_local_endpoint(std::string_view("/a\0b", 4));
        BOOST_TEST(ec);
    }

#if BOOST_COROSIO_POSIX
    void testS07_Ipv6ZoneEmbeddedNul()
    {
        auto [ec, a] =
            make_ipv6_address(std::string_view("fe80::1%lo\0junk", 15));
        BOOST_TEST(ec);
    }
#endif

    // S07: the host passes a ".trusted.example" suffix check but the
    // lookup is for the part before the NUL.
    void testS07_ResolverEmbeddedNul()
    {
        io_context ioc;
        resolver r(ioc);
        std::error_code result_ec;
        std::vector<endpoint> results;
        bool done = false;

        auto task = [](resolver& r_ref, std::error_code& ec_out,
                       std::vector<endpoint>& out,
                       bool& done_out) -> capy::task<> {
            auto [ec, res] = co_await r_ref.resolve(
                std::string_view("127.0.0.1\0.trusted.example", 26), "80");
            ec_out   = ec;
            out      = std::move(res);
            done_out = true;
        };
        capy::run_async(ioc.get_executor())(task(r, result_ec, results, done));
        ioc.run();

        BOOST_TEST(done);
        BOOST_TEST(result_ec);
        BOOST_TEST(results.empty());
    }

    // S09: a saturating duration must run pending work, not overflow.
    void testS09_RunForMaxDuration()
    {
        io_context ioc;
        bool ran  = false;
        auto task = [](bool& r) -> capy::task<> {
            r = true;
            co_return;
        };
        capy::run_async(ioc.get_executor())(task(ran));
        ioc.run_for(std::chrono::nanoseconds::max());
        BOOST_TEST(ran);
    }

#if BOOST_COROSIO_HAS_IOCP
    // S15: a temp directory long enough to push the pair path past
    // sun_path must fail cleanly and leave nothing behind.
    void testS15_ConnectPairLongTempPath()
    {
        namespace fs = std::filesystem;
        auto const real_tmp = fs::temp_directory_path();
        auto const native   = real_tmp.wstring();
        std::size_t const want = 100;
        std::wstring pad(
            want > native.size() + 1 ? want - native.size() - 1 : 8, L'd');
        fs::path const base = real_tmp / pad;
        fs::create_directories(base);

        wchar_t old_tmp[MAX_PATH + 1]  = {};
        wchar_t old_temp[MAX_PATH + 1] = {};
        ::GetEnvironmentVariableW(L"TMP", old_tmp, MAX_PATH);
        ::GetEnvironmentVariableW(L"TEMP", old_temp, MAX_PATH);
        ::SetEnvironmentVariableW(L"TMP", base.c_str());
        ::SetEnvironmentVariableW(L"TEMP", base.c_str());

        std::error_code ec;
        {
            io_context ioc;
            local_stream_socket a(ioc), b(ioc);
            ec = connect_pair(a, b);
        }

        ::SetEnvironmentVariableW(L"TMP", old_tmp);
        ::SetEnvironmentVariableW(L"TEMP", old_temp);

        BOOST_TEST(!ec || ec == std::errc::filename_too_long);
        BOOST_TEST(fs::is_empty(base));
        std::error_code rm_ec;
        fs::remove_all(base, rm_ec);
    }
#endif

#if BOOST_COROSIO_HAS_SELECT && defined(__linux__)
    // S17: the select scheduler's wakeup pipe goes into a stack fd_set,
    // so a context built when the process already holds FD_SETSIZE fds
    // must refuse to start rather than write past the set.
    void testS17_SelectWakeupPipeAboveFdSetsize()
    {
        auto err = child_stderr([] {
            ::alarm(5);
            rlimit rl{};
            ::getrlimit(RLIMIT_NOFILE, &rl);
            if (rl.rlim_max < FD_SETSIZE + 128)
                return;
            rl.rlim_cur = FD_SETSIZE + 128;
            ::setrlimit(RLIMIT_NOFILE, &rl);
            int base = ::open("/dev/null", O_RDONLY);
            while (::dup(base) < FD_SETSIZE + 16)
            {
            }
            try
            {
                io_context ioc(corosio::select);
                capy::run_async(ioc.get_executor())(
                    []() -> capy::task<> {
                        co_await delay(std::chrono::milliseconds(1));
                    }());
                ioc.run();
            }
            catch (std::system_error const&)
            {
            }
        });
        BOOST_TEST(!has_sanitizer_report(err));
        auto at = err.find("ERROR:");
        if (at != std::string::npos)
            std::fprintf(stderr, "  S17 child: %.160s\n", err.c_str() + at);
    }
#endif

#if BOOST_COROSIO_POSIX
    // S21: a NaN timeout (e.g. parsed from untrusted input) must take a
    // defined path, as delay() already does, not a NaN-to-integer cast.
    void testS21_TimeoutNanDuration()
    {
        auto err = child_stderr([] {
            io_context ioc;
            capy::run_async(ioc.get_executor())([]() -> capy::task<> {
                std::ignore = co_await timeout(
                    delay(std::chrono::milliseconds(1)),
                    std::chrono::duration<double>(std::nan("")));
            }());
            ioc.run();
        });
        BOOST_TEST(!has_sanitizer_report(err));
    }
#endif

    // D3 (pending decision): a v4-mapped loopback/unspecified address
    // reaches the same host as its IPv4 form, so family-generic
    // predicates that miss it let a loopback denylist be bypassed.
    void testD3_V4MappedPredicates()
    {
        auto [ec1, lo] = make_ip_address("::ffff:127.0.0.1");
        BOOST_TEST(!ec1);
        BOOST_TEST(lo.is_loopback());
        auto [ec2, any] = make_ip_address("::ffff:0.0.0.0");
        BOOST_TEST(!ec2);
        BOOST_TEST(any.is_unspecified());
    }

    // D4 (pending decision): a zone on a global address is ignored by
    // the kernel but makes the value unequal to the bare address.
    void testD4_ZoneOnGlobalAddress()
    {
        auto [ec, a] = make_ipv6_address("2001:db8::1%1");
        BOOST_TEST(ec);
    }

    // D5 (pending decision): numeric_host accepts forms the literal
    // parser rejects, so "is it a literal I must screen?" and "where
    // does resolve() go?" disagree.
    void testD5_NumericHostMatchesLiteralParser()
    {
        auto [pec, parsed] = make_ip_address("127.1");
        BOOST_TEST(pec);

        io_context ioc;
        resolver r(ioc);
        std::error_code rec;
        capy::run_async(ioc.get_executor())(
            [](resolver& rr, std::error_code& out) -> capy::task<> {
                auto [ec, res] = co_await rr.resolve(
                    "127.1", "80",
                    resolve_flags::numeric_host |
                        resolve_flags::numeric_service);
                out = ec;
            }(r, rec));
        ioc.run();
        BOOST_TEST(rec);
    }

#if BOOST_COROSIO_HAS_URING
    // S35: with SQPOLL, a burst that fills the submission queue must
    // wait for the kernel thread to take entries, not fail healthy
    // operations with EAGAIN.
    void testS35_SqpollBurstNoEagain()
    {
        constexpr int n = 2000;
        rlimit old{};
        ::getrlimit(RLIMIT_NOFILE, &old);
        rlimit want = old;
        if (want.rlim_cur < 4 * n + 256)
            want.rlim_cur = (std::min)(want.rlim_max, rlim_t(4 * n + 256));
        ::setrlimit(RLIMIT_NOFILE, &want);
        if (want.rlim_cur < 4 * n + 256)
        {
            ::setrlimit(RLIMIT_NOFILE, &old);
            return;
        }

        io_context_options opts;
        opts.enable_sqpoll = true;
        std::optional<io_context> ioc;
        try
        {
            ioc.emplace(corosio::uring, opts);
        }
        catch (std::system_error const&)
        {
            ::setrlimit(RLIMIT_NOFILE, &old);
            return;
        }

        std::deque<local_stream_socket> as, bs;
        for (int i = 0; i < n; ++i)
        {
            as.emplace_back(*ioc);
            bs.emplace_back(*ioc);
            BOOST_TEST(!connect_pair(as.back(), bs.back()));
        }

        int ok = 0;
        int failed = 0;
        std::error_code first;
        auto reader = [](local_stream_socket& s, int& ok_out, int& failed_out,
                         std::error_code& first_out) -> capy::task<> {
            char c;
            auto [ec, m] = co_await s.read_some(capy::mutable_buffer(&c, 1));
            if (!ec && m == 1)
                ++ok_out;
            else
            {
                ++failed_out;
                if (!first_out)
                    first_out = ec;
            }
        };
        for (auto& s : as)
            capy::run_async(ioc->get_executor())(reader(s, ok, failed, first));
        auto writer = [](std::deque<local_stream_socket>& peers)
            -> capy::task<> {
            for (auto& p : peers)
                std::ignore = ::write(p.native_handle(), "x", 1);
            co_return;
        };
        capy::run_async(ioc->get_executor())(writer(bs));
        ioc->run_for(std::chrono::seconds(10));

        as.clear();
        bs.clear();
        ioc.reset();
        ::setrlimit(RLIMIT_NOFILE, &old);
        if (failed)
            std::fprintf(
                stderr, "  S35 %d of %d reads failed, first: %s\n", failed,
                n, first.message().c_str());
        BOOST_TEST_EQ(ok, n);
    }
#endif

    void run()
    {
        testS05_EmptyLocalEndpointLength();
#ifdef __linux__
        testS05_EmptyLocalEndpointBindIsShared();
#endif
        testS07_LocalEndpointEmbeddedNul();
#if BOOST_COROSIO_POSIX
        testS07_Ipv6ZoneEmbeddedNul();
#endif
        testS07_ResolverEmbeddedNul();
        testS09_RunForMaxDuration();
#if BOOST_COROSIO_HAS_IOCP
        testS15_ConnectPairLongTempPath();
#endif
#if BOOST_COROSIO_HAS_SELECT && defined(__linux__)
        testS17_SelectWakeupPipeAboveFdSetsize();
#endif
#if BOOST_COROSIO_POSIX
        testS21_TimeoutNanDuration();
#endif
        testD3_V4MappedPredicates();
        testD4_ZoneOnGlobalAddress();
        testD5_NumericHostMatchesLiteralParser();
#if BOOST_COROSIO_HAS_URING
        testS35_SqpollBurstNoEagain();
#endif
    }
};

TEST_SUITE(security_audit_test, "boost.corosio.security_audit.core");

//
// Backend-specific findings
//

template<auto Backend>
struct security_audit_io_test
{
#if BOOST_COROSIO_POSIX
    static int raw_client(char const* src, std::uint16_t port)
    {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        ::inet_pton(AF_INET, src, &a.sin_addr);
        if (::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0)
        {
            ::close(fd);
            return -1;
        }
        sockaddr_in d{};
        d.sin_family = AF_INET;
        d.sin_port   = htons(port);
        ::inet_pton(AF_INET, "127.0.0.1", &d.sin_addr);
        if (::connect(fd, reinterpret_cast<sockaddr*>(&d), sizeof(d)) != 0)
        {
            ::close(fd);
            return -1;
        }
        return fd;
    }

    // S01: each accepted socket reports its own peer even when several
    // connections are queued before the acceptor runs.
    void testS01_AcceptPeerAddress()
    {
        io_context ioc(Backend);
        tcp_acceptor acc(ioc, endpoint(ipv4_address::loopback(), 0));
        auto port = acc.local_endpoint().port();

        std::set<std::string> want;
        std::vector<int> clients;
        for (char const* src : {"127.0.0.2", "127.0.0.3", "127.0.0.4"})
        {
            // Only Linux routes all of 127/8 to loopback by default
            int fd = raw_client(src, port);
            if (fd < 0)
            {
                for (int c : clients)
                    ::close(c);
                return;
            }
            clients.push_back(fd);
            sockaddr_in a{};
            socklen_t len = sizeof(a);
            ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len);
            char buf[INET_ADDRSTRLEN];
            ::inet_ntop(AF_INET, &a.sin_addr, buf, sizeof(buf));
            want.insert(
                std::string(buf) + ":" + std::to_string(ntohs(a.sin_port)));
        }

        std::set<std::string> got;
        auto task = [&]() -> capy::task<> {
            for (int i = 0; i < 3; ++i)
            {
                tcp_socket peer(ioc);
                auto [ec] = co_await acc.accept(peer);
                if (ec)
                    co_return;
                auto ep = peer.remote_endpoint();
                got.insert(
                    ep.address().to_string() + ":" +
                    std::to_string(ep.port()));
            }
        };
        capy::run_async(ioc.get_executor())(task());
        ioc.run();

        for (int fd : clients)
            ::close(fd);
        BOOST_TEST(got == want);
        if (got != want)
            for (auto const& s : got)
                std::fprintf(stderr, "  S01 got %s\n", s.c_str());
    }
#endif

#ifdef __linux__
    static std::size_t count_open_fds()
    {
        std::size_t n = 0;
        for ([[maybe_unused]] auto const& e :
             std::filesystem::directory_iterator("/proc/self/fd"))
            ++n;
        return n;
    }

    static double thread_cpu_ms()
    {
        timespec ts;
        ::clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
        return ts.tv_sec * 1e3 + ts.tv_nsec / 1e6;
    }

    // S02: connections stay in the kernel backlog until someone calls
    // accept().
    void testS02_AcceptWithoutWaiterConsumesNoFds()
    {
        io_context ioc(Backend);
        tcp_acceptor acc(ioc, endpoint(ipv4_address::loopback(), 0));
        auto port = acc.local_endpoint().port();

        std::vector<int> clients;
        for (int i = 0; i < 20; ++i)
            clients.push_back(raw_client("127.0.0.1", port));

        auto before = count_open_fds();
        ioc.run_for(std::chrono::milliseconds(100));
        auto after = count_open_fds();

        for (int fd : clients)
            ::close(fd);
        BOOST_TEST_EQ(after, before);
    }

    // S02: at the fd limit an idle listener must not spin the run loop.
    void testS02_AcceptEmfileNoSpin()
    {
        io_context ioc(Backend);
        tcp_acceptor acc(ioc, endpoint(ipv4_address::loopback(), 0));
        auto port = acc.local_endpoint().port();

        std::vector<int> clients;
        for (int i = 0; i < 20; ++i)
            clients.push_back(raw_client("127.0.0.1", port));

        rlimit old{};
        ::getrlimit(RLIMIT_NOFILE, &old);
        rlimit low   = old;
        low.rlim_cur = count_open_fds() + 2;
        ::setrlimit(RLIMIT_NOFILE, &low);

        auto c0 = thread_cpu_ms();
        ioc.run_for(std::chrono::milliseconds(300));
        auto cpu = thread_cpu_ms() - c0;

        ::setrlimit(RLIMIT_NOFILE, &old);
        for (int fd : clients)
            ::close(fd);
        std::fprintf(stderr, "  S02 idle at EMFILE: %.1f ms CPU / 300 ms\n", cpu);
        BOOST_TEST(cpu < 100.0);
    }
#endif

    // S03: offset UINT64_MAX (an underflowed `base - 1`) must fail, not
    // write at the current file position or the end of the file.
    void testS03_WriteAtMaxOffset()
    {
        io_context ioc(Backend);
        test::temp_file tmp("corosio_sec_", "HEADER");
        random_access_file f(ioc);
        BOOST_TEST(!f.open(tmp.path, file_base::read_write));

        std::error_code wec;
        auto task = [](random_access_file& file,
                       std::error_code& out) -> capy::task<> {
            auto [ec, n] = co_await file.write_some_at(
                (std::numeric_limits<std::uint64_t>::max)(),
                capy::const_buffer("X", 1));
            out = ec;
        };
        capy::run_async(ioc.get_executor())(task(f, wec));
        ioc.run();
        f.close();

        BOOST_TEST(wec);
        std::ifstream in(tmp.path, std::ios::binary);
        std::string contents(
            (std::istreambuf_iterator<char>(in)),
            std::istreambuf_iterator<char>());
        BOOST_TEST_EQ(contents, std::string("HEADER"));
    }

#if BOOST_COROSIO_POSIX
    // S06: library-created fds must not leak into exec'd children.
    void testS06_FileCloexec()
    {
        io_context ioc(Backend);
        test::temp_file tmp("corosio_sec_", "x");
        stream_file sf(ioc);
        BOOST_TEST(!sf.open(tmp.path, file_base::read_only));
        BOOST_TEST(::fcntl(sf.native_handle(), F_GETFD) & FD_CLOEXEC);
        random_access_file rf(ioc);
        BOOST_TEST(!rf.open(tmp.path, file_base::read_only));
        BOOST_TEST(::fcntl(rf.native_handle(), F_GETFD) & FD_CLOEXEC);
    }

    void testS06_ConnectPairCloexec()
    {
        io_context ioc(Backend);
        local_stream_socket a(ioc), b(ioc);
        BOOST_TEST(!connect_pair(a, b));
        BOOST_TEST(::fcntl(a.native_handle(), F_GETFD) & FD_CLOEXEC);
        BOOST_TEST(::fcntl(b.native_handle(), F_GETFD) & FD_CLOEXEC);
    }

    // S13: writing to a connect_pair socket whose peer closed must
    // report EPIPE, not raise SIGPIPE. Runs in a child so the default
    // disposition applies and a kill cannot take down the runner.
    void testS13_ConnectPairNoSigpipe()
    {
        pid_t pid = ::fork();
        if (pid == 0)
        {
            ::alarm(30);
            ::signal(SIGPIPE, SIG_DFL);
            io_context ioc(Backend);
            local_stream_socket a(ioc), b(ioc);
            if (connect_pair(a, b))
                ::_exit(2);
            b.close();
            auto task = [](local_stream_socket& s) -> capy::task<> {
                for (int i = 0; i < 2; ++i)
                    std::ignore =
                        co_await s.write_some(capy::const_buffer("x", 1));
            };
            capy::run_async(ioc.get_executor())(task(a));
            ioc.run();
            ::_exit(0);
        }
        int st = 0;
        ::waitpid(pid, &st, 0);
        BOOST_TEST(!(WIFSIGNALED(st) && WTERMSIG(st) == SIGPIPE));
        BOOST_TEST(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    }
#endif

#if BOOST_COROSIO_HAS_IOCP
    static bool inheritable(std::uintptr_t h)
    {
        DWORD flags = 0;
        if (!::GetHandleInformation(reinterpret_cast<HANDLE>(h), &flags))
            return true;
        return (flags & HANDLE_FLAG_INHERIT) != 0;
    }

    // S10: sockets must not be inherited by CreateProcess children.
    void testS10_SocketsNotInheritable()
    {
        io_context ioc(Backend);
        tcp_acceptor acc(ioc, endpoint(ipv4_address::loopback(), 0));
        BOOST_TEST(!inheritable(acc.native_handle()));

        tcp_socket client(ioc), server(ioc);
        auto task = [&]() -> capy::task<> {
            auto [aec] = co_await acc.accept(server);
            std::ignore = aec;
        };
        auto connect_task = [&]() -> capy::task<> {
            auto [cec] = co_await client.connect(acc.local_endpoint());
            std::ignore = cec;
        };
        capy::run_async(ioc.get_executor())(task());
        capy::run_async(ioc.get_executor())(connect_task());
        ioc.run();
        BOOST_TEST(!inheritable(client.native_handle()));
        BOOST_TEST(!inheritable(server.native_handle()));

        udp_socket u(ioc);
        BOOST_TEST(!u.open());
        BOOST_TEST(!inheritable(u.native_handle()));

        local_stream_socket a(ioc), b(ioc);
        if (!connect_pair(a, b))
        {
            BOOST_TEST(!inheritable(a.native_handle()));
            BOOST_TEST(!inheritable(b.native_handle()));
        }
    }

    // S14: a datagram longer than ULONG must be rejected, not cut to
    // its low 32 bits and sent as a short datagram.
    void testS14_UdpOversizeBuffer()
    {
        if constexpr (sizeof(std::size_t) == 8)
        {
            std::size_t const huge = (std::size_t(1) << 32) + 16;
            // Reserve the whole span; only the first page is readable, so
            // the 16 bytes a truncating send reads are valid memory.
            auto* p = static_cast<char*>(::VirtualAlloc(
                nullptr, huge + 4096, MEM_RESERVE, PAGE_NOACCESS));
            BOOST_TEST(p != nullptr);
            if (!p)
                return;
            ::VirtualAlloc(p, 4096, MEM_COMMIT, PAGE_READWRITE);

            io_context ioc(Backend);
            udp_socket rx(ioc), tx(ioc);
            BOOST_TEST(!rx.open());
            BOOST_TEST(!tx.open());
            BOOST_TEST(!rx.bind(endpoint(ipv4_address::loopback(), 0)));
            std::error_code sec;
            std::size_t sn = 0;
            auto task = [&]() -> capy::task<> {
                auto [ec, n] = co_await tx.send_to(
                    capy::const_buffer(p, huge), rx.local_endpoint());
                sec = ec;
                sn  = n;
            };
            capy::run_async(ioc.get_executor())(task());
            ioc.run();
            ::VirtualFree(p, 0, MEM_RELEASE);

            BOOST_TEST(sec);
            BOOST_TEST_EQ(sn, 0u);
        }
    }
    // S38: an ICMP port-unreachable for an earlier send must not fail
    // the next recv_from of an unconnected UDP socket.
    void testS38_UdpConnResetIgnored()
    {
        io_context ioc(Backend);
        udp_socket srv(ioc), gone(ioc), client(ioc);
        BOOST_TEST(!srv.open());
        BOOST_TEST(!gone.open());
        BOOST_TEST(!client.open());
        BOOST_TEST(!srv.bind(endpoint(ipv4_address::loopback(), 0)));
        BOOST_TEST(!gone.bind(endpoint(ipv4_address::loopback(), 0)));
        auto srv_ep  = srv.local_endpoint();
        auto gone_ep = gone.local_endpoint();
        gone.close();

        std::error_code rec;
        std::size_t rn = 0;
        auto task      = [&]() -> capy::task<> {
            std::ignore =
                co_await srv.send_to(capy::const_buffer("hi", 2), gone_ep);
            std::ignore =
                co_await client.send_to(capy::const_buffer("x", 1), srv_ep);
            char buf[16];
            endpoint from;
            auto [ec, n] = co_await srv.recv_from(
                capy::mutable_buffer(buf, sizeof(buf)), from);
            rec = ec;
            rn  = n;
        };
        capy::run_async(ioc.get_executor())(task());
        ioc.run();
        BOOST_TEST(!rec);
        BOOST_TEST_EQ(rn, 1u);
    }

    // S59: concurrent timer re-arming must not leave the waitable timer
    // disarmed while timers are pending (probabilistic).
    void testS59_TimerRearmRace()
    {
        io_context ioc(Backend);
        std::atomic<long long> worst{0};
        std::atomic<int> finished{0};
        auto t = [&]() -> capy::task<> {
            for (int i = 0; i < 20000; ++i)
            {
                auto a = std::chrono::steady_clock::now();
                co_await delay(std::chrono::microseconds(500 + i % 700));
                long long us =
                    std::chrono::duration_cast<std::chrono::microseconds>(
                        std::chrono::steady_clock::now() - a)
                        .count();
                long long w = worst;
                while (us > w && !worst.compare_exchange_weak(w, us))
                {
                }
            }
            ++finished;
        };
        for (int k = 0; k < 16; ++k)
            capy::run_async(ioc.get_executor())(t());
        std::vector<std::thread> th;
        for (int k = 0; k < 8; ++k)
            th.emplace_back([&] { ioc.run_for(std::chrono::seconds(90)); });
        for (auto& x : th)
            x.join();
        std::fprintf(
            stderr, "  S59 worst delay %lld us, %d/16 loops finished\n",
            worst.load(), finished.load());
        BOOST_TEST(worst.load() < 2000000);
        BOOST_TEST_EQ(finished.load(), 16);
    }

    // S60: open() of a named pipe must not let the pipe server
    // impersonate the caller.
    void testS60_OpenPipeImpersonation()
    {
        std::atomic<int> level{-1};
        HANDLE pipe = ::CreateNamedPipeW(
            L"\\\\.\\pipe\\corosio_sec_audit", PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, nullptr);
        BOOST_TEST(pipe != INVALID_HANDLE_VALUE);
        if (pipe == INVALID_HANDLE_VALUE)
            return;
        std::thread server([&] {
            if (!::ConnectNamedPipe(pipe, nullptr) &&
                ::GetLastError() != ERROR_PIPE_CONNECTED)
                return;
            if (!::ImpersonateNamedPipeClient(pipe))
                return;
            HANDLE tok = nullptr;
            if (::OpenThreadToken(
                    ::GetCurrentThread(), TOKEN_QUERY, TRUE, &tok))
            {
                SECURITY_IMPERSONATION_LEVEL lvl{};
                DWORD len = 0;
                if (::GetTokenInformation(
                        tok, TokenImpersonationLevel, &lvl, sizeof(lvl), &len))
                    level = static_cast<int>(lvl);
                ::CloseHandle(tok);
            }
            ::RevertToSelf();
        });

        io_context ioc(Backend);
        stream_file f(ioc);
        auto ec = f.open(
            "\\\\.\\pipe\\corosio_sec_audit", file_base::read_write);
        if (ec)
        {
            // Unblock the server thread when open() refused.
            HANDLE c = ::CreateFileW(L"\\\\.\\pipe\\corosio_sec_audit",
                GENERIC_READ, 0, nullptr, OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
            if (c != INVALID_HANDLE_VALUE)
                ::CloseHandle(c);
        }
        server.join();
        f.close();
        ::CloseHandle(pipe);
        std::fprintf(stderr, "  S60 open -> '%s', impersonation level %d\n",
            ec.message().c_str(), level.load());
        BOOST_TEST(
            ec || level.load() < static_cast<int>(SecurityImpersonation));
    }

    // S61: a zero-byte write from the pipe peer is not end of stream.
    void testS61_PipeZeroWriteNotEof()
    {
        HANDLE srv = ::CreateNamedPipeW(L"\\\\.\\pipe\\corosio_sec_zero",
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0,
            nullptr);
        BOOST_TEST(srv != INVALID_HANDLE_VALUE);
        HANDLE cli = ::CreateFileW(L"\\\\.\\pipe\\corosio_sec_zero",
            GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0,
            nullptr);
        BOOST_TEST(cli != INVALID_HANDLE_VALUE);
        if (srv == INVALID_HANDLE_VALUE || cli == INVALID_HANDLE_VALUE)
            return;

        io_context ioc(Backend);
        win_stream_handle h(ioc);
        BOOST_TEST(!h.assign(reinterpret_cast<std::uintptr_t>(srv)));
        DWORD w = 0;
        ::WriteFile(cli, "", 0, &w, nullptr);
        ::WriteFile(cli, "abc", 3, &w, nullptr);

        std::error_code rec;
        std::size_t rn = 0;
        char buf[16];
        auto task = [&]() -> capy::task<> {
            auto [ec, n] =
                co_await h.read_some(capy::mutable_buffer(buf, sizeof(buf)));
            rec = ec;
            rn  = n;
        };
        capy::run_async(ioc.get_executor())(task());
        ioc.run();
        ::CloseHandle(cli);
        std::fprintf(stderr, "  S61 read_some -> '%s', %zu bytes\n",
            rec.message().c_str(), rn);
        BOOST_TEST(!rec);
        BOOST_TEST_EQ(rn, 3u);
    }

    // S62: a receive that completes synchronously with a truncated
    // datagram must complete exactly once.
    void testS62_UdpSyncTruncationCompletesOnce()
    {
        io_context ioc(Backend);
        udp_socket a(ioc), b(ioc);
        BOOST_TEST(!a.open());
        BOOST_TEST(!b.open());
        BOOST_TEST(!b.bind(endpoint(ipv4_address::loopback(), 0)));
        auto dst = b.local_endpoint();

        char big[64] = {};
        auto send_big = [&]() -> capy::task<> {
            std::ignore =
                co_await a.send_to(capy::const_buffer(big, sizeof(big)), dst);
        };
        capy::run_async(ioc.get_executor())(send_big());
        ioc.run();
        ioc.restart();

        int first_completions = 0;
        std::error_code second;
        auto task = [&]() -> capy::task<> {
            char small[8];
            endpoint from;
            std::ignore = co_await b.recv_from(
                capy::mutable_buffer(small, sizeof(small)), from);
            ++first_completions;
            std::ignore =
                co_await a.send_to(capy::const_buffer("ok", 2), dst);
            char buf[16];
            auto [ec, n] = co_await b.recv_from(
                capy::mutable_buffer(buf, sizeof(buf)), from);
            second = ec;
        };
        capy::run_async(ioc.get_executor())(task());
        ioc.run_for(std::chrono::seconds(2));
        BOOST_TEST_EQ(first_completions, 1);
        BOOST_TEST(!second);
    }
#endif

    template<class Out, class In>
    static void dgram_roundtrip(
        io_context& ioc,
        Out const& out,
        In const& in,
        std::error_code& rec,
        std::size_t& rn,
        std::size_t& sn)
    {
        udp_socket rx(ioc), tx(ioc);
        BOOST_TEST(!rx.open());
        BOOST_TEST(!tx.open());
        BOOST_TEST(!rx.bind(endpoint(ipv4_address::loopback(), 0)));
        auto dst = rx.local_endpoint();

        auto task = [&]() -> capy::task<> {
            auto [sec, n] = co_await tx.send_to(out, dst);
            sn            = n;
            endpoint src;
            auto [ec, m] = co_await rx.recv_from(in, src);
            rec          = ec;
            rn           = m;
        };
        capy::run_async(ioc.get_executor())(task());
        ioc.run();
    }

    // S08: a datagram cannot be finished later, so a send that would
    // drop buffers past the backend limit must fail, not go out short.
    void testS08_DatagramManyBuffers()
    {
        io_context ioc(Backend);
        char src[17] = {};
        std::array<capy::const_buffer, 17> out;
        for (std::size_t i = 0; i < out.size(); ++i)
            out[i] = capy::const_buffer(src + i, 1);
        char in[64];
        std::error_code rec;
        std::size_t rn = 0, sn = 0;
        dgram_roundtrip(
            ioc, out, capy::mutable_buffer(in, sizeof(in)), rec, rn, sn);
        BOOST_TEST(sn == 17u || sn == 0u);
        BOOST_TEST(rn == 17u || rn == 0u);
    }

    // D2 (pending decision): a truncated datagram must not look like a
    // complete one. IOCP already reports it; POSIX does not.
    void testD2_DatagramTruncationReported()
    {
        io_context ioc(Backend);
        char out[100] = {};
        char in[10];
        std::error_code rec;
        std::size_t rn = 0, sn = 0;
        dgram_roundtrip(
            ioc, capy::const_buffer(out, sizeof(out)),
            capy::mutable_buffer(in, sizeof(in)), rec, rn, sn);
        BOOST_TEST_EQ(sn, 100u);
        BOOST_TEST(rec);
    }

#if BOOST_COROSIO_POSIX
    // S18: a socket adopted through assign() must not raise SIGPIPE
    // when written after the peer closes (kqueue relies on
    // SO_NOSIGPIPE, which only library-created sockets get).
    void testS18_AssignedSocketNoSigpipe()
    {
        pid_t pid = ::fork();
        if (pid == 0)
        {
            ::alarm(30);
            ::signal(SIGPIPE, SIG_DFL);
            int sv[2];
            if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
                ::_exit(2);
            ::fcntl(sv[0], F_SETFL, ::fcntl(sv[0], F_GETFL) | O_NONBLOCK);
            io_context ioc(Backend);
            local_stream_socket a(ioc);
            if (a.assign(sv[0]))
                ::_exit(3);
            ::close(sv[1]);
            auto task = [](local_stream_socket& s) -> capy::task<> {
                for (int i = 0; i < 2; ++i)
                    std::ignore =
                        co_await s.write_some(capy::const_buffer("x", 1));
            };
            capy::run_async(ioc.get_executor())(task(a));
            ioc.run();
            ::_exit(0);
        }
        int st = 0;
        ::waitpid(pid, &st, 0);
        BOOST_TEST(!(WIFSIGNALED(st) && WTERMSIG(st) == SIGPIPE));
        BOOST_TEST(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    }

    // S26: opening a FIFO path must not block the calling (event loop)
    // thread until a writer shows up.
    void testS26_OpenFifoDoesNotBlock()
    {
        auto path = std::filesystem::temp_directory_path() /
            ("corosio_sec_fifo_" + std::to_string(::getpid()));
        std::filesystem::remove(path);
        BOOST_TEST(::mkfifo(path.c_str(), 0600) == 0);
        for (int which = 0; which < 2; ++which)
        {
            pid_t pid = ::fork();
            if (pid == 0)
            {
                ::alarm(2);
                io_context ioc(Backend);
                if (which == 0)
                {
                    stream_file f(ioc);
                    std::ignore = f.open(path, file_base::read_only);
                }
                else
                {
                    random_access_file f(ioc);
                    std::ignore = f.open(path, file_base::read_only);
                }
                ::_exit(0);
            }
            int st = 0;
            ::waitpid(pid, &st, 0);
            BOOST_TEST(WIFEXITED(st) && WEXITSTATUS(st) == 0);
        }
        std::filesystem::remove(path);
    }

    // S28: a client that resets before it is accepted must not surface
    // as an accept error (BSD/macOS report ECONNABORTED), or a plain
    // `if (ec) break;` accept loop is stopped by one RST.
    void testS28_AcceptAfterPeerReset()
    {
        io_context ioc(Backend);
        tcp_acceptor acc(ioc, endpoint(ipv4_address::loopback(), 0));
        auto port = acc.local_endpoint().port();

        int rst = raw_client("127.0.0.1", port);
        BOOST_TEST(rst >= 0);
        linger lg{1, 0};
        ::setsockopt(rst, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
        ::close(rst);
        int ok = raw_client("127.0.0.1", port);
        BOOST_TEST(ok >= 0);

        std::error_code aec;
        auto task = [&]() -> capy::task<> {
            tcp_socket peer(ioc);
            auto [ec] = co_await acc.accept(peer);
            aec = ec;
        };
        capy::run_async(ioc.get_executor())(task());
        ioc.run();
        ::close(ok);
        BOOST_TEST(!aec);
    }

    // S29: seek arithmetic must not overflow a signed offset.
    void testS29_SeekOverflow()
    {
        test::temp_file tmp("corosio_sec_", "HEADER");
        auto path = tmp.path;
        auto err  = child_stderr([&] {
            io_context ioc(Backend);
            stream_file f(ioc);
            if (f.open(path, file_base::read_only))
                return;
            std::ignore = f.seek(1, file_base::seek_set);
            std::ignore = f.seek(
                (std::numeric_limits<std::int64_t>::max)(),
                file_base::seek_cur);
            std::ignore = f.seek(
                (std::numeric_limits<std::int64_t>::max)(),
                file_base::seek_end);
        });
        BOOST_TEST(!has_sanitizer_report(err));
    }
#endif

#ifdef __linux__
    struct idle_worker : tcp_server::worker_base
    {
        io_context& ioc_;
        tcp_socket sock_;

        explicit idle_worker(io_context& ioc)
            : ioc_(ioc)
            , sock_(ioc)
        {
        }

        tcp_socket& socket() override
        {
            return sock_;
        }

        void run(tcp_server::launcher launch) override
        {
            launch(
                ioc_.get_executor(),
                [](tcp_socket& s) -> capy::task<> {
                    s.close();
                    co_return;
                }(sock_));
        }
    };

    struct one_worker_server : tcp_server
    {
        explicit one_worker_server(io_context& ioc)
            : tcp_server(ioc, ioc.get_executor())
        {
            std::vector<std::unique_ptr<tcp_server::worker_base>> v;
            v.push_back(std::make_unique<idle_worker>(ioc));
            set_workers(std::move(v));
        }
    };

    // S19: tcp_server's accept loop must back off when accept fails for
    // lack of fds, not retry in a hot loop.
    void testS19_ServerAcceptEmfileNoSpin()
    {
        io_context ioc(Backend);
        one_worker_server srv(ioc);
        BOOST_TEST(!srv.bind(endpoint(ipv4_address::loopback(), 0)));
        auto port = srv.local_endpoint().port();
        srv.start();

        std::vector<int> clients;
        for (int i = 0; i < 5; ++i)
            clients.push_back(raw_client("127.0.0.1", port));

        // The lowest free fd becomes the limit, so the next accept fails.
        int lowest = ::open("/dev/null", O_RDONLY);
        ::close(lowest);
        rlimit old{};
        ::getrlimit(RLIMIT_NOFILE, &old);
        rlimit low   = old;
        low.rlim_cur = static_cast<rlim_t>(lowest);
        ::setrlimit(RLIMIT_NOFILE, &low);

        auto c0 = thread_cpu_ms();
        ioc.run_for(std::chrono::milliseconds(300));
        auto cpu = thread_cpu_ms() - c0;

        ::setrlimit(RLIMIT_NOFILE, &old);
        for (int fd : clients)
            ::close(fd);
        srv.stop();
        ioc.run_for(std::chrono::seconds(1));
        std::fprintf(
            stderr, "  S19 server at EMFILE: %.1f ms CPU / 300 ms\n", cpu);
        BOOST_TEST(cpu < 100.0);
    }

    // S27: a peer bound to a name the kernel allows (up to 107 bytes
    // abstract) must not come back as the empty endpoint, which every
    // unnamed peer shares.
    void testS27_LongLocalPeerName()
    {
        io_context ioc(Backend);
        test::temp_socket_dir dir;
        auto ep = test::must(make_local_endpoint(dir.path()));
        local_stream_acceptor acc(ioc, ep);

        int c = ::socket(AF_UNIX, SOCK_STREAM, 0);
        sockaddr_un self{};
        self.sun_family = AF_UNIX;
        std::size_t const name_len = sizeof(self.sun_path) - 1;
        std::memset(self.sun_path + 1, 'a', name_len - 1);
        socklen_t self_len = static_cast<socklen_t>(
            offsetof(sockaddr_un, sun_path) + name_len);
        BOOST_TEST(
            ::bind(c, reinterpret_cast<sockaddr*>(&self), self_len) == 0);
        sockaddr_un dst{};
        dst.sun_family = AF_UNIX;
        std::memcpy(dst.sun_path, dir.path().data(), dir.path().size());
        BOOST_TEST(
            ::connect(c, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) ==
            0);

        bool empty = true;
        auto task  = [&]() -> capy::task<> {
            local_stream_socket peer(ioc);
            auto [ec] = co_await acc.accept(peer);
            if (!ec)
                empty = peer.remote_endpoint().empty();
        };
        capy::run_async(ioc.get_executor())(task());
        ioc.run();
        ::close(c);
        BOOST_TEST(!empty);
    }
#endif

#if defined(__linux__) && SIZE_MAX > 0xFFFFFFFFu
    // S25: one buffer of exactly 4 GiB must read the byte that arrives,
    // not hand the kernel a zero length and report end of stream.
    void testS25_ReadExact4GiBBuffer()
    {
        std::size_t const n = std::size_t(1) << 32;
        void* p             = ::mmap(
            nullptr, n, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (p == MAP_FAILED)
            return;

        io_context ioc(Backend);
        local_stream_socket a(ioc), b(ioc);
        BOOST_TEST(!connect_pair(a, b));
        std::error_code rec;
        std::size_t rn = 0;
        auto reader = [&]() -> capy::task<> {
            auto [ec, m] = co_await a.read_some(capy::mutable_buffer(p, n));
            rec          = ec;
            rn           = m;
        };
        auto writer = [&]() -> capy::task<> {
            std::ignore = co_await b.write_some(capy::const_buffer("x", 1));
        };
        capy::run_async(ioc.get_executor())(reader());
        capy::run_async(ioc.get_executor())(writer());
        ioc.run();
        ::munmap(p, n);
        BOOST_TEST(!rec);
        BOOST_TEST_EQ(rn, 1u);
    }
#endif

    // S20: append mode must append at the current end of file on every
    // write, not at the size captured when the file was opened.
    void testS20_AppendAfterExternalWrite()
    {
        io_context ioc(Backend);
        test::temp_file tmp("corosio_sec_", "HEADER");
        stream_file f(ioc);
        BOOST_TEST(!f.open(tmp.path, file_base::write_only | file_base::append));
        {
            std::ofstream other(tmp.path, std::ios::binary | std::ios::app);
            other << "BBBB";
        }
        auto task = [&]() -> capy::task<> {
            std::ignore = co_await f.write_some(capy::const_buffer("A", 1));
        };
        capy::run_async(ioc.get_executor())(task());
        ioc.run();
        f.close();

        std::ifstream in(tmp.path, std::ios::binary);
        std::string contents(
            (std::istreambuf_iterator<char>(in)),
            std::istreambuf_iterator<char>());
        BOOST_TEST_EQ(contents, std::string("HEADERBBBBA"));
    }

    // S22: a path with an embedded NUL must be rejected, not opened as
    // the prefix before the NUL.
    void testS22_FilePathEmbeddedNul()
    {
        io_context ioc(Backend);
        test::temp_file tmp("corosio_sec_", "x");
        using char_t = std::filesystem::path::value_type;
        auto s       = tmp.path.native();
        s += char_t(0);
        for (char ch : std::string_view(".txt"))
            s += char_t(ch);
        std::filesystem::path p(s);

        stream_file sf(ioc);
        BOOST_TEST(sf.open(p, file_base::read_only));
        random_access_file rf(ioc);
        BOOST_TEST(rf.open(p, file_base::read_only));
    }

#if BOOST_COROSIO_HAS_IOCP
    static SOCKET raw_tcp_client(std::uint16_t port)
    {
        SOCKET s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in d{};
        d.sin_family      = AF_INET;
        d.sin_port        = ::htons(port);
        d.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
        if (::connect(s, reinterpret_cast<sockaddr*>(&d), sizeof(d)) ==
            SOCKET_ERROR)
        {
            ::closesocket(s);
            return INVALID_SOCKET;
        }
        return s;
    }

    static bool alive_and_connected(SOCKET s)
    {
        WSAPOLLFD p{s, POLLWRNORM, 0};
        if (::WSAPoll(&p, 1, 0) != 1)
            return false;
        if ((p.revents & (POLLERR | POLLHUP)) != 0 ||
            (p.revents & POLLWRNORM) == 0)
            return false;
        char c;
        return ::recv(s, &c, 1, MSG_PEEK) == SOCKET_ERROR &&
            ::WSAGetLastError() == WSAEWOULDBLOCK;
    }

    // S30: the wait reactor's wakeup pair must be connected to itself,
    // not to whichever local process reached its listener first. The
    // loopback ephemeral range is exhausted so the listener can only
    // take one of a few known ports, and a racing thread sprays
    // connections at them while each context is built.
    void testS30_WakeupPairNotHijackable()
    {
        std::vector<SOCKET> held;
        for (int i = 0; i < 70000; ++i)
        {
            SOCKET s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (s == INVALID_SOCKET)
                break;
            sockaddr_in a{};
            a.sin_family      = AF_INET;
            a.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
            if (::bind(s, reinterpret_cast<sockaddr*>(&a), sizeof(a)) ==
                SOCKET_ERROR)
            {
                ::closesocket(s);
                break;
            }
            held.push_back(s);
        }
        std::fprintf(stderr, "  S30 held %zu loopback ports\n", held.size());

        std::atomic<bool> racing{false};
        std::atomic<bool> quit{false};
        std::vector<std::uint16_t> targets;
        std::mutex m;
        std::vector<SOCKET> shots;

        std::thread attacker([&] {
            std::uint32_t k = 0;
            while (!quit.load(std::memory_order_acquire))
            {
                if (!racing.load(std::memory_order_acquire))
                {
                    std::this_thread::yield();
                    continue;
                }
                std::vector<std::uint16_t> ports;
                {
                    std::lock_guard<std::mutex> lock(m);
                    ports = targets;
                }
                for (auto port : ports)
                {
                    SOCKET s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                    if (s == INVALID_SOCKET)
                        continue;
                    u_long nb = 1;
                    ::ioctlsocket(s, FIONBIO, &nb);
                    BOOL on = TRUE;
                    ::setsockopt(
                        s, SOL_SOCKET, SO_REUSEADDR,
                        reinterpret_cast<char const*>(&on), sizeof(on));
                    sockaddr_in src{};
                    src.sin_family = AF_INET;
                    src.sin_port   = ::htons(
                        static_cast<std::uint16_t>(20000 + (k++ % 10000)));
                    ::inet_pton(AF_INET, "127.0.0.2", &src.sin_addr);
                    ::bind(s, reinterpret_cast<sockaddr*>(&src), sizeof(src));
                    sockaddr_in dst{};
                    dst.sin_family      = AF_INET;
                    dst.sin_port        = ::htons(port);
                    dst.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
                    ::connect(s, reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
                    std::lock_guard<std::mutex> lock(m);
                    shots.push_back(s);
                }
            }
        });

        int hijacked = 0;
        int built    = 0;
        for (int iter = 0; iter < 100 && held.size() >= 3; ++iter)
        {
            {
                std::lock_guard<std::mutex> lock(m);
                targets.clear();
                for (int i = 0; i < 3; ++i)
                {
                    SOCKET s = held.back();
                    held.pop_back();
                    sockaddr_in a{};
                    int len = sizeof(a);
                    ::getsockname(s, reinterpret_cast<sockaddr*>(&a), &len);
                    targets.push_back(::ntohs(a.sin_port));
                    ::closesocket(s);
                }
            }
            racing.store(true, std::memory_order_release);
            try
            {
                io_context ioc(Backend);
                racing.store(false, std::memory_order_release);
                ++built;
                // Unaccepted backlog entries are reset when the listener
                // closes; give the resets time to land.
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                std::lock_guard<std::mutex> lock(m);
                for (SOCKET s : shots)
                    if (alive_and_connected(s))
                        ++hijacked;
            }
            catch (std::system_error const&)
            {
                racing.store(false, std::memory_order_release);
            }
            std::lock_guard<std::mutex> lock(m);
            for (SOCKET s : shots)
                ::closesocket(s);
            shots.clear();
        }
        quit.store(true, std::memory_order_release);
        attacker.join();
        for (SOCKET s : shots)
            ::closesocket(s);
        for (SOCKET s : held)
            ::closesocket(s);

        std::fprintf(
            stderr, "  S30 %d contexts built, %d wakeup pairs hijacked\n",
            built, hijacked);
        BOOST_TEST_EQ(hijacked, 0);
    }

    // S31: a completion packet for an overlapped call made through
    // another handle to the same socket must not be treated as one of
    // the context's operations (the scheduler writes its bookkeeping
    // past the end of the caller's OVERLAPPED).
    void testS31_ForeignCompletionPacket()
    {
        io_context ioc(Backend);
        tcp_acceptor acc(ioc, endpoint(ipv4_address::loopback(), 0));
        tcp_socket client(ioc), server(ioc);
        auto accept_task = [&]() -> capy::task<> {
            auto [ec] = co_await acc.accept(server);
            std::ignore = ec;
        };
        auto connect_task = [&]() -> capy::task<> {
            auto [ec] = co_await client.connect(acc.local_endpoint());
            std::ignore = ec;
        };
        capy::run_async(ioc.get_executor())(accept_task());
        capy::run_async(ioc.get_executor())(connect_task());
        ioc.run();
        ioc.restart();

        WSAPROTOCOL_INFOW info{};
        BOOST_TEST(
            ::WSADuplicateSocketW(
                static_cast<SOCKET>(server.native_handle()),
                ::GetCurrentProcessId(), &info) == 0);
        SOCKET dup = ::WSASocketW(
            FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &info,
            0, WSA_FLAG_OVERLAPPED);
        BOOST_TEST(dup != INVALID_SOCKET);
        if (dup == INVALID_SOCKET)
            return;

        // Zeroed beyond the OVERLAPPED: a scheduler that adopts the
        // packet takes the "initiator not returned yet" branch and only
        // writes, so the test survives to report it.
        alignas(std::max_align_t) unsigned char block[512] = {};
        auto* ov  = reinterpret_cast<OVERLAPPED*>(block);
        char byte = 0;
        WSABUF wb{1, &byte};
        DWORD flags = 0;
        int r       = ::WSARecv(dup, &wb, 1, nullptr, &flags, ov, nullptr);
        BOOST_TEST(r == 0 || ::WSAGetLastError() == WSA_IO_PENDING);

        auto write_task = [&]() -> capy::task<> {
            std::ignore =
                co_await client.write_some(capy::const_buffer("x", 1));
        };
        capy::run_async(ioc.get_executor())(write_task());
        ioc.run_for(std::chrono::milliseconds(500));

        bool touched = false;
        for (std::size_t i = sizeof(OVERLAPPED); i < sizeof(block); ++i)
            touched = touched || block[i] != 0;
        ::closesocket(dup);
        BOOST_TEST(!touched);
    }

    // S32: connect_pair must pair its own two sockets, not accept a
    // third party that connected to the rendezvous path first.
    void testS32_ConnectPairNotHijackable()
    {
        namespace fs = std::filesystem;
        fs::path const base =
            fs::temp_directory_path() / ("corosio_sec_s32_" +
                std::to_string(::GetCurrentProcessId()));
        fs::create_directories(base);
        wchar_t old_tmp[MAX_PATH + 1]  = {};
        wchar_t old_temp[MAX_PATH + 1] = {};
        ::GetEnvironmentVariableW(L"TMP", old_tmp, MAX_PATH);
        ::GetEnvironmentVariableW(L"TEMP", old_temp, MAX_PATH);
        ::SetEnvironmentVariableW(L"TMP", base.c_str());
        ::SetEnvironmentVariableW(L"TEMP", base.c_str());

        std::atomic<bool> quit{false};
        std::atomic<int> attacker_connects{0};
        std::vector<SOCKET> shots;
        std::thread attacker([&] {
            while (!quit.load(std::memory_order_acquire))
            {
                std::error_code ec;
                for (fs::directory_iterator it(base, ec), end;
                     !ec && it != end; it.increment(ec))
                {
                    auto const path = (it->path() / "s").string();
                    if (path.size() >= sizeof(detail::un_sa_t{}.sun_path))
                        continue;
                    SOCKET s = ::WSASocketW(
                        AF_UNIX, SOCK_STREAM, 0, nullptr, 0,
                        WSA_FLAG_OVERLAPPED);
                    if (s == INVALID_SOCKET)
                        continue;
                    detail::un_sa_t a{};
                    a.sun_family = AF_UNIX;
                    std::memcpy(a.sun_path, path.data(), path.size());
                    int len = static_cast<int>(
                        offsetof(detail::un_sa_t, sun_path) + path.size() + 1);
                    if (::connect(s, reinterpret_cast<sockaddr*>(&a), len) ==
                        0)
                    {
                        attacker_connects.fetch_add(1);
                        shots.push_back(s);
                    }
                    else
                        ::closesocket(s);
                }
            }
        });

        int broken = 0;
        int paired = 0;
        for (int iter = 0; iter < 200; ++iter)
        {
            io_context ioc(Backend);
            local_stream_socket a(ioc), b(ioc);
            if (connect_pair(a, b))
                continue;
            ++paired;
            auto const ah = static_cast<SOCKET>(a.native_handle());
            auto const bh = static_cast<SOCKET>(b.native_handle());
            ::send(ah, "x", 1, 0);
            WSAPOLLFD p{bh, POLLRDNORM, 0};
            if (::WSAPoll(&p, 1, 1000) != 1 ||
                (p.revents & POLLRDNORM) == 0)
                ++broken;
        }
        quit.store(true, std::memory_order_release);
        attacker.join();
        for (SOCKET s : shots)
            ::closesocket(s);

        ::SetEnvironmentVariableW(L"TMP", old_tmp);
        ::SetEnvironmentVariableW(L"TEMP", old_temp);
        std::error_code rm_ec;
        fs::remove_all(base, rm_ec);

        std::fprintf(
            stderr,
            "  S32 %d pairs, %d attacker connects, %d pairs not joined\n",
            paired, attacker_connects.load(), broken);
        BOOST_TEST_EQ(broken, 0);
    }

    // S33: a client that resets right after connecting must not be
    // accepted with an empty peer address.
    void testS33_AcceptPeerAfterReset()
    {
        io_context ioc(Backend);
        tcp_acceptor acc(ioc, endpoint(ipv4_address::loopback(), 0));
        auto port = acc.local_endpoint().port();

        int empty_peers = 0;
        for (int i = 0; i < 20; ++i)
        {
            SOCKET c = raw_tcp_client(port);
            BOOST_TEST(c != INVALID_SOCKET);
            linger lg{1, 0};
            ::setsockopt(
                c, SOL_SOCKET, SO_LINGER, reinterpret_cast<char const*>(&lg),
                sizeof(lg));
            ::closesocket(c);

            tcp_socket peer(ioc);
            std::error_code aec;
            auto task = [&]() -> capy::task<> {
                auto [ec] = co_await acc.accept(peer);
                aec = ec;
            };
            capy::run_async(ioc.get_executor())(task());
            ioc.run();
            ioc.restart();
            if (!aec && peer.remote_endpoint().port() == 0)
                ++empty_peers;
        }
        BOOST_TEST_EQ(empty_peers, 0);
    }

    // S34: a gather write larger than a DWORD must report the bytes it
    // actually sent, or the caller's write loop resends data.
    void testS34_StreamWriteOver4GiB()
    {
        if constexpr (sizeof(std::size_t) == 8)
        {
            std::size_t const chunk = 0x80000000u;
            HANDLE map              = ::CreateFileMappingW(
                INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0,
                static_cast<DWORD>(chunk), nullptr);
            if (!map)
                return;
            void* p = ::MapViewOfFile(map, FILE_MAP_READ, 0, 0, chunk);
            if (!p)
            {
                ::CloseHandle(map);
                return;
            }

            io_context ioc(Backend);
            tcp_acceptor acc(ioc, endpoint(ipv4_address::loopback(), 0));
            tcp_socket client(ioc), server(ioc);
            auto accept_task = [&]() -> capy::task<> {
                auto [ec] = co_await acc.accept(server);
                std::ignore = ec;
            };
            auto connect_task = [&]() -> capy::task<> {
                auto [ec] = co_await client.connect(acc.local_endpoint());
                std::ignore = ec;
            };
            capy::run_async(ioc.get_executor())(accept_task());
            capy::run_async(ioc.get_executor())(connect_task());
            ioc.run();
            ioc.restart();

            std::error_code wec;
            std::size_t sent      = 0;
            std::uint64_t got     = 0;
            std::vector<char> buf(1 << 20);
            auto write_task = [&]() -> capy::task<> {
                std::array<capy::const_buffer, 3> bufs{
                    capy::const_buffer(p, chunk),
                    capy::const_buffer(p, chunk),
                    capy::const_buffer(p, chunk)};
                auto [ec, n] = co_await client.write_some(bufs);
                wec          = ec;
                sent         = n;
                std::ignore  = client.shutdown(shutdown_send);
            };
            auto read_task = [&]() -> capy::task<> {
                for (;;)
                {
                    auto [ec, n] = co_await server.read_some(
                        capy::mutable_buffer(buf.data(), buf.size()));
                    got += n;
                    if (ec)
                        break;
                }
            };
            capy::run_async(ioc.get_executor())(write_task());
            capy::run_async(ioc.get_executor())(read_task());
            ioc.run();
            ::UnmapViewOfFile(p);
            ::CloseHandle(map);

            std::fprintf(
                stderr, "  S34 write_some reported %zu, peer read %llu\n",
                sent, static_cast<unsigned long long>(got));
            if (!wec)
                BOOST_TEST_EQ(static_cast<std::uint64_t>(sent), got);
        }
    }
#endif

#if BOOST_COROSIO_POSIX
    // S67: a single transfer of 2 GiB or more must report a partial
    // count, not EINVAL (macOS rejects nbyte > INT_MAX).
    void testS67_TransferOverIntMax()
    {
        if constexpr (sizeof(std::size_t) == 8)
        {
            std::size_t const n = (std::size_t(1) << 31) + 16;
            void* p =
                ::mmap(nullptr, n, PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);
            if (p == MAP_FAILED)
                return;
            io_context ioc(Backend);
            local_stream_socket a(ioc), b(ioc);
            BOOST_TEST(!connect_pair(a, b));
            std::error_code wec;
            std::size_t wn = 0;
            auto task      = [&]() -> capy::task<> {
                auto [ec, m] = co_await a.write_some(capy::const_buffer(p, n));
                wec = ec;
                wn  = m;
            };
            capy::run_async(ioc.get_executor())(task());
            ioc.run();
            ::munmap(p, n);
            std::fprintf(stderr, "  S67 write_some(2 GiB) -> '%s', %zu\n",
                wec.message().c_str(), wn);
            BOOST_TEST(!wec);
            BOOST_TEST(wn > 0);
        }
    }

    // S68: after fork, destroying the inherited context in the child must
    // not close an unrelated file that took the backend fd's number.
    void testS68_ForkChildContextDestruction()
    {
        // The parent's teardown can wedge too, so the whole exchange runs
        // in a sacrificial process.
        pid_t outer = ::fork();
        if (outer == 0)
        {
            ::alarm(30);
            auto* ioc = new io_context(Backend);
            pid_t pid = ::fork();
            if (pid == 0)
            {
                ::alarm(30);
                int fd = ::open("/dev/null", O_RDONLY);
                delete ioc;
                ::_exit(::fcntl(fd, F_GETFD) == -1 ? 1 : 0);
            }
            int st = 0;
            ::waitpid(pid, &st, 0);
            delete ioc;
            ::_exit(WIFEXITED(st) ? WEXITSTATUS(st) : 100 + WTERMSIG(st));
        }
        int st = 0;
        ::waitpid(outer, &st, 0);
        if (WIFSIGNALED(st))
            std::fprintf(
                stderr, "  S68 parent teardown killed by signal %d\n",
                WTERMSIG(st));
        else if (WEXITSTATUS(st) != 0)
            std::fprintf(stderr, "  S68 child exit %d\n", WEXITSTATUS(st));
        BOOST_TEST(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    }
#endif

    void run()
    {
#if BOOST_COROSIO_POSIX
        testS01_AcceptPeerAddress();
#endif
#ifdef __linux__
        testS02_AcceptWithoutWaiterConsumesNoFds();
        testS02_AcceptEmfileNoSpin();
#endif
        testS03_WriteAtMaxOffset();
#if BOOST_COROSIO_POSIX
        testS06_FileCloexec();
        testS06_ConnectPairCloexec();
        testS13_ConnectPairNoSigpipe();
#endif
#if BOOST_COROSIO_HAS_IOCP
        testS10_SocketsNotInheritable();
        testS14_UdpOversizeBuffer();
#endif
        testS08_DatagramManyBuffers();
        testD2_DatagramTruncationReported();
#if BOOST_COROSIO_POSIX
        testS18_AssignedSocketNoSigpipe();
        testS26_OpenFifoDoesNotBlock();
        testS28_AcceptAfterPeerReset();
        testS29_SeekOverflow();
#endif
#ifdef __linux__
        testS19_ServerAcceptEmfileNoSpin();
        testS27_LongLocalPeerName();
#endif
#if defined(__linux__) && SIZE_MAX > 0xFFFFFFFFu
        testS25_ReadExact4GiBBuffer();
#endif
        testS20_AppendAfterExternalWrite();
        testS22_FilePathEmbeddedNul();
#if BOOST_COROSIO_HAS_IOCP
        testS30_WakeupPairNotHijackable();
        testS31_ForeignCompletionPacket();
        testS32_ConnectPairNotHijackable();
        testS33_AcceptPeerAfterReset();
        testS34_StreamWriteOver4GiB();
        testS38_UdpConnResetIgnored();
        testS59_TimerRearmRace();
        testS60_OpenPipeImpersonation();
        testS61_PipeZeroWriteNotEof();
        testS62_UdpSyncTruncationCompletesOnce();
#endif
#if BOOST_COROSIO_POSIX
        testS67_TransferOverIntMax();
        testS68_ForkChildContextDestruction();
#endif
    }
};

COROSIO_BACKEND_TESTS(security_audit_io_test, "boost.corosio.security_audit.io")

//
// TLS findings
//

namespace {

#ifdef BOOST_COROSIO_HAS_OPENSSL
struct sec_openssl_factory
{
    template<class S>
    auto operator()(S& s, tls_context const& ctx) const
    {
        return openssl_stream(&s, ctx);
    }
};
#endif
#ifdef BOOST_COROSIO_HAS_WOLFSSL
struct sec_wolfssl_factory
{
    template<class S>
    auto operator()(S& s, tls_context const& ctx) const
    {
        return wolfssl_stream(&s, ctx);
    }
};
#endif

} // namespace

template<class Factory>
struct security_audit_tls_test
{
    static constexpr Factory make_stream{};

    // D1 (pending decision): a client that names the host it expects
    // but never touches the verify mode accepts an untrusted, wrongly
    // named peer.
    void testD1_HostnameWithDefaultVerifyMode()
    {
        io_context ioc;
        tls_context client_ctx;
        BOOST_TEST(
            !client_ctx.add_certificate_authority(test::wrong_ca_cert_pem));
        auto server_ctx    = test::make_server_context();
        auto with_hostname = [](auto& s, tls_context const& ctx) {
            auto tls = make_stream(s, ctx);
            tls.set_hostname("bank.example.org");
            return tls;
        };
        test::run_tls_test_fail(
            ioc, client_ctx, server_ctx, with_hostname, make_stream);
    }

    // S04: an identity that fails to load must not let the client
    // proceed anonymously.
    void testS04_GarbageCertificateChain()
    {
        io_context ioc;
        auto client_ctx = test::make_client_context();
        auto set_ec     = client_ctx.use_certificate_chain("not a pem chain");
        auto server_ctx = test::make_server_context();
        if (set_ec)
            return; // rejected eagerly: safe
        test::run_tls_test_fail(
            ioc, client_ctx, server_ctx, make_stream, make_stream);
    }

    // S23: an embedded NUL must not let the name the certificate is
    // checked against differ from the name the caller validated.
    void testS23_HostnameEmbeddedNul()
    {
        std::fprintf(stderr, "  S23 begin\n");
        io_context ioc;
        auto client_ctx = test::make_client_context();
        auto server_ctx = test::make_server_context();
        auto nul_name   = [](auto& s, tls_context const& ctx) {
            auto tls = make_stream(s, ctx);
            tls.set_hostname(
                std::string_view("www.example.com\0.other.test", 27));
            return tls;
        };
        test::run_tls_test_fail(
            ioc, client_ctx, server_ctx, nul_name, make_stream);
    }

    // S24: a verify callback that rejects must reject, whatever the
    // verify mode.
    void testS24_RejectingCallbackDefaultMode()
    {
        std::fprintf(stderr, "  S24 begin\n");
        io_context ioc;
        tls_context client_ctx;
        BOOST_TEST(!client_ctx.add_certificate_authority(test::ca_cert_pem));
        client_ctx.set_verify_callback(
            [](bool, verify_context&) { return false; });
        auto server_ctx = test::make_server_context();
        test::run_tls_test_fail(
            ioc, client_ctx, server_ctx, make_stream, make_stream);
    }

    void run()
    {
        testD1_HostnameWithDefaultVerifyMode();
        testS04_GarbageCertificateChain();
        testS23_HostnameEmbeddedNul();
        testS24_RejectingCallbackDefaultMode();
    }
};

#ifdef BOOST_COROSIO_HAS_OPENSSL
struct security_audit_tls_openssl : security_audit_tls_test<sec_openssl_factory>
{
#ifdef __linux__
    // S16: with no password callback, loading an encrypted key must fail
    // setup, not prompt on the controlling terminal and block the
    // calling thread. The child gets a pty as its controlling terminal.
    void testS16_EncryptedKeyNoCallbackNoPrompt()
    {
        int master = -1;
        pid_t pid  = ::forkpty(&master, nullptr, nullptr, nullptr);
        if (pid == 0)
        {
            tls_context ctx;
            std::ignore =
                ctx.use_certificate(test::server_cert_pem, tls_file_format::pem);
            std::ignore = ctx.use_private_key(
                test::encrypted_server_key_pem, tls_file_format::pem);
            detail::openssl::engine e;
            std::ignore = e.init(ctx);
            ::_exit(0);
        }
        BOOST_TEST(pid > 0);
        if (pid <= 0)
            return;

        std::string seen;
        auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(3);
        int st      = 0;
        bool exited = false;
        while (std::chrono::steady_clock::now() < deadline)
        {
            pollfd p{master, POLLIN, 0};
            if (::poll(&p, 1, 100) > 0)
            {
                char buf[256];
                auto n = ::read(master, buf, sizeof(buf));
                if (n > 0)
                    seen.append(buf, static_cast<std::size_t>(n));
            }
            if (::waitpid(pid, &st, WNOHANG) == pid)
            {
                exited = true;
                break;
            }
        }
        if (!exited)
        {
            ::kill(pid, SIGKILL);
            ::waitpid(pid, &st, 0);
        }
        ::close(master);

        if (!seen.empty())
            std::fprintf(stderr, "  S16 tty saw: %s\n", seen.c_str());
        BOOST_TEST(seen.find("pass phrase") == std::string::npos);
        BOOST_TEST(exited);
    }
#endif

    void run()
    {
        security_audit_tls_test::run();
#ifdef __linux__
        testS16_EncryptedKeyNoCallbackNoPrompt();
#endif
    }
};
TEST_SUITE(
    security_audit_tls_openssl, "boost.corosio.security_audit.tls.openssl");

// S11: the first native contexts in the process are built on two threads
// at once. Both rejecting verify callbacks must still run. Only
// meaningful as the first OpenSSL use in the process: run this suite
// alone, under TSan, which reports the unsynchronized index.
struct security_audit_tls_race
{
    void testS11_ConcurrentFirstContextBuild()
    {
        auto make_rejecting = [] {
            auto ctx = test::make_client_context();
            ctx.set_verify_callback(
                [](bool, verify_context&) { return false; });
            return ctx;
        };
        tls_context ctx_a = make_rejecting();
        tls_context ctx_b = make_rejecting();
        auto server_ctx   = test::make_server_context();

        detail::openssl::engine ea, eb;
        std::latch go(2);
        std::thread ta([&] {
            go.arrive_and_wait();
            std::ignore = ea.init(ctx_a);
        });
        std::thread tb([&] {
            go.arrive_and_wait();
            std::ignore = eb.init(ctx_b);
        });
        ta.join();
        tb.join();

        detail::openssl::engine sa, sb;
        BOOST_TEST(!sa.init(server_ctx));
        BOOST_TEST(!sb.init(server_ctx));
        BOOST_TEST(!test::run_engine_handshake(ea, sa));
        BOOST_TEST(!test::run_engine_handshake(eb, sb));
    }

    void run()
    {
        testS11_ConcurrentFirstContextBuild();
    }
};
TEST_SUITE(security_audit_tls_race, "boost.corosio.security_audit_race");
#endif

#ifdef BOOST_COROSIO_HAS_WOLFSSL
namespace {

// Revokes serial 0x1000 (revoked_leaf_cert_pem). Valid 2026-07-08 to
// 2027-07-08, well inside the leaf's lifetime, so a clock between the
// two reaches "CRL expired, certificate still valid".
constexpr char const* short_crl_pem =
    "-----BEGIN X509 CRL-----\n"
    "MIIBqTCBkgIBATANBgkqhkiG9w0BAQsFADAXMRUwEwYDVQQDDAxUZXN0IFJvb3Qg\n"
    "Q0EXDTI2MDcwODIwMzQ1NVoXDTI3MDcwODIwMzQ1NVowFTATAgIQABcNMjYwNzA4\n"
    "MjAzNDU1WqAwMC4wHwYDVR0jBBgwFoAUgzNRvlv4m9jsyfNAVU34IbvmiMcwCwYD\n"
    "VR0UBAQCAhABMA0GCSqGSIb3DQEBCwUAA4IBAQCyNr2cxGvP8UfzoRpB1z7IIg8C\n"
    "nec5byswqBvXpnASOogVf2GncoqJXttA8+Sr6VSkAcTNPLB2Yg32Yh4Db7vryKMV\n"
    "FvY2p/OnqrRBaksquQJ49YD1XX7Vw3IlSCF8niyXGIRlFlWm5iGxL/I5sZZuIlaK\n"
    "ki60fr+oi1fIGTd7x0cAwJW0vSM1lmvsv4952UfZu150QfqokOswdmX8ge9/Yl27\n"
    "ziD4xKqiUEb6LFRW9XcNhVu2ld/2v277uU/oSLZsnl11J22gl63CJ5Uh1NhkXxxL\n"
    "aLFC7riZhkJ8Mjd2FPJIlIJ9cOVzb9xruD+JX+ABouMdxpDEVg+G1ewwaGFC\n"
    "-----END X509 CRL-----\n";

std::atomic<time_t> fake_now{0};

time_t
fake_time(time_t* t)
{
    time_t v = fake_now.load();
    if (t)
        *t = v;
    return v;
}

} // namespace

struct security_audit_tls_wolfssl : security_audit_tls_test<sec_wolfssl_factory>
{
    // S12: soft_fail tolerates "status unknown", never "revoked". A CRL
    // that lists the peer must keep rejecting it after its nextUpdate.
    void testS12_SoftFailExpiredCrlStillRevokes()
    {
        if (!wolfssl_supports_crl())
            return;

        tls_context client_ctx;
        BOOST_TEST(!client_ctx.add_certificate_authority(test::root_ca_cert_pem));
        BOOST_TEST(!client_ctx.set_verify_mode(tls_verify_mode::peer));
        BOOST_TEST(!client_ctx.add_crl(short_crl_pem));
        client_ctx.set_revocation_policy(tls_revocation_policy::soft_fail);

        tls_context server_ctx;
        BOOST_TEST(!server_ctx.use_certificate(
            test::revoked_leaf_cert_pem, tls_file_format::pem));
        BOOST_TEST(!server_ctx.use_private_key(
            test::revoked_leaf_key_pem, tls_file_format::pem));

        wc_SetTimeCb(&fake_time);

        // Control: inside the CRL's validity the leaf is rejected.
        fake_now = 1785542400; // 2026-08-01
        std::fprintf(stderr, "  S12 phase: CRL valid\n");
        {
            io_context ioc;
            test::run_tls_test_fail(
                ioc, client_ctx, server_ctx, make_stream, make_stream);
        }

        fake_now = 1830297600; // 2028-01-01
        std::fprintf(stderr, "  S12 phase: CRL expired\n");
        {
            io_context ioc;
            test::run_tls_test_fail(
                ioc, client_ctx, server_ctx, make_stream, make_stream);
        }

        wc_SetTimeCb(nullptr);
    }

    void run()
    {
        security_audit_tls_test::run();
        testS12_SoftFailExpiredCrlStillRevokes();
    }
};
TEST_SUITE(
    security_audit_tls_wolfssl, "boost.corosio.security_audit.tls.wolfssl");
#endif

} // namespace boost::corosio
