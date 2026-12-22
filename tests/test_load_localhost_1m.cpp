#include <minishield/minishield.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace {

constexpr std::uint64_t total_requests = 1'000'000;
constexpr std::size_t connection_count = 4;
constexpr std::uint64_t requests_per_connection =
    total_requests / connection_count;
constexpr std::size_t batch_size = 128;
constexpr double accepted_capacity = 10'000.0;
constexpr std::string_view client_key = "loopback-benchmark";
constexpr std::string_view request =
    "GET /load HTTP/1.1\r\n"
    "Host: localhost\r\n"
    "X-Client-Key: loopback-benchmark\r\n"
    "\r\n";
constexpr std::string_view accepted_response =
    "HTTP/1.1 204 No Content\r\n"
    "Connection: keep-alive\r\n"
    "\r\n";
constexpr std::string_view rejected_response =
    "HTTP/1.1 429 Too Many Requests\r\n"
    "Content-Length: 0\r\n"
    "Connection: keep-alive\r\n"
    "\r\n";

std::atomic<bool> failed{false};
std::atomic<std::uint64_t> server_processed{0};
std::atomic<std::uint64_t> client_accepted{0};
std::atomic<std::uint64_t> client_rejected{0};
std::mutex error_mutex;
std::string error_message;

class Socket {
public:
    Socket() = default;
    explicit Socket(int fd) noexcept : fd_(fd) {}
    ~Socket() { reset(); }

    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;

    Socket(Socket&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}

    Socket& operator=(Socket&& other) noexcept {
        if (this != &other) {
            reset();
            fd_ = std::exchange(other.fd_, -1);
        }
        return *this;
    }

    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] explicit operator bool() const noexcept { return fd_ >= 0; }

    [[nodiscard]] int release() noexcept {
        return std::exchange(fd_, -1);
    }

    void reset() noexcept {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

private:
    int fd_ = -1;
};

void fail(std::string message) {
    failed.store(true, std::memory_order_release);
    std::lock_guard<std::mutex> lock(error_mutex);
    if (error_message.empty()) error_message = std::move(message);
}

bool configure_socket(int fd) {
    const int enabled = 1;
    if (::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY,
                     &enabled, sizeof(enabled)) != 0) {
        fail("setsockopt(TCP_NODELAY) failed");
        return false;
    }

#ifdef SO_NOSIGPIPE
    if (::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE,
                     &enabled, sizeof(enabled)) != 0) {
        fail("setsockopt(SO_NOSIGPIPE) failed");
        return false;
    }
#endif

    const timeval timeout{120, 0};
    if (::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO,
                     &timeout, sizeof(timeout)) != 0 ||
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO,
                     &timeout, sizeof(timeout)) != 0) {
        fail("setsockopt(socket timeout) failed");
        return false;
    }
    return true;
}

bool send_all(int fd, std::string_view bytes) {
    std::size_t sent = 0;
    while (sent < bytes.size()) {
        int flags = 0;
#ifdef MSG_NOSIGNAL
        flags |= MSG_NOSIGNAL;
#endif
        const auto result = ::send(
            fd, bytes.data() + sent, bytes.size() - sent, flags);
        if (result < 0) {
            if (errno == EINTR) continue;
            fail("send() failed while transferring a localhost HTTP batch");
            return false;
        }
        if (result == 0) {
            fail("send() returned zero before the HTTP batch was complete");
            return false;
        }
        sent += static_cast<std::size_t>(result);
    }
    return true;
}

bool request_is_valid(std::string_view message,
                      minishield::Shield& shield,
                      bool& accepted) {
    const auto request_line_end = message.find("\r\n");
    if (request_line_end == std::string_view::npos ||
        message.substr(0, request_line_end) != "GET /load HTTP/1.1") {
        return false;
    }

    std::size_t header_count = 0;
    bool has_host = false;
    std::string_view parsed_client_key;
    std::size_t position = request_line_end + 2;

    while (position < message.size()) {
        const auto line_end = message.find("\r\n", position);
        if (line_end == std::string_view::npos) return false;
        if (line_end == position) break;

        const auto line = message.substr(position, line_end - position);
        const auto colon = line.find(':');
        if (colon == std::string_view::npos) return false;

        ++header_count;
        const auto name = line.substr(0, colon);
        auto value = line.substr(colon + 1);
        while (!value.empty() && value.front() == ' ') {
            value.remove_prefix(1);
        }

        if (name == "Host" && value == "localhost") has_host = true;
        if (name == "X-Client-Key") parsed_client_key = value;
        position = line_end + 2;
    }

    if (header_count != 2 || !has_host ||
        parsed_client_key != client_key) {
        return false;
    }

    const minishield::RequestMetadata metadata{
        .payload_size = 0,
        .header_count = header_count,
        .target_length = 5
    };

    accepted = shield.admit(parsed_client_key, metadata);
    return true;
}

void serve_connection(int fd, minishield::Shield& shield) {
    Socket socket(fd);
    if (!configure_socket(socket.get())) return;

    std::array<char, 16 * 1024> read_buffer{};
    std::string pending;
    pending.reserve(16 * 1024);

    while (!failed.load(std::memory_order_acquire)) {
        const auto received =
            ::recv(socket.get(), read_buffer.data(), read_buffer.size(), 0);

        if (received == 0) break;
        if (received < 0) {
            if (errno == EINTR) continue;
            fail("recv() failed in localhost HTTP server");
            return;
        }

        pending.append(read_buffer.data(),
                       static_cast<std::size_t>(received));

        std::string responses;
        responses.reserve(8 * 1024);
        std::size_t consumed = 0;

        while (true) {
            const auto end = pending.find("\r\n\r\n", consumed);
            if (end == std::string::npos) break;

            const auto message_end = end + 4;
            const auto message = std::string_view(pending).substr(
                consumed, message_end - consumed);

            bool accepted = false;
            if (!request_is_valid(message, shield, accepted)) {
                fail("localhost server received a malformed HTTP request");
                return;
            }

            responses.append(accepted ? accepted_response : rejected_response);
            server_processed.fetch_add(1, std::memory_order_relaxed);
            consumed = message_end;
        }

        if (consumed != 0) pending.erase(0, consumed);
        if (pending.size() > 64 * 1024) {
            fail("HTTP parser buffer exceeded its fixed 64 KiB limit");
            return;
        }

        if (!responses.empty() && !send_all(socket.get(), responses)) return;
    }

    if (!pending.empty() && !failed.load(std::memory_order_acquire)) {
        fail("client disconnected with an incomplete HTTP request");
    }
}

void accept_connections(int listener, minishield::Shield& shield) {
    std::vector<std::thread> workers;
    workers.reserve(connection_count);

    for (std::size_t index = 0; index < connection_count; ++index) {
        int accepted_fd = -1;
        while (accepted_fd < 0) {
            accepted_fd = ::accept(listener, nullptr, nullptr);
            if (accepted_fd < 0 && errno == EINTR) continue;
            if (accepted_fd < 0) {
                fail("accept() failed in localhost HTTP server");
                break;
            }
        }
        if (accepted_fd < 0) break;

        workers.emplace_back(
            [accepted_fd, &shield] { serve_connection(accepted_fd, shield); });
    }

    for (auto& worker : workers) worker.join();
}

void run_client(int fd) {
    Socket socket(fd);
    if (!configure_socket(socket.get())) return;

    std::array<char, 16 * 1024> read_buffer{};
    std::uint64_t local_accepted = 0;
    std::uint64_t local_rejected = 0;

    for (std::uint64_t sent = 0;
         sent < requests_per_connection &&
         !failed.load(std::memory_order_acquire);) {
        const auto current_batch = static_cast<std::size_t>(
            std::min<std::uint64_t>(
                batch_size, requests_per_connection - sent));

        std::string payload;
        payload.reserve(current_batch * request.size());
        for (std::size_t index = 0; index < current_batch; ++index) {
            payload.append(request);
        }

        if (!send_all(socket.get(), payload)) return;

        std::string pending_responses;
        pending_responses.reserve(16 * 1024);
        std::size_t responses = 0;

        while (responses < current_batch &&
               !failed.load(std::memory_order_acquire)) {
            const auto received = ::recv(
                socket.get(), read_buffer.data(), read_buffer.size(), 0);

            if (received == 0) {
                fail("localhost server closed before replying to the full batch");
                return;
            }
            if (received < 0) {
                if (errno == EINTR) continue;
                fail("recv() failed in localhost HTTP client");
                return;
            }

            pending_responses.append(
                read_buffer.data(), static_cast<std::size_t>(received));

            std::size_t consumed = 0;
            while (responses < current_batch) {
                const auto end = pending_responses.find("\r\n\r\n", consumed);
                if (end == std::string::npos) break;

                const auto line_end = pending_responses.find("\r\n", consumed);
                if (line_end == std::string::npos || line_end > end) {
                    fail("localhost server returned a malformed HTTP response");
                    return;
                }

                const auto status_line = std::string_view(pending_responses)
                    .substr(consumed, line_end - consumed);

                if (status_line.find(" 204 ") != std::string_view::npos) {
                    ++local_accepted;
                } else if (status_line.find(" 429 ") != std::string_view::npos) {
                    ++local_rejected;
                } else {
                    fail("localhost server returned an unexpected HTTP status");
                    return;
                }

                ++responses;
                consumed = end + 4;
            }

            if (consumed != 0) pending_responses.erase(0, consumed);
            if (pending_responses.size() > 16 * 1024) {
                fail("HTTP response parser buffer exceeded its fixed limit");
                return;
            }
        }

        if (!pending_responses.empty()) {
            fail("unexpected trailing bytes after a complete response batch");
            return;
        }

        sent += current_batch;
    }

    client_accepted.fetch_add(local_accepted, std::memory_order_relaxed);
    client_rejected.fetch_add(local_rejected, std::memory_order_relaxed);
}

} // namespace

int main() {
    using namespace std::chrono;

    static_assert(total_requests % connection_count == 0);
    static_assert(requests_per_connection * connection_count == total_requests);

    minishield::Shield shield;
    shield.rate_limit(accepted_capacity, 1.0e-9)
          .max_clients(16)
          .max_payload(1024)
          .max_headers(16)
          .max_target(256);

    if (!shield.protect()) {
        std::cerr << "FAIL: MiniShield initialization failed\n";
        return 1;
    }

    Socket listener(::socket(AF_INET, SOCK_STREAM, 0));
    if (!listener) {
        std::cerr << "FAIL: socket() could not create the localhost listener\n";
        return 1;
    }

    const int reuse_address = 1;
    if (::setsockopt(listener.get(), SOL_SOCKET, SO_REUSEADDR,
                     &reuse_address, sizeof(reuse_address)) != 0) {
        std::cerr << "FAIL: setsockopt(SO_REUSEADDR) failed\n";
        return 1;
    }

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;

    if (::bind(listener.get(), reinterpret_cast<sockaddr*>(&address),
               sizeof(address)) != 0 ||
        ::listen(listener.get(), static_cast<int>(connection_count)) != 0) {
        std::cerr << "FAIL: could not bind/listen on the loopback interface\n";
        return 1;
    }

    socklen_t address_length = sizeof(address);
    if (::getsockname(listener.get(), reinterpret_cast<sockaddr*>(&address),
                      &address_length) != 0) {
        std::cerr << "FAIL: getsockname() could not read the ephemeral port\n";
        return 1;
    }

    std::array<Socket, connection_count> client_sockets;
    for (auto& client_socket : client_sockets) {
        client_socket = Socket(::socket(AF_INET, SOCK_STREAM, 0));
        if (!client_socket ||
            ::connect(client_socket.get(),
                      reinterpret_cast<sockaddr*>(&address),
                      sizeof(address)) != 0) {
            std::cerr << "FAIL: client could not connect to 127.0.0.1\n";
            return 1;
        }
    }

    std::thread server_thread(
        [&] { accept_connections(listener.get(), shield); });

    const auto started = steady_clock::now();
    std::array<std::thread, connection_count> client_threads;
    for (std::size_t index = 0; index < connection_count; ++index) {
        const int fd = client_sockets[index].release();
        client_threads[index] = std::thread([fd] { run_client(fd); });
    }

    for (auto& worker : client_threads) worker.join();
    server_thread.join();

    const auto elapsed = steady_clock::now() - started;
    const auto elapsed_ms = duration<double, std::milli>(elapsed).count();
    const auto elapsed_seconds = duration<double>(elapsed).count();

    const auto stats = shield.statistics();
    const auto tracked = shield.tracked_clients();
    const auto observed_accepted =
        client_accepted.load(std::memory_order_relaxed);
    const auto observed_rejected =
        client_rejected.load(std::memory_order_relaxed);
    const auto processed =
        server_processed.load(std::memory_order_relaxed);

    const bool accounting_matches =
        !failed.load(std::memory_order_acquire) &&
        processed == total_requests &&
        observed_accepted + observed_rejected == total_requests &&
        observed_accepted == stats.accepted &&
        observed_rejected == stats.rejected &&
        stats.invalid == 0 &&
        stats.accepted == static_cast<std::uint64_t>(accepted_capacity) &&
        stats.rejected == total_requests -
                              static_cast<std::uint64_t>(accepted_capacity) &&
        tracked == 1;

    std::cout << "MiniShield v0.3.2 — 1,000,000 localhost HTTP requests\n"
              << "transport=HTTP/1.1 over TCP 127.0.0.1:"
              << ntohs(address.sin_port) << '\n'
              << "connections=" << connection_count << '\n'
              << "requests_per_connection=" << requests_per_connection << '\n'
              << "batch_size=" << batch_size << '\n'
              << "submitted=" << total_requests << '\n'
              << "server_processed=" << processed << '\n'
              << "accepted_http_204=" << observed_accepted << '\n'
              << "rate_limited_http_429=" << observed_rejected << '\n'
              << "invalid=" << stats.invalid << '\n'
              << "tracked_clients=" << tracked << "/16\n"
              << std::fixed << std::setprecision(2)
              << "elapsed_ms=" << elapsed_ms << '\n';

    if (elapsed_seconds > 0.0) {
        std::cout << "requests_per_second="
                  << std::setprecision(0)
                  << (static_cast<double>(total_requests) / elapsed_seconds)
                  << '\n';
    }

    if (failed.load(std::memory_order_acquire)) {
        std::lock_guard<std::mutex> lock(error_mutex);
        std::cerr << "FAIL: " << error_message << '\n';
        return 1;
    }

    if (!accounting_matches) {
        std::cerr << "FAIL: HTTP response totals and MiniShield accounting differ\n";
        return 1;
    }

    std::cout << "PASS: all 1,000,000 localhost HTTP requests accounted for exactly\n";
    return 0;
}
