#ifndef UTILS_CPP
#define UTILS_CPP

#include <charconv>
#include <chrono>
#include <cstdint>
#include <string>
#include <unistd.h>
#include <queue>
#include <condition_variable>
#include <sys/socket.h>
#include <sys/un.h>
#include <stdexcept>
#include <cstring>
#include <cerrno>
#include <mutex>

inline int64_t steady_seconds() {
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

inline bool unhexlify(const std::string& hex, std::string& decoded) {
    if (hex.size() % 2 != 0) return false;
    decoded.clear();
    for (size_t i = 0; i < hex.size(); i += 2) {
        unsigned char byte;
        const char* digits = hex.data() + i;
        const auto [end, error] = std::from_chars(digits, digits + 2, byte, 16);
        if (error != std::errc() || end != digits + 2) return false;
        decoded.push_back(static_cast<char>(byte));
    }
    return true;
}

// The line to the backend: length-prefixed blobs in, one line at a time out.
class UnixClientConnection {
    int sockfd = -1;
    std::mutex write_mtx;

public:
    UnixClientConnection() = default;
    UnixClientConnection(const UnixClientConnection&) = delete;
    UnixClientConnection& operator=(const UnixClientConnection&) = delete;

    void connect_to(const char* path) {
        struct sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        if (strlen(path) >= sizeof(addr.sun_path)) {
            throw std::invalid_argument("the control socket's path is too long");
        }
        strcpy(addr.sun_path, path);
        sockfd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (sockfd == -1) {
            throw std::runtime_error(std::string("socket error: ") + std::strerror(errno));
        }
        if (connect(sockfd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
            throw std::runtime_error(std::string("connect error: ") + std::strerror(errno));
        }
    }

    // Stream sockets are free to accept fewer bytes than asked for, so a single
    // write() can silently truncate a message and desynchronise the protocol.
    void send_line(std::string line) {
        line.push_back('\n');
        std::lock_guard<std::mutex> lock(write_mtx);
        size_t sent = 0;
        while (sent < line.size()) {
            ssize_t written = ::write(sockfd, line.data() + sent, line.size() - sent);
            if (written < 0) {
                if (errno == EINTR) continue;
                throw std::runtime_error(std::string("write error: ") + std::strerror(errno));
            }
            sent += static_cast<size_t>(written);
        }
    }

    // Reads exactly `size` bytes: a single read() returns whatever happens to be
    // buffered, and the rest would be parsed as the next length prefix.
    std::string recv(size_t size) {
        std::string buffer(size, '\0');
        size_t total = 0;
        while (total < size) {
            ssize_t bytesRead = ::read(sockfd, &buffer[total], size - total);
            if (bytesRead < 0) {
                if (errno == EINTR) continue;
                throw std::runtime_error(std::string("read error: ") + std::strerror(errno));
            }
            if (bytesRead == 0) {
                throw std::runtime_error("read error: connection closed by peer");
            }
            total += static_cast<size_t>(bytesRead);
        }
        return buffer;
    }
};

// Bounded, so that a filter slower than its traffic fills the kernel's queue rather than
// this process's memory: that is where the service's fail-open policy decides.
template<typename T, size_t MAX = 1024> //same of kernel nfqueue max
class BlockingQueue
{
private:
    std::mutex mut;
    std::queue<T> items;
    std::condition_variable not_empty;
    std::condition_variable not_full;
public:
    void put(T value)
    {
        std::unique_lock<std::mutex> lk(mut);
        not_full.wait(lk, [this]{ return items.size() < MAX; });
        items.push(value);
        not_empty.notify_one();
    }

    T take()
    {
        std::unique_lock<std::mutex> lk(mut);
        not_empty.wait(lk, [this]{ return !items.empty(); });
        T value = items.front();
        items.pop();
        not_full.notify_one();
        return value;
    }
};

#endif // UTILS_CPP
