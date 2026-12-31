/* sock.c — the protocol library's portability layer (docs/DESIGN.md), the only
 * file that talks to the operating system: sockets (Winsock 2 on Windows,
 * BSD sockets elsewhere; timeouts use select on Windows, poll elsewhere;
 * writing to a closed connection never raises SIGPIPE: MSG_NOSIGNAL on
 * Linux, SO_NOSIGPIPE on macOS and the BSDs), randomness
 * (BCryptGenRandom, /dev/urandom), sleeping and the monotonic clock. */
#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif
#endif

#include "nmzp.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <mstcpip.h> /* SIO_KEEPALIVE_VALS */
typedef SOCKET sys_socket;
#define SYS_BAD INVALID_SOCKET
#define CLOSE closesocket
static int last_error(void) { return WSAGetLastError(); }
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <mach/mach.h> /* host_statistics64: the memory available */
#endif
typedef int sys_socket;
#define SYS_BAD (-1)
#define CLOSE close
static int last_error(void) { return errno; }
#endif

#if defined(MSG_NOSIGNAL)
#define SEND_FLAGS MSG_NOSIGNAL
#else
#define SEND_FLAGS 0
#endif

static sys_socket sys(nmzp_socket s) { return (sys_socket)s; }

int nmzp_net_init(void) {
#if defined(_WIN32)
    static int done;
    WSADATA wsa;
    if (done) return 0;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
    done = 1;
#endif
    return 0;
}

const char *nmzp_sock_error(char *buf, size_t n) {
#if defined(_WIN32)
    int e = WSAGetLastError();
    char msg[256] = "";
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, (DWORD)e, 0, msg, sizeof msg,
                   NULL);
    {
        size_t k = strlen(msg);
        while (k && (msg[k - 1] == '\n' || msg[k - 1] == '\r' || msg[k - 1] == '.')) msg[--k] = '\0';
    }
    snprintf(buf, n, "%s (error %d)", msg[0] ? msg : "socket error", e);
#else
    snprintf(buf, n, "%s", strerror(errno));
#endif
    return buf;
}

static void no_sigpipe(sys_socket s) {
#if defined(SO_NOSIGPIPE)
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#else
    (void)s;
#endif
}

static void no_delay(sys_socket s) {
    int one = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
}

/* §10: TCP keepalive, so a dead peer shows even when neither side sends */
int nmzp_keepalive(nmzp_socket ns, int idle_s, int interval_s, int count) {
    sys_socket s = sys(ns);
#if defined(_WIN32)
    struct tcp_keepalive ka; /* idle and interval; the count below, where the system allows it */
    DWORD got = 0;
    int r;
    ka.onoff = 1;
    ka.keepalivetime = (ULONG)idle_s * 1000u;
    ka.keepaliveinterval = (ULONG)interval_s * 1000u;
    r = WSAIoctl(s, SIO_KEEPALIVE_VALS, &ka, sizeof ka, NULL, 0, &got, NULL, NULL) == 0 ? 0 : -1;
#if defined(TCP_KEEPCNT)
    /* Windows 10 1703 and later take the count as a socket option; older
     * systems refuse it and keep their 10 probes, which is fine: the call fails */
    {
        DWORD cnt = (DWORD)count;
        setsockopt(s, IPPROTO_TCP, TCP_KEEPCNT, (const char *)&cnt, sizeof cnt);
    }
#else
    (void)count;
#endif
    return r;
#else
    int one = 1, r;
    r = setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
#if defined(TCP_KEEPIDLE)
    setsockopt(s, IPPROTO_TCP, TCP_KEEPIDLE, &idle_s, sizeof idle_s);
#elif defined(TCP_KEEPALIVE) /* macOS */
    setsockopt(s, IPPROTO_TCP, TCP_KEEPALIVE, &idle_s, sizeof idle_s);
#endif
#if defined(TCP_KEEPINTVL)
    setsockopt(s, IPPROTO_TCP, TCP_KEEPINTVL, &interval_s, sizeof interval_s);
#endif
#if defined(TCP_KEEPCNT)
    setsockopt(s, IPPROTO_TCP, TCP_KEEPCNT, &count, sizeof count);
#endif
    (void)idle_s, (void)interval_s, (void)count;
    return r == 0 ? 0 : -1;
#endif
}

/* wait until s is readable (want_write = 0) or writable: 1 ready, 0 timeout, -1 error */
static int wait_for(sys_socket s, int want_write, int timeout_ms) {
#if defined(_WIN32)
    fd_set set, err;
    struct timeval tv;
    int r;
    FD_ZERO(&set);
    FD_ZERO(&err);
    FD_SET(s, &set);
    FD_SET(s, &err);
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    r = select(0, want_write ? NULL : &set, want_write ? &set : NULL, &err, timeout_ms < 0 ? NULL : &tv);
    if (r < 0) return -1;
    if (r == 0) return 0;
    if (FD_ISSET(s, &err) && !FD_ISSET(s, &set)) return -1;
    return 1;
#else
    struct pollfd p;
    int r;
    p.fd = s;
    p.events = want_write ? POLLOUT : POLLIN;
    p.revents = 0;
    do {
        r = poll(&p, 1, timeout_ms < 0 ? -1 : timeout_ms);
    } while (r < 0 && errno == EINTR);
    if (r < 0) return -1;
    if (r == 0) return 0;
    return 1;
#endif
}

static int set_blocking(sys_socket s, int blocking) {
#if defined(_WIN32)
    u_long mode = blocking ? 0 : 1;
    return ioctlsocket(s, FIONBIO, &mode) == 0 ? 0 : -1;
#else
    int fl = fcntl(s, F_GETFL, 0);
    if (fl < 0) return -1;
    return fcntl(s, F_SETFL, blocking ? (fl & ~O_NONBLOCK) : (fl | O_NONBLOCK)) == 0 ? 0 : -1;
#endif
}

/* the text of a socket error code (SO_ERROR's) */
static const char *code_text(int code, char *buf, size_t n) {
#if defined(_WIN32)
    char msg[256] = "";
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, (DWORD)code, 0, msg, sizeof msg, NULL);
    {
        size_t k = strlen(msg);
        while (k && (msg[k - 1] == '\n' || msg[k - 1] == '\r' || msg[k - 1] == '.')) msg[--k] = '\0';
    }
    snprintf(buf, n, "%s (error %d)", msg[0] ? msg : "socket error", code);
#else
    snprintf(buf, n, "%s", strerror(code));
#endif
    return buf;
}

/* what to check, for the errors people meet */
static const char *hint_of(int code, int timed_out) {
    if (timed_out) return "is the server running, are the address and the port right, does a firewall drop the packets?";
#if defined(_WIN32)
    if (code == WSAECONNREFUSED) return "nothing listens on that port: is the server running, is the port right?";
    if (code == WSAEHOSTUNREACH || code == WSAENETUNREACH) return "the host is not reachable: is it on and on the network, is the address right?";
#else
    if (code == ECONNREFUSED) return "nothing listens on that port: is the server running, is the port right?";
    if (code == EHOSTUNREACH || code == ENETUNREACH) return "the host is not reachable: is it on and on the network, is the address right?";
#endif
    return "is the server running, are the address and the port right, does a firewall block them?";
}

nmzp_socket nmzp_connect(const char *host, int port, int timeout_ms, char *err, size_t errn) {
    struct addrinfo hints, *res = NULL, *ai;
    char ports[16], why[256];
    sys_socket s = SYS_BAD;
    int rc, code = 0, timed_out = 0;
    if (err && errn) err[0] = '\0';
    if (nmzp_net_init()) {
        if (err) snprintf(err, errn, "the socket library did not start");
        return NMZP_NO_SOCKET;
    }
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(ports, sizeof ports, "%d", port);
    rc = getaddrinfo(host, ports, &hints, &res);
    if (rc != 0 || !res) {
        if (err) snprintf(err, errn, "cannot resolve %s", host);
        return NMZP_NO_SOCKET;
    }
    for (ai = res; ai; ai = ai->ai_next) {
        int r;
        s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == SYS_BAD) continue;
        no_sigpipe(s);
        set_blocking(s, 0);
        r = connect(s, ai->ai_addr, (int)ai->ai_addrlen);
        if (r != 0) {
            int e = last_error();
#if defined(_WIN32)
            int pending = e == WSAEWOULDBLOCK;
#else
            int pending = e == EINPROGRESS;
#endif
            r = -1;
            if (!pending) {
                code = e; /* refused at once, no route, ... */
            } else {
                int w = wait_for(s, 1, timeout_ms);
                if (w == 0) {
                    timed_out = 1;
                } else {
                    /* the reason the connect failed (errno would still say EINPROGRESS); Windows
                     * reports a failed connect in select's exception set (w = -1), the reason here too */
                    int soerr = 0, got, werr = w < 0 ? last_error() : 0; /* before getsockopt may change it */
#if defined(_WIN32)
                    int len = sizeof soerr;
#else
                    socklen_t len = sizeof soerr;
#endif
                    got = getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&soerr, &len) == 0;
                    if (w == 1 && got && soerr == 0) r = 0;
                    else code = got && soerr ? soerr : w < 0 ? werr : last_error();
                }
            }
        }
        if (r == 0) {
            set_blocking(s, 1);
            no_delay(s);
            nmzp_keepalive((nmzp_socket)s, 10, 5, 3);
            break;
        }
        CLOSE(s);
        s = SYS_BAD;
    }
    freeaddrinfo(res);
    if (s == SYS_BAD && err) {
        if (timed_out)
            snprintf(err, errn, "the server did not answer in %d s (%s)", timeout_ms / 1000 > 0 ? timeout_ms / 1000 : 1,
                     hint_of(0, 1));
        else if (code)
            snprintf(err, errn, "%s (%s)", code_text(code, why, sizeof why), hint_of(code, 0));
        else
            snprintf(err, errn, "%s (%s)", nmzp_sock_error(why, sizeof why), hint_of(0, 0));
    }
    return s == SYS_BAD ? NMZP_NO_SOCKET : (nmzp_socket)s;
}

nmzp_socket nmzp_listen(const char *bind_addr, int port, int backlog, int *bound, char *err, size_t errn) {
    struct addrinfo hints, *res = NULL;
    char ports[16], why[256];
    sys_socket s;
    int one = 1;
    if (err && errn) err[0] = '\0';
    if (nmzp_net_init()) {
        if (err) snprintf(err, errn, "the socket library did not start");
        return NMZP_NO_SOCKET;
    }
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE | AI_NUMERICHOST;
    snprintf(ports, sizeof ports, "%d", port);
    if (getaddrinfo(bind_addr && *bind_addr ? bind_addr : "127.0.0.1", ports, &hints, &res) != 0 || !res) {
        if (err) snprintf(err, errn, "'%s' is not an IP address to listen on", bind_addr ? bind_addr : "");
        return NMZP_NO_SOCKET;
    }
    s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s == SYS_BAD) {
        if (err) snprintf(err, errn, "socket: %s", nmzp_sock_error(why, sizeof why));
        freeaddrinfo(res);
        return NMZP_NO_SOCKET;
    }
#if defined(_WIN32)
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof one);
#else
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#endif
    if (bind(s, res->ai_addr, (int)res->ai_addrlen) != 0 || listen(s, backlog > 0 ? backlog : 64) != 0) {
        if (err) snprintf(err, errn, "cannot listen on %s:%d (%s)", bind_addr, port, nmzp_sock_error(why, sizeof why));
        CLOSE(s);
        freeaddrinfo(res);
        return NMZP_NO_SOCKET;
    }
    freeaddrinfo(res);
    if (bound) {
        struct sockaddr_storage ss;
#if defined(_WIN32)
        int len = sizeof ss;
#else
        socklen_t len = sizeof ss;
#endif
        *bound = port;
        if (getsockname(s, (struct sockaddr *)&ss, &len) == 0) {
            if (ss.ss_family == AF_INET) *bound = ntohs(((struct sockaddr_in *)&ss)->sin_port);
            if (ss.ss_family == AF_INET6) *bound = ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
        }
    }
    return (nmzp_socket)s;
}

nmzp_socket nmzp_accept(nmzp_socket ls, int timeout_ms, int *timed_out, char *peer, size_t peern) {
    struct sockaddr_storage ss;
#if defined(_WIN32)
    int len = sizeof ss;
#else
    socklen_t len = sizeof ss;
#endif
    sys_socket c;
    int w;
    if (timed_out) *timed_out = 0;
    if (peer && peern) peer[0] = '\0';
    w = wait_for(sys(ls), 0, timeout_ms);
    if (w == 0) {
        if (timed_out) *timed_out = 1;
        return NMZP_NO_SOCKET;
    }
    if (w < 0) return NMZP_NO_SOCKET;
    c = accept(sys(ls), (struct sockaddr *)&ss, &len);
    if (c == SYS_BAD) {
        if (timed_out) *timed_out = 1; /* e.g. the client went away: try again */
        return NMZP_NO_SOCKET;
    }
    no_sigpipe(c);
    no_delay(c);
    nmzp_keepalive((nmzp_socket)c, 10, 5, 3);
    if (peer && peern) {
        char host[64] = "?";
        int port = 0;
        if (ss.ss_family == AF_INET) {
            inet_ntop(AF_INET, &((struct sockaddr_in *)&ss)->sin_addr, host, sizeof host);
            port = ntohs(((struct sockaddr_in *)&ss)->sin_port);
        } else if (ss.ss_family == AF_INET6) {
            inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&ss)->sin6_addr, host, sizeof host);
            port = ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
        }
        snprintf(peer, peern, "%s:%d", host, port);
    }
    return (nmzp_socket)c;
}

/* sending that makes no progress for ms fails: a blocking send()
 * returns what it sent before the timeout, or the timeout's error */
int nmzp_socket_send_timeout(nmzp_socket ns, int ms) {
#if defined(_WIN32)
    DWORD t = ms > 0 ? (DWORD)ms : 0;
    return setsockopt(sys(ns), SOL_SOCKET, SO_SNDTIMEO, (const char *)&t, sizeof t) == 0 ? 0 : -1;
#else
    struct timeval tv;
    tv.tv_sec = ms > 0 ? ms / 1000 : 0;
    tv.tv_usec = ms > 0 ? (ms % 1000) * 1000 : 0;
    return setsockopt(sys(ns), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) == 0 ? 0 : -1;
#endif
}

int nmzp_send_all(nmzp_socket s, const void *p, size_t n) {
    const char *c = (const char *)p;
    while (n > 0) {
        int chunk = n > 1048576 ? 1048576 : (int)n;
        int k = (int)send(sys(s), c, chunk, SEND_FLAGS);
        if (k <= 0) {
#if defined(_WIN32)
            if (k < 0 && WSAGetLastError() == WSAETIMEDOUT) return -2; /* nothing went for the send timeout */
#else
            if (k < 0 && errno == EINTR) continue;
            if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return -2;
#endif
            return -1;
        }
        c += k;
        n -= (size_t)k;
    }
    return 0;
}

int64_t nmzp_send_some(nmzp_socket ns, const void *p, size_t n, int timeout_ms, int *heard) {
    sys_socket s = sys(ns);
    int chunk = n > 1048576 ? 1048576 : (int)n, k;
#if defined(_WIN32)
    fd_set wr, rd, err;
    struct timeval tv;
    int r, e;
    FD_ZERO(&wr);
    FD_ZERO(&rd);
    FD_ZERO(&err);
    FD_SET(s, &wr);
    FD_SET(s, &rd);
    FD_SET(s, &err);
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    if (heard) *heard = 0;
    r = select(0, heard ? &rd : NULL, &wr, &err, timeout_ms < 0 ? NULL : &tv);
    if (r < 0) return -1;
    if (r == 0) return 0;
    if (FD_ISSET(s, &err)) return -1;
    if (heard) *heard = FD_ISSET(s, &rd) != 0;
    if (!FD_ISSET(s, &wr)) return 0;
    /* what the system takes now, without waiting for more room (a blocking send of more waits for it) */
    if (set_blocking(s, 0)) return -1;
    k = (int)send(s, (const char *)p, chunk, SEND_FLAGS);
    e = WSAGetLastError();
    if (set_blocking(s, 1)) return -1;
    if (k < 0) return e == WSAEWOULDBLOCK ? 0 : -1;
    return k;
#else
    struct pollfd q;
    int r;
    q.fd = s;
    q.events = (short)(POLLOUT | (heard ? POLLIN : 0));
    q.revents = 0;
    if (heard) *heard = 0;
    do {
        r = poll(&q, 1, timeout_ms < 0 ? -1 : timeout_ms);
    } while (r < 0 && errno == EINTR);
    if (r < 0) return -1;
    if (r == 0) return 0;
    if (heard) *heard = (q.revents & POLLIN) != 0;
    if (!(q.revents & (POLLOUT | POLLERR | POLLHUP))) return 0;
    do {
        k = (int)send(s, p, (size_t)chunk, SEND_FLAGS | MSG_DONTWAIT);
    } while (k < 0 && errno == EINTR);
    if (k < 0) return errno == EAGAIN || errno == EWOULDBLOCK ? 0 : -1;
    return k;
#endif
}

int64_t nmzp_recv(nmzp_socket s, void *p, size_t n, int timeout_ms) {
    int w = wait_for(sys(s), 0, timeout_ms), k;
    if (w == 0) return -2;
    if (w < 0) return -1;
    for (;;) {
        k = (int)recv(sys(s), (char *)p, n > 1048576 ? 1048576 : (int)n, 0);
#if !defined(_WIN32)
        if (k < 0 && errno == EINTR) continue;
#endif
        break;
    }
    return k < 0 ? -1 : (int64_t)k;
}

void nmzp_close_graceful(nmzp_socket s, int ms) {
    char buf[4096];
    double end = nmzp_clock() + ms / 1000.0;
    if (s == NMZP_NO_SOCKET) return;
#if defined(_WIN32)
    shutdown(sys(s), SD_SEND);
#else
    shutdown(sys(s), SHUT_WR);
#endif
    for (;;) { /* (what the peer still sends is thrown away until it closes, or the time is up) */
        double left = end - nmzp_clock();
        int64_t k;
        if (left <= 0) break;
        k = nmzp_recv(s, buf, sizeof buf, (int)(left * 1000) + 1);
        if (k <= 0) break;
    }
    CLOSE(sys(s));
}

void nmzp_close(nmzp_socket s) {
    if (s == NMZP_NO_SOCKET) return;
#if defined(_WIN32)
    shutdown(sys(s), SD_BOTH);
#else
    shutdown(sys(s), SHUT_RDWR);
#endif
    CLOSE(sys(s));
}

void nmzp_shutdown(nmzp_socket s) {
    if (s == NMZP_NO_SOCKET) return;
#if defined(_WIN32)
    shutdown(sys(s), SD_BOTH);
#else
    shutdown(sys(s), SHUT_RDWR);
#endif
}

/* ------------------------------------------- randomness, sleeping, clocks */

int nmzp_random(void *p, size_t n) {
#if defined(_WIN32)
    return BCryptGenRandom(NULL, (PUCHAR)p, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? 0 : -1;
#else
    int fd = open("/dev/urandom", O_RDONLY);
    unsigned char *c = (unsigned char *)p;
    if (fd < 0) return -1;
    while (n > 0) {
        ssize_t k = read(fd, c, n);
        if (k <= 0) {
            close(fd);
            return -1;
        }
        c += k;
        n -= (size_t)k;
    }
    close(fd);
    return 0;
#endif
}

/* (1.3.0 of round 6a) what a program can use now without swapping (the library's nmz_memory_available, the same
 * sources): Linux MemAvailable (free memory plus the page cache the kernel gives back), Windows' available physical
 * memory, macOS' free, inactive and purgeable pages; 0 = not known */
uint64_t nmzp_memory_available(void) {
#if defined(_WIN32)
    MEMORYSTATUSEX m;
    m.dwLength = sizeof m;
    return GlobalMemoryStatusEx(&m) ? (uint64_t)m.ullAvailPhys : 0;
#elif defined(__APPLE__)
    vm_statistics64_data_t vs;
    mach_msg_type_number_t n = HOST_VM_INFO64_COUNT;
    if (host_statistics64(mach_host_self(), HOST_VM_INFO64, (host_info64_t)&vs, &n) != KERN_SUCCESS) return 0;
    return (uint64_t)(vs.free_count + vs.inactive_count + vs.purgeable_count) * (uint64_t)sysconf(_SC_PAGESIZE);
#else
    char line[160];
    unsigned long long kb = 0;
    int found = 0;
    FILE *f = fopen("/proc/meminfo", "r");
    if (!f) return 0;
    while (!found && fgets(line, sizeof line, f)) found = sscanf(line, "MemAvailable: %llu kB", &kb) == 1;
    fclose(f);
    return found ? (uint64_t)kb * 1024u : 0;
#endif
}

void nmzp_sleep_ms(int ms) {
#if defined(_WIN32)
    Sleep((DWORD)(ms > 0 ? ms : 0));
#else
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0) {
    }
#endif
}

double nmzp_clock(void) {
#if defined(_WIN32)
    static LARGE_INTEGER freq;
    LARGE_INTEGER c;
    if (!freq.QuadPart) QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart / (double)freq.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + ts.tv_nsec * 1e-9;
#endif
}
