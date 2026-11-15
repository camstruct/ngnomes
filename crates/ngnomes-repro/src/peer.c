/* nGnomes loopback peer.
 *
 * A reproducer may not open sockets, and the reproduction container has no
 * network. A defect that only shows when the target talks to someone is
 * given this peer instead: a fixed program, started by the harness on
 * loopback addresses inside the container, that answers with canned bytes
 * and records every byte it receives. It interprets nothing: the replies
 * are data from its specification, sent one per message received, and
 * what arrives is written down for the harness to judge.
 *
 *   peer SPEC LOG RECORD SECONDS
 *
 * SPEC, one directive per line:
 *   listen IP PORT      a new listener; the lines below belong to it
 *   greet HEX           bytes sent as soon as a connection is accepted
 *   reply CLOSE HEX     the next answer of this listener; CLOSE 1 closes
 *                       the connection after sending it
 *   none                an empty slot, so the indices below keep their meaning
 *   dial IP PORT        instead of listening, connect to a target that
 *                       listens there (tried until it answers); `greet`
 *                       is sent on connecting, the replies as above
 * A message is whatever arrived on a connection before it fell silent for
 * a moment. Each message is answered with the listener's next reply, on
 * whichever connection it came in; when the replies run out the peer only
 * listens.
 *
 * LOG, one event per line: `ready`, `open L C`, `recv L C HEX`,
 * `sent L C N`, `close L C` (L = listener index, C = connection number).
 * RECORD-L.bin holds the raw bytes listener L received.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_LISTENERS 4
#define MAX_REPLIES 32
#define MAX_CONNS 32
#define IDLE_MS 120

struct blob { unsigned char *data; size_t len; int close; };
struct listener { int fd; struct blob greet; struct blob replies[MAX_REPLIES]; int n_replies, next; FILE *record; int dial, dialled; long tried; struct sockaddr_in to; };
struct conn { int fd, listener, id, pending; long last; };

static struct listener listeners[MAX_LISTENERS];
static int n_listeners;
static struct conn conns[MAX_CONNS];
static FILE *log_file;
static volatile sig_atomic_t stop;

static void on_term(int sig) { (void)sig; stop = 1; }

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

static int nibble(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static struct blob unhex(const char *s) {
    struct blob b = {0};
    size_t n = strlen(s) / 2, i;
    b.data = malloc(n + 1);
    if (!b.data) exit(2);
    for (i = 0; i < n; i++) {
        int hi = nibble(s[2 * i]), lo = nibble(s[2 * i + 1]);
        if (hi < 0 || lo < 0) break;
        b.data[i] = (unsigned char)(hi * 16 + lo);
    }
    b.len = i;
    return b;
}

static void log_hex(const char *what, int l, int c, const unsigned char *p, size_t n) {
    size_t i;
    fprintf(log_file, "%s %d %d ", what, l, c);
    for (i = 0; i < n; i++) fprintf(log_file, "%02x", p[i]);
    fputc('\n', log_file);
    fflush(log_file);
}

static void send_all(int fd, const struct blob *b) {
    size_t off = 0;
    while (off < b->len) {
        ssize_t w = send(fd, b->data + off, b->len - off, MSG_NOSIGNAL);
        if (w <= 0) return;
        off += (size_t)w;
    }
}

static void drop(struct conn *c) {
    fprintf(log_file, "close %d %d\n", c->listener, c->id);
    fflush(log_file);
    close(c->fd);
    c->fd = -1;
}

static int load(const char *path) {
    static char line[2 * 65536 + 64];
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    while (fgets(line, sizeof line, f)) {
        char ip[64];
        int port, flag;
        line[strcspn(line, "\r\n")] = 0;
        if (sscanf(line, "listen %63s %d", ip, &port) == 2) {
            struct sockaddr_in a;
            int one = 1, fd;
            if (n_listeners == MAX_LISTENERS) return -1;
            fd = socket(AF_INET, SOCK_STREAM, 0);
            memset(&a, 0, sizeof a);
            a.sin_family = AF_INET;
            a.sin_port = htons((unsigned short)port);
            if (fd < 0 || inet_pton(AF_INET, ip, &a.sin_addr) != 1) return -1;
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
            if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(fd, 16) != 0) return -1;
            memset(&listeners[n_listeners], 0, sizeof listeners[0]);
            listeners[n_listeners++].fd = fd;
        } else if (strcmp(line, "none") == 0) {
            if (n_listeners == MAX_LISTENERS) return -1;
            memset(&listeners[n_listeners], 0, sizeof listeners[0]);
            listeners[n_listeners++].fd = -1;
        } else if (sscanf(line, "dial %63s %d", ip, &port) == 2) {
            struct listener *l;
            if (n_listeners == MAX_LISTENERS) return -1;
            l = &listeners[n_listeners++];
            memset(l, 0, sizeof *l);
            l->fd = -1;
            l->dial = 1;
            l->to.sin_family = AF_INET;
            l->to.sin_port = htons((unsigned short)port);
            if (inet_pton(AF_INET, ip, &l->to.sin_addr) != 1) return -1;
        } else if (n_listeners && strncmp(line, "greet ", 6) == 0) {
            listeners[n_listeners - 1].greet = unhex(line + 6);
        } else if (n_listeners && sscanf(line, "reply %d", &flag) == 1) {
            struct listener *l = &listeners[n_listeners - 1];
            const char *hex = strchr(line + 6, ' ');
            if (l->n_replies < MAX_REPLIES) {
                l->replies[l->n_replies] = unhex(hex ? hex + 1 : "");
                l->replies[l->n_replies++].close = flag;
            }
        }
    }
    fclose(f);
    return n_listeners ? 0 : -1;
}

int main(int argc, char **argv) {
    static unsigned char buf[65536];
    long deadline;
    int i, next_id = 0;
    if (argc != 5) return 2;
    signal(SIGTERM, on_term);
    signal(SIGINT, on_term);
    signal(SIGPIPE, SIG_IGN);
    log_file = fopen(argv[2], "w");
    if (!log_file) return 2;
    if (load(argv[1]) != 0) {
        fprintf(log_file, "error %s\n", strerror(errno));
        fclose(log_file);
        return 1;
    }
    for (i = 0; i < n_listeners; i++) {
        char path[512];
        snprintf(path, sizeof path, "%s-%d.bin", argv[3], i);
        listeners[i].record = fopen(path, "w");
    }
    for (i = 0; i < MAX_CONNS; i++) conns[i].fd = -1;
    fprintf(log_file, "ready\n");
    fflush(log_file);
    deadline = now_ms() + 1000L * atol(argv[4]);
    while (!stop && now_ms() < deadline) {
        struct pollfd fds[MAX_LISTENERS + MAX_CONNS];
        int n = 0, k;
        long t;
        for (i = 0; i < n_listeners; i++) { fds[n].fd = listeners[i].fd; fds[n].events = POLLIN; fds[n++].revents = 0; }
        for (i = 0; i < MAX_CONNS; i++) { fds[n].fd = conns[i].fd; fds[n].events = POLLIN; fds[n++].revents = 0; }
        if (poll(fds, (nfds_t)n, 20) < 0 && errno != EINTR) break;
        for (i = 0; i < n_listeners; i++) {
            if (listeners[i].dial) {
                /* The target may not be up yet: try again every 100 ms. */
                if (listeners[i].dialled || now_ms() - listeners[i].tried < 100) continue;
                listeners[i].tried = now_ms();
                k = socket(AF_INET, SOCK_STREAM, 0);
                if (k < 0) continue;
                if (connect(k, (struct sockaddr *)&listeners[i].to, sizeof listeners[i].to) != 0) { close(k); continue; }
                listeners[i].dialled = 1;
            } else {
                if (listeners[i].fd < 0 || !(fds[i].revents & POLLIN)) continue;
                k = accept(listeners[i].fd, NULL, NULL);
                if (k < 0) continue;
            }
            {
                int slot;
                for (slot = 0; slot < MAX_CONNS && conns[slot].fd >= 0; slot++) {}
                if (slot == MAX_CONNS) { close(k); continue; }
                conns[slot].fd = k;
                conns[slot].listener = i;
                conns[slot].id = next_id++;
                conns[slot].pending = 0;
                conns[slot].last = now_ms();
                fprintf(log_file, "open %d %d\n", i, conns[slot].id);
                fflush(log_file);
                if (listeners[i].greet.len) send_all(k, &listeners[i].greet);
            }
        }
        t = now_ms();
        for (i = 0; i < MAX_CONNS; i++) {
            struct conn *c = &conns[i];
            struct listener *l;
            if (c->fd < 0) continue;
            l = &listeners[c->listener];
            if (fds[n_listeners + i].fd == c->fd && (fds[n_listeners + i].revents & (POLLIN | POLLHUP | POLLERR))) {
                ssize_t r = recv(c->fd, buf, sizeof buf, 0);
                if (r <= 0) { drop(c); continue; }
                log_hex("recv", c->listener, c->id, buf, (size_t)r);
                if (l->record) { fwrite(buf, 1, (size_t)r, l->record); fflush(l->record); }
                c->pending = 1;
                c->last = t;
            } else if (c->pending && t - c->last >= IDLE_MS) {
                c->pending = 0;
                if (l->next < l->n_replies) {
                    struct blob *b = &l->replies[l->next++];
                    send_all(c->fd, b);
                    fprintf(log_file, "sent %d %d %zu\n", c->listener, c->id, b->len);
                    fflush(log_file);
                    if (b->close) { shutdown(c->fd, SHUT_WR); drop(c); }
                }
            }
        }
    }
    fclose(log_file);
    return 0;
}
