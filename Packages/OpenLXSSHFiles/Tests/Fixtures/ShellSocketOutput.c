/* Standalone, local-only regression for the private libssh2 socket callbacks.
 * Use the real bridge and a socketpair with deterministic short writes. No SSH
 * packets, credentials, server, or test hooks in the shipped library. */
#include <assert.h>
#include <errno.h>
#include <sys/socket.h>

static size_t allowance;
static int blocked_error = EAGAIN;
static ssize_t limited_send(int fd, const void *bytes, size_t length, int flags) {
    if(!allowance) { errno = blocked_error; return -1; }
    size_t count = length < allowance ? length : allowance;
    ssize_t rc = send(fd, bytes, count, flags);
    if(rc > 0) allowance -= (size_t)rc;
    return rc;
}

#define send limited_send
#include "../../Sources/COpenLXSSHFiles/Bridge.c"
#undef send

int main(void) {
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    rf_connection *c = rf_connection_create(pair[0]);
    assert(c);
    void *context = c;
    const char bytes[] = "123456789";
    char received[16];

    /* Before shell startup an ordinary EAGAIN must pass straight through. */
    assert(session_send(c->socket, bytes, 9, 0, &context) == -EAGAIN);
    assert(!c->output.bytes);
    c->shell_started = 1;
    for(int step = STEP_READ; step <= STEP_CLOSE; ++step) {
        /* Two callbacks in a single API step must preserve their order. */
        allowance = 2;
        assert(session_send(c->socket, bytes, 5, 0, &context) == 5);
        assert(session_send(c->socket, bytes + 5, 4, 0, &context) == 4);
        assert(c->output.length == 7 && c->output.offset == 0);
        int result = step == STEP_READ ? LIBSSH2_ERROR_EAGAIN : 9;
        assert(finish_shell_step(c, step, bytes, 9, result) == LIBSSH2_ERROR_EAGAIN);
        assert(flush_shell_output(c, step, bytes + 1, 9) == RF_INVALID);
        assert(flush_shell_output(c, step, bytes, 8) == RF_INVALID);
        assert(flush_shell_output(c, step == STEP_READ ? STEP_WRITE : STEP_READ, bytes, 9) == RF_INVALID);
        assert(flush_shell_output(c, step, bytes, 9) == LIBSSH2_ERROR_EAGAIN);
        allowance = 3;
        assert(flush_shell_output(c, step, bytes, 9) == LIBSSH2_ERROR_EAGAIN);
        assert(c->output.offset == 3);
        allowance = 4;
        assert(flush_shell_output(c, step, bytes, 9) == result);
        assert(!c->output.bytes);
        assert(recv(pair[1], received, sizeof(received), MSG_DONTWAIT) == 9);
        assert(memcmp(bytes, received, 9) == 0);
    }

    /* Full buffer, hard failure, then abort. No queued bytes may reach the peer. */
    static unsigned char full[RF_SHELL_WINDOW];
    assert(session_send(c->socket, full, sizeof(full), 0, &context) == sizeof(full));
    assert(session_send(c->socket, bytes, 1, 0, &context) == -ENOBUFS);
    assert(finish_shell_step(c, STEP_WRITE, bytes, 9, 9) == LIBSSH2_ERROR_EAGAIN);
    blocked_error = ECONNRESET;
    assert(flush_shell_output(c, STEP_WRITE, bytes, 9) == LIBSSH2_ERROR_SOCKET_SEND);
    assert(rf_shell_take_socket_error(c) == ECONNRESET);
    assert(rf_shell_take_socket_error(c) == 0);
    rf_connection_cancel(c);
    allowance = sizeof(full);
    assert(flush_shell_output(c, STEP_WRITE, bytes, 9) == RF_CANCELLED);
    assert(session_send(c->socket, bytes, 9, 0, &context) == -ECANCELED);
    rf_connection_close(c);
    assert(!c->output.bytes && !c->allocations);
    assert(recv(pair[1], received, sizeof(received), MSG_DONTWAIT) == 0);
    rf_connection_destroy(c);
    close(pair[0]); close(pair[1]);
    return 0;
}
