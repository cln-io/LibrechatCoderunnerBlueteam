/* blueteam jail shim (LD_PRELOAD=/usr/lib/blueteam/jailshim.so, set only by the .NET and Zeek wrappers).
 *
 * Upstream's job seccomp policy (api/src/nsjail.ts) answers EPERM to sched_setaffinity and socketpair.
 *  - CoreCLR treats a failed sched_setaffinity as fatal: every EZ tool died with
 *    "Failed to create CoreCLR, HRESULT: 0x8007054F".
 *  - Zeek's event loop wants a wake-up fd pair: "Failed to initialize kqueue: Operation not permitted".
 * Both were bisected against the real policy on 2026-12-12. The shim changes nothing about what the kernel
 * allows: it answers inside the process (affinity: pretend success; socketpair: an anonymous pipe, which is
 * what upstream's own Python runtime uses instead of socketpairs). A pipe is one-way: enough for a wake-up
 * pair, not for a program that talks both ways over the pair. Do not preload it globally.
 */
#define _GNU_SOURCE
#include <sched.h>
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>

int sched_setaffinity(pid_t pid, size_t len, const cpu_set_t *mask) {
  (void)pid; (void)len; (void)mask;
  return 0;
}

int socketpair(int domain, int type, int protocol, int sv[2]) {
  (void)domain; (void)protocol;
  int flags = 0;
  if (type & SOCK_CLOEXEC) flags |= O_CLOEXEC;
  if (type & SOCK_NONBLOCK) flags |= O_NONBLOCK;
  return pipe2(sv, flags);
}
