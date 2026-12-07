//go:build darwin && cgo

package main

/*
#cgo nocallback process_path
#include <arpa/inet.h>
#include <libproc.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <unistd.h>

static int socket_matches(int pid, int fd, int udp, int port, int peer) {
  struct socket_fdinfo socket;
  if (proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, &socket, sizeof(socket)) !=
      sizeof(socket))
    return 0;
  const struct in_sockinfo *in;
  if (!udp && socket.psi.soi_kind == SOCKINFO_TCP)
    in = &socket.psi.soi_proto.pri_tcp.tcpsi_ini;
  else if (udp && socket.psi.soi_kind == SOCKINFO_IN &&
           socket.psi.soi_protocol == IPPROTO_UDP)
    in = &socket.psi.soi_proto.pri_in;
  else
    return 0;
  if (ntohs(in->insi_lport) != port ||
      (!udp && ntohs(in->insi_fport) != peer))
    return 0;
  if (!udp && socket.psi.soi_family == AF_INET &&
      (ntohl(in->insi_faddr.ina_46.i46a_addr4.s_addr) >> 24) != 127)
    return 0;
  return 1;
}

static int matching_fd(int pid, int udp, int port, int peer, uint64_t hint) {
  int hint_fd = (int)(hint >> 32) == pid ? (int)(uint32_t)hint : -1;
  if (hint_fd >= 0 && socket_matches(pid, hint_fd, udp, port, peer))
    return hint_fd;
  int n = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
  if (n <= 0)
    return -1;
  size_t cap = (size_t)n + 16 * sizeof(struct proc_fdinfo);
  struct proc_fdinfo *fds = malloc(cap);
  if (!fds)
    return -1;
  n = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, (int)cap);
  int found = -1;
  int count = n > 0 ? n / (int)sizeof(*fds) : 0;
  // Concurrent short connections tend to occupy nearby descriptors. Start
  // beside the previous socket and expand both ways within this PID. Every
  // descriptor remains reachable even if libproc returns an unordered list.
  int high = 0;
  while (high < count && fds[high].proc_fd < hint_fd)
    high++;
  int low = high - 1;
  int next_high = 1;
  while (low >= 0 || high < count) {
    int take_high = high < count && (low < 0 || next_high);
    int i = take_high ? high++ : low--;
    next_high = !take_high;
    int fd = fds[i].proc_fd;
    if (fd != hint_fd && fds[i].proc_fdtype == PROX_FDTYPE_SOCKET &&
        socket_matches(pid, fd, udp, port, peer)) {
      found = fd;
      break;
    }
  }
  free(fds);
  return found;
}

static uint64_t owner_path(int pid, int udp, int port, int peer, uint64_t hint,
                           char *out, size_t size) {
  int fd = matching_fd(pid, udp, port, peer, hint);
  if (fd < 0 || proc_pidpath(pid, out, (uint32_t)size) <= 0)
    return 0;
  return ((uint64_t)(uint32_t)pid << 32) | (uint32_t)fd;
}

// Hints only accelerate checking a PID at its original position in the search.
// Shared descriptors and inherited sockets keep their previous PID precedence.
static uint64_t process_path(int udp, int port, int peer, int recent,
                             uint64_t hint, char *out, size_t size) {
  uint64_t owner = 0;
  if (recent > 0) {
    owner = owner_path(recent, udp, port, peer, hint, out, size);
    if (owner)
      return owner;
  }
  int bytes = proc_listpids(PROC_UID_ONLY, getuid(), NULL, 0);
  if (bytes <= 0)
    return 0;
  int cap = bytes + 64 * sizeof(pid_t);
  pid_t *pids = malloc(cap);
  if (!pids)
    return 0;
  bytes = proc_listpids(PROC_UID_ONLY, getuid(), pids, cap);
  for (int i = 0; i < bytes / (int)sizeof(pid_t); i++) {
    if (pids[i] <= 0 || pids[i] == recent || pids[i] == getpid())
      continue;
    owner = owner_path(pids[i], udp, port, peer, hint, out, size);
    if (owner)
      break;
  }
  free(pids);
  return owner;
}
*/
import "C"
import (
	"net"
	"sync"
	"sync/atomic"
)

// Keep the preferred PID and its most recent descriptor as one observation.
// New source ports often reuse the same descriptor in a long-running client.
var lastSocketOwner atomic.Uint64

// proc_pidpath needs a writable 4 KiB buffer. GoString copies the name
// before returning the buffer, so each flow retains only its path.
type processPathBuffer [C.PROC_PIDPATHINFO_MAXSIZE]C.char

var processPathBuffers = sync.Pool{New: func() any { return new(processPathBuffer) }}

// Hints contain no cached paths. Ports, descriptors and PIDs can all be
// recycled. Every hit still checks the live socket and reads its current path.
type processHint struct {
	tuple uint64
	owner uint64
}

var socketHints [256]atomic.Pointer[processHint]

func localProcess(network, source string, port, peer int) string {
	if port <= 0 || !net.ParseIP(source).IsLoopback() {
		return ""
	}
	var udp C.int
	tuple := uint64(port)<<16 | uint64(peer)
	if network == "udp" {
		udp = 1
		tuple |= 1 << 32
	}
	slot := &socketHints[uint8(port^peer^int(udp))]
	hint := slot.Load()
	recent := lastSocketOwner.Load()
	candidate := recent
	if hint != nil && hint.tuple == tuple {
		candidate = hint.owner
	}
	buf := processPathBuffers.Get().(*processPathBuffer)
	owner := uint64(C.process_path(udp, C.int(port), C.int(peer), C.int(recent>>32), C.uint64_t(candidate), &buf[0], C.size_t(len(buf))))
	if owner == 0 {
		processPathBuffers.Put(buf)
		return ""
	}
	lastSocketOwner.Store(owner)
	if hint == nil || hint.tuple != tuple || hint.owner != owner {
		slot.Store(&processHint{tuple: tuple, owner: owner})
	}
	path := C.GoString(&buf[0])
	processPathBuffers.Put(buf)
	return path
}
