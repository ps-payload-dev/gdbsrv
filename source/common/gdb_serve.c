/* Copyright (C) 2024 John Törnblom

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any
later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file COPYING. If not, see
<http://www.gnu.org/licenses/>.  */

#include <errno.h>
#include <poll.h>
#include <time.h>
#include <sys/types.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <netinet/in.h>
#include <netinet/tcp.h>

#include <sys/socket.h>

#include "gdb_resp.h"
#include "log.h"

static void *
gdb_thread(void *args) {
  int fd = (int)(long)args;
  int optval = 1;

  if(setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, (char *)&optval,
                sizeof(optval))) {
    LOG_PERROR("setsockopt");
    close(fd);
    return NULL;
  }

  optval = 1;
  if(setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (char *)&optval,
                sizeof(optval))) {
    LOG_PERROR("setsockopt");
    close(fd);
    return NULL;
  }

  gdb_response_session(fd);
  close(fd);
  pthread_exit(NULL);

  return NULL;
}

/* Detect a suspend/resume cycle: CLOCK_MONOTONIC does not advance in rest
 * mode, so the wall-clock minus monotonic offset jumps by the time spent
 * asleep. A jump over 5 seconds means the listener must be recreated. */
static int
resumed_from_suspend(void) {
  static time_t last_offset;
  static int known;
  struct timespec mono;
  time_t offset;
  int resumed;

  if(clock_gettime(CLOCK_MONOTONIC, &mono)) {
    return 0;
  }
  offset = time(0) - mono.tv_sec;
  resumed = known && offset - last_offset > 5;
  last_offset = offset;
  known = 1;

  return resumed;
}

/* Accept GDB connections, one thread each. Returns (so the caller can
 * rebuild the socket) when the system resumed from suspend, poll reports the
 * listener broken, or accept keeps failing while the socket looks ready. */
int
gdb_serve(uint16_t port) {
  struct sockaddr_in server_addr;
  struct sockaddr_in client_addr;
  char ip[INET_ADDRSTRLEN];
  struct ifaddrs *ifaddr;
  int ifaddr_wait = 1;
  socklen_t addr_len;
  pthread_t trd;
  int connfd;
  int srvfd;

  if(getifaddrs(&ifaddr) == -1) {
    LOG_PERROR("getifaddrs");
    exit(EXIT_FAILURE);
  }

  signal(SIGPIPE, SIG_IGN);

  for(struct ifaddrs *ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
    if(ifa->ifa_addr == NULL) {
      continue;
    }

    if(ifa->ifa_addr->sa_family != AF_INET) {
      continue;
    }

    if(!strncmp("lo", ifa->ifa_name, 2)) {
      continue;
    }

    struct sockaddr_in *in = (struct sockaddr_in *)ifa->ifa_addr;
    inet_ntop(AF_INET, &(in->sin_addr), ip, sizeof(ip));

    if(!strncmp("0.", ip, 2)) {
      continue;
    }

    printf("Serving GDB on %s:%d (%s)\n", ip, port, ifa->ifa_name);
    ifaddr_wait = 0;
  }

  freeifaddrs(ifaddr);

  if(ifaddr_wait) {
    return 0;
  }

  if((srvfd = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
    LOG_PERROR("socket");
    return -1;
  }

  if(setsockopt(srvfd, SOL_SOCKET, SO_REUSEADDR, &(int){ 1 }, sizeof(int))
     < 0) {
    LOG_PERROR("setsockopt");
    return -1;
  }

  memset(&server_addr, 0, sizeof(server_addr));
  server_addr.sin_family = AF_INET;
  server_addr.sin_addr.s_addr = htonl(INADDR_ANY);
  server_addr.sin_port = htons(port);

  if(bind(srvfd, (struct sockaddr *)&server_addr, sizeof(server_addr)) != 0) {
    LOG_PERROR("bind");
    return -1;
  }

  if(listen(srvfd, 5) != 0) {
    LOG_PERROR("listen");
    return -1;
  }

  addr_len = sizeof(client_addr);

  fcntl(srvfd, F_SETFL, fcntl(srvfd, F_GETFL, 0) | O_NONBLOCK);

  int stale = 0;

  while(1) {
    struct pollfd pfd = { .fd = srvfd, .events = POLLIN };
    int ready = poll(&pfd, 1, 1000);

    if(!ready) {
      stale = 0;
    }
    if(resumed_from_suspend()) {
      LOG_PUTS("the system resumed, opening a new listener");
      break;
    }
    if(ready > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
      LOG_PUTS("the listener was lost, opening a new one");
      break;
    }

    addr_len = sizeof(client_addr);
    if((connfd = accept(srvfd, (struct sockaddr *)&client_addr, &addr_len))
       < 0) {
      if(errno == EINTR || errno == ECONNABORTED || errno == EAGAIN
         || errno == EWOULDBLOCK) {
        if(ready != 0 && ++stale >= 5) {
          LOG_PUTS("the listener went stale, opening a new one");
          break;
        }
        continue;
      }
      LOG_PERROR("accept");
      break;
    }
    stale = 0;
    fcntl(connfd, F_SETFL, fcntl(connfd, F_GETFL, 0) & ~O_NONBLOCK);

    pthread_create(&trd, NULL, gdb_thread, (void *)(long)connfd);
  }

  return close(srvfd);
}
