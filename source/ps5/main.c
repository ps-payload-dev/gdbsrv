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

#include <signal.h>
#include <sys/types.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <sys/syscall.h>
#include <sys/sysctl.h>

#include "gdb_serve.h"
#include "log.h"

typedef struct notify_request {
  char useless1[45];
  char message[3075];
} notify_request_t;

int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);

/* Find a process by thread name from the raw KERN_PROC_ALL sysctl buffer
 * (mib 1.14.8.0), reading kinfo_proc fields at fixed offsets (pid at 72,
 * tdname at 447). Skips this process. */
static pid_t
find_pid(const char *name) {
  int mib[4] = { 1, 14, 8, 0 };
  pid_t mypid = getpid();
  pid_t pid = -1;
  size_t buf_size;
  uint8_t *buf;

  if(sysctl(mib, 4, 0, &buf_size, 0, 0)) {
    LOG_PERROR("sysctl");
    return -1;
  }

  if(!(buf = malloc(buf_size))) {
    LOG_PERROR("malloc");
    return -1;
  }

  if(sysctl(mib, 4, buf, &buf_size, 0, 0)) {
    LOG_PERROR("sysctl");
    free(buf);
    return -1;
  }

  for(uint8_t *ptr = buf; ptr < (buf + buf_size);) {
    int ki_structsize = *(int *)ptr;
    pid_t ki_pid = *(pid_t *)&ptr[72];
    char *ki_tdname = (char *)&ptr[447];

    ptr += ki_structsize;
    if(!strcmp(name, ki_tdname) && ki_pid != mypid) {
      pid = ki_pid;
    }
  }

  free(buf);

  return pid;
}

static void
describe_address(int port, char *out, size_t size) {
  char ip[INET_ADDRSTRLEN] = "127.0.0.1";
  char ifname[IFNAMSIZ] = "lo0";
  struct ifaddrs *ifaddr;
  int found = 0;

  if(getifaddrs(&ifaddr) == 0) {
    for(struct ifaddrs *ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
      char addr[INET_ADDRSTRLEN];
      int preferred;

      if(ifa->ifa_addr == NULL || ifa->ifa_addr->sa_family != AF_INET
         || !strncmp("lo", ifa->ifa_name, 2)) {
        continue;
      }

      inet_ntop(AF_INET, &((struct sockaddr_in *)ifa->ifa_addr)->sin_addr,
                addr, sizeof(addr));
      if(!strncmp("0.", addr, 2)) {
        continue;
      }

      preferred = !strncmp("wlan", ifa->ifa_name, 4)
               || !strncmp("eth", ifa->ifa_name, 3);
      if(!found || preferred) {
        snprintf(ip, sizeof(ip), "%s", addr);
        snprintf(ifname, sizeof(ifname), "%s", ifa->ifa_name);
        found = 1;
        if(preferred) {
          break;
        }
      }
    }
    freeifaddrs(ifaddr);
  }

  snprintf(out, size, "%s:%d (%s)", ip, port, ifname);
}

int
main(int argc, char **argv, char **envp) {
  notify_request_t req;
  char where[64];
  uint16_t port = 2159;
  int notify_user = 1;
  pid_t pid;
  char c;

  syscall(SYS_thr_set_name, -1, "gdbsrv.elf");
  syscall(SYS_setsid);

  while((c = getopt(argc, argv, "p:qh")) != -1) {
    switch(c) {
      case 'p':
        port = atoi(optarg);
        break;

      case 'q':
        notify_user = 0;
        break;

      case 'h':
      default:
        printf("usage: %s [-p PORT] [-q]\n", argv[0]);
        puts("");
        printf("options:");
        printf("    -p PORT    Bind the socket server to the given PORT "
               "(default: 2159)\n");
        printf("    -q         Do not send an on-screen notification when the "
               "server starts\n");
        return EXIT_FAILURE;
    }
  }

  puts(
      ".-------------------------------------------------------------------.");
  puts(
      "|              _   _                                       _    __  |");
  puts(
      "|   __ _    __| | | |__    ___   _ __  __   __       ___  | |  / _| |");
  puts("|  / _` |  / _` | | '_ \\  / __| | '__| \\ \\ / /      / _ \\ | | | "
       "|_  |");
  puts("| | (_| | | (_| | | |_) | \\__ \\ | |     \\ V /   _  |  __/ | | |  "
       "_| |");
  puts("|  \\__, |  \\__,_| |_.__/  |___/ |_|      \\_/   (_)  \\___| |_| |_| "
       "  |");
  puts(
      "|  |___/                                                            |");
  printf("| %-32s Copyright (C) 2025 John Törnblom |\n", VERSION_TAG);
  puts(
      "'-------------------------------------------------------------------'");

  printf("Socket server was compiled at %s %s\n", __DATE__, __TIME__);

  while((pid = find_pid("gdbsrv.elf")) > 0) {
    if(kill(pid, SIGKILL)) {
      LOG_PERROR("kill");
      exit(-1);
    }
    sleep(1);
  }

  if(notify_user) {
    bzero(&req, sizeof req);
    describe_address(port, where, sizeof where);
    snprintf(req.message, sizeof req.message, "Serving GDB on %s", where);
    sceKernelSendNotificationRequest(0, &req, sizeof req, 0);
  }

  chdir("/user/temp");
  while(1) {
    gdb_serve(port);
    sleep(3);
  }

  return 0;
}
