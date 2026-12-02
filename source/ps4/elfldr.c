/* Copyright (C) 2025 John Törnblom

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

#include <elf.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdio.h>

#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <ps4/kernel.h>
#include <ps4/klog.h>
#include <ps4/mdbg.h>

#include "elfldr.h"
#include <ptrace.h>
#include "log.h"

#define ROUND_PG(x) (((x) + (PAGE_SIZE - 1)) & ~(PAGE_SIZE - 1))
#define TRUNC_PG(x) ((x) & ~(PAGE_SIZE - 1))
#define PFLAGS(x)                                                             \
  ((((x) & PF_R) ? PROT_READ : 0) | (((x) & PF_W) ? PROT_WRITE : 0)           \
   | (((x) & PF_X) ? PROT_EXEC : 0))

typedef struct elfldr_ctx {
  uint8_t *elf;
  pid_t pid;

  intptr_t base_addr;
  size_t base_size;
  void *base_mirror;
} elfldr_ctx_t;

static int
r_relative(elfldr_ctx_t *ctx, Elf64_Rela *rela) {
  intptr_t *loc = ctx->base_mirror + rela->r_offset;
  intptr_t val = ctx->base_addr + rela->r_addend;

  *loc = val;

  return 0;
}

static int
data_load(elfldr_ctx_t *ctx, Elf64_Phdr *phdr) {
  void *data = ctx->base_mirror + phdr->p_vaddr;

  if(!phdr->p_memsz) {
    return 0;
  }

  if(!phdr->p_filesz) {
    return 0;
  }

  memcpy(data, ctx->elf + phdr->p_offset, phdr->p_filesz);

  return 0;
}

int
elfldr_sanity_check(uint8_t *elf, size_t elf_size) {
  Elf64_Ehdr *ehdr = (Elf64_Ehdr *)elf;
  Elf64_Phdr *phdr;

  if(elf_size < sizeof(Elf64_Ehdr)
     || elf_size < sizeof(Elf64_Phdr) + ehdr->e_phoff
     || elf_size < sizeof(Elf64_Shdr) + ehdr->e_shoff) {
    return -1;
  }

  if(ehdr->e_ident[0] != 0x7f || ehdr->e_ident[1] != 'E'
     || ehdr->e_ident[2] != 'L' || ehdr->e_ident[3] != 'F') {
    return -1;
  }

  phdr = (Elf64_Phdr *)(elf + ehdr->e_phoff);
  for(int i = 0; i < ehdr->e_phnum; i++) {
    if(phdr[i].p_offset + phdr[i].p_filesz > elf_size) {
      return -1;
    }
  }

  return 0;
}

/* Map the ELF into the target with pt_mmap (RWX) and build it in a local
 * buffer: copy the PT_LOAD data, apply R_X86_64_RELATIVE relocations against
 * the target base, push the image with mdbg_copyin, then apply segment
 * protections. Returns the relocated entry point or 0. */
static intptr_t
elfldr_load(pid_t pid, uint8_t *elf, intptr_t *baseaddr) {
  Elf64_Ehdr *ehdr = (Elf64_Ehdr *)elf;
  Elf64_Phdr *phdr = (Elf64_Phdr *)(elf + ehdr->e_phoff);
  Elf64_Shdr *shdr = (Elf64_Shdr *)(elf + ehdr->e_shoff);

  elfldr_ctx_t ctx = { .elf = elf, .pid = pid };

  size_t min_vaddr = -1;
  size_t max_vaddr = 0;

  int error = 0;

  for(int i = 0; i < ehdr->e_phnum; i++) {
    if(phdr[i].p_vaddr < min_vaddr) {
      min_vaddr = phdr[i].p_vaddr;
    }

    if(max_vaddr < phdr[i].p_vaddr + phdr[i].p_memsz) {
      max_vaddr = phdr[i].p_vaddr + phdr[i].p_memsz;
    }
  }

  min_vaddr = TRUNC_PG(min_vaddr);
  max_vaddr = ROUND_PG(max_vaddr);
  ctx.base_size = max_vaddr - min_vaddr;

  int flags = MAP_PRIVATE | MAP_ANONYMOUS;
  int prot = PROT_READ | PROT_WRITE | PROT_EXEC;
  if(ehdr->e_type == ET_DYN) {
    ctx.base_addr = 0;
  } else if(ehdr->e_type == ET_EXEC) {
    ctx.base_addr = min_vaddr;
    flags |= MAP_FIXED;
  } else {
    puts("elfldr_load: ELF type not supported");
    return 0;
  }

  if(!(ctx.base_mirror = malloc(ctx.base_size))) {
    LOG_PERROR("malloc");
    return 0;
  }

  if((ctx.base_addr
      = pt_mmap(pid, ctx.base_addr, ctx.base_size, prot, flags, -1, 0))
     == -1) {
    puts("pt_mmap failed");
    free(ctx.base_mirror);
    return 0;
  }

  for(int i = 0; i < ehdr->e_phnum && !error; i++) {
    switch(phdr[i].p_type) {
      case PT_LOAD:
        error = data_load(&ctx, &phdr[i]);
        break;
    }
  }

  for(int i = 0; i < ehdr->e_shnum && !error; i++) {
    if(shdr[i].sh_type != SHT_RELA) {
      continue;
    }

    Elf64_Rela *rela = (Elf64_Rela *)(elf + shdr[i].sh_offset);
    for(int j = 0; j < shdr[i].sh_size / sizeof(Elf64_Rela); j++) {
      switch(rela[j].r_info & 0xffffffffl) {
        case R_X86_64_RELATIVE:
          error = r_relative(&ctx, &rela[j]);
          break;
      }
    }
  }

  if(mdbg_copyin(ctx.pid, ctx.base_mirror, ctx.base_addr, ctx.base_size)) {
    LOG_PERROR("mdbg_copyin");
    error = 1;
  }

  for(int i = 0; i < ehdr->e_phnum && !error; i++) {
    if(phdr[i].p_type != PT_LOAD || phdr[i].p_memsz == 0) {
      continue;
    }
    if(pt_mprotect(pid, ctx.base_addr + phdr[i].p_vaddr,
                   ROUND_PG(phdr[i].p_memsz), PFLAGS(phdr[i].p_flags))) {
      puts("pt_mprotect failed");
      error = 1;
    }
  }

  if(pt_msync(pid, ctx.base_addr, ctx.base_size, MS_SYNC)) {
    puts("pt_msync failed");
    error = 1;
  }

  free(ctx.base_mirror);

  if(error) {
    pt_munmap(pid, ctx.base_addr, ctx.base_size);
    return 0;
  }

  *baseaddr = ctx.base_addr;

  return ctx.base_addr + ehdr->e_entry;
}

/* Redirect the stopped process into the loaded ELF: push the old rip as the
 * return address and set rip to the entry point. */
static int
elfldr_prepare_exec(pid_t pid, uint8_t *elf, intptr_t *baseaddr) {
  intptr_t entry;
  struct reg r;

  if(pt_getregs(pid, &r)) {
    LOG_PERROR("pt_getregs");
    return -1;
  }

  if(!(entry = elfldr_load(pid, elf, baseaddr))) {
    puts("elfldr_load failed");
    return -1;
  }

  mdbg_setlong(pid, r.r_rsp - 8, r.r_rip);
  r.r_rsp -= 8;
  r.r_rip = entry;

  if(pt_setregs(pid, &r)) {
    LOG_PERROR("pt_setregs");
    pt_detach(pid, SIGKILL);
    return -1;
  }

  return 0;
}

/* Escape the sandbox for the target: point its root and jail directories at
 * the root vnode, swap in the kernel's prison0, set uid 0, all-ones
 * capabilities and a privileged authid. */
static int
elfldr_raise_privileges(pid_t pid) {
  unsigned char caps[16] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

  if(kernel_set_proc_rootdir(pid, KERNEL_ADDRESS_ROOTVNODE)) {
    LOG_PUTS("kernel_set_proc_rootdir failed");
    return -1;
  }
  if(kernel_set_proc_jaildir(pid, KERNEL_ADDRESS_ROOTVNODE)) {
    LOG_PUTS("kernel_set_proc_jaildir failed");
    return -1;
  }
  if(kernel_set_ucred_prison(pid, KERNEL_ADDRESS_PRISON0)) {
    LOG_PUTS("kernel_set_proc_rootdir failed");
    return -1;
  }

  if(kernel_set_ucred_uid(pid, 0)) {
    LOG_PUTS("kernel_set_ucred_uid failed");
    return -1;
  }
  if(kernel_set_ucred_caps(pid, caps)) {
    return -1;
  }
  if(kernel_set_ucred_authid(pid, 0x3801000000000013l)) {
    LOG_PUTS("kernel_set_ucred_authid failed");
    return -1;
  }

  return 0;
}

int
elfldr_exec(pid_t pid, int stdio, uint8_t *elf, intptr_t *baseaddr) {
  int error = 0;

  if(elfldr_raise_privileges(pid)) {
    puts("Unable to raise privileges");
    pt_detach(pid, SIGKILL);
    return -1;
  }

  if(stdio > 0) {
    stdio = pt_rdup(pid, getpid(), stdio);

    pt_close(pid, STDERR_FILENO);
    pt_close(pid, STDOUT_FILENO);
    pt_close(pid, STDIN_FILENO);

    pt_dup2(pid, stdio, STDIN_FILENO);
    pt_dup2(pid, stdio, STDOUT_FILENO);
    pt_dup2(pid, stdio, STDERR_FILENO);

    pt_close(pid, stdio);
  }

  if(elfldr_prepare_exec(pid, elf, baseaddr)) {
    error = -1;
  }

  return error;
}

/* Override the target's libc heap limit by following the proc param (+56) to
 * sceLibcParam, whose +16 holds a pointer to the heap size. For -1 a scratch
 * word set to 1 is also installed at +32. */
static int
elfldr_set_heap_size(pid_t pid, uint32_t size) {
  intptr_t sceLibcHeapExtendedAlloc;
  intptr_t sceLibcHeapSize;
  intptr_t sceLibcParam;
  intptr_t sceProcParam;
  intptr_t buf;

  if((buf = pt_mmap(pid, 0, PAGE_SIZE, PROT_READ | PROT_WRITE,
                    MAP_ANONYMOUS | MAP_PRIVATE, -1, 0))
     == -1) {
    puts("pt_mmap failed");
    return -1;
  }
  if(pt_dynlib_get_proc_param(pid, buf, buf + 0x100)) {
    puts("pt_dynlib_process_needed_and_relocate failed");
    pt_munmap(pid, buf, PAGE_SIZE);
    return -1;
  }
  if(!(sceProcParam = mdbg_getlong(pid, buf))) {
    LOG_PERROR("mdbg_getlong");
    pt_munmap(pid, buf, PAGE_SIZE);
    return -1;
  }

  if(mdbg_copyout(pid, sceProcParam + 56, &sceLibcParam,
                  sizeof(sceLibcParam))) {
    LOG_PERROR("mdbg_copyout");
    pt_munmap(pid, buf, PAGE_SIZE);
    return -1;
  }

  if(mdbg_copyout(pid, sceLibcParam + 16, &sceLibcHeapSize,
                  sizeof(sceLibcHeapSize))) {
    LOG_PERROR("mdbg_copyout");
    pt_munmap(pid, buf, PAGE_SIZE);
    return -1;
  }

  if(mdbg_setint(pid, sceLibcHeapSize, size)) {
    LOG_PERROR("mdbg_setint");
    pt_munmap(pid, buf, PAGE_SIZE);
    return -1;
  }

  if(size != -1) {
    pt_munmap(pid, buf, PAGE_SIZE);
    return 0;
  }

  sceLibcHeapExtendedAlloc = buf;
  if(mdbg_setlong(pid, sceLibcParam + 32, sceLibcHeapExtendedAlloc)) {
    LOG_PERROR("mdbg_setlong");
    pt_munmap(pid, buf, PAGE_SIZE);
    return -1;
  }

  if(mdbg_setint(pid, sceLibcHeapExtendedAlloc, 1)) {
    LOG_PERROR("mdbg_setint");
    pt_munmap(pid, buf, PAGE_SIZE);
    return -1;
  }

  return 0;
}

static uint8_t *
elfldr_readfile(const char *path) {
  uint8_t *buf;
  ssize_t len;
  FILE *file;

  if(!(file = fopen(path, "rb"))) {
    LOG_PERROR("fopen");
    return 0;
  }

  if(fseek(file, 0, SEEK_END)) {
    LOG_PERROR("fseek");
    return 0;
  }

  if((len = ftell(file)) < 0) {
    LOG_PERROR("ftell");
    return 0;
  }

  if(fseek(file, 0, SEEK_SET)) {
    LOG_PERROR("fseek");
    return 0;
  }

  if(!(buf = malloc(len))) {
    return 0;
  }

  if(fread(buf, 1, len, file) != len) {
    LOG_PERROR("fread");
    free(buf);
    return 0;
  }

  if(fclose(file)) {
    LOG_PERROR("fclose");
    free(buf);
    return 0;
  }

  return buf;
}

/* Runs in the rfork'ed child: clear the budget, open the deci stdio
 * devices, request PTRACE_TRACEME, then exec a stock system eboot so the
 * child stops at exec as a traced process the payload can be loaded into. */
static int
elfldr_rfork_entry(void *progname) {
  const char *SceSpZeroConf = "/system/vsh/app/NPXS21016/eboot.bin";
  char *const argv[] = { "eboot.bin", 0 };

  if(syscall(0x23b, 0)) {
    LOG_PERROR("sys_budget_set");
    return 0;
  }

  if(open("/dev/deci_stdin", O_RDONLY) < 0) {
    LOG_PERROR("open");
    return 0;
  }
  if(open("/dev/deci_stdout", O_WRONLY) < 0) {
    LOG_PERROR("open");
    return 0;
  }
  if(open("/dev/deci_stderr", O_WRONLY) < 0) {
    LOG_PERROR("open");
    return 0;
  }

  if(pt_trace_me()) {
    LOG_PERROR("ptrace");
    return 0;
  }

  execve(SceSpZeroConf, argv, 0);

  LOG_PERROR("execve");
  return 0;
}

/* Create a traced, empty process to host the ELF: rfork a child that execs
 * a system eboot, attach (retrying while EBUSY), relocate its libraries,
 * plant an int3 at a fixed offset from the dynlib entry and run until it
 * hits it, restore the byte, then load the ELF. */
pid_t
elfldr_spawn(char *argv[], int stdio, intptr_t *baseaddr) {
  uint8_t int3instr = 0xcc;
  struct kevent evt;
  intptr_t brkpoint;
  uint8_t orginstr;
  uint8_t *elf;
  void *stack;
  pid_t pid;
  int kq;

  if((kq = kqueue()) < 0) {
    LOG_PERROR("kqueue");
    return -1;
  }

  if(!(stack = malloc(PAGE_SIZE))) {
    LOG_PERROR("malloc");
    close(kq);
    return -1;
  }

  if((pid = rfork_thread(RFPROC | RFCFDG | RFMEM, stack + PAGE_SIZE - 8,
                         elfldr_rfork_entry, 0))
     < 0) {
    LOG_PERROR("rfork_thread");
    free(stack);
    close(kq);
    return -1;
  }

  EV_SET(&evt, pid, EVFILT_PROC, EV_ADD, NOTE_EXEC | NOTE_EXIT, 0, 0);
  if(kevent(kq, &evt, 1, &evt, 1, 0) < 0) {
    LOG_PERROR("kevent");
    free(stack);
    close(kq);
    return -1;
  }

  free(stack);
  close(kq);

  while(pt_attach(pid) == -1) {
    if(errno == EBUSY) {
      continue;
    }
    LOG_PERROR("pt_attach");
    kill(pid, SIGKILL);
    return -1;
  }

  if(pt_dynlib_process_needed_and_relocate(pid)) {
    puts("pt_dynlib_process_needed_and_relocate");
    pt_detach(pid, SIGKILL);
    return -1;
  }

  if(elfldr_set_heap_size(pid, -1)) {
    puts("pt_dynlib_process_needed_and_relocate failed");
    pt_detach(pid, SIGKILL);
    return -1;
  }

  if(!(brkpoint = kernel_dynlib_entry_addr(pid, 0))) {
    puts("kernel_dynlib_entry_addr failed");
    pt_detach(pid, SIGKILL);
    return -1;
  }
  brkpoint += 58;

  if(mdbg_copyout(pid, brkpoint, &orginstr, sizeof(orginstr))) {
    LOG_PERROR("mdbg_copyout");
    pt_detach(pid, SIGKILL);
    return -1;
  }
  if(mdbg_copyin(pid, &int3instr, brkpoint, sizeof(int3instr))) {
    LOG_PERROR("mdbg_copyin");
    pt_detach(pid, SIGKILL);
    return -1;
  }

  if(pt_continue(pid, SIGCONT)) {
    LOG_PERROR("pt_continue");
    pt_detach(pid, SIGKILL);
    return -1;
  }
  if(waitpid(pid, 0, 0) == -1) {
    LOG_PERROR("waitpid");
    pt_detach(pid, SIGKILL);
    return -1;
  }
  if(mdbg_copyin(pid, &orginstr, brkpoint, sizeof(orginstr))) {
    LOG_PERROR("mdbg_copyin");
    pt_detach(pid, SIGKILL);
    return -1;
  }

  if(!(elf = elfldr_readfile(argv[0]))) {
    pt_detach(pid, SIGKILL);
    return -1;
  }

  if(elfldr_exec(pid, stdio, elf, baseaddr)) {
    kill(pid, SIGKILL);
    return -1;
  }

  return pid;
}
