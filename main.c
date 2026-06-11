/* savemntdmp
 *
 * On-console recon payload for the PlayStation 5. Run it on a jailbroken console
 * (ps5debug-NG / elfldr); it resolves firmware-specific offsets, scans process
 * memory, dumps a process image, and writes the results under
 *     /data/savemntOffsets/
 * A toast notification reports success or failure.
 *
 * What it resolves (exported symbols, so the RVA is exact for the running
 * firmware):
 *   libSceSaveData.sprx      : sceSaveDataMount, sceSaveDataUmount,
 *                              sceSaveDataDirNameSearch,
 *                              sceSaveDataTransferringMount,
 *                              sceSaveDataInitialize3
 *   libSceUserService.sprx   : sceUserServiceGetInitialUser,
 *                              sceUserServiceGetLoginUserIdList,
 *                              sceUserServiceGetUserName
 *   libSceLibcInternal.sprx  : opendir, readdir, closedir, strcpy,
 *                              fopen, fread, fclose
 *
 * Export RVAs are process-independent: if a module is not mapped into
 * SceShellCore the payload loads it into its own process and resolves it there.
 *
 * It also scans SceShellCore memory for given C-strings (reporting each match as
 * an RVA) and dumps a flat SceShellCore image where file offset == RVA.
 *
 * Licensed GPL-3, matching ps5-payload-sdk.
 */

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/user.h>
#include <unistd.h>

#include <ps5/kernel.h>
#include <ps5/mdbg.h>

/* libkernel: load a system .sprx into the current process. Returns a module
 * handle (>0) on success, negative errno on failure. Not declared by the SDK
 * headers, so prototype it here (same pattern as the notify call below). */
int sceKernelLoadStartModule(const char *name, size_t argc, const void *argv,
                             uint32_t flags, const void *opt, int *res);

#define OUT_DIR  "/data/savemntOffsets"
#define OUT_PATH OUT_DIR "/offset.txt"
#define IMG_PATH OUT_DIR "/shellcore.bin"

/* ------------------------------------------------------------------ */
/* notifications                                                       */
/* ------------------------------------------------------------------ */

typedef struct notify_request {
  char     useless1[45];
  char     message[3075];
} notify_request_t;

int sceKernelSendNotificationRequest(int device, notify_request_t *req,
                                     size_t size, int blocking);

static void
notify(const char *fmt, ...) {
  notify_request_t req;
  va_list args;

  memset(&req, 0, sizeof(req));
  va_start(args, fmt);
  vsnprintf(req.message, sizeof(req.message), fmt, args);
  va_end(args);

  sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

/* ------------------------------------------------------------------ */
/* process discovery                                                   */
/* ------------------------------------------------------------------ */

static pid_t
find_pid(const char *name) {
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
  size_t buf_size;
  void *buf;
  pid_t pid = -1;

  if(sysctl(mib, 4, NULL, &buf_size, NULL, 0)) {
    return -1;
  }
  if(!(buf = malloc(buf_size))) {
    return -1;
  }
  if(sysctl(mib, 4, buf, &buf_size, NULL, 0)) {
    free(buf);
    return -1;
  }

  for(void *ptr = buf; ptr < (buf + buf_size);) {
    struct kinfo_proc *ki = (struct kinfo_proc *)ptr;
    if(ki->ki_structsize == 0) {
      break;
    }
    ptr += ki->ki_structsize;
    if(!strcmp(ki->ki_comm, name)) {
      pid = ki->ki_pid;
      break;
    }
  }

  free(buf);
  return pid;
}

/* ------------------------------------------------------------------ */
/* export resolution                                                   */
/* ------------------------------------------------------------------ */

/* Resolve a module in 'pid', returning its mapbase and handle. */
static intptr_t
module_base(pid_t pid, const char *basename, uint32_t *handle_out) {
  uint32_t handle = 0;
  if(kernel_dynlib_handle(pid, basename, &handle)) {
    return 0;
  }
  *handle_out = handle;
  return kernel_dynlib_mapbase_addr(pid, handle);
}

/* Resolve one export's RVA (addr - mapbase) and append a line to 'fp'. */
static void
dump_sym(FILE *fp, pid_t pid, uint32_t handle, intptr_t base,
         const char *sym) {
  intptr_t addr = kernel_dynlib_dlsym(pid, handle, sym);
  if(addr && base) {
    fprintf(fp, "    %-32s 0x%lX\n", sym, (unsigned long)(addr - base));
  } else {
    fprintf(fp, "    %-32s <UNRESOLVED>\n", sym);
  }
}

/* Resolve a whole module: print base, then each symbol's RVA. Returns 0 ok. */
static int
dump_module(FILE *fp, pid_t pid, const char *basename,
            const char *const *syms, int nsyms) {
  uint32_t handle = 0;
  intptr_t base = module_base(pid, basename, &handle);

  fprintf(fp, "%s\n", basename);
  if(!base) {
    fprintf(fp, "    <module not loaded in SceShellCore>\n\n");
    return -1;
  }
  fprintf(fp, "    base                             0x%lX\n",
          (unsigned long)base);
  for(int i = 0; i < nsyms; i++) {
    dump_sym(fp, pid, handle, base, syms[i]);
  }
  fprintf(fp, "\n");
  return 0;
}

static const char *const savedata_syms[] = {
  "sceSaveDataMount",
  "sceSaveDataUmount",
  "sceSaveDataDirNameSearch",
  "sceSaveDataTransferringMount",
  "sceSaveDataInitialize3",
};

/* Resolve libSceSaveData.sprx exports.
 *
 * SceShellCore loads libSceSaveData.sprx only while it is actively performing a
 * save-data operation, so most of the time it is "not loaded" there and the
 * straight cross-process resolve fails. The five symbols we need are *exports*
 * of the .sprx, and an export's RVA (addr - module_base) is identical in every
 * process that maps the module on a given firmware. So: try SceShellCore first
 * (matches the Save Mounter's injection target exactly); if absent, load the
 * module into our own process and resolve there - the RVAs are the same and
 * drop straight into Offsets.cs. */
static int
dump_savedata(FILE *fp, pid_t sc_pid) {
  const int nsyms = sizeof(savedata_syms) / sizeof(*savedata_syms);
  uint32_t handle = 0;
  pid_t pid = sc_pid;
  const char *src = "SceShellCore";
  intptr_t base = module_base(pid, "libSceSaveData.sprx", &handle);

  if(!base) {
    /* Force the module into our own address space; same firmware => same
     * export RVAs as it would have inside SceShellCore. */
    if(sceKernelLoadStartModule("libSceSaveData.sprx", 0, 0, 0, 0, 0) <= 0) {
      sceKernelLoadStartModule("/system/common/lib/libSceSaveData.sprx",
                               0, 0, 0, 0, 0);
    }
    pid = getpid();
    handle = 0;
    base = module_base(pid, "libSceSaveData.sprx", &handle);
    src = "self (loaded; export RVAs are process-independent)";
  }

  fprintf(fp, "libSceSaveData.sprx\n");
  if(!base) {
    fprintf(fp, "    <module not loaded and could not be loaded>\n\n");
    return -1;
  }
  fprintf(fp, "    base                             0x%lX  [%s]\n",
          (unsigned long)base, src);
  for(int i = 0; i < nsyms; i++) {
    dump_sym(fp, pid, handle, base, savedata_syms[i]);
  }
  fprintf(fp, "\n");
  return 0;
}

/* ------------------------------------------------------------------ */
/* SceShellCore string scan                                            */
/* ------------------------------------------------------------------ */

/* Scan SceShellCore memory for an exact C-string (NUL terminated) and print
 * every match as an RVA relative to 'base'. Returns the number of matches. */
static int
scan_cstring(FILE *fp, pid_t pid, intptr_t base, size_t span,
             const char *needle) {
  const size_t CHUNK = 0x10000;
  const size_t OVERLAP = 64;       /* so a match on a chunk boundary survives */
  size_t needle_len = strlen(needle);
  uint8_t *buf = malloc(CHUNK + OVERLAP);
  int matches = 0;

  if(!buf) {
    return 0;
  }

  fprintf(fp, "    \"%s\" matches:\n", needle);
  for(size_t off = 0; off < span; off += CHUNK) {
    size_t want = CHUNK + OVERLAP;
    if(mdbg_copyout(pid, base + off, buf, want)) {
      /* Unmapped region - stop scanning forward. */
      break;
    }
    for(size_t i = 0; i + needle_len < want && (off + i) < span; i++) {
      if(!memcmp(buf + i, needle, needle_len) &&
         buf[i + needle_len] == 0x00) {
        fprintf(fp, "        0x%lX\n", (unsigned long)(off + i));
        matches++;
      }
    }
  }
  if(!matches) {
    fprintf(fp, "        <none found>\n");
  }
  free(buf);
  return matches;
}

/* ------------------------------------------------------------------ */
/* SceShellCore image dump                                             */
/* ------------------------------------------------------------------ */

/* Dump the SceShellCore image to 'path' as a flat blob starting at mapbase, so
 * file offset == RVA. Used to locate the 8 non-exported code-patch sites by
 * disassembly off-console. Copies page-aligned chunks; on the first unmapped
 * page it pads with zeros and keeps going up to 'span' so a hole in .data does
 * not truncate later .text/.rodata. Returns bytes written (incl. padding). */
static size_t
dump_image(pid_t pid, intptr_t base, size_t span, const char *path) {
  const size_t CHUNK = 0x10000;
  uint8_t *buf = malloc(CHUNK);
  size_t written = 0;
  FILE *fp;

  if(!buf) {
    return 0;
  }
  if(!(fp = fopen(path, "wb"))) {
    free(buf);
    return 0;
  }

  for(size_t off = 0; off < span; off += CHUNK) {
    if(mdbg_copyout(pid, base + off, buf, CHUNK)) {
      memset(buf, 0, CHUNK); /* unmapped page -> zero-fill, keep alignment */
    }
    fwrite(buf, 1, CHUNK, fp);
    written += CHUNK;
  }

  fclose(fp);
  free(buf);
  return written;
}

/* ------------------------------------------------------------------ */
/* main                                                                */
/* ------------------------------------------------------------------ */

static const char *const userservice_syms[] = {
  "sceUserServiceGetInitialUser",
  "sceUserServiceGetLoginUserIdList",
  "sceUserServiceGetUserName",
};

static const char *const libc_syms[] = {
  "opendir", "readdir", "closedir", "strcpy",
  "fopen", "fread", "fclose",
};

static const char *const sdmemory_strings[] = {
  "sce_sdmemory",
  "sce_sdmemory1",
  "sce_sdmemory2",
  "sce_sdmemory3",
};

int
main(void) {
  notify("SaveMnt Offset Dumper - StonedModder");

  uint32_t fw = kernel_get_fw_version();
  uint16_t fw_high = (uint16_t)(fw >> 16);
  unsigned fw_dec = ((fw_high >> 12) & 0xF) * 1000 +
                    ((fw_high >>  8) & 0xF) *  100 +
                    ((fw_high >>  4) & 0xF) *   10 +
                     (fw_high        & 0xF);

  pid_t pid = find_pid("SceShellCore");
  if(pid < 0) {
    notify("SaveMnt Dumper FAILED: SceShellCore not found");
    return -1;
  }

  mkdir(OUT_DIR, 0777);
  FILE *fp = fopen(OUT_PATH, "w");
  if(!fp) {
    notify("SaveMnt Dumper FAILED: cannot write %s", OUT_PATH);
    return -1;
  }

  fprintf(fp, "SaveMnt Offset Dumper - StonedModder\n");
  fprintf(fp, "Firmware: %u.%02u  (raw 0x%08X)\n",
          fw_dec / 100, fw_dec % 100, fw);
  fprintf(fp, "SceShellCore pid: %d\n\n", pid);

  fprintf(fp, "=== Library exports (Offsets.cs) ===\n");
  int ok = 0;
  ok += dump_savedata(fp, pid) == 0;
  ok += dump_module(fp, pid, "libSceUserService.sprx",
                    userservice_syms,
                    sizeof(userservice_syms) / sizeof(*userservice_syms)) == 0;
  ok += dump_module(fp, pid, "libSceLibcInternal.sprx",
                    libc_syms,
                    sizeof(libc_syms) / sizeof(*libc_syms)) == 0;

  /* SceShellCore executable base (handle 0 == main module). */
  intptr_t sc_base = kernel_dynlib_mapbase_addr(pid, 0);
  fprintf(fp, "=== SceShellCore (Patches.cs) ===\n");
  fprintf(fp, "    base                             0x%lX\n", (unsigned long)sc_base);
  fprintf(fp, "    (code-patch RVAs below are relative to this base)\n\n");

  if(sc_base) {
    /* Scan a generous span; scan_cstring stops at the first unmapped page. */
    const size_t SPAN = 0x6000000; /* 96 MiB upper bound */
    for(size_t i = 0; i < sizeof(sdmemory_strings)/sizeof(*sdmemory_strings); i++) {
      scan_cstring(fp, pid, sc_base, SPAN, sdmemory_strings[i]);
    }
    /* Dump the shellcore image so the 8 code-patch sites can be located by
     * disassembly off-console. Flat blob from mapbase => file offset == RVA.
     * 0x2000000 (32 MiB) covers .text + .rodata for all known FWs. */
    const size_t IMG_SPAN = 0x2000000;
    size_t img = dump_image(pid, sc_base, IMG_SPAN, IMG_PATH);
    fprintf(fp,
      "\n    NOTE: the 8 SceShellCore code patches (verify/keystone,\n"
      "    transfer-mount, psn-check, nop/jmp sites) are not exported and\n"
      "    still need per-firmware signature work.\n");
    if(img) {
      fprintf(fp,
        "    A flat image dump (file offset == RVA from the base above) was\n"
        "    written to %s (0x%lX bytes) for offline disassembly.\n",
        IMG_PATH, (unsigned long)img);
    }
    fprintf(fp,
      "    Send this file%s plus the firmware number so the Patches.cs entry\n"
      "    can be completed.\n", img ? " and shellcore.bin" : "");
  } else {
    fprintf(fp, "    <could not resolve SceShellCore base>\n");
  }

  fclose(fp);

  notify("SaveMnt Dumper OK (FW %u.%02u, %d/3 libs) -> %s",
         fw_dec / 100, fw_dec % 100, ok, OUT_PATH);
  return 0;
}
