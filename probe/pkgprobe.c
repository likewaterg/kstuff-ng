#include <stdio.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>

extern int sceLncUtilInitialize(void);
extern int sceLncUtilLaunchApp(const char *titleId, const char **argv, void *param);
extern int sceSystemServiceLaunchApp(const char *titleId, const char **argv, void *param);
extern int sceUserServiceInitialize(void *param);
extern int sceUserServiceGetForegroundUser(uint32_t *userId);
extern int sceUserServiceGetInitialUser(uint32_t *userId);
extern int sceLncUtilIsAppLaunched(uint32_t appId);

static int logfd = -1;
static void plog(const char *fmt, ...) {
  char b[512];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(b, sizeof b, fmt, ap);
  va_end(ap);
  if (n > 0 && logfd >= 0) write(logfd, b, n);
}

int main(void) {
  logfd = open("/data/launchprobe.txt", O_WRONLY | O_CREAT | O_TRUNC, 0666);
  plog("launcher4: start\n");
  int uinit = sceUserServiceInitialize(NULL);
  uint32_t user = 0;
  int urc = sceUserServiceGetForegroundUser(&user);
  plog("uinit rc=0x%08x fguser rc=0x%08x user=%u\n", (unsigned)uinit, (unsigned)urc, user);
  if (urc != 0 || user == 0) {
    int urc2 = sceUserServiceGetInitialUser(&user);
    plog("initialuser rc=0x%08x user=%u\n", (unsigned)urc2, user);
  }
  int initrc = sceLncUtilInitialize();
  plog("lncinit rc=0x%08x\n", (unsigned)initrc);
  const char *argv[2] = {NULL, NULL};

  struct __attribute__((packed)) {
    uint32_t sz;
    int32_t user_id;
    uint32_t app_opt;
    uint64_t crash_report;
    uint64_t check_flag;
  } p24;
  memset(&p24, 0, sizeof p24);
  p24.sz = sizeof(p24);
  p24.user_id = (int32_t)user;
  int rc = sceLncUtilLaunchApp("PPSA25286", NULL, &p24);
  plog("LncUtilLaunchApp(p24) rc=0x%08x\n", (unsigned)rc);

  if (rc != 0) {
    struct {
      uint32_t structsize;
      uint32_t user_id;
      uint32_t app_opt;
      uint64_t crash_report;
      uint32_t check_flag;
    } ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.structsize = sizeof(ctx);
    ctx.user_id = user;
    int rc2 = sceSystemServiceLaunchApp("PPSA25286", argv, &ctx);
    plog("SystemServiceLaunchApp(ctx) rc=0x%08x\n", (unsigned)rc2);
    if (rc2 < 0) {
      int rc3 = sceSystemServiceLaunchApp("PPSA25286", argv, NULL);
      plog("SystemServiceLaunchApp(NULL) rc=0x%08x\n", (unsigned)rc3);
    }
  }
  sleep(2);
  plog("isAppLaunched(0x18)=%d\n", sceLncUtilIsAppLaunched(0x18));
  plog("launcher4: done\n");
  return 0;
}
