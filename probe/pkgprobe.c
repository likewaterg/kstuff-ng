#include <stdio.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>

static int logfd = -1;
static void lg(const char *s) { if (logfd >= 0) write(logfd, s, strlen(s)); }
static void lgf(const char *fmt, ...) {
  char b[512];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(b, sizeof b, fmt, ap);
  va_end(ap);
  lg(b);
}

int main(void) {
  logfd = open("/data/launchprobe.txt", O_WRONLY | O_CREAT | O_TRUNC, 0666);
  lgf("launcher: start\n");
  const char *libs[] = {
      "/system/common/lib/libSceSystemService.sprx",
      "/system/common/lib/libSceLncUtil.sprx",
      "/system/common/lib/libSceShellCoreUtil.sprx",
  };
  typedef int (*launch_t)(const char *, const char **, void *);
  int rc = -1;
  for (int i = 0; i < 3 && rc != 0; ++i) {
    void *h = dlopen(libs[i], RTLD_LAZY);
    lgf("dlopen %s -> %p\n", libs[i], h);
    if (!h) {
      lgf("  %s\n", dlerror());
      continue;
    }
    const char *names[] = {"sceLncUtilLaunchApp", "sceSystemServiceLaunchApp",
                           "sceShellCoreUtilLaunchApp"};
    for (int j = 0; j < 3; ++j) {
      void *fn = dlsym(h, names[j]);
      lgf("  dlsym %s -> %p\n", names[j], fn);
      if (fn) {
        rc = ((launch_t)fn)("PPSA25286", NULL, NULL);
        lgf("  call %s rc=0x%08x\n", names[j], (unsigned)rc);
        if (rc == 0) break;
      }
    }
  }
  lgf("launcher: done rc=0x%08x\n", (unsigned)rc);
  return 0;
}
