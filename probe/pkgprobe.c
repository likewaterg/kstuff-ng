#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <stdarg.h>

typedef struct {
  const char *uri, *ex_uri, *scenario, *content_id, *name, *icon;
  uint64_t reserved[8];
} meta_t;

typedef struct { char content_id[48]; int type, platform; } info_t;
typedef struct { char languages[30][8]; char scenarios[64][3]; char content_ids[64][48]; unsigned char reserved[6488]; } playgo_t;

typedef struct { int32_t code, version; char description[512]; char type[9]; } err_t;
typedef struct {
  char status[16]; char source[8]; float remaining_seconds;
  uint64_t downloaded, initial_chunk, total; uint32_t promotion;
  unsigned char reserved[100]; err_t error; char patch_version[12];
  int32_t local_copy_percent; bool copy_only;
} status_t;

extern uint32_t sceKernelLoadStartModule(const char *name, size_t argc, const void *argv, uint32_t flags, void *opt, void *res);
extern int32_t sceKernelDlsym(int32_t handle, const char *symbol, void **address);

static const char *PKG = "/user/data/dlc/UP4162-PPSA25286_00-DLCA000000000000.pkg";
static int logfd = -1;

static void logline(const char *s) {
  if (logfd >= 0) write(logfd, s, strlen(s));
}

static void logf(const char *fmt, ...) {
  char buf[1024];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  logline(buf);
}

int main(void) {
  logfd = open("/data/pkgprobe.txt", O_WRONLY | O_CREAT | O_TRUNC, 0666);
  static meta_t m;
  static info_t info;
  static playgo_t pg;
  static status_t st;
  logline("pkgprobe: start\n");
  void *hnet = dlopen("/system/common/lib/libSceNet.sprx", RTLD_LAZY);
  logf("pkgprobe: dlopen SceNet=%p\n", hnet);
  int res = 0;
  uint32_t hn = sceKernelLoadStartModule("libSceNet.sprx", 0, NULL, 0, NULL, &res);
  logf("pkgprobe: load SceNet=0x%x res=%d\n", hn, res);
  uint32_t h = sceKernelLoadStartModule("/system/common/lib/libSceAppInstUtil.sprx", 0, NULL, 0, NULL, &res);
  logf("pkgprobe: load AppInstUtil=0x%x res=%d\n", h, res);
  if (!h) { logline("pkgprobe: done\n"); return 0; }
  void *init_fn = NULL, *install_fn = NULL, *status_fn = NULL;
  int r1 = sceKernelDlsym((int32_t)h, "sceAppInstUtilInitialize", &init_fn);
  int r2 = sceKernelDlsym((int32_t)h, "sceAppInstUtilInstallByPackage", &install_fn);
  int r3 = sceKernelDlsym((int32_t)h, "sceAppInstUtilGetInstallStatus", &status_fn);
  logf("pkgprobe: dlsym r=%d/%d/%d init=%p install=%p status=%p\n", r1, r2, r3, init_fn, install_fn, status_fn);
  if (!init_fn || !install_fn || !status_fn) { logline("pkgprobe: done\n"); return 0; }
  int ir = ((int (*)(void))init_fn)();
  logf("pkgprobe: init rc=%d\n", ir);
  memset(&m, 0, sizeof(m));
  memset(&info, 0, sizeof(info));
  memset(&pg, 0, sizeof(pg));
  m.uri = PKG;
  m.ex_uri = "";
  m.scenario = "";
  m.content_id = "";
  m.name = "Crimson Desert DLC";
  m.icon = "";
  int rc = ((int (*)(meta_t *, info_t *, playgo_t *))install_fn)(&m, &info, &pg);
  info.content_id[47] = 0;
  logf("pkgprobe: install rc=0x%08x content_id='%s' type=%d platform=%d\n", rc, info.content_id, info.type, info.platform);
  if (rc == 0) {
    for (int i = 0; i < 60; i++) {
      memset(&st, 0, sizeof(st));
      int sr = ((int (*)(const char *, status_t *))status_fn)(info.content_id, &st);
      st.status[15] = 0;
      st.error.description[511] = 0;
      st.error.type[8] = 0;
      logf("pkgprobe: poll %d sr=0x%08x status='%s' dl=%llu total=%llu err=0x%08x etype='%s' desc='%s'\n",
           i, sr, st.status, (unsigned long long)st.downloaded,
           (unsigned long long)st.total, (unsigned)st.error.code,
           st.error.type, st.error.description);
      if (!strcmp(st.status, "completed") || !strcmp(st.status, "playable") || !strcmp(st.status, "error"))
        break;
      sleep(1);
    }
  }
  logline("pkgprobe: done\n");
  return 0;
}
