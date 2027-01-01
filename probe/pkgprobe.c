#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdarg.h>
#include <ps5/kernel.h>
#include <ps5/klog.h>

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

extern int sceAppInstUtilInitialize(void);
extern int sceAppInstUtilInstallByPackage(meta_t *metadata, info_t *info, playgo_t *playgo);
extern int sceAppInstUtilGetInstallStatus(const char *content_id, status_t *status);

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
  klog_printf("pkgprobe: main entered\n");
  logfd = open("/data/pkgprobe.txt", O_WRONLY | O_CREAT | O_TRUNC, 0666);
  klog_printf("pkgprobe: open fd=%d\n", logfd);
  static meta_t m;
  static info_t info;
  static playgo_t pg;
  static status_t st;
  logline("pkgprobe: start\n");
  pid_t pid = getpid();
  uint64_t old_auth = kernel_get_ucred_authid(pid);
  int r_auth = kernel_set_ucred_authid(pid, 0x4801000000000013ull);
  uint8_t caps[16];
  memset(caps, 0xff, sizeof(caps));
  int r_caps = kernel_set_ucred_caps(pid, caps);
  uint8_t attrs[32];
  memset(attrs, 0, sizeof(attrs));
  attrs[0] = 0x80;
  int r_attrs = kernel_set_ucred_attrs(pid, attrs);
  logf("pkgprobe: creds old=0x%llx auth=%d caps=%d attrs=%d\n",
       (unsigned long long)old_auth, r_auth, r_caps, r_attrs);
  int ir = sceAppInstUtilInitialize();
  logf("pkgprobe: init rc=0x%08x\n", ir);
  memset(&m, 0, sizeof(m));
  memset(&info, 0, sizeof(info));
  memset(&pg, 0, sizeof(pg));
  m.uri = PKG;
  m.ex_uri = "";
  m.scenario = "";
  m.content_id = "";
  m.name = "Crimson Desert DLC";
  m.icon = "";
  int rc = sceAppInstUtilInstallByPackage(&m, &info, &pg);
  info.content_id[47] = 0;
  logf("pkgprobe: install rc=0x%08x content_id='%s' type=%d platform=%d\n", rc, info.content_id, info.type, info.platform);
  if (rc == 0) {
    for (int i = 0; i < 90; i++) {
      memset(&st, 0, sizeof(st));
      int sr = sceAppInstUtilGetInstallStatus(info.content_id, &st);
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
