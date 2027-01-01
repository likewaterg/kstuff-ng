#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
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
extern int sceAppInstUtilInstallByPackage(meta_t *, info_t *, playgo_t *);
extern int sceAppInstUtilGetInstallStatus(const char *, status_t *);

static const char *PKG = "/user/data/dlc/UP4162-PPSA25286_00-DLCA000000000000.pkg";
static FILE *out;

static void logline(const char *s) {
  if (out) { fputs(s, out); fflush(out); }
}

int main(void) {
  out = fopen("/data/pkgprobe.txt", "w");
  logline("pkgprobe: start\n");
  klog_printf("pkgprobe: start\n");
  static meta_t m;
  static info_t info;
  static playgo_t pg;
  static status_t st;
  char buf[1024];
  int ir = sceAppInstUtilInitialize();
  snprintf(buf, sizeof(buf), "pkgprobe: init rc=%d\n", ir);
  logline(buf);
  klog_printf("pkgprobe: init rc=%d\n", ir);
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
  snprintf(buf, sizeof(buf), "pkgprobe: install rc=0x%08x content_id='%s' type=%d platform=%d\n", rc, info.content_id, info.type, info.platform);
  logline(buf);
  klog_printf("pkgprobe: install rc=0x%08x content_id='%s' type=%d platform=%d\n", rc, info.content_id, info.type, info.platform);
  if (rc == 0) {
    for (int i = 0; i < 60; i++) {
      memset(&st, 0, sizeof(st));
      int sr = sceAppInstUtilGetInstallStatus(info.content_id, &st);
      st.status[15] = 0;
      st.error.description[511] = 0;
      st.error.type[8] = 0;
      snprintf(buf, sizeof(buf), "pkgprobe: poll %d sr=0x%08x status='%s' dl=%llu total=%llu err=0x%08x etype='%s' desc='%s'\n",
               i, sr, st.status, (unsigned long long)st.downloaded,
               (unsigned long long)st.total, (unsigned)st.error.code,
               st.error.type, st.error.description);
      logline(buf);
      if (!strcmp(st.status, "completed") || !strcmp(st.status, "playable") || !strcmp(st.status, "error"))
        break;
      sleep(1);
    }
  }
  logline("pkgprobe: done\n");
  klog_printf("pkgprobe: done\n");
  if (out) fclose(out);
  return 0;
}
