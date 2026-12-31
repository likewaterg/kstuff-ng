#include <stdio.h>
#include <string.h>
#include <sys/statvfs.h>
#include <sys/mount.h>
#include <ps5/klog.h>

int main(void) {
  struct statvfs v;
  struct statfs s;
  char buf[1024];
  int n = 0;
  const char* p = "/data/homebrew/Pandownload";
  int rv = statvfs(p, &v);
  n += snprintf(buf + n, sizeof(buf) - n,
      "svtest statvfs rv=%d bsize=%lu frsize=%lu blocks=%lu bfree=%lu bavail=%lu freebytes=%llu\n",
      rv, (unsigned long)v.f_bsize, (unsigned long)v.f_frsize,
      (unsigned long)v.f_blocks, (unsigned long)v.f_bfree, (unsigned long)v.f_bavail,
      (unsigned long long)v.f_bavail * (unsigned long long)v.f_frsize);
  int rs = statfs(p, &s);
  n += snprintf(buf + n, sizeof(buf) - n,
      "svtest statfs rv=%d bsize=%lu blocks=%lu bfree=%lu bavail=%lu freebytes=%lld\n",
      rs, (unsigned long)s.f_bsize, (unsigned long)s.f_blocks,
      (unsigned long)s.f_bfree, (unsigned long)s.f_bavail,
      (long long)s.f_bavail * (long long)s.f_bsize);
  klog_printf("%s", buf);
  klog_printf("svtest done\n");
  return 0;
}
