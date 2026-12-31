#include <stdio.h>
#include <sys/statvfs.h>
#include <sys/statfs.h>
#include <ps5/klog.h>

int main(void) {
  struct statvfs v;
  struct statfs s;
  const char* p = "/data/homebrew/Pandownload";
  const char* q = "/data";
  FILE* f = fopen("/data/svtest.txt", "w");
  if(f) {
    int rv = statvfs(p, &v);
    fprintf(f, "statvfs(%s) rv=%d f_bsize=%lu f_frsize=%lu f_blocks=%lu f_bfree=%lu f_bavail=%lu\n",
            p, rv, (unsigned long)v.f_bsize, (unsigned long)v.f_frsize,
            (unsigned long)v.f_blocks, (unsigned long)v.f_bfree, (unsigned long)v.f_bavail);
    if(rv == 0)
      fprintf(f, "  => free bytes (bavail*frsize) = %llu\n",
              (unsigned long long)v.f_bavail * (unsigned long long)v.f_frsize);
    rv = statvfs(q, &v);
    fprintf(f, "statvfs(%s) rv=%d f_bsize=%lu f_frsize=%lu f_blocks=%lu f_bfree=%lu f_bavail=%lu\n",
            q, rv, (unsigned long)v.f_bsize, (unsigned long)v.f_frsize,
            (unsigned long)v.f_blocks, (unsigned long)v.f_bfree, (unsigned long)v.f_bavail);
    int rs = statfs(p, &s);
    fprintf(f, "statfs rv=%d f_bsize=%lu f_blocks=%lu f_bfree=%lu f_bavail=%lu\n",
            rs, (unsigned long)s.f_bsize, (unsigned long)s.f_blocks,
            (unsigned long)s.f_bfree, (unsigned long)s.f_bavail);
    fclose(f);
  }
  klog_printf("svtest done\n");
  return 0;
}
