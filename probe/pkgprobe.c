#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>

extern int sceLncUtilLaunchApp(const char *titleId, const char **argv, void *param);
extern int sceLncUtilInitialize(void);
extern int sceLncUtilIsAppLaunched(uint32_t appId);

int main(void) {
  int fd = open("/data/launchprobe.txt", O_WRONLY | O_CREAT | O_TRUNC, 0666);
  char buf[256];
  int n = snprintf(buf, sizeof buf, "launcher2: start\n");
  write(fd, buf, n);
  int initrc = sceLncUtilInitialize();
  n = snprintf(buf, sizeof buf, "init rc=0x%08x\n", (unsigned)initrc);
  write(fd, buf, n);
  int rc = sceLncUtilLaunchApp("PPSA25286", NULL, NULL);
  n = snprintf(buf, sizeof buf, "launch rc=0x%08x\n", (unsigned)rc);
  write(fd, buf, n);
  sleep(1);
  int launched = sceLncUtilIsAppLaunched(0x18);
  n = snprintf(buf, sizeof buf, "isLaunched(0x18)=%d\n", launched);
  write(fd, buf, n);
  return 0;
}
