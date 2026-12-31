#include <stdio.h>
#include <unistd.h>

int sceSystemServiceLaunchWebBrowser(const char* uri, void* params);

int main(void) {
  const char* url = "http://192.168.50.115:8000/";
  int r = sceSystemServiceLaunchWebBrowser(url, NULL);
  printf("webtest: launch %s -> 0x%08x\n", url, (unsigned)r);
  fflush(stdout);
  sleep(2);
  return 0;
}
