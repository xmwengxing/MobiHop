#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static double now_ms(void) {
  struct timeval tv;
  gettimeofday(&tv, NULL);
  return tv.tv_sec * 1000.0 + tv.tv_usec / 1000.0;
}

int main(int argc, char **argv) {
  if (argc < 5) {
    fprintf(stderr, "usage: %s server|client ip port mib\n", argv[0]);
    return 2;
  }
  const char *mode = argv[1];
  const char *ip = argv[2];
  int port = atoi(argv[3]);
  long mib = atol(argv[4]);
  long total = mib * 1024L * 1024L;
  const size_t chunk = 65536;
  char *buf = malloc(chunk);
  memset(buf, 0x5a, chunk);
  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons((unsigned short)port);
  inet_pton(AF_INET, ip, &sa.sin_addr);

  if (mode[0] == 's') {
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(ls, (struct sockaddr *)&sa, sizeof(sa)) != 0) { perror("bind"); return 1; }
    if (listen(ls, 8) != 0) { perror("listen"); return 1; }
    printf("ready\n");
    fflush(stdout);
    int cs = accept(ls, NULL, NULL);
    if (cs < 0) { perror("accept"); return 1; }
    double t0 = now_ms();
    long sent = 0;
    while (sent < total) {
      ssize_t n = send(cs, buf, chunk, 0);
      if (n <= 0) { perror("send"); break; }
      sent += n;
    }
    double dt = (now_ms() - t0) / 1000.0;
    printf("server sent %.1f MiB in %.3f s -> %.2f MiB/s\n", total / 1048576.0, dt, total / 1048576.0 / (dt > 0 ? dt : 1e-9));
    fflush(stdout);
    /* 给客户端一点时间读完，避免 close 产生 RST 影响统计 */
    usleep(200000);
    close(cs); close(ls);
  } else {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    double t0 = now_ms();
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) { perror("connect"); return 1; }
    double tc = now_ms();
    long got = 0;
    double t1 = 0;
    while (got < total) {
      ssize_t n = recv(s, buf, chunk, 0);
      if (n <= 0) { perror("recv"); break; }
      if (got == 0) t1 = now_ms();
      got += n;
    }
    double t2 = now_ms();
    printf("client recv %.1f MiB in %.3f s -> %.2f MiB/s (connect %.0f ms first %.1f ms)\n",
           total / 1048576.0, (t2 - t0) / 1000.0, total / 1048576.0 / ((t2 - t0) / 1000.0),
           tc - t0, t1 - tc);
    fflush(stdout);
    close(s);
  }
  return 0;
}