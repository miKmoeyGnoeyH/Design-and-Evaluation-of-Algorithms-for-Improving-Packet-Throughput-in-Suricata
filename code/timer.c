#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <time.h>
#include <dlfcn.h>
#include <pcap/pcap.h>
static uint64_t begin, end;
static uint64_t stamp(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts);
    return (uint64_t)ts.tv_sec*1000000000+ts.tv_nsec;
}
int pcap_next_ex(pcap_t *h, struct pcap_pkthdr **hdr,const u_char **bytes) {
    static int (*next)(pcap_t *,struct pcap_pkthdr **,const u_char **);
    if (!next) next=dlsym(RTLD_NEXT,"pcap_next_ex");
    if (!begin) begin=stamp();
    return next(h,hdr,bytes);
}
int fclose(FILE *fp) {
    int (*close_file)(FILE *)=dlsym(RTLD_NEXT,"fclose");
    char name[64],path[4096];
    snprintf(name,sizeof(name),"/proc/self/fd/%d",fileno(fp));
    ssize_t n=readlink(name,path,sizeof(path)-1);
    int match=n>9 && !memcmp(path+n-9,"/eve.json",9);
    int r=close_file(fp);
    if (match && !r) end=stamp();
    return r;
}
__attribute__((destructor)) static void report(void) {
    fprintf(stderr,"EVE_INTERVAL %llu %llu\n",(unsigned long long)begin,(unsigned long long)end);
}
