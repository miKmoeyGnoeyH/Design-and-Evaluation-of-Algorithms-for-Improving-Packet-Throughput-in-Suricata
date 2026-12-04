#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <time.h>
#include <pthread.h>
#include <dlfcn.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
static unsigned nused;
static struct result {long tid; char name[16]; uintptr_t pc[16]; uint64_t count[16], ns[16];} result[128];
static __thread struct result *r;
static pthread_once_t once=PTHREAD_ONCE_INIT;
static int (*origwait)(pthread_cond_t *,pthread_mutex_t *);
static void initialize(void){origwait=dlsym(RTLD_NEXT,"pthread_cond_wait");}
static uint64_t now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1000000000ull+t.tv_nsec;}
int pthread_cond_wait(pthread_cond_t *cond,pthread_mutex_t *m){
 pthread_once(&once,initialize);
 if (!r){unsigned idx=__atomic_fetch_add(&nused,1,__ATOMIC_RELAXED); if(idx>=128)return origwait(cond,m);r=&result[idx];r->tid=syscall(SYS_gettid);pthread_getname_np(pthread_self(),r->name,16);}
 uintptr_t pc=(uintptr_t)__builtin_return_address(0);
 unsigned i=0;while(i<16 && r->pc[i] && r->pc[i]!=pc)i++;
 if(i==16)return origwait(cond,m);
 r->pc[i]=pc;uint64_t t=now();int rc=origwait(cond,m);r->ns[i]+=now()-t;r->count[i]++;return rc;
}
__attribute__((destructor)) static void report(void){
 for(unsigned j=0;j<nused && j<128;j++)for(unsigned k=0;k<16&&result[j].pc[k];k++){
 struct result *s=&result[j];Dl_info di;
 if(dladdr((void*)s->pc[k],&di))fprintf(stderr,"WAIT %s %lx %lu %lu\n",s->name,(unsigned long)(s->pc[k]-(uintptr_t)di.dli_fbase),s->count[k],s->ns[k]);}
}
