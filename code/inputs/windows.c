#include <pcap/pcap.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

int main(int argc,char **argv) {
    if(argc!=3) return 1;
    const uint64_t start[]={2000001,3600001,6400001,8400001};
    const char *filters[]={"tcp","udp","tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn","len >= 1200","tcp port 80 or tcp port 8080","tcp port 443","udp port 53 or tcp port 53","ip6"};
    struct bpf_program prog[8];
    char err[PCAP_ERRBUF_SIZE];
    pcap_t *src=pcap_open_offline_with_tstamp_precision(argv[1],PCAP_TSTAMP_PRECISION_NANO,err);
    if(!src){fprintf(stderr,"%s\n",err);return 1;}
    for(int k=0;k<8;k++) if(pcap_compile(src,&prog[k],filters[k],1,PCAP_NETMASK_UNKNOWN))return 2;
    uint64_t seq=0;
    for(unsigned i=0;i<4;i++) {
        char file[100];snprintf(file,sizeof(file),"%s-%u.pcap",argv[2],i+1);
        pcap_dumper_t *out=pcap_dump_open(src,file);if(!out)return 3;
        uint64_t bytes=0,beg=0,end=0,ct[8]={0};
        while(seq<start[i]+399999) {
            struct pcap_pkthdr *h;const u_char *pkt;
            if(pcap_next_ex(src,&h,&pkt)!=1)return 4;
            if(++seq<start[i])continue;
            end=(uint64_t)h->ts.tv_sec*1000000000ULL+h->ts.tv_usec;
            if(seq==start[i])beg=end;
            for(int k=0;k<8;k++)ct[k]+=pcap_offline_filter(&prog[k],h,pkt)!=0;
            bytes+=h->len;pcap_dump((u_char*)out,h,pkt);
        }
        if(pcap_dump_flush(out))return 5;
        pcap_dump_close(out);
        printf("%s %"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64,file,start[i],beg,end,bytes);
        for(int k=0;k<8;k++)printf(" %"PRIu64,ct[k]);
        puts("");fflush(stdout);
    }
    for(int k=0;k<8;k++)pcap_freecode(&prog[k]);pcap_close(src);return 0;
}
