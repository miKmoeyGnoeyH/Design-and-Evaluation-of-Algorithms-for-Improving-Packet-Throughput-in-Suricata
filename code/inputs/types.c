#include <pcap/pcap.h>
#include <stdio.h>
#include <inttypes.h>
#include <stdlib.h>
int main(int argc,char **argv){
    if(argc!=2)return 1;
    char err[PCAP_ERRBUF_SIZE];pcap_t *src=pcap_open_offline_with_tstamp_precision(argv[1],PCAP_TSTAMP_PRECISION_NANO,err);
    if(!src)return 2;
    const char *names[]={"udp","webport","tlsport"},*expr[]={"udp","tcp port 80 or tcp port 8080","tcp port 443 and not (port 80 or port 8080)"};
    struct bpf_program filters[3];pcap_dumper_t *out[3];unsigned used[3]={0},done=0;
    uint64_t seq=0,t0[3]={0},t1[3]={0},first[3]={0},last[3]={0},bytes[3]={0};
    for(int k=0;k<3;k++){
        if(pcap_compile(src,&filters[k],expr[k],1,PCAP_NETMASK_UNKNOWN))return 3;
        char f[100];snprintf(f,sizeof(f),"%s.pcap",names[k]);out[k]=pcap_dump_open(src,f);
        if(!out[k])return 4;
    }
    while(done<3){
        struct pcap_pkthdr *h;const u_char *pkt;if(pcap_next_ex(src,&h,&pkt)!=1)return 5;
        if(++seq<6800001)continue;
        for(unsigned k=0;k<3;k++){
            if(used[k]==100000 || !pcap_offline_filter(&filters[k],h,pkt))continue;
            t1[k]=(uint64_t)h->ts.tv_sec*1000000000+h->ts.tv_usec;last[k]=seq;
            if(!used[k]){t0[k]=t1[k];first[k]=seq;}
            pcap_dump((u_char*)out[k],h,pkt);bytes[k]+=h->len;
            if(++used[k]==100000)done++;
        }
    }
    for(unsigned k=0;k<3;k++){
        if(pcap_dump_flush(out[k]))return 6;
        pcap_dump_close(out[k]);pcap_freecode(&filters[k]);
        printf("%s.pcap %"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64"\n",names[k],first[k],last[k],t0[k],t1[k],bytes[k]);
    }
    pcap_close(src);return 0;
}
