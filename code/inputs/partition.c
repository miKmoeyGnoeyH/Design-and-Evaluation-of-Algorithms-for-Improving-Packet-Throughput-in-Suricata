#include <pcap/pcap.h>
#include <stdint.h>
#include <stdio.h>

int main(int argc, char **argv)
{
    if (argc != 2) return 1;
    char err[PCAP_ERRBUF_SIZE];
    pcap_t *src=pcap_open_offline_with_tstamp_precision(argv[1], PCAP_TSTAMP_PRECISION_NANO, err);
    if (!src) return 2;
    const char *filters[]={"udp", "tcp port 80 or tcp port 8080", "tcp port 443"};
    const char *names[]={"fri-udp.pcap","fri-web.pcap","fri-443.pcap","fri-other.pcap","fri-no-udp.pcap"};
    struct bpf_program bpf[3];
    pcap_dumper_t *out[5];
    unsigned counts[5]={0};
    uint64_t first[5]={0},last[5]={0};
    for(int i=0;i<3;i++) if(pcap_compile(src,&bpf[i],filters[i],1,PCAP_NETMASK_UNKNOWN)) return 3;
    for(int i=0;i<5;i++) if(!(out[i]=pcap_dump_open(src,names[i]))) return 4;
    struct pcap_pkthdr *h;const u_char *bytes;int rc;
    while((rc=pcap_next_ex(src,&h,&bytes))==1) {
        int group=0;
        while(group<3 && !pcap_offline_filter(&bpf[group],h,bytes)) group++;
        for(int i=0;i<5;i++) if(i==group || (i==4 && group!=0)){
            uint64_t ns=(uint64_t)h->ts.tv_sec*1000000000+h->ts.tv_usec;
            if(counts[i]++==0) first[i]=ns;
            last[i]=ns;pcap_dump((u_char*)out[i],h,bytes);
        }
    }
    if(rc!=-2) return 5;
    for(int i=0;i<5;i++){
        if(pcap_dump_flush(out[i])) return 6;
        pcap_dump_close(out[i]);printf("%s %u %llu %llu\n",names[i],counts[i],(unsigned long long)first[i],(unsigned long long)last[i]);
    }
    for(int i=0;i<3;i++) pcap_freecode(&bpf[i]);
    pcap_close(src);return 0;
}
