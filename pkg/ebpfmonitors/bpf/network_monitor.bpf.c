#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

char __license[] SEC("license") = "Dual MIT/GPL";

#define ETH_P_IP 0x0800
#define ETH_P_8021Q 0x8100
#define ETH_P_8021AD 0x88a8

struct vlan_header {
    __be16 tci;
    __be16 protocol;
};

struct event {
    __u32 saddr;
    __u16 dport;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, __u8);
} banned_ips SEC(".maps");

const volatile __u32 collect_scan_events = 1;
const volatile __u8 whitelist_ports[65536 / 8] = {};

SEC("xdp")
int xdp_network_monitor(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    __u16 protocol = bpf_ntohs(eth->h_proto);
    void *network_header = eth + 1;
    for (int i = 0; i < 2; i++) {
        if (protocol != ETH_P_8021Q && protocol != ETH_P_8021AD)
            break;
        struct vlan_header *vlan = network_header;
        if ((void *)(vlan + 1) > data_end)
            return XDP_PASS;
        protocol = bpf_ntohs(vlan->protocol);
        network_header = vlan + 1;
    }
    if (protocol != ETH_P_IP)
        return XDP_PASS;

    struct iphdr *ip = network_header;
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    __u32 saddr = bpf_ntohl(ip->saddr);
    if (bpf_map_lookup_elem(&banned_ips, &saddr))
        return XDP_DROP;

    if (!collect_scan_events)
        return XDP_PASS;

    if (ip->protocol != IPPROTO_TCP)
        return XDP_PASS;

    int ip_hdr_len = ip->ihl * 4;
    if (ip_hdr_len < sizeof(struct iphdr))
        return XDP_PASS;

    struct tcphdr *tcp = (struct tcphdr *)((unsigned char *)ip + ip_hdr_len);
    if ((void *)(tcp + 1) > data_end)
        return XDP_PASS;

    if (!(tcp->syn && !tcp->ack))
        return XDP_PASS;

    __u16 dport = bpf_ntohs(tcp->dest);
    if (whitelist_ports[dport >> 3] & (1U << (dport & 7)))
        return XDP_PASS;

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return XDP_PASS;

    e->saddr = saddr;
    e->dport = dport;

    bpf_ringbuf_submit(e, 0);
    return XDP_PASS;
}
