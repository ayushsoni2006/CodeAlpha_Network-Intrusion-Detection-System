/*
 * ============================================================================
 * NIDS Packet Capture Engine
 * ============================================================================
 * Captures live IPv4 traffic (TCP/UDP/ICMP) in promiscuous mode using
 * libpcap, extracts metadata for each packet, and appends it as a CSV
 * record to raw_traffic.log for consumption by the Python analysis engine.
 *
 * CSV Schema (one line per packet):
 *   timestamp,src_ip,dst_ip,src_port,dst_port,protocol,payload_len,tcp_flags,payload_b64,wire_len
 *
 *   - timestamp    : Unix epoch (seconds.microseconds)
 *   - src_ip/dst_ip: dotted-decimal IPv4 addresses
 *   - src_port/dst_port: 0 for ICMP
 *   - protocol     : TCP | UDP | ICMP
 *   - payload_len  : length of the payload beyond the transport header
 *   - tcp_flags    : e.g. "SYN", "SYN|ACK", "-" for non-TCP or no flags set.
 *                    Uses '|' (not ',') between multiple flags so it never
 *                    collides with the CSV field delimiter.
 *   - payload_b64  : base64 of first N bytes of payload (for keyword/IDS
 *                    signature inspection downstream). Encoding avoids CSV
 *                    delimiter collisions and unprintable byte issues.
 *   - wire_len     : true on-the-wire packet length (header->len), used
 *                    for real-time throughput/bandwidth calculation.
 *
 * File writes are protected with flock() so the Python tailer never reads
 * a torn/partial line while this process is appending.
 *
 * Compile:
 *   gcc -O2 -Wall -o capture_engine capture_engine.c -lpcap
 *
 * Run (requires root/CAP_NET_RAW to sniff):
 *   sudo ./capture_engine [interface]
 *   sudo ./capture_engine eth0
 *   sudo ./capture_engine            # auto-selects a device
 * ============================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <time.h>
#include <sys/file.h>   /* flock */
#include <pcap.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <netinet/if_ether.h>
#include <arpa/inet.h>

#define LOG_FILE            "raw_traffic.log"
#define MAX_PAYLOAD_CAPTURE  256   /* bytes of payload we snapshot/base64  */
#define SNAP_LEN             65535
#define ETHERNET_HEADER_LEN  14

/* Global handle so the SIGINT handler can cleanly break pcap_loop() */
static pcap_t *g_pcap_handle = NULL;
static volatile sig_atomic_t g_keep_running = 1;

/* ---------------------------------------------------------------------- */
/* Minimal Base64 encoder (no external deps needed)                       */
/* ---------------------------------------------------------------------- */
static const char b64_table[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void base64_encode(const unsigned char *data, size_t input_len,
                           char *out, size_t out_size) {
    size_t out_len = 0;
    size_t i = 0;

    for (i = 0; i + 2 < input_len && out_len + 4 < out_size; i += 3) {
        uint32_t n = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
        out[out_len++] = b64_table[(n >> 18) & 0x3F];
        out[out_len++] = b64_table[(n >> 12) & 0x3F];
        out[out_len++] = b64_table[(n >> 6) & 0x3F];
        out[out_len++] = b64_table[n & 0x3F];
    }

    size_t remaining = input_len - i;
    if (remaining == 1 && out_len + 4 < out_size) {
        uint32_t n = data[i] << 16;
        out[out_len++] = b64_table[(n >> 18) & 0x3F];
        out[out_len++] = b64_table[(n >> 12) & 0x3F];
        out[out_len++] = '=';
        out[out_len++] = '=';
    } else if (remaining == 2 && out_len + 4 < out_size) {
        uint32_t n = (data[i] << 16) | (data[i + 1] << 8);
        out[out_len++] = b64_table[(n >> 18) & 0x3F];
        out[out_len++] = b64_table[(n >> 12) & 0x3F];
        out[out_len++] = b64_table[(n >> 6) & 0x3F];
        out[out_len++] = '=';
    }
    out[out_len] = '\0';
}

/* ---------------------------------------------------------------------- */
/* Decode TCP flags into a readable "SYN|ACK" style string.                */
/* NOTE: uses '|' rather than ',' deliberately — the enclosing record is   */
/* itself comma-delimited, and multi-flag packets (e.g. a SYN,ACK          */
/* handshake reply, or a NULL/FIN/XMAS stealth-scan probe) are the norm,   */
/* not the exception. A comma here would silently corrupt every field     */
/* downstream of it when the Python engine splits the line on commas.     */
/* ---------------------------------------------------------------------- */
static void tcp_flags_to_str(const struct tcphdr *tcp, char *out, size_t out_size) {
    out[0] = '\0';
    int first = 1;

    #define APPEND_FLAG(cond, name)                                   \
        if (cond) {                                                   \
            if (!first) strncat(out, "|", out_size - strlen(out) - 1);\
            strncat(out, name, out_size - strlen(out) - 1);           \
            first = 0;                                                \
        }

    APPEND_FLAG(tcp->syn, "SYN");
    APPEND_FLAG(tcp->ack, "ACK");
    APPEND_FLAG(tcp->fin, "FIN");
    APPEND_FLAG(tcp->rst, "RST");
    APPEND_FLAG(tcp->psh, "PSH");
    APPEND_FLAG(tcp->urg, "URG");

    #undef APPEND_FLAG

    if (first) {
        strncpy(out, "-", out_size - 1);
    }
}

/* ---------------------------------------------------------------------- */
/* Append one CSV record to the shared log file, using flock() so the     */
/* Python tailer (and any log-rotation tooling) never sees a partial line */
/* ---------------------------------------------------------------------- */
static void write_log_line(const char *line) {
    FILE *fp = fopen(LOG_FILE, "a");
    if (!fp) {
        perror("[capture_engine] fopen(raw_traffic.log)");
        return;
    }

    int fd = fileno(fp);
    if (flock(fd, LOCK_EX) != 0) {
        perror("[capture_engine] flock");
        fclose(fp);
        return;
    }

    fprintf(fp, "%s\n", line);
    fflush(fp);

    flock(fd, LOCK_UN);
    fclose(fp);
}

/* ---------------------------------------------------------------------- */
/* Core packet handler invoked by pcap_loop() for every captured frame    */
/* ---------------------------------------------------------------------- */
static void packet_handler(u_char *user_data, const struct pcap_pkthdr *header,
                            const u_char *packet) {
    (void)user_data;

    /* Need at least an Ethernet header to proceed */
    if (header->caplen < ETHERNET_HEADER_LEN) {
        return;
    }

    /* Only handle standard Ethernet II frames carrying IPv4 (0x0800) */
    uint16_t eth_type = ntohs(*(uint16_t *)(packet + 12));
    if (eth_type != ETHERTYPE_IP) {
        return; /* skip ARP, IPv6, VLAN-tagged, etc. for this simple engine */
    }

    const struct ip *ip_hdr = (struct ip *)(packet + ETHERNET_HEADER_LEN);
    int ip_header_len = ip_hdr->ip_hl * 4;
    if (ip_header_len < 20) {
        return; /* malformed */
    }

    char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &(ip_hdr->ip_src), src_ip, sizeof(src_ip));
    inet_ntop(AF_INET, &(ip_hdr->ip_dst), dst_ip, sizeof(dst_ip));

    int src_port = 0, dst_port = 0;
    const char *proto_name = NULL;
    char flags_str[32] = "-";
    const u_char *payload = NULL;
    int payload_len = 0;

    const u_char *transport_hdr = packet + ETHERNET_HEADER_LEN + ip_header_len;
    int total_ip_len = ntohs(ip_hdr->ip_len);

    switch (ip_hdr->ip_p) {
        case IPPROTO_TCP: {
            const struct tcphdr *tcp = (struct tcphdr *)transport_hdr;
            int tcp_header_len = tcp->doff * 4;
            src_port = ntohs(tcp->source);
            dst_port = ntohs(tcp->dest);
            proto_name = "TCP";
            tcp_flags_to_str(tcp, flags_str, sizeof(flags_str));
            payload = transport_hdr + tcp_header_len;
            payload_len = total_ip_len - ip_header_len - tcp_header_len;
            break;
        }
        case IPPROTO_UDP: {
            const struct udphdr *udp = (struct udphdr *)transport_hdr;
            src_port = ntohs(udp->source);
            dst_port = ntohs(udp->dest);
            proto_name = "UDP";
            payload = transport_hdr + sizeof(struct udphdr);
            payload_len = total_ip_len - ip_header_len - (int)sizeof(struct udphdr);
            break;
        }
        case IPPROTO_ICMP: {
            proto_name = "ICMP";
            payload = transport_hdr + sizeof(struct icmphdr);
            payload_len = total_ip_len - ip_header_len - (int)sizeof(struct icmphdr);
            break;
        }
        default:
            return; /* not a protocol we track */
    }

    if (payload_len < 0) payload_len = 0;

    /* Base64-encode a bounded snapshot of the payload for the Python
     * engine's keyword/signature matching (e.g. SQLi, XSS strings).      */
    size_t capture_len = (size_t)payload_len;
    if (capture_len > MAX_PAYLOAD_CAPTURE) capture_len = MAX_PAYLOAD_CAPTURE;

    char payload_b64[((MAX_PAYLOAD_CAPTURE / 3) + 1) * 4 + 4];
    payload_b64[0] = '\0';

    /* Bounds-check that 'payload' actually lies within the captured frame */
    const u_char *frame_end = packet + header->caplen;
    if (payload && capture_len > 0 && (payload + capture_len) <= frame_end) {
        base64_encode(payload, capture_len, payload_b64, sizeof(payload_b64));
    }

    /* Microsecond-resolution timestamp, formatted "sec.usec" */
    char ts_buf[64];
    snprintf(ts_buf, sizeof(ts_buf), "%ld.%06ld",
              (long)header->ts.tv_sec, (long)header->ts.tv_usec);

    /* header->len is the packet's true length on the wire (before any
     * snaplen truncation) — this is what the analysis engine uses to
     * compute real-time throughput/speed, since payload_len alone
     * excludes Ethernet/IP/transport headers and would understate it. */
    uint32_t wire_len = header->len;

    /* Assemble and write the CSV line */
    char line[512];
    snprintf(line, sizeof(line), "%s,%s,%s,%d,%d,%s,%d,%s,%s,%u",
              ts_buf, src_ip, dst_ip, src_port, dst_port,
              proto_name, payload_len, flags_str, payload_b64, wire_len);

    write_log_line(line);
}

/* ---------------------------------------------------------------------- */
/* Graceful shutdown on SIGINT/SIGTERM                                    */
/* ---------------------------------------------------------------------- */
static void handle_signal(int sig) {
    (void)sig;
    g_keep_running = 0;
    if (g_pcap_handle) {
        pcap_breakloop(g_pcap_handle);
    }
}

int main(int argc, char *argv[]) {
    char errbuf[PCAP_ERRBUF_SIZE];
    char *dev = NULL;

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    /* --- 1. Select network interface ------------------------------------ */
    if (argc >= 2) {
        dev = argv[1];
    } else {
        /* Auto-select the first non-loopback device libpcap can find */
        pcap_if_t *alldevs;
        if (pcap_findalldevs(&alldevs, errbuf) == -1) {
            fprintf(stderr, "[capture_engine] pcap_findalldevs failed: %s\n", errbuf);
            return EXIT_FAILURE;
        }
        if (alldevs == NULL) {
            fprintf(stderr, "[capture_engine] No network interfaces found.\n");
            return EXIT_FAILURE;
        }
        dev = strdup(alldevs->name);
        pcap_freealldevs(alldevs);
    }

    fprintf(stdout, "[capture_engine] Using interface: %s\n", dev);

    /* --- 2. Open the device for live capture ----------------------------- */
    g_pcap_handle = pcap_open_live(dev, SNAP_LEN, /*promisc=*/1, /*timeout_ms=*/1000, errbuf);
    if (g_pcap_handle == NULL) {
        fprintf(stderr, "[capture_engine] pcap_open_live() failed: %s\n", errbuf);
        fprintf(stderr, "[capture_engine] Hint: this usually requires root/sudo or CAP_NET_RAW.\n");
        return EXIT_FAILURE;
    }

    /* Confirm we're on an Ethernet link; this simple engine assumes DLT_EN10MB */
    if (pcap_datalink(g_pcap_handle) != DLT_EN10MB) {
        fprintf(stderr, "[capture_engine] Unsupported datalink type. This engine expects Ethernet.\n");
        pcap_close(g_pcap_handle);
        return EXIT_FAILURE;
    }

    /* --- 3. Compile & apply a BPF filter: IPv4 + (tcp or udp or icmp) ---- */
    struct bpf_program filter;
    const char *filter_exp = "ip and (tcp or udp or icmp)";
    bpf_u_int32 net = 0, mask = 0;

    if (pcap_lookupnet(dev, &net, &mask, errbuf) == -1) {
        fprintf(stderr, "[capture_engine] pcap_lookupnet warning: %s (continuing with net=0)\n", errbuf);
    }

    if (pcap_compile(g_pcap_handle, &filter, filter_exp, 0, net) == -1) {
        fprintf(stderr, "[capture_engine] pcap_compile() failed: %s\n", pcap_geterr(g_pcap_handle));
        pcap_close(g_pcap_handle);
        return EXIT_FAILURE;
    }
    if (pcap_setfilter(g_pcap_handle, &filter) == -1) {
        fprintf(stderr, "[capture_engine] pcap_setfilter() failed: %s\n", pcap_geterr(g_pcap_handle));
        pcap_freecode(&filter);
        pcap_close(g_pcap_handle);
        return EXIT_FAILURE;
    }
    pcap_freecode(&filter); /* filter program copied internally; safe to free */

    fprintf(stdout, "[capture_engine] Filter applied: \"%s\"\n", filter_exp);
    fprintf(stdout, "[capture_engine] Logging to: %s\n", LOG_FILE);
    fprintf(stdout, "[capture_engine] Capturing... (Ctrl+C to stop)\n");

    /* --- 4. Main capture loop --------------------------------------------- */
    while (g_keep_running) {
        int rc = pcap_dispatch(g_pcap_handle, -1, packet_handler, NULL);
        if (rc == -1) {
            fprintf(stderr, "[capture_engine] pcap_dispatch error: %s\n", pcap_geterr(g_pcap_handle));
            break;
        }
        /* rc == -2 means pcap_breakloop() was called (SIGINT) */
        if (rc == -2) break;
    }

    /* --- 5. Clean shutdown -------------------------------------------------- */
    fprintf(stdout, "\n[capture_engine] Shutting down cleanly...\n");
    if (g_pcap_handle) {
        pcap_close(g_pcap_handle);
        g_pcap_handle = NULL;
    }
    if (argc < 2 && dev) {
        free(dev); /* only free if we strdup'd it from auto-detect */
    }

    return EXIT_SUCCESS;
}
