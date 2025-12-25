#include <iostream>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/bpf.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <arpa/inet.h>

volatile sig_atomic_t should_stop = 0;

void signal_handler(int signum) {
    should_stop = 1;
}

// BPFデバイスを開く
int open_bpf() {
    char device[16];
    for (int i = 0; i < 100; i++) {
        const int required_len = snprintf(device, sizeof(device), "/dev/bpf%d", i);
        if (required_len < 0 || required_len >= static_cast<int>(sizeof(device))) {
            continue;
        }

        const int fd = open(device, O_RDONLY);
        if (fd >= 0) {
            std::cout << "Opened " << device << "\n";
            return fd;
        }
    }
    return -1;
}

// インターフェースにバインド
bool bind_interface(const int bpf_fd, const char *ifname) {
    ifreq ifr{};
    std::memset(&ifr, 0, sizeof(ifr));
    std::strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);

    if (ioctl(bpf_fd, BIOCSETIF, &ifr) < 0) {
        perror("BIOCSETIF");
        return false;
    }
    std::cout << "Bound to interface: " << ifname << "\n";
    return true;
}

// Ethernetヘッダを表示
void print_ethernet(const ether_header *eth) {
    std::cout << "  Eth: ";
    for (int i = 0; i < 6; i++) {
        printf("%02x", eth->ether_shost[i]);
        if (i < 5) std::cout << ":";
    }
    std::cout << " -> ";
    for (int i = 0; i < 6; i++) {
        printf("%02x", eth->ether_dhost[i]);
        if (i < 5) std::cout << ":";
    }
    printf(" type=0x%04x\n", ntohs(eth->ether_type));
}

// IPヘッダを表示
void print_ip(const struct ip *ip_hdr) {
    char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip_hdr->ip_src, src, sizeof(src));
    inet_ntop(AF_INET, &ip_hdr->ip_dst, dst, sizeof(dst));

    std::cout << "  IP:  " << src << " -> " << dst
            << " proto=" << static_cast<int>(ip_hdr->ip_p)
            << " len=" << ntohs(ip_hdr->ip_len) << "\n";
}

int main(const int argc, char *argv[]) {
    const char *ifname = (argc > 1) ? argv[1] : "en0";

    std::cout << "=== BSD Packet Capture ===\n\n";

    const int bpf_fd = open_bpf();
    if (bpf_fd < 0) {
        std::cerr << "BPFファイルのopenに失敗しました。権限が足りない可能性があります。\n";
        return 1;
    }

    // バッファサイズを取得
    int buf_len = 0;
    if (ioctl(bpf_fd, BIOCGBLEN, &buf_len) < 0) {
        perror("BIOCGBLEN");
        close(bpf_fd);
        return 1;
    }
    std::cout << "Buffer size: " << buf_len << " bytes\n";

    if (!bind_interface(bpf_fd, ifname)) {
        close(bpf_fd);
        return 1;
    }

    // プロミスキャスモードを有効化
    unsigned int enable = 1;
    if (ioctl(bpf_fd, BIOCPROMISC, &enable) < 0) {
        perror("BIOCPROMISC (optional)");
    }

    // Immediate modeを有効化
    if (ioctl(bpf_fd, BIOCIMMEDIATE, &enable) < 0) {
        perror("BIOCIMMEDIATE");
    }

    std::cout << "\nCapturing packets... (Ctrl+C to stop)\n\n";

    // バッファ確保
    char *buffer = new char[buf_len];
    int packet_count = 0;

    signal(SIGINT, signal_handler);

    while (!should_stop) {
        const ssize_t len = read(bpf_fd, buffer, buf_len);
        if (len < 0) {
            perror("read");
            break;
        }

        // BPFヘッダを解析
        char *ptr = buffer;
        while (ptr < buffer + len) {
            const bpf_hdr *bpf_header = reinterpret_cast<struct bpf_hdr *>(ptr);
            char *packet = ptr + bpf_header->bh_hdrlen;

            std::cout << "[" << ++packet_count << "] "
                    << "caplen=" << bpf_header->bh_caplen << "\n";

            const ether_header *eth = reinterpret_cast<struct ether_header *>(packet);
            print_ethernet(eth);

            if (ntohs(eth->ether_type) == ETHERTYPE_IP) {
                const ip *ip_hdr = reinterpret_cast<struct ip *>(packet + sizeof(struct ether_header));
                print_ip(ip_hdr);

                const int ip_header_len = ip_hdr->ip_hl * 4;
                const char *transport = packet + sizeof(struct ether_header) + ip_header_len;

                if (ip_hdr->ip_p == IPPROTO_TCP) {
                    const tcphdr *tcp_hdr = reinterpret_cast<const tcphdr *>(transport);
                    std::cout << "  TCP: port " << ntohs(tcp_hdr->th_sport) << " -> " << ntohs(tcp_hdr->th_dport) <<
                            "\n";
                } else if (ip_hdr->ip_p == IPPROTO_UDP) {
                    const udphdr *udp_hdr = reinterpret_cast<const udphdr *>(transport);
                    std::cout << "  UDP: port " << ntohs(udp_hdr->uh_sport) << " -> " << ntohs(udp_hdr->uh_dport) <<
                            "\n";
                }
            }

            std::cout << "\n";

            ptr += BPF_WORDALIGN(bpf_header->bh_hdrlen + bpf_header->bh_caplen);
        }
    }

    delete[] buffer;
    close(bpf_fd);

    std::cout << "Done.\n";
    return 0;
}
