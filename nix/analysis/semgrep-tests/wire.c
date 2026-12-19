/* Fixture for the packet-derived length rules. */
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct hdr { unsigned short len; };

void lengths(char *dst, const char *pkt, const struct hdr *h, size_t total, size_t hlen)
{
	// ruleid: ntohs-len-to-memcpy
	memcpy(dst, pkt, ntohs(h->len));
	// ok: ntohs-len-to-memcpy
	memcpy(dst, pkt, sizeof(*h));
	// ruleid: copy-len-subtraction
	memcpy(dst, pkt + hlen, total - hlen);
}

void unchecked(int sd, char *buf, size_t size)
{
	ssize_t n;

	n = recv(sd, buf, size, 0);
	// ruleid: recv-len-unchecked
	buf[n] = 0;
}

void checked(int sd, char *buf, size_t size)
{
	ssize_t n;

	n = read(sd, buf, size - 1);
	if (n < 0)
		return;
	// ok: recv-len-unchecked
	buf[n] = 0;
}

const char *payload(const char *pkt)
{
	const struct ip *ip = (const struct ip *)pkt;

	// ruleid: ip-header-len-unchecked
	return pkt + (ip->ip_hl << 2);
}
