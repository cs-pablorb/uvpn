// SPDX-License-Identifier: MPL-2.0
/*
 * tun-fd-helper — create a tun device and exec a command with its fd
 *
 * Stand-in for Android's VpnService in the managed-tun test: the entity
 * that OWNS the tunnel device (creates it, holds the fd, has it
 * configured externally) and hands uvpn nothing but the file descriptor.
 *
 *   tun-fd-helper IFNAME MTU CMD [ARG...]
 *
 * Creates tun IFNAME (IFF_TUN | IFF_NO_PI), sets its MTU, then execs
 * CMD with every literal "FD" argument replaced by the fd number (the
 * fd is inherited across exec).  Compiled on the fly by
 * run-managed-tun-test.sh.
 */

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <linux/if_tun.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

int main(int argc, char **argv)
{
	if (argc < 4) {
		fprintf(stderr, "usage: %s IFNAME MTU CMD [ARG...]\n",
			argv[0]);
		return 1;
	}

	int fd = open("/dev/net/tun", O_RDWR);

	if (fd < 0) {
		perror("open /dev/net/tun");
		return 1;
	}

	struct ifreq ifr;

	memset(&ifr, 0, sizeof(ifr));
	ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
	strncpy(ifr.ifr_name, argv[1], IFNAMSIZ - 1);
	if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
		perror("TUNSETIFF");
		return 1;
	}

	int s = socket(AF_INET, SOCK_DGRAM, 0);

	if (s >= 0) {
		ifr.ifr_mtu = atoi(argv[2]);
		if (ioctl(s, SIOCSIFMTU, &ifr) < 0)
			perror("SIOCSIFMTU");
		close(s);
	}

	char fdstr[16];

	snprintf(fdstr, sizeof(fdstr), "%d", fd);
	for (int i = 3; i < argc; i++)
		if (strcmp(argv[i], "FD") == 0)
			argv[i] = fdstr;

	execvp(argv[3], &argv[3]);
	perror("execvp");
	return 1;
}
