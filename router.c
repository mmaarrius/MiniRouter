#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

#include "protocols.h"
#include "queue.h"
#include "lib.h"
#include "lpm.h"

#define MAC_LENGTH 6
#define IP_LENGTH 4

int main(int argc, char *argv[])
{
	char buf[MAX_PACKET_LEN];

	// Do not modify this line
	init(argv + 2, argc - 2);

	// Allocate and read plain routing table
	struct route_table_entry *rtable = calloc(100000, sizeof(struct route_table_entry));
	int table_size = read_rtable(argv[1], rtable);

	// Create the tree table for faster LPM
	Node *rtable_tree = create_rtable_tree(rtable, table_size);

	// Allocate space for headers
	struct ether_hdr *eth_hdr = calloc(1, sizeof(struct ether_hdr));
	struct ip_hdr *iphdr = calloc(1, sizeof(struct ip_hdr));
	struct arp_table_entry *atable = calloc(1000, sizeof(struct arp_table_entry));
	size_t arp_len = parse_arp_table("arp_table.txt", atable);

	while (1) {
		size_t interface;
		size_t len;

		interface = recv_from_any_link(buf, &len);
		DIE(interface < 0, "recv_from_any_links");

		//printf("Packet received!\n");

		// Extract ethernet header
		memmove(eth_hdr, buf, sizeof(struct ether_hdr));

		/* If the destination mac from ethernet header doesn't match with
			the current mac address of interface or with the broadcast address
			means that this is not the destination */
		uint8_t interface_mac[6];
		uint8_t brd_addr[6];
		memset(brd_addr, 0xFF, 6);
		get_interface_mac(interface, interface_mac);

		if (memcmp(interface_mac, eth_hdr->ethr_dhost, 6) != 0
			&& memcmp(eth_hdr->ethr_dhost, brd_addr, 6) != 0) {
			printf("Dropped packet! This is not the destination router.\n");
			continue;
		}

		// Check the protocol type
		if (eth_hdr->ethr_type != htons(ETHERTYPE_IPV4) 
			&& eth_hdr->ethr_type != htons(ETHERTYPE_ARP)) {
			printf("Dropped packed. Wrong protocols!\n");
			continue;
		}

		// Extract IP header
		memmove(iphdr, buf + sizeof(struct ether_hdr), sizeof(struct ip_hdr));

		// Process IPv4 packet
		if (eth_hdr->ethr_type == htons(ETHERTYPE_IPV4)) {
			// Checksum
			if (checksum((uint16_t *)iphdr, sizeof(struct ip_hdr)) != 0) {
				printf("Dropped packet. Wrong checksum!\n");
				continue;
			}

			// TTL
			if (iphdr->ttl <= 1) {
				// TODO: handle ttl
				continue;
			} else {
				iphdr->ttl--;
			}

			// Find the next hop in the route table
			int route_idx = find_route(rtable_tree, iphdr->dest_addr);
			if (route_idx < 0) {
				printf("Dropped packet. Route not found.\n");
				continue;
			}

			// The interface that will send the packet
			size_t source_interface = rtable[route_idx].interface;

			// Calculate the new checksum
			iphdr->checksum = 0;
			iphdr->checksum = htons(checksum((uint16_t *)iphdr, sizeof(struct ip_hdr)));

			// Rewrite Ethernet header
			uint8_t smac[MAC_LENGTH];
			get_interface_mac(source_interface, smac);
			memmove(eth_hdr->ethr_shost, smac, MAC_LENGTH);

			struct arp_table_entry *arp_entry = get_mac_entry(rtable[route_idx].next_hop, atable, arp_len);

			if (arp_entry == NULL) {
				printf("Dropped packet. ARP entry not found for next_hop.\n");
				continue;
			}
			memmove((void *)eth_hdr->ethr_dhost, (const void *)arp_entry->mac, MAC_LENGTH);
			
			memcpy(buf, eth_hdr, sizeof(struct ether_hdr));
			memcpy(buf + sizeof(struct ether_hdr), iphdr, sizeof(struct ip_hdr));

			send_to_link(len, buf, source_interface);
		}
	}
}

