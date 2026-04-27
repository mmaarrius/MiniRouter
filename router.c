#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

#include "protocols.h"
#include "queue.h"
#include "lib.h"
#include "lpm.h"

void fill_arp_header(struct arp_hdr *arp_h, uint16_t hw_type, uint16_t proto_type, uint8_t hw_len,
uint8_t proto_len, uint16_t opcode, uint8_t shwa[6], uint32_t sprotoa, uint8_t thwa[6], uint32_t tprotoa);
void fill_ethernet_header(struct ether_hdr *eth_h, uint8_t dhost[MAC_LENGTH], uint8_t shost[MAC_LENGTH], uint16_t type);
void fill_ip_header(struct ip_hdr *ip_h, uint8_t ihl, uint8_t ver, uint8_t tos, uint16_t tot_len,
uint16_t id, uint16_t frag, uint8_t ttl, uint8_t proto, uint16_t checksum, uint32_t source_addr, uint32_t dest_addr);
void* create_icmp_response(void* ipv4_pkt, struct route_table_entry *rtable_entry, uint8_t mcode, uint8_t mtype);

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

	// ARP table
	struct arp_table_entry *arp_table = calloc(ARP_TABLE_LENGTH, sizeof(struct arp_table_entry));
	size_t arp_table_len = 0;
	
	// Create a queue for packets waiting for ARP reply
	queue router_queue = create_queue();

	while (1) {
		size_t recv_interf;
		size_t len;

		recv_interf = recv_from_any_link(buf, &len);
		DIE(recv_interf < 0, "recv_from_any_links");

		char *recv_interf_ip = get_interface_ip(recv_interf);
		uint32_t recv_interf_ip_bin;
		inet_pton(AF_INET, recv_interf_ip, &recv_interf_ip_bin);

		// Extract ethernet header
		struct ether_hdr *eth_hdr = (struct ether_hdr *)buf;

		/* If the destination mac from ethernet header doesn't match with
			the current mac address of interface or with the broadcast address
			means that this is not the destination */
		uint8_t recv_interf_mac[6];
		uint8_t brd_addr[6];
		memset(brd_addr, 0xFF, 6);
		get_interface_mac(recv_interf, recv_interf_mac);

		if ((memcmp(eth_hdr->ethr_dhost, recv_interf_mac, MAC_LENGTH) != 0)
			&& (memcmp(eth_hdr->ethr_dhost, brd_addr, MAC_LENGTH) != 0)) {
			continue;
		}

		// Check the protocol type
		if (eth_hdr->ethr_type != htons(ETHERTYPE_IPV4) 
			&& eth_hdr->ethr_type != htons(ETHERTYPE_ARP)) {
			continue;
		}

		// Process IPv4 packet
		if (eth_hdr->ethr_type == htons(ETHERTYPE_IPV4)) {
			// Extract IP header
			struct ip_hdr *iphdr = (struct ip_hdr *)(buf + sizeof(struct ether_hdr));
			
			// Checksum
			if (checksum((uint16_t *)iphdr, sizeof(struct ip_hdr)) != 0) {
				printf("Dropped packet. Wrong checksum!\n");
				continue;
			}

			if (iphdr->dest_addr == recv_interf_ip_bin && iphdr->proto == 1) {
				// The packet is for the router and is ICMP, so we need to send an ICMP response
				struct icmp_hdr *orig_icmp = (struct icmp_hdr *)((uint8_t *)iphdr + sizeof(struct ip_hdr));
				uint16_t icmp_data_len = ntohs(iphdr->tot_len) - sizeof(struct ip_hdr);

				void *new_pkt = calloc(1, sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + icmp_data_len);

				// Ethernet
				struct ether_hdr *new_eth = (struct ether_hdr *)new_pkt;
				fill_ethernet_header(new_eth, eth_hdr->ethr_shost, eth_hdr->ethr_dhost, ETHERTYPE_IPV4);

				// IP
				struct ip_hdr *new_ip = (struct ip_hdr *)((uint8_t *)new_pkt + sizeof(struct ether_hdr));
				uint32_t router_ip;
				inet_pton(AF_INET, get_interface_ip(recv_interf), &router_ip);
				fill_ip_header(new_ip, 5, 4, 0, sizeof(struct ip_hdr) + icmp_data_len, 0, 0, 64, 1, 0, recv_interf_ip_bin, iphdr->source_addr);
				new_ip->checksum = htons(checksum((uint16_t *)new_ip, sizeof(struct ip_hdr)));

				// ICMP
				struct icmp_hdr *new_icmp = (struct icmp_hdr *)((uint8_t *)new_ip + sizeof(struct ip_hdr));
				memmove(new_icmp, orig_icmp, icmp_data_len);
				new_icmp->mtype = 0;
				new_icmp->mcode = 0;
				new_icmp->check = 0;
				new_icmp->check = htons(checksum((uint16_t *)new_icmp, icmp_data_len));

				send_to_link(sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + icmp_data_len, (char *)new_pkt, recv_interf);
				free(new_pkt);
				continue;
			}

			
			// TTL
			if (iphdr->ttl <= 1) {
				// The packet is dropped, but we need to send an ICMP response to the source
				struct route_table_entry *route_entry = find_route(rtable_tree, iphdr->source_addr, rtable);
				if (route_entry == NULL) {
					printf("Dropped packet. Route not found for ICMP response.\n");
					continue;
				}
				void *icmp_pkt = create_icmp_response(buf, route_entry, 0, 11);
				struct ip_hdr *icmp_ip_hdr = (struct ip_hdr *)((uint8_t *)icmp_pkt + sizeof(struct ether_hdr));
				struct route_table_entry *icmp_route_entry = find_route(rtable_tree, icmp_ip_hdr->dest_addr, rtable);
				send_to_link(ntohs(icmp_ip_hdr->tot_len) + sizeof(struct ether_hdr), (char *)icmp_pkt, icmp_route_entry->interface);
				free(icmp_pkt);
				continue;
			} else {
				iphdr->ttl--;
			}

			

			// Find the next hop in the route table
			struct route_table_entry *route_entry = find_route(rtable_tree, iphdr->dest_addr, rtable);
			if (route_entry == NULL) {
				struct route_table_entry *route_entry = find_route(rtable_tree, iphdr->source_addr, rtable);
				if (route_entry == NULL) {
					printf("Dropped packet. Route not found for ICMP response.\n");	
					continue;
				}
				void *icmp_pkt = create_icmp_response(buf, route_entry, 0, 3);
				struct ip_hdr *icmp_ip_hdr = (struct ip_hdr *)((uint8_t *)icmp_pkt + sizeof(struct ether_hdr));
				struct route_table_entry *icmp_route_entry = find_route(rtable_tree, icmp_ip_hdr->dest_addr, rtable);
				send_to_link(ntohs(icmp_ip_hdr->tot_len) + sizeof(struct ether_hdr), (char *)icmp_pkt, icmp_route_entry->interface);
				free(icmp_pkt);
				continue;
			}


			

			// The interface that will send the packet
			size_t sender_interf = route_entry->interface;

			// Calculate the new checksum
			iphdr->checksum = 0;
			iphdr->checksum = htons(checksum((uint16_t *)iphdr, sizeof(struct ip_hdr)));

			// Rewrite Ethernet header
			uint8_t sender_interf_mac[MAC_LENGTH];
			get_interface_mac(sender_interf, sender_interf_mac);
			memmove(eth_hdr->ethr_shost, sender_interf_mac, MAC_LENGTH);

			// Get the MAC address of the next hop from ARP table
			struct arp_table_entry *arp_entry = get_mac_entry(route_entry->next_hop, arp_table, arp_table_len);

			if (arp_entry == NULL) {
				/* Found the MAC address with ARP Request */
				// Ethernet header of the request
				uint8_t *req_packet = calloc(1, sizeof(struct ether_hdr) + sizeof(struct arp_hdr));
				struct ether_hdr *eth_hdr_req = (struct ether_hdr *)req_packet;
				fill_ethernet_header(eth_hdr_req, brd_addr, sender_interf_mac, ETHERTYPE_ARP);

				// ARP header of the request
				struct arp_hdr *arp_req = (struct arp_hdr *)(req_packet + sizeof(struct ether_hdr));
				uint32_t sender_interf_ip;
				inet_pton(AF_INET, get_interface_ip(sender_interf), &sender_interf_ip);

				fill_arp_header(arp_req, 1, ETHERTYPE_IPV4, MAC_LENGTH, IP_LENGTH,
				1, sender_interf_mac, sender_interf_ip, brd_addr, route_entry->next_hop);

				// Add the IPv4 packet to queue and wait
				char *buf_copy = malloc(MAX_PACKET_LEN);
				memcpy(buf_copy, buf, len);
				queue_enq(router_queue, buf_copy);


				// Send the ARP Request
				send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), (char *)req_packet, sender_interf);
				continue;
			}

			memmove((void *)eth_hdr->ethr_dhost, (const void *)arp_entry->mac, MAC_LENGTH);

			send_to_link(len, buf, sender_interf);
			continue;
		}
		// Process ARP packet
		else if (eth_hdr->ethr_type == htons(ETHERTYPE_ARP)) {
			// Extract ARP header
			struct arp_hdr *arphdr = (struct arp_hdr *)(buf + sizeof(struct ether_hdr));

			// Handle ARP Request 
			if (arphdr->opcode == htons(1)) {
				// Ignore the packet if the dest ip doesn't match with its ip
				if (arphdr->tprotoa != recv_interf_ip_bin) {
					printf("Dropped packet! ARP packet IP doesn't match.\n");
					printf("Target IP: %x, Interface IP: %x\n", arphdr->tprotoa, recv_interf_ip_bin);
					
					continue;
				}
				
				/* Modify packet and send ARP Reply*/
				// Modify Ethernet
				uint8_t dest_mac[6];
				memmove(dest_mac, arphdr->shwa, MAC_LENGTH);
				fill_ethernet_header(eth_hdr, dest_mac, recv_interf_mac, ETHERTYPE_ARP);

				// Modify ARP
				uint32_t host_ip = arphdr->sprotoa;

				fill_arp_header(arphdr, 1, ETHERTYPE_IPV4, MAC_LENGTH, IP_LENGTH,
				2, recv_interf_mac, recv_interf_ip_bin, dest_mac, host_ip);

				// Send the packet
				send_to_link(len, buf, recv_interf);
				continue;
			}
			// Handle ARP Reply
			else if (arphdr->opcode == htons(2)) {
				// Add the entry to ARP table
				if (arp_table_len < ARP_TABLE_LENGTH) {
					arp_table[arp_table_len].ip = arphdr->sprotoa;
					memmove(arp_table[arp_table_len].mac, arphdr->shwa, MAC_LENGTH);
					arp_table_len++;
				}

				// Check if there is a packet in queue waiting for this ARP reply
				while (!queue_empty(router_queue)) {
					char *queued_packet = queue_deq(router_queue);
					struct ether_hdr *queued_eth_hdr = (struct ether_hdr *)queued_packet;
					struct ip_hdr *queued_iphdr = (struct ip_hdr *)((char *)queued_packet + sizeof(struct ether_hdr));

					/* Now the IPv4 packet can be transmitted */
					struct route_table_entry *route_entry = find_route(rtable_tree, queued_iphdr->dest_addr, rtable);
					
					// Rewrite Ethernet header
					uint8_t sender_interf_mac[MAC_LENGTH];
					get_interface_mac(route_entry->interface, sender_interf_mac);
					memmove(queued_eth_hdr->ethr_shost, sender_interf_mac, MAC_LENGTH);
					memmove(queued_eth_hdr->ethr_dhost, arp_table[arp_table_len - 1].mac, MAC_LENGTH);

					// The IPv4 was modified when it was enqueued, so doesn't need to be modified again
					
					send_to_link(ntohs(queued_iphdr->tot_len) + sizeof(struct ether_hdr), queued_packet, route_entry->interface);
					free(queued_packet);
					continue;
				}
			}
		}
	}
}


// --------------------------------------------------------------------
/**
 * Fill the the header with all the necessary fields. The header must to be allocated.
 */
void fill_arp_header(struct arp_hdr *arp_h, uint16_t hw_type, uint16_t proto_type, uint8_t hw_len,
					uint8_t proto_len, uint16_t opcode, uint8_t shwa[6], uint32_t sprotoa, uint8_t thwa[6], uint32_t tprotoa) {
	arp_h->hw_type = htons(hw_type);
	arp_h->hw_len = hw_len;
	arp_h->proto_type = htons(proto_type);
	arp_h->proto_len = proto_len;
	arp_h->opcode = htons(opcode);
	memmove(arp_h->shwa, shwa, MAC_LENGTH);
	arp_h->sprotoa = sprotoa;
	memmove(arp_h->thwa, thwa, MAC_LENGTH);
	arp_h->tprotoa = tprotoa;
}

// --------------------------------------------------------------------
/**
 * Fill the ethernet header with all the necessary fields. The header must to be allocated.
 */
void fill_ethernet_header(struct ether_hdr *eth_h, uint8_t dhost[MAC_LENGTH], uint8_t shost[MAC_LENGTH], uint16_t type) {
	memmove(eth_h->ethr_dhost, dhost, MAC_LENGTH);
	memmove(eth_h->ethr_shost, shost, MAC_LENGTH);
	eth_h->ethr_type = htons(type);
}

// --------------------------------------------------------------------
/**
 * Fill the ip header with all the necessary fields. The header must to be allocated.
 */
void fill_ip_header(struct ip_hdr *ip_h, uint8_t ihl, uint8_t ver, uint8_t tos, uint16_t tot_len,
					uint16_t id, uint16_t frag, uint8_t ttl, uint8_t proto, uint16_t checksum, uint32_t source_addr, uint32_t dest_addr) {
	ip_h->ihl = ihl;
	ip_h->ver = ver;
	ip_h->tos = tos;
	ip_h->tot_len = htons(tot_len);
	ip_h->id = htons(id);
	ip_h->frag = htons(frag);
	ip_h->ttl = ttl;
	ip_h->proto = proto;
	ip_h->checksum = htons(checksum);
	ip_h->source_addr = source_addr;
	ip_h->dest_addr = dest_addr;
}

// --------------------------------------------------------------------
/**
 * Create an ICMP response packet based on the received IPv4 packet and the route entry. The caller is responsible to free the allocated memory for the new packet.
 */
void* create_icmp_response(void* ipv4_pkt, struct route_table_entry *rtable_entry, uint8_t mcode, uint8_t mtype) {
	struct ether_hdr *old_eth_hdr = (struct ether_hdr *)ipv4_pkt;
	struct ip_hdr *old_ip_hdr = (struct ip_hdr*)(ipv4_pkt + sizeof(struct ether_hdr));

	void *new_icmp_pkt = calloc(1, sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + 8);

	// Set the ethernet header
	struct ether_hdr* new_eth = (struct ether_hdr* )new_icmp_pkt;
	int sender_interf = rtable_entry->interface;
	fill_ethernet_header(new_eth, old_eth_hdr->ethr_shost, old_eth_hdr->ethr_dhost, ETHERTYPE_IPV4);

	// Set ipv4 header
	struct ip_hdr *new_ip_hdr = (struct ip_hdr *)((uint8_t *)new_icmp_pkt + sizeof(struct ether_hdr));
	uint32_t sender_interf_ip;
	inet_pton(AF_INET, get_interface_ip(sender_interf), &sender_interf_ip);
	fill_ip_header(new_ip_hdr, 5, 4, 0, sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + 8, 4, 0, 64, 1, 0, sender_interf_ip, old_ip_hdr->source_addr);
	new_ip_hdr->checksum = htons(checksum((uint16_t *)new_ip_hdr, sizeof(struct ip_hdr)));

	// Set icmp header
	struct icmp_hdr *new_icmp_hdr = (struct icmp_hdr *)(((uint8_t *)new_ip_hdr) + sizeof(struct ip_hdr));
	new_icmp_hdr->mcode = mcode;
	new_icmp_hdr->mtype = mtype;
	new_icmp_hdr->check = 0;
	memmove((uint8_t *)new_icmp_hdr + sizeof(struct icmp_hdr), old_ip_hdr, 8);

	new_icmp_hdr->check = htons(checksum((uint16_t *)new_icmp_hdr, sizeof(struct icmp_hdr) + 8));

	return (void *)new_icmp_pkt;
}

struct arp_table_entry *get_mac_entry(uint32_t given_ip, struct arp_table_entry *mac_table,
								int mac_table_len) {
	for (int i = 0; i < mac_table_len; i++) {
		if (mac_table[i].ip == given_ip) {
			return &mac_table[i];
		}
	}
	return NULL;
}





