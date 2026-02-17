#include "protocols.h"
#include "queue.h"
#include "lib.h"
#include "list.h"
#include <string.h>
#include <arpa/inet.h>

#define MAX_ROUTE_TABLE_ENTRIES 64276
#define MAC_ADDR_BYTES_LEN 6
#define ARP_REPLY_OPCODE 2
#define ARP_REQUEST_OPCODE 1

const uint8_t mac_broadcast_addr[MAC_ADDR_BYTES_LEN] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
const uint8_t mac_zeros_addr[MAC_ADDR_BYTES_LEN] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
const uint8_t time_exceeded_code = 11;
const uint8_t destination_unreachable_code = 3;

typedef struct TrieNode
{
	struct route_table_entry *entry;
	struct TrieNode *left;
	struct TrieNode *right;
} TrieNode;

TrieNode *create_node()
{
	TrieNode *node = (TrieNode *)malloc(sizeof(TrieNode));
	node->entry = malloc(sizeof(struct route_table_entry));
	node->entry = NULL;
	node->left = node->right = NULL;
	return node;
}

// traverses the trie and finds the longest prefix match for the given IP address
struct route_table_entry *find_longest_prefix_match(uint32_t ip_addr, TrieNode *root)
{
	TrieNode *search_node = root;
	struct route_table_entry *found_address = NULL;
	int bit_position = 0;

	while (search_node)
	{
		if (search_node->entry)
			if ((uint32_t)(ip_addr & search_node->entry->mask) == search_node->entry->prefix)
				found_address = search_node->entry;

		uint32_t curr_ip_addr_bit = (ip_addr >> bit_position) & 1;
		search_node = curr_ip_addr_bit ? search_node->right : search_node->left;
		bit_position++;
	}

	return found_address;
}

TrieNode *build_trie(int route_table_size, struct route_table_entry *route_table)
{
	TrieNode *trie_root = create_node();
	for (int i = 0; i < route_table_size; i++)
	{
		uint32_t prefix = route_table[i].prefix;
		uint32_t mask = route_table[i].mask;
		TrieNode *current_node = trie_root;

		// Traverse the trie until mask is 0
		while (mask & 1)
		{
			// Get MSB
			uint32_t bit = prefix & 1;
			prefix >>= 1;
			mask >>= 1;
			if (bit)
			{
				if (!current_node->right)
					current_node->right = create_node();
				current_node = current_node->right;
			}
			else
			{
				if (!current_node->left)
					current_node->left = create_node();
				current_node = current_node->left;
			}
		}

		// Assign the route table entry to the current node
		current_node->entry = &route_table[i];
	}

	return trie_root;
}

void send_icmp_echo_reply(char *buf, struct icmp_hdr *icmp_header, struct ether_hdr *ethernet_header, struct ip_hdr *ip_header, size_t interface)
{
	icmp_header->mtype = 0; // ICMP echo reply
	icmp_header->check = 0;
	icmp_header->check = htons(checksum((uint16_t *)icmp_header, sizeof(struct icmp_hdr)));

	uint32_t received_destination_addr = ip_header->dest_addr;
	ip_header->dest_addr = ip_header->source_addr;
	ip_header->source_addr = received_destination_addr;
	ip_header->ttl -= 1;

	uint8_t *aux_mac_destination_addr = calloc(MAC_ADDR_BYTES_LEN, sizeof(uint8_t));
	memcpy(aux_mac_destination_addr, ethernet_header->ethr_dhost, MAC_ADDR_BYTES_LEN);
	memcpy(ethernet_header->ethr_dhost, ethernet_header->ethr_shost, MAC_ADDR_BYTES_LEN);
	memcpy(ethernet_header->ethr_shost, aux_mac_destination_addr, MAC_ADDR_BYTES_LEN);

	size_t packet_size = sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr);

	send_to_link(packet_size, buf, interface);

	free(aux_mac_destination_addr);
}

int is_checksum_valid(struct ip_hdr *ip_header)
{
	uint16_t received_checksum = ntohs(ip_header->checksum);

	ip_header->checksum = 0;
	uint16_t calculated_checksum = checksum((uint16_t *)ip_header, sizeof(struct ip_hdr));

	if (received_checksum != calculated_checksum)
		return 0;

	ip_header->checksum = calculated_checksum;

	return 1;
}

void send_icmp_error_message(char *packet, struct ether_hdr *received_ether_hdr, struct ip_hdr *received_ip_header, size_t interface, uint8_t icmp_message_type_code)
{
	const size_t original_packet_included_payload_len = sizeof(struct ip_hdr) + 8;
	const size_t total_packet_len = sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + original_packet_included_payload_len;

	char *packet_to_send = malloc(total_packet_len);

	uint8_t mac_src_addr[MAC_ADDR_BYTES_LEN];
	get_interface_mac(interface, mac_src_addr);

	// Ethernet header
	struct ether_hdr *eth_hdr = (struct ether_hdr *)packet_to_send;
	memcpy(eth_hdr->ethr_dhost, received_ether_hdr->ethr_shost, MAC_ADDR_BYTES_LEN);
	memcpy(eth_hdr->ethr_shost, mac_src_addr, MAC_ADDR_BYTES_LEN);
	eth_hdr->ethr_type = received_ether_hdr->ethr_type;

	// IP header
	struct ip_hdr *ip_hdr = (struct ip_hdr *)(packet_to_send + sizeof(struct ether_hdr));
	ip_hdr->ver = 4;
	ip_hdr->ihl = 5;
	ip_hdr->tos = 0;
	ip_hdr->tot_len = htons(sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + original_packet_included_payload_len);
	ip_hdr->id = htons(0x01);
	ip_hdr->frag = 0;
	ip_hdr->ttl = 64;
	ip_hdr->proto = 1; // ICMP
	ip_hdr->source_addr = inet_addr(get_interface_ip((int)interface));
	ip_hdr->dest_addr = received_ip_header->source_addr;
	ip_hdr->checksum = 0;
	ip_hdr->checksum = htons(checksum((uint16_t *)ip_hdr, sizeof(struct ip_hdr)));

	// ICMP header
	struct icmp_hdr *icmp_hdr = (struct icmp_hdr *)(packet_to_send + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));
	icmp_hdr->mtype = icmp_message_type_code; // Time Exceeded
	icmp_hdr->mcode = 0;

	// ICMP payload: original IP header + 8 bytes of datagram
	char *icmp_payload = packet_to_send + sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr);
	memcpy(icmp_payload, packet + sizeof(struct ether_hdr), original_packet_included_payload_len);

	// ICMP checksum
	icmp_hdr->check = 0;
	icmp_hdr->check = htons(checksum((uint16_t *)icmp_hdr, sizeof(struct icmp_hdr) + original_packet_included_payload_len));

	send_to_link(total_packet_len, packet_to_send, interface);

	free(packet_to_send);
}

void send_arp_req(uint8_t *mac_source_addr, size_t interface_to_send, uint32_t next_hop_ip_addr)
{
	const size_t arp_packet_len = sizeof(struct ether_hdr) + sizeof(struct arp_hdr);

	char *arp_packet = malloc(arp_packet_len);
	struct ether_hdr *ethernet_header = (struct ether_hdr *)arp_packet;
	struct arp_hdr *arp_header = (struct arp_hdr *)(arp_packet + sizeof(struct ether_hdr));

	ethernet_header->ethr_type = htons(0x0806);

	memcpy(ethernet_header->ethr_shost, mac_source_addr, MAC_ADDR_BYTES_LEN);
	memcpy(ethernet_header->ethr_dhost, mac_broadcast_addr, MAC_ADDR_BYTES_LEN);

	arp_header->hw_type = htons(1);
	arp_header->proto_type = htons(0x0800);
	arp_header->hw_len = MAC_ADDR_BYTES_LEN;
	arp_header->proto_len = 4;
	arp_header->opcode = htons(1); // ARP request
	memcpy(arp_header->shwa, mac_source_addr, MAC_ADDR_BYTES_LEN);
	memcpy(arp_header->thwa, mac_zeros_addr, MAC_ADDR_BYTES_LEN);

	arp_header->sprotoa = inet_addr(get_interface_ip((int)interface_to_send));
	arp_header->tprotoa = next_hop_ip_addr;

	send_to_link(arp_packet_len, arp_packet, interface_to_send);

	free(arp_packet);
}

void send_arp_reply(struct arp_hdr *received_arp_header, TrieNode *longest_prefix_match_trie)
{
	size_t arp_reply_packet_len = sizeof(struct ether_hdr) + sizeof(struct arp_hdr);
	char *arp_reply_packet = malloc(arp_reply_packet_len);

	// Ethernet header
	struct ether_hdr *arp_reply_ethernet_header = (struct ether_hdr *)arp_reply_packet;
	arp_reply_ethernet_header->ethr_type = htons(0x0806);
	memcpy(arp_reply_ethernet_header->ethr_dhost, received_arp_header->shwa, MAC_ADDR_BYTES_LEN);

	// ARP header
	struct arp_hdr *arp_reply_header = (struct arp_hdr *)(arp_reply_packet + sizeof(struct ether_hdr));
	arp_reply_header->hw_type = htons(1);
	arp_reply_header->proto_type = htons(0x0800);
	arp_reply_header->hw_len = MAC_ADDR_BYTES_LEN;
	arp_reply_header->proto_len = 4;
	arp_reply_header->opcode = htons(2); // ARP reply
	arp_reply_header->sprotoa = received_arp_header->tprotoa;
	arp_reply_header->tprotoa = received_arp_header->sprotoa;

	memcpy(arp_reply_header->thwa, received_arp_header->shwa, MAC_ADDR_BYTES_LEN);

	struct route_table_entry *found_route = find_longest_prefix_match(arp_reply_header->tprotoa, longest_prefix_match_trie);

	get_interface_mac(found_route->interface, arp_reply_ethernet_header->ethr_shost);
	memcpy(arp_reply_header->shwa, arp_reply_ethernet_header->ethr_shost, MAC_ADDR_BYTES_LEN);

	send_to_link(arp_reply_packet_len, arp_reply_packet, found_route->interface);
}

list add_arp_table_entry(list arp_table, uint32_t new_ip_addr)
{
	struct arp_table_entry *new_entry = malloc(sizeof(struct arp_table_entry));
	new_entry->ip = new_ip_addr;
	return constr((void *)new_entry, arp_table);
}

void update_mac_arp_table_entry(list arp_table, uint32_t ip_addr, uint8_t *new_mac_addr)
{
	list arp_table_elem = arp_table;
	while (arp_table_elem)
	{
		struct arp_table_entry *entry = (struct arp_table_entry *)arp_table_elem->element;
		if (entry->ip == ip_addr)
		{
			memcpy(entry->mac, new_mac_addr, MAC_ADDR_BYTES_LEN);
			return;
		}
		arp_table_elem = arp_table_elem->next;
	}
}

int main(int argc, char *argv[])
{
	setvbuf(stdout, NULL, _IONBF, 0);

	char buf[MAX_PACKET_LEN];

	// Do not modify this line
	init(argv + 2, argc - 2);

	char *route_table_file = argv[1];

	struct route_table_entry *route_table = malloc(MAX_ROUTE_TABLE_ENTRIES * sizeof(struct route_table_entry));
	size_t route_table_size = read_rtable(route_table_file, route_table);

	TrieNode *longest_prefix_match_trie = build_trie(route_table_size, route_table);

	list arp_table = NULL;

	queue pending_transmission_packet_queue = create_queue();
	queue pending_packets_lengths = create_queue();

	// Main loop for processing packets
	while (1)
	{
		size_t interface;
		size_t len;

		// Receive a packet from any link
		interface = recv_from_any_link(buf, &len);
		DIE(interface < 0, "recv_from_any_links");

		struct ether_hdr *ethernet_header = (struct ether_hdr *)buf;

		// Check if the packet is an IPv4 packet
		if (ntohs(ethernet_header->ethr_type) == 0x0800) // IPV4
		{
			// Get the MAC address of the receiving interface
			uint8_t *mac_interface_addr = calloc(MAC_ADDR_BYTES_LEN, sizeof(uint8_t));
			get_interface_mac(interface, mac_interface_addr);

			struct ip_hdr *ip_header = (struct ip_hdr *)(buf + sizeof(struct ether_hdr));

			// Validate the checksum of the IP header
			if (!is_checksum_valid(ip_header))
				continue;

			// Check if the router is the destination of the packet
			if (ip_header->dest_addr == inet_addr(get_interface_ip((int)interface)))
			{
				struct icmp_hdr *icmp_header = (struct icmp_hdr *)(buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));

				// Handle ICMP echo request (ping)
				if (icmp_header->mtype == 8 && icmp_header->mcode == 0) // ICMP echo request
					send_icmp_echo_reply(buf, icmp_header, ethernet_header, ip_header, interface);

				continue;
			}
			else
			{
				// If TTL is 1 or less, send ICMP Time Exceeded message
				if (ip_header->ttl <= 1)
				{
					send_icmp_error_message(buf, ethernet_header, ip_header, interface, time_exceeded_code);
					continue;
				}

				// Decrease TTL and update checksum
				ip_header->ttl -= 1;
				ip_header->checksum = 0;
				ip_header->checksum = htons(checksum((uint16_t *)ip_header, sizeof(struct ip_hdr)));

				// Find the next hop using the routing table
				struct route_table_entry *found_route = find_longest_prefix_match(ip_header->dest_addr, longest_prefix_match_trie);

				// If no route is found, send ICMP Destination Unreachable message
				if (found_route == NULL)
				{
					send_icmp_error_message(buf, ethernet_header, ip_header, interface, destination_unreachable_code);
					continue;
				}

				// Get the MAC address of the outgoing interface
				uint8_t interface_to_send_mac_addr[MAC_ADDR_BYTES_LEN];
				get_interface_mac(found_route->interface, interface_to_send_mac_addr);
				memcpy(ethernet_header->ethr_shost, interface_to_send_mac_addr, MAC_ADDR_BYTES_LEN);

				// Check if the MAC address of the next hop is already in the ARP table
				list arp_table_elem = arp_table;
				int found_cached_entry = 0;

				while (arp_table_elem)
				{
					struct arp_table_entry *cached_entry = (struct arp_table_entry *)arp_table_elem->element;
					if (cached_entry->ip == found_route->next_hop)
					{
						// If found, update the destination MAC address and send the packet
						found_cached_entry = 1;
						memcpy(ethernet_header->ethr_dhost, cached_entry->mac, MAC_ADDR_BYTES_LEN);
						send_to_link(len, buf, found_route->interface);
						break;
					}
					arp_table_elem = arp_table_elem->next;
				}

				// If the MAC address is not in the ARP table, send an ARP request
				if (!found_cached_entry)
				{
					// Enqueue the packet for later transmission
					void *packet_queue_elem = malloc(MAX_PACKET_LEN);
					memcpy(packet_queue_elem, buf, len);
					queue_enq(pending_transmission_packet_queue, packet_queue_elem);

					// Enqueue the packet length
					size_t *len_ptr = malloc(sizeof(size_t));
					*len_ptr = len;
					queue_enq(pending_packets_lengths, (void *)len_ptr);

					// Send ARP request for the next hop
					send_arp_req(interface_to_send_mac_addr, found_route->interface, found_route->next_hop);

					// Add an entry for the next hop in the ARP table
					arp_table = add_arp_table_entry(arp_table, found_route->next_hop);
				}
				free(mac_interface_addr);
			}
		}

		// Check if the packet is an ARP packet
		else if (ntohs(ethernet_header->ethr_type) == 0x0806) // ARP
		{
			struct arp_hdr *received_arp_header = (struct arp_hdr *)(buf + sizeof(struct ether_hdr));

			// Handle ARP request
			if (ntohs(received_arp_header->opcode) == ARP_REQUEST_OPCODE)
			{
				send_arp_reply(received_arp_header, longest_prefix_match_trie);
			}
			// Handle ARP reply
			else if (ntohs(received_arp_header->opcode) == ARP_REPLY_OPCODE)
			{
				uint32_t arp_reply_src_ip_addr = received_arp_header->sprotoa;
				uint8_t *arp_reply_src_mac_addr = received_arp_header->shwa;

				// If there are pending packets, dequeue and send them
				if (!queue_empty(pending_transmission_packet_queue))
				{
					void *pending_packet = queue_deq(pending_transmission_packet_queue);
					size_t *pending_packet_len = queue_deq(pending_packets_lengths);

					struct ether_hdr *pending_packet_ethernet_header = (struct ether_hdr *)pending_packet;
					memcpy(pending_packet_ethernet_header->ethr_dhost, arp_reply_src_mac_addr, MAC_ADDR_BYTES_LEN);

					// Update the ARP table with the new MAC address
					update_mac_arp_table_entry(arp_table, arp_reply_src_ip_addr, arp_reply_src_mac_addr);

					struct ip_hdr *pending_packet_ip_header = (struct ip_hdr *)((char *)pending_packet + sizeof(struct ether_hdr));

					// Find the route for the pending packet and send it
					struct route_table_entry *found_route = find_longest_prefix_match(pending_packet_ip_header->dest_addr, longest_prefix_match_trie);
					send_to_link(*pending_packet_len, (char *)pending_packet, found_route->interface);
				}
			}
		}
	}
}
