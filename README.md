# ipv4-router

A small software router that forwards IPv4 packets and handles ARP resolution. It validates IPv4 headers, generates the appropriate ICMP messages (Echo Reply, Time Exceeded, Destination Unreachable), and performs routing using **Longest Prefix Match (LPM)** implemented with a **Trie** built from the routing table.

## Contents
- [Overview](#overview)
- [IPv4 Processing](#ipv4-processing)
- [ARP Processing](#arp-processing)
- [Longest Prefix Match (Trie)](#longest-prefix-match-trie)
- [Key Data Structures](#key-data-structures)
- [Notes / Assumptions](#notes--assumptions)

## Overview
When an IPv4 packet is received, the router:
- verifies the IPv4 checksum
- answers ICMP Echo Requests addressed to the router with an ICMP Echo Reply
- otherwise forwards the packet based on the routing table (LPM), using ARP to discover next-hop MAC addresses when needed

If forwarding is not possible, it returns the correct ICMP error to the sender.

---

## IPv4 Processing
If an IPv4 packet is received, the following steps occur:

1. **Validate IPv4 checksum**
   - The router checks whether the received IPv4 header checksum is valid.

2. **If the router is the destination**
   - The router sends an **ICMP Echo Reply** back (it is assumed the router responds to **ICMP Echo Requests** addressed to it).

3. **If the router is NOT the destination**
   1. **Check TTL**
      - If `TTL <= 1`, the router sends **ICMP Time Exceeded**.
      - If `TTL > 1`, the router decrements TTL and **recomputes the IPv4 header checksum**.

   2. **Routing decision (LPM in Trie)**
      - The router searches the **Longest Prefix Match** for the packet’s destination IP in the Trie.
      - If **no route is found**, it sends **ICMP Destination Unreachable**.
      - If a route is found, it continues with ARP resolution.

   3. **Next-hop MAC resolution (ARP table lookup)**
      - If an **ARP table entry exists** for the next hop IP:
        - the router sends the packet using the discovered destination MAC address
      - If **no ARP entry exists**:
        - the packet is placed into a **pending queue** (waiting to be sent)
        - the packet length is stored in a separate **length queue**
        - the router sends an **ARP Request** to learn the destination MAC  
          (handled by `send_arp_req`)
        - an **incomplete ARP entry** is inserted into the ARP table containing only the IP
          (to be completed when the ARP Reply arrives)

---

## ARP Processing
Based on the ARP header field `op`, the router distinguishes between:

### ARP Request (`op = 1`)
When an ARP Request is received:
- the router replies with an **ARP Reply** containing the requested MAC address
- `send_arp_reply` creates and sends the reply packet

### ARP Reply (`op = 2`)
When an ARP Reply is received (as a response to a previous request):
1. The router extracts the **MAC address** it did not previously know.
2. It pops the corresponding packet from the **pending packet queue** and its length from the **length queue**.
3. It updates the packet’s missing **destination MAC** field.
4. It forwards the packet on the correct interface.
5. It updates the **ARP table** with the `(IP -> MAC)` mapping so future packets can be forwarded directly using the cache.

---

## Longest Prefix Match (Trie)
Longest Prefix Match is implemented using a **Trie** built at startup:

- The Trie is built in `main` from the routing table read from file.
- `build_trie` creates the Trie by iterating through each route prefix bit-by-bit:
  - `0` → go to the left child  
  - `1` → go to the right child
- When insertion finishes, the routing table entry is stored in the node reached.
  - This ensures a route can be found at a depth equal to the mask length.

Route lookup is performed by `find_longest_prefix_match`:
- It traverses the Trie following the destination IP bits as deep as possible.
- It keeps track of the **best (deepest) route node found**, returning the most specific matching prefix.

---

## Key Data Structures
- **Routing table Trie**
  - stores routes by prefix bits for fast LPM lookups
- **ARP Table (cache)**
  - stores known `(next_hop_ip -> next_hop_mac)` mappings
  - may temporarily contain **incomplete entries** (IP only) while waiting for a reply
- **Pending packet queue**
  - packets waiting for ARP resolution
- **Packet length queue**
  - stores packet sizes corresponding to packets in the pending queue


