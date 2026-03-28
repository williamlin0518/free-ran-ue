package ue

import "encoding/binary"

// hashFourTuple extracts the 4-tuple (srcIP, dstIP, srcPort, dstPort) from a raw
// IPv4 packet and returns a hash value. For non-TCP/UDP packets (e.g. ICMP), only
// the IP addresses are hashed. Returns 0 if the packet is too short to parse.
func hashFourTuple(pkt []byte) uint32 {
	if len(pkt) < 20 {
		return 0
	}

	// IPv4 header: IHL is lower 4 bits of byte 0 (in 32-bit words)
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl {
		return 0
	}

	protocol := pkt[9]
	srcIP := binary.BigEndian.Uint32(pkt[12:16])
	dstIP := binary.BigEndian.Uint32(pkt[16:20])

	var srcPort, dstPort uint16

	// TCP (6) and UDP (17) have ports at the same offset
	if (protocol == 6 || protocol == 17) && len(pkt) >= ihl+4 {
		srcPort = binary.BigEndian.Uint16(pkt[ihl : ihl+2])
		dstPort = binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	}

	// Simple XOR hash — sufficient for 2-way split
	return srcIP ^ dstIP ^ uint32(srcPort)<<16 ^ uint32(dstPort)
}

// steerByHash returns true if the packet should go to the secondary (DC) gNB,
// false if it should go to the master gNB.
func steerByHash(pkt []byte) bool {
	return hashFourTuple(pkt)%2 == 1
}

