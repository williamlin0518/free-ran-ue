package ue

import (
	"encoding/binary"
	"testing"
)

// buildIPv4Packet creates a minimal IPv4+TCP/UDP packet for testing.
func buildIPv4Packet(srcIP, dstIP uint32, protocol uint8, srcPort, dstPort uint16) []byte {
	pkt := make([]byte, 40) // 20 bytes IP + 20 bytes payload
	pkt[0] = 0x45           // version=4, IHL=5 (20 bytes)
	pkt[9] = protocol
	binary.BigEndian.PutUint32(pkt[12:16], srcIP)
	binary.BigEndian.PutUint32(pkt[16:20], dstIP)
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	return pkt
}

func ip(a, b, c, d byte) uint32 {
	return uint32(a)<<24 | uint32(b)<<16 | uint32(c)<<8 | uint32(d)
}

func TestHashFourTuple_SameFlowSameHash(t *testing.T) {
	pkt1 := buildIPv4Packet(ip(10, 60, 0, 1), ip(1, 2, 3, 4), 6, 5000, 443)
	pkt2 := buildIPv4Packet(ip(10, 60, 0, 1), ip(1, 2, 3, 4), 6, 5000, 443)

	h1 := hashFourTuple(pkt1)
	h2 := hashFourTuple(pkt2)

	if h1 != h2 {
		t.Errorf("Same flow should produce same hash: %d vs %d", h1, h2)
	}
}

func TestHashFourTuple_DifferentFlowsDifferentHash(t *testing.T) {
	// Different source ports → should often produce different hashes
	pkt1 := buildIPv4Packet(ip(10, 60, 0, 1), ip(1, 2, 3, 4), 6, 5000, 443)
	pkt2 := buildIPv4Packet(ip(10, 60, 0, 1), ip(1, 2, 3, 4), 6, 5001, 443)

	h1 := hashFourTuple(pkt1)
	h2 := hashFourTuple(pkt2)

	if h1 == h2 {
		t.Errorf("Different flows should typically produce different hashes: both %d", h1)
	}
}

func TestHashFourTuple_ICMP_FallsBackToIPOnly(t *testing.T) {
	// ICMP (protocol 1) — no ports, should still produce a stable hash
	pkt := make([]byte, 28)
	pkt[0] = 0x45
	pkt[9] = 1 // ICMP
	binary.BigEndian.PutUint32(pkt[12:16], ip(10, 60, 0, 1))
	binary.BigEndian.PutUint32(pkt[16:20], ip(8, 8, 8, 8))

	h1 := hashFourTuple(pkt)
	h2 := hashFourTuple(pkt)

	if h1 != h2 {
		t.Errorf("Same ICMP packet should produce same hash")
	}
}

func TestHashFourTuple_ShortPacket(t *testing.T) {
	pkt := []byte{0x45, 0x00}
	h := hashFourTuple(pkt)
	if h != 0 {
		t.Errorf("Short packet should return 0, got %d", h)
	}
}

func TestSteerByHash_Distribution(t *testing.T) {
	// Generate 1000 flows with different source ports, check ~50/50 distribution
	masterCount := 0
	secondaryCount := 0

	for port := uint16(1024); port < 2024; port++ {
		pkt := buildIPv4Packet(ip(10, 60, 0, 1), ip(1, 2, 3, 4), 6, port, 443)
		if steerByHash(pkt) {
			secondaryCount++
		} else {
			masterCount++
		}
	}

	// Allow 30-70% range (not strict 50/50 due to XOR hash properties)
	ratio := float64(masterCount) / 1000.0
	if ratio < 0.3 || ratio > 0.7 {
		t.Errorf("Distribution too skewed: master=%d secondary=%d (%.1f%%)",
			masterCount, secondaryCount, ratio*100)
	}
	t.Logf("Distribution: master=%d (%.1f%%) secondary=%d (%.1f%%)",
		masterCount, ratio*100, secondaryCount, (1-ratio)*100)
}
