package ue

import (
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"testing"
)

// buildTestIPv4Packet constructs a minimal IPv4/UDP packet with the given
// src/dst IPs and ports.  The payload is empty; the packet is just large
// enough for hashPacket and pickUplinkPath to work.
func buildTestIPv4Packet(srcIP, dstIP net.IP, srcPort, dstPort uint16) []byte {
	const ihl = 20
	const udpHeader = 8
	pkt := make([]byte, ihl+udpHeader)

	pkt[0] = 0x45 // version=4, IHL=5 (20 bytes)
	pkt[9] = 17   // protocol = UDP
	copy(pkt[12:16], srcIP.To4())
	copy(pkt[16:20], dstIP.To4())
	binary.BigEndian.PutUint16(pkt[ihl:ihl+2], srcPort)
	binary.BigEndian.PutUint16(pkt[ihl+2:ihl+4], dstPort)

	return pkt
}

func TestHashPacket_SameTupleReturnsSameHash(t *testing.T) {
	pkt := buildTestIPv4Packet(
		net.ParseIP("10.60.0.1"), net.ParseIP("8.8.8.8"), 12345, 443,
	)
	h1 := hashPacket(pkt)
	h2 := hashPacket(pkt)
	if h1 != h2 {
		t.Fatalf("same packet produced different hashes: %d vs %d", h1, h2)
	}
}

func TestHashPacket_DifferentTupleCanDiffer(t *testing.T) {
	pktA := buildTestIPv4Packet(
		net.ParseIP("10.60.0.1"), net.ParseIP("8.8.8.8"), 12345, 443,
	)
	pktB := buildTestIPv4Packet(
		net.ParseIP("10.60.0.1"), net.ParseIP("1.1.1.1"), 54321, 80,
	)
	hA := hashPacket(pktA)
	hB := hashPacket(pktB)
	if hA == hB {
		t.Log("hash collision (unlikely but possible) — test is informational only")
	}
	_ = hA
	_ = hB
}

func TestHashPacket_ShortPacket(t *testing.T) {
	if h := hashPacket([]byte{0x45}); h != 0 {
		t.Fatalf("expected 0 for short packet, got %d", h)
	}
	if h := hashPacket(nil); h != 0 {
		t.Fatalf("expected 0 for nil packet, got %d", h)
	}
}

func TestHashPacket_IPv6Ignored(t *testing.T) {
	pkt := make([]byte, 40)
	pkt[0] = 0x60 // version=6
	if h := hashPacket(pkt); h != 0 {
		t.Fatalf("expected 0 for IPv6 packet, got %d", h)
	}
}

// fakeConn is a minimal net.Conn that records writes so we can inspect
// which connection was chosen by pickUplinkPath.
type fakeConn struct {
	net.Conn
	name   string
	writes int
}

func (f *fakeConn) Write(b []byte) (int, error) {
	f.writes++
	return len(b), nil
}

func newTestUeWithMode(mode string) (*Ue, *fakeConn, *fakeConn) {
	master := &fakeConn{name: "master"}
	secondary := &fakeConn{name: "secondary"}

	ue := &Ue{
		ranDataPlaneConn:   master,
		dcRanDataPlaneConn: secondary,
		nrdc: nrdc{
			enable:           true,
			distributionMode: mode,
			specifiedFlow:    []string{"1.1.1.1/32"},
			rwLock:           sync.RWMutex{},
		},
	}
	return ue, master, secondary
}

func TestPickUplinkPath_RoundRobin(t *testing.T) {
	ue, master, secondary := newTestUeWithMode("roundrobin")

	pkt := buildTestIPv4Packet(
		net.ParseIP("10.60.0.1"), net.ParseIP("8.8.8.8"), 1234, 80,
	)

	const n = 100
	for i := 0; i < n; i++ {
		conn := ue.pickUplinkPath(pkt)
		conn.Write(pkt) //nolint:errcheck
	}

	if master.writes == 0 || secondary.writes == 0 {
		t.Fatalf("round-robin should use both paths: master=%d secondary=%d",
			master.writes, secondary.writes)
	}
	if master.writes != n/2 || secondary.writes != n/2 {
		t.Fatalf("round-robin should split evenly: master=%d secondary=%d",
			master.writes, secondary.writes)
	}
}

func TestPickUplinkPath_ECMP_SameFlowSamePath(t *testing.T) {
	ue, master, secondary := newTestUeWithMode("ecmp")

	pkt := buildTestIPv4Packet(
		net.ParseIP("10.60.0.1"), net.ParseIP("8.8.8.8"), 1234, 80,
	)

	const n = 50
	for i := 0; i < n; i++ {
		conn := ue.pickUplinkPath(pkt)
		conn.Write(pkt) //nolint:errcheck
	}

	if master.writes == n {
		if secondary.writes != 0 {
			t.Fatal("inconsistent")
		}
	} else if secondary.writes == n {
		if master.writes != 0 {
			t.Fatal("inconsistent")
		}
	} else {
		t.Fatalf("ecmp should send all same-flow packets to one path: master=%d secondary=%d",
			master.writes, secondary.writes)
	}
}

func TestPickUplinkPath_ECMP_DifferentFlows(t *testing.T) {
	ue, master, secondary := newTestUeWithMode("ecmp")

	flows := []struct {
		dstIP   string
		dstPort uint16
	}{
		{"8.8.8.8", 80},
		{"1.1.1.1", 443},
		{"9.9.9.9", 53},
		{"8.8.4.4", 8080},
		{"4.4.4.4", 12345},
		{"2.2.2.2", 9090},
		{"3.3.3.3", 5000},
		{"7.7.7.7", 6000},
	}

	for _, f := range flows {
		pkt := buildTestIPv4Packet(
			net.ParseIP("10.60.0.1"), net.ParseIP(f.dstIP), 1234, f.dstPort,
		)
		conn := ue.pickUplinkPath(pkt)
		conn.Write(pkt) //nolint:errcheck
	}

	if master.writes == 0 || secondary.writes == 0 {
		t.Logf("all %d flows hashed to one path (possible but unlikely with 8 flows)",
			len(flows))
	}
}

func TestPickUplinkPath_FlowRule(t *testing.T) {
	ue, master, secondary := newTestUeWithMode("flowrule")

	matching := buildTestIPv4Packet(
		net.ParseIP("10.60.0.1"), net.ParseIP("1.1.1.1"), 1234, 80,
	)
	nonMatching := buildTestIPv4Packet(
		net.ParseIP("10.60.0.1"), net.ParseIP("8.8.8.8"), 1234, 80,
	)

	conn := ue.pickUplinkPath(matching)
	conn.Write(matching) //nolint:errcheck
	if secondary.writes != 1 {
		t.Fatalf("matching flow should go to secondary, got master=%d secondary=%d",
			master.writes, secondary.writes)
	}

	conn = ue.pickUplinkPath(nonMatching)
	conn.Write(nonMatching) //nolint:errcheck
	if master.writes != 1 {
		t.Fatalf("non-matching flow should go to master, got master=%d secondary=%d",
			master.writes, secondary.writes)
	}
}

func TestPickUplinkPath_NrdcDisabled(t *testing.T) {
	master := &fakeConn{name: "master"}
	secondary := &fakeConn{name: "secondary"}
	ue := &Ue{
		ranDataPlaneConn:   master,
		dcRanDataPlaneConn: secondary,
		nrdc: nrdc{
			enable: false,
			rwLock: sync.RWMutex{},
		},
	}

	pkt := buildTestIPv4Packet(
		net.ParseIP("10.60.0.1"), net.ParseIP("8.8.8.8"), 1234, 80,
	)
	conn := ue.pickUplinkPath(pkt)
	conn.Write(pkt) //nolint:errcheck

	if master.writes != 1 {
		t.Fatalf("nrdc disabled should always use master, got master=%d secondary=%d",
			master.writes, secondary.writes)
	}
}

func TestRoundRobinCounter_Atomicity(t *testing.T) {
	var counter uint32
	done := make(chan struct{})
	const goroutines = 4
	const perGoroutine = 1000

	for g := 0; g < goroutines; g++ {
		go func() {
			for i := 0; i < perGoroutine; i++ {
				atomic.AddUint32(&counter, 1)
			}
			done <- struct{}{}
		}()
	}
	for g := 0; g < goroutines; g++ {
		<-done
	}

	expected := uint32(goroutines * perGoroutine)
	if counter != expected {
		t.Fatalf("expected counter=%d, got %d", expected, counter)
	}
}
