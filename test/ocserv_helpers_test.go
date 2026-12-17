package test

import (
	"bytes"
	"context"
	"encoding/hex"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	ocservInteropVersion = "1.3.0-2"
	ocservInteropImage   = "sing-openconnect-ocserv:" + ocservInteropVersion
	ocservUsername       = "test"
	ocservPassword       = "test"
	ocservTunnelAddress  = "192.168.77.1"
)

type ocservContainer struct {
	tcpAddress string
	udpAddress string
}

func dockerPublishedAddress(t *testing.T, ctx context.Context, containerName string, port string) string {
	t.Helper()
	output, err := dockerOutput(ctx, "port", containerName, port)
	if err != nil {
		t.Fatal(err)
	}
	address := strings.TrimSpace(output)
	_, _, splitErr := net.SplitHostPort(address)
	if splitErr != nil {
		t.Fatal(E.Cause(splitErr, "parse Docker published address: ", address))
	}
	return address
}

func dockerOutput(ctx context.Context, arguments ...string) (string, error) {
	command := exec.CommandContext(ctx, "docker", arguments...)
	output, err := command.CombinedOutput()
	if err != nil {
		return "", E.Cause(err, "docker ", strings.Join(arguments, " "), ": ", strings.TrimSpace(string(output)))
	}
	return string(output), nil
}

func waitForTCP(t *testing.T, ctx context.Context, address string) {
	t.Helper()
	for {
		conn, err := net.DialTimeout("tcp", address, 250*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal(E.Cause(ctx.Err(), "wait for ocserv TCP listener"))
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func buildIPv4ICMPEchoRequest(
	t *testing.T,
	sourceAddress netip.Addr,
	destinationAddress netip.Addr,
	identifier uint16,
	sequence uint16,
	payload []byte,
) []byte {
	t.Helper()
	if !sourceAddress.Is4() || !destinationAddress.Is4() {
		t.Fatalf("ICMP echo requires IPv4 addresses: source=%s destination=%s", sourceAddress, destinationAddress)
	}
	ip := make(header.IPv4, header.IPv4MinimumSize+header.ICMPv4MinimumSize+len(payload))
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(ip)),
		ID:          identifier,
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     sourceAddress,
		DstAddr:     destinationAddress,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	icmp := header.ICMPv4(ip.Payload())
	icmp.SetType(header.ICMPv4Echo)
	icmp.SetIdent(identifier)
	icmp.SetSequence(sequence)
	copy(icmp.Payload(), payload)
	icmp.SetChecksum(header.ICMPv4Checksum(icmp, 0))
	return ip
}

func validateIPv4ICMPEchoReply(
	packet []byte,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
	identifier uint16,
	sequence uint16,
	payload []byte,
) error {
	ip := header.IPv4(packet)
	if !ip.IsValid(len(ip)) || int(ip.TotalLength()) != len(ip) {
		return E.New("ICMP echo reply has invalid IPv4 header or length")
	}
	if ip.TransportProtocol() != header.ICMPv4ProtocolNumber {
		return E.New("IPv4 echo reply has unexpected protocol: ", ip.Protocol())
	}
	if !ip.IsChecksumValid() {
		return E.New("IPv4 echo reply has invalid header checksum")
	}
	if ip.SourceAddr() != serverAddress || ip.DestinationAddr() != clientAddress {
		return E.New("IPv4 echo reply has unexpected addresses: source=", ip.SourceAddr(), " destination=", ip.DestinationAddr())
	}
	icmp := header.ICMPv4(ip.Payload())
	if len(icmp) != header.ICMPv4MinimumSize+len(payload) {
		return E.New("ICMP echo reply has unexpected length: ", len(icmp))
	}
	if checksum.Checksum(icmp, 0) != 0xffff {
		return E.New("ICMP echo reply has invalid checksum")
	}
	if icmp.Type() != header.ICMPv4EchoReply || icmp.Code() != 0 {
		return E.New("unexpected ICMP echo reply type/code: ", icmp.Type(), "/", icmp.Code())
	}
	if icmp.Ident() != identifier || icmp.Sequence() != sequence {
		return E.New("ICMP echo reply identifier/sequence mismatch: ", icmp.Ident(), "/", icmp.Sequence())
	}
	if !bytes.Equal(icmp.Payload(), payload) {
		return E.New("ICMP echo reply payload mismatch: ", hex.EncodeToString(icmp.Payload()))
	}
	return nil
}
