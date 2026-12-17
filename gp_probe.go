package openconnect

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"net/netip"

	"github.com/sagernet/sing-tun/gtcpip/header"
	E "github.com/sagernet/sing/common/exceptions"
)

const gpProbeIdentifier = 0x4747

var gpProbePayload = [16]byte{'m', 'o', 'n', 'i', 't', 'o', 'r', 0, 0, 'p', 'a', 'n', ' ', 'h', 'a', ' '}

type gpProbe struct {
	assigned netip.Addr
	magic    netip.Addr
}

func (p gpProbe) build(sequence uint16) ([]byte, error) {
	assigned := p.assigned.Unmap()
	magic := p.magic.Unmap()
	if !assigned.IsValid() || !magic.IsValid() || assigned.Is6() != magic.Is6() {
		return nil, E.New("ESP probe requires matching assigned and magic addresses")
	}
	if assigned.Is4() {
		ip := make(header.IPv4, header.IPv4MinimumSize+header.ICMPv4MinimumSize+len(gpProbePayload))
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(ip)),
			ID:          gpProbeIdentifier,
			Flags:       header.IPv4FlagDontFragment,
			TTL:         64,
			Protocol:    uint8(header.ICMPv4ProtocolNumber),
			SrcAddr:     assigned,
			DstAddr:     magic,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
		icmp := header.ICMPv4(ip.Payload())
		icmp.SetType(header.ICMPv4Echo)
		icmp.SetIdent(gpProbeIdentifier)
		icmp.SetSequence(sequence)
		copy(icmp.Payload(), gpProbePayload[:])
		icmp.SetChecksum(header.ICMPv4Checksum(icmp, 0))
		return ip, nil
	}
	const payloadLength = header.ICMPv6EchoMinimumSize + len(gpProbePayload)
	ip := make(header.IPv6, header.IPv6MinimumSize+payloadLength)
	ip.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(payloadLength),
		TransportProtocol: header.ICMPv6ProtocolNumber,
		HopLimit:          128,
		SrcAddr:           assigned,
		DstAddr:           magic,
	})
	var identifier [2]byte
	_, _ = rand.Read(identifier[:])
	icmp := header.ICMPv6(ip.Payload())
	icmp.SetType(header.ICMPv6EchoRequest)
	icmp.SetIdent(binary.BigEndian.Uint16(identifier[:]))
	icmp.SetSequence(sequence)
	copy(icmp.Payload(), gpProbePayload[:])
	icmp.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header: icmp,
		Src:    ip.SourceAddressSlice(),
		Dst:    ip.DestinationAddressSlice(),
	}))
	return ip, nil
}

func (p gpProbe) matches(packet []byte) bool {
	magic := p.magic.Unmap()
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		ip := header.IPv4(packet)
		if len(ip) < header.IPv4MinimumSize || ip.TransportProtocol() != header.ICMPv4ProtocolNumber || ip.SourceAddr() != magic {
			return false
		}
		offset := int(ip.HeaderLength())
		if offset < header.IPv4MinimumSize || len(ip) < offset+header.ICMPv4MinimumSize {
			return false
		}
		icmp := header.ICMPv4(ip[offset:])
		return icmp.Type() == header.ICMPv4EchoReply && bytes.HasPrefix(icmp.Payload(), gpProbePayload[:])
	case header.IPv6Version:
		ip := header.IPv6(packet)
		if len(ip) < header.IPv6MinimumSize+header.ICMPv6EchoMinimumSize || ip.TransportProtocol() != header.ICMPv6ProtocolNumber || ip.SourceAddr() != magic {
			return false
		}
		icmp := header.ICMPv6(ip[header.IPv6MinimumSize:])
		return icmp.Type() == header.ICMPv6EchoReply && bytes.HasPrefix(icmp.Payload(), gpProbePayload[:])
	default:
		return false
	}
}
