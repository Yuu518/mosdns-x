/*
 * Copyright (C) 2020-2022, IrineSistiana
 *
 * This file is part of mosdns.
 *
 * mosdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * mosdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package dialer

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
)

type SocksDialer struct {
	dialer   *net.Dialer
	addr     *SocksAddr
	username string
	password string
}

func newSocksDialer(dialer *net.Dialer, addr string, username string, password string) (*SocksDialer, error) {
	sAddr, err := ParseSocksAddr(addr)
	if err != nil {
		return nil, err
	}
	return &SocksDialer{dialer: dialer, addr: sAddr, username: username, password: password}, nil
}

func (d *SocksDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "udp" {
		return nil, fmt.Errorf("unsupported network type: %s", network)
	}
	sAddr, err := ParseSocksAddr(addr)
	if err != nil {
		return nil, fmt.Errorf("parse socks addr failed: %w", err)
	}
	conn, err := d.dialer.DialContext(ctx, "tcp", d.addr.String())
	if err != nil {
		return nil, fmt.Errorf("dial failed: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	bindAddr, err := d.handshake(conn, network, sAddr)
	if !stop() {
		return nil, ctx.Err()
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	if network == "tcp" {
		return conn, nil
	}
	c, err := d.dialer.DialContext(ctx, "udp", bindAddr.String())
	if err != nil {
		conn.Close()
		return nil, err
	}
	spc := &SocksPacketConn{
		conn:  conn,
		inner: c.(*net.UDPConn),
		cache: make([]byte, 65535),
	}
	if !sAddr.addr.IsUnspecified() && sAddr.port != 0 {
		spc.dest = sAddr
	}
	return spc, nil
}

func (d *SocksDialer) handshake(conn io.ReadWriter, network string, sAddr *SocksAddr) (*SocksAddr, error) {
	methods := []byte{MethodNoAuth}
	if d.username != "" || d.password != "" {
		methods = append(methods, MethodUserPass)
	}
	negoReq := slices.Concat([]byte{Version5, byte(len(methods))}, methods)
	_, err := conn.Write(negoReq)
	if err != nil {
		return nil, fmt.Errorf("send negotiation request failed: %v", err)
	}
	negoRes := make([]byte, 2)
	_, err = io.ReadFull(conn, negoRes)
	if err != nil {
		return nil, fmt.Errorf("receive negotiation response failed: %v", err)
	}
	if negoRes[0] != Version5 {
		return nil, fmt.Errorf("unsupported negotiation response version: %v", negoRes[0])
	}
	if negoRes[1] == NoAcceptableMethods {
		return nil, fmt.Errorf("negotiation failed: no acceptable methods")
	}
	if d.username == "" && d.password == "" {
		if negoRes[1] != MethodNoAuth {
			return nil, fmt.Errorf("invalid negotiation method: %v", handleNegotiationMethod(negoRes[1]))
		}
	} else if negoRes[1] == MethodUserPass {
		user := []byte(d.username)
		pass := []byte(d.password)
		authReq := slices.Concat([]byte{Version1, byte(len(user))}, user, []byte{byte(len(pass))}, pass)
		_, err = conn.Write(authReq)
		if err != nil {
			return nil, fmt.Errorf("send username password authentication request failed: %v", err)
		}
		authRes := make([]byte, 2)
		_, err = io.ReadFull(conn, authRes)
		if err != nil {
			return nil, fmt.Errorf("receive username password authentication response failed: %v", err)
		}
		if authRes[0] != Version1 {
			return nil, fmt.Errorf("unsupported username password authentication response version: %v", authRes[0])
		}
		if authRes[1] != AuthSucceeded {
			return nil, fmt.Errorf("username password authentication failed: status %v", authRes[1])
		}
	} else if negoRes[1] != MethodNoAuth {
		return nil, fmt.Errorf("invalid negotiation method: %v", handleNegotiationMethod(negoRes[1]))
	}
	var reqType string
	var cmd byte
	if network == "tcp" {
		reqType = "connect"
		cmd = CMDCONNECT
	} else {
		reqType = "associate"
		cmd = CMDASSOCIATE
	}
	dialReq := slices.Concat([]byte{Version5, cmd, Reversed}, sAddr.Slice())
	_, err = conn.Write(dialReq)
	if err != nil {
		return nil, fmt.Errorf("send %s request failed: %v", reqType, err)
	}
	dialRes := make([]byte, 4)
	_, err = io.ReadFull(conn, dialRes)
	if err != nil {
		return nil, fmt.Errorf("receive %s response failed: %v", reqType, err)
	}
	if dialRes[0] != Version5 {
		return nil, fmt.Errorf("unsupported %s response version: %v", reqType, dialRes[0])
	}
	if dialRes[1] != DialSucceeded {
		return nil, fmt.Errorf("%s failed: %s", reqType, handleDialStatus(dialRes[1]))
	}
	if dialRes[2] != Reversed {
		return nil, fmt.Errorf("invalid %s response reserved byte: %v", reqType, dialRes[2])
	}
	var bindAddr SocksAddr
	switch dialRes[3] {
	case TypeIPv4:
		var addr [4]byte
		_, err = io.ReadFull(conn, addr[:])
		if err != nil {
			return nil, fmt.Errorf("parse ipv4 bind address failed: %v", err)
		}
		bindAddr.SetAddr(netip.AddrFrom4(addr))
	case TypeFqdn:
		addrLen := make([]byte, 1)
		_, err = io.ReadFull(conn, addrLen)
		if err != nil {
			return nil, fmt.Errorf("parse fqdn bind address length failed: %v", err)
		}
		addr := make([]byte, addrLen[0])
		_, err = io.ReadFull(conn, addr)
		if err != nil {
			return nil, fmt.Errorf("parse fqdn bind address failed: %v", err)
		}
		bindAddr.SetFqdn(string(addr))
	case TypeIPv6:
		var addr [16]byte
		_, err = io.ReadFull(conn, addr[:])
		if err != nil {
			return nil, fmt.Errorf("parse ipv6 bind address failed: %v", err)
		}
		bindAddr.SetAddr(netip.AddrFrom16(addr))
	default:
		return nil, fmt.Errorf("unsupported bind address type: %v", dialRes[3])
	}
	rawPort := make([]byte, 2)
	_, err = io.ReadFull(conn, rawPort)
	if err != nil {
		return nil, fmt.Errorf("parse bind port failed: %v", err)
	}
	bindAddr.SetPort(binary.BigEndian.Uint16(rawPort))
	return &bindAddr, nil
}

func handleNegotiationMethod(method byte) string {
	switch true {
	case method == MethodNoAuth:
		return "no authentication required"
	case method == MethodGSSAPI:
		return "GSSAPI"
	case method == MethodUserPass:
		return "username password"
	case method >= 3 && method <= 0x7f:
		return "IANA assigned method"
	case method >= 0x80 && method <= 0xfe:
		return "private method"
	default:
		return "no acceptable methods"
	}
}

func handleDialStatus(status byte) string {
	switch status {
	case 1:
		return "associate failed: general socks server failure"
	case 2:
		return "connection not allowed by ruleset"
	case 3:
		return "network unreachable"
	case 4:
		return "host unreachable"
	case 5:
		return "connection refused"
	case 6:
		return "ttl expired"
	case 7:
		return "command not supported"
	case 8:
		return "address type not supported"
	case 9:
		return "host unreachable"
	default:
		return "unassigned"
	}
}
