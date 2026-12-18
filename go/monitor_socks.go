package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// The domain is resolved by the SOCKS server, not by the local ISP resolver.
func socksDialer(proxy string, dialer *net.Dialer) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, e := dialer.DialContext(ctx, "tcp", proxy)
		if e != nil {
			return nil, e
		}
		ok := false
		defer func() {
			if !ok {
				conn.Close()
			}
		}()
		deadline := time.Now().Add(15 * time.Second)
		if d, exists := ctx.Deadline(); exists && d.Before(deadline) {
			deadline = d
		}
		_ = conn.SetDeadline(deadline)
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		host, portString, e := net.SplitHostPort(address)
		if e != nil {
			return nil, e
		}
		port, e := strconv.Atoi(portString)
		if e != nil || len(host) > 255 {
			return nil, fmt.Errorf("Invalid SOCKS destination")
		}
		if _, e = conn.Write([]byte{5, 1, 0}); e != nil {
			return nil, e
		}
		reply := make([]byte, 2)
		if _, e = io.ReadFull(conn, reply); e != nil {
			return nil, e
		}
		if reply[0] != 5 || reply[1] != 0 {
			return nil, fmt.Errorf("SOCKS5 authentication rejected")
		}
		request := []byte{5, 1, 0, 3, byte(len(host))}
		request = append(request, []byte(host)...)
		request = binary.BigEndian.AppendUint16(request, uint16(port))
		if _, e = conn.Write(request); e != nil {
			return nil, e
		}
		header := make([]byte, 4)
		if _, e = io.ReadFull(conn, header); e != nil {
			return nil, e
		}
		if header[0] != 5 || header[1] != 0 || header[2] != 0 {
			return nil, fmt.Errorf("SOCKS5 connect failed: %d", header[1])
		}
		n := 0
		switch header[3] {
		case 1:
			n = 4
		case 4:
			n = 16
		case 3:
			if _, e = io.ReadFull(conn, reply[:1]); e != nil {
				return nil, e
			}
			n = int(reply[0])
		default:
			return nil, fmt.Errorf("Invalid SOCKS5 address type")
		}
		if _, e = io.CopyN(io.Discard, conn, int64(n+2)); e != nil {
			return nil, e
		}
		_ = conn.SetDeadline(time.Time{})
		ok = true
		return conn, nil
	}
}
