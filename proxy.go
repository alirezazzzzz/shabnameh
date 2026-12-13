package shabnameh

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

func (c *Client) handleProxy(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 5 {
		c.handleSOCKS5(conn, br)
	} else {
		c.handleHTTP(conn, br)
	}
}

func (c *Client) handleSOCKS5(conn net.Conn, br *bufio.Reader) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return
	}
	methods := make([]byte, int(hdr[1]))
	io.ReadFull(br, methods)
	conn.Write([]byte{5, 0})
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[1] != 1 {
		return
	}
	var host string
	switch req[3] {
	case 1:
		ip := make([]byte, 4)
		io.ReadFull(br, ip)
		host = net.IP(ip).String()
	case 3:
		l, _ := br.ReadByte()
		name := make([]byte, int(l))
		io.ReadFull(br, name)
		host = string(name)
	case 4:
		ip := make([]byte, 16)
		io.ReadFull(br, ip)
		host = net.IP(ip).String()
	default:
		return
	}
	portB := make([]byte, 2)
	io.ReadFull(br, portB)
	target := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(portB))))
	stream, err := c.OpenStream(target)
	if err != nil {
		conn.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	relay(conn, br, stream)
}

func (c *Client) handleHTTP(conn net.Conn, br *bufio.Reader) {
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	parts := strings.Fields(line)
	if len(parts) < 2 {
		return
	}
	// consume headers
	for {
		h, err := br.ReadString('\n')
		if err != nil || h == "\r\n" || h == "\n" {
			break
		}
	}
	if strings.EqualFold(parts[0], "CONNECT") {
		stream, err := c.OpenStream(parts[1])
		if err != nil {
			fmt.Fprintf(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		fmt.Fprintf(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		relay(conn, br, stream)
		return
	}
	// plain HTTP proxy: parse host from absolute URI
	uri := parts[1]
	host := strings.TrimPrefix(strings.TrimPrefix(uri, "http://"), "https://")
	if i := strings.Index(host, "/"); i >= 0 {
		host = host[:i]
	}
	if !strings.Contains(host, ":") {
		host += ":80"
	}
	stream, err := c.OpenStream(host)
	if err != nil {
		fmt.Fprintf(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	stream.Write([]byte(line))
	relay(conn, br, stream)
}

func relay(conn net.Conn, br *bufio.Reader, stream *StreamConn) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(stream, br); done <- struct{}{} }()
	go func() { io.Copy(conn, stream); done <- struct{}{} }()
	<-done
}
