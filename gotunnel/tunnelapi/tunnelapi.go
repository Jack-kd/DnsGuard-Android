// Package tunnelapi provides a gomobile-bindable direct-internet tun2socks
// engine with TLS SNI / plain HTTP capture callbacks.
package tunnelapi

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/eycorsican/go-tun2socks/core"
)

// Listener is implemented by Java/Kotlin. gomobile maps methods to lowerCamelCase.
type Listener interface {
	OnEvent(kind string, detail string)
}

// Protector is implemented by Kotlin to call VpnService.protect(fd).
type Protector interface {
	Protect(fd int) bool
}

var (
	mu       sync.Mutex
	lwip     core.LWIPStack
	tunFile  *os.File
	listener Listener
	protector Protector
	running  bool
)

func protectedDialer(p Protector) *net.Dialer {
	return &net.Dialer{
		Timeout: 15 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			var ctlErr error
			if err := c.Control(func(fd uintptr) {
				if p != nil && !p.Protect(int(fd)) {
					ctlErr = errors.New("protect failed")
				}
			}); err != nil {
				return err
			}
			return ctlErr
		},
	}
}

func logEvent(kind, detail string) {
	if listener != nil {
		func() {
			defer func() { _ = recover() }() // never let Java callback crash Go
			listener.OnEvent(kind, detail)
		}()
	}
}

// Start attaches the VPN tun fd to a userspace TCP/IP stack and routes all
// TCP/UDP traffic directly to the internet, reporting SNI / HTTP to listener.
func Start(fd int, p Protector, l Listener) error {
	mu.Lock()
	defer mu.Unlock()
	if running {
		return errors.New("already running")
	}
	if fd < 0 {
		return errors.New("invalid tun fd")
	}
	protector = p
	listener = l

	// Duplicate the fd so Go owns its own handle (Java keeps the original).
	dupFd, err := syscall.Dup(fd)
	if err != nil {
		return err
	}
	tunFile = os.NewFile(uintptr(dupFd), "dnsguard-tun")

	lwip = core.NewLWIPStack()
	core.RegisterTCPConnHandler(&directTCP{p: p})
	core.RegisterUDPConnHandler(&directUDP{p: p})
	core.RegisterOutputFn(func(data []byte) (int, error) {
		mu.Lock()
		f := tunFile
		mu.Unlock()
		if f == nil {
			return 0, errors.New("tun closed")
		}
		return f.Write(data)
	})

	running = true
	logEvent("STATUS", "stack started")
	writer := lwip.(io.Writer)
	go func() {
		buf := make([]byte, 65535)
		for {
			mu.Lock(); f := tunFile; mu.Unlock()
			if f == nil { return }
			n, err := f.Read(buf)
			if err != nil { break }
			if n > 0 { _, _ = writer.Write(buf[:n]) }
		}
		logEvent("STATUS", "tun read loop ended")
	}()
	return nil
}

// Stop tears down the stack. Java must still close its own ParcelFileDescriptor.
func Stop() {
	mu.Lock()
	defer mu.Unlock()
	if !running { return }
	running = false
	if lwip != nil { lwip.Close() }
	if tunFile != nil { _ = tunFile.Close() }
	tunFile = nil
	lwip = nil
	logEvent("STATUS", "stack stopped")
}

// directTCP dials the real destination and relays bytes, capturing metadata.
type directTCP struct{ p Protector }

func (h *directTCP) Handle(conn net.Conn, target *net.TCPAddr) error {
	defer conn.Close()
	remote, err := protectedDialer(h.p).Dial("tcp", target.String())
	if err != nil {
		logEvent("TCP_ERR", target.String()+" "+err.Error())
		return err
	}
	defer remote.Close()
	logEvent("CONNECT", target.String())

	br := bufio.NewReaderSize(conn, 32*1024)
	// Wait for and inspect the first client payload (TLS ClientHello or HTTP).
	if _, err := br.Peek(1); err == nil {
		n := br.Buffered()
		if n > 16384 { n = 16384 }
		b, _ := br.Peek(n)
		if host, ok := parseTLSSNI(b); ok {
			logEvent("SNI", host+" -> "+target.String())
		} else if line, ok := parseHTTPLine(b); ok {
			logEvent("HTTP", line+" -> "+target.String())
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = io.Copy(remote, br); closeWrite(remote) }()
	go func() { defer wg.Done(); _, _ = io.Copy(conn, remote); closeWrite(conn) }()
	wg.Wait()
	return nil
}

func closeWrite(c net.Conn) {
	if x, ok := c.(interface{ CloseWrite() error }); ok { _ = x.CloseWrite() }
}

func parseHTTPLine(b []byte) (string, bool) {
	i := bytes.IndexByte(b, '\n')
	if i <= 0 { return "", false }
	line := bytes.TrimSpace(b[:i])
	if bytes.HasSuffix(line, []byte("HTTP/1.1")) || bytes.HasSuffix(line, []byte("HTTP/1.0")) {
		return string(line), true
	}
	return "", false
}

func parseTLSSNI(b []byte) (string, bool) {
	if len(b) < 43 || b[0] != 0x16 || b[5] != 0x01 { return "", false }
	p := 9 + 2 + 32 // version + random
	if p >= len(b) { return "", false }
	p += 1 + int(b[p]) // session id
	if p+2 > len(b) { return "", false }
	p += 2 + (int(b[p])<<8 | int(b[p+1])) // cipher suites
	if p >= len(b) { return "", false }
	p += 1 + int(b[p]) // compression
	if p+2 > len(b) { return "", false }
	extLen := int(b[p])<<8 | int(b[p+1]); p += 2
	end := p + extLen; if end > len(b) { end = len(b) }
	for p+4 <= end {
		typ := int(b[p])<<8 | int(b[p+1])
		eln := int(b[p+2])<<8 | int(b[p+3]); p += 4
		if p+eln > end { break }
		if typ == 0x0000 && eln >= 5 {
			q := p
			hn := int(b[q+3])<<8 | int(b[q+4])
			q += 5
			if hn > 0 && q+hn <= p+eln { return string(b[q:q+hn]), true }
		}
		p += eln
	}
	return "", false
}

// directUDP: one local UDP socket per TUN UDP "connection", relayed both ways.
type directUDP struct{ p Protector }

type udpSession struct {
	conn   *net.UDPConn
	target *net.UDPAddr
	last   time.Time
}

var udpSessions = struct {
	sync.Mutex
	m map[string]*udpSession
}{m: make(map[string]*udpSession)}

func (h *directUDP) Connect(conn core.UDPConn, target *net.UDPAddr) error { return nil }

func (h *directUDP) ReceiveTo(conn core.UDPConn, data []byte, addr *net.UDPAddr) error {
	if addr == nil { return errors.New("nil target") }
	key := conn.LocalAddr().String() + ">" + addr.String()
	udpSessions.Lock()
	s := udpSessions.m[key]
	if s == nil || time.Since(s.last) > 2*time.Minute {
		// Create a UDP socket manually so we can protect() it before use.
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
		if err != nil { udpSessions.Unlock(); return err }
		if h.p != nil && !h.p.Protect(fd) {
			syscall.Close(fd)
			udpSessions.Unlock()
			return errors.New("protect failed")
		}
		if err := syscall.Bind(fd, &syscall.SockaddrInet4{}); err != nil {
			syscall.Close(fd); udpSessions.Unlock(); return err
		}
		f := os.NewFile(uintptr(fd), "udp")
		pc, err := net.FilePacketConn(f)
		_ = f.Close()
		if err != nil { udpSessions.Unlock(); return err }
		s = &udpSession{conn: pc.(*net.UDPConn), target: addr, last: time.Now()}
		udpSessions.m[key] = s
		go func(c core.UDPConn, sess *udpSession) {
			buf := make([]byte, 65535)
			for {
				n, from, err := sess.conn.ReadFromUDP(buf)
				if err != nil { return }
				_, _ = c.WriteFrom(buf[:n], from)
			}
		}(conn, s)
	}
	s.last = time.Now()
	udpSessions.Unlock()
	_, err := s.conn.WriteToUDP(data, addr)
	return err
}
