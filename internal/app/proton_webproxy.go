package app

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/tun/netstack"
)

// startProtonWebProxy runs a throwaway HTTP/CONNECT proxy on loopback whose
// upstream dials are made inside a WARP netstack. It exists for one caller:
// the human-verification dialog's WebView2 instance. Chromium on Windows
// takes its proxy from the command line (WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS
// → --proxy-server), so the verify page can be pointed at this listener and
// reach verify.proton.me on networks where it is blocked directly — the same
// job the Android client's StartWarpWebProxy does for its WebView.
//
// It returns the listen address ("127.0.0.1:port") and a stop function. A
// failure to bind returns an empty address: the caller then loads the verify
// page directly rather than failing the whole challenge over a port race.
func startProtonWebProxy(tnet *netstack.Net) (string, func()) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", func() {}
	}
	resolver := makeNetstackDNSResolver(tnet)
	dialViaWarp := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, p, splitErr := net.SplitHostPort(address)
		if splitErr != nil {
			return tnet.DialContext(ctx, network, address)
		}
		if net.ParseIP(host) == nil {
			rCtx, rCancel := context.WithTimeout(ctx, 8*time.Second)
			ips, rerr := resolver.LookupHost(rCtx, host)
			rCancel()
			if rerr == nil && len(ips) > 0 {
				chosen := ips[0]
				for _, ipStr := range ips {
					if ip := net.ParseIP(ipStr); ip != nil && ip.To4() != nil {
						chosen = ip.To4().String()
						break
					}
				}
				return tnet.DialContext(ctx, network, net.JoinHostPort(chosen, p))
			}
		}
		return tnet.DialContext(ctx, network, address)
	}

	plainTransport := &http.Transport{
		DialContext:           dialViaWarp,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
	}

	go func() {
		for {
			clientConn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go serveProtonWebProxyConn(clientConn, dialViaWarp, plainTransport)
		}
	}()

	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = ln.Close()
		})
	}
	return ln.Addr().String(), stop
}

// serveProtonWebProxyConn handles one client: CONNECT tunnels are relayed
// byte-for-byte (that is how Chromium reaches an HTTPS verify page), and
// plain HTTP requests are rewritten and round-tripped through the tunnel.
func serveProtonWebProxyConn(
	clientConn net.Conn,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	tr *http.Transport,
) {
	defer clientConn.Close()
	br := bufio.NewReader(clientConn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	if req.Method == http.MethodConnect {
		target := req.Host
		if !strings.Contains(target, ":") {
			target += ":443"
		}
		dCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		upstream, derr := dialFn(dCtx, "tcp", target)
		cancel()
		if derr != nil {
			_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		defer upstream.Close()
		_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(upstream, br)
			if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(clientConn, upstream)
			if cw, ok := clientConn.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}()
		wg.Wait()
		return
	}

	// Plain HTTP proxy request.
	req.RequestURI = ""
	if req.URL.Scheme == "" {
		req.URL.Scheme = "http"
	}
	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authenticate")
	req.Header.Del("Proxy-Authorization")

	resp, rerr := tr.RoundTrip(req)
	if rerr != nil {
		_, _ = io.WriteString(clientConn, fmt.Sprintf(
			"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		return
	}
	defer resp.Body.Close()
	_ = resp.Write(clientConn)
}
