package app

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// FetchSubscription 仅允许 http/https，带超时、UA、2MB 限流与 SSRF 防护。
func FetchSubscription(ctx context.Context, rawURL string, timeout time.Duration) ([]byte, error) {
	if timeout <= 0 {
		timeout = defaultFetchTimeout
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("fetch subscription: bad url: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return nil, fmt.Errorf("fetch subscription: only http/https allowed, got %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("fetch subscription: empty host")
	}
	if err := checkHostSafe(ctx, host); err != nil {
		return nil, err
	}

	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			// A live subscription session is the one route that can reach a
			// converter domain the local network blocks: mihomo's mixed port
			// speaks HTTP CONNECT, so the same port works as an HTTP proxy.
			// Without a session the fetch stays direct.
			Proxy: func(*http.Request) (*url.URL, error) {
				st, serr := loadState()
				if serr != nil || !st.Connected || !st.SubMode || st.MixedPort <= 0 {
					return nil, nil
				}
				return url.Parse(fmt.Sprintf("http://127.0.0.1:%d", st.MixedPort))
			},
			// 在真正拨号前重新解析并锁定到「已校验」的 IP，缓解 DNS rebinding。
			// 优先 IPv4：一些转换服务的 AAAA 记录指向不可达节点，选到它会
			// 直接拿到网关的 502，而同域名的 A 记录工作正常。
			DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				h, port, e := net.SplitHostPort(addr)
				if e != nil {
					return nil, e
				}
				ips, e := net.DefaultResolver.LookupIPAddr(dctx, h)
				if e != nil {
					return nil, e
				}
				var chosen, v6 net.IP
				for _, ip := range ips {
					if isBlockedIP(ip.IP) {
						continue
					}
					if ip.IP.To4() != nil {
						chosen = ip.IP
						break
					}
					if v6 == nil {
						v6 = ip.IP
					}
				}
				if chosen == nil {
					chosen = v6
				}
				if chosen == nil {
					return nil, fmt.Errorf("fetch subscription: host %q has no allowed ip", h)
				}
				d := &net.Dialer{Timeout: timeout}
				return d.DialContext(dctx, network, net.JoinHostPort(chosen.String(), port))
			},
		},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("fetch subscription: too many redirects")
			}
			return checkHostSafe(r.Context(), r.URL.Hostname())
		},
	}

	// Public subconverters answer 502 while their own upstream (the source
	// subscription or a remote config= URL) is slow or unreachable. Those are
	// transient: one retry a second later usually succeeds. Never retry a 4xx
	// that is the client's own fault.
	var lastErr error
	for attempt := 0; attempt < subscriptionMaxAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, fmt.Errorf("fetch subscription: %w", ctx.Err())
			case <-time.After(time.Duration(attempt) * 700 * time.Millisecond):
			}
		}
		body, retry, err := fetchSubscriptionOnce(ctx, client, rawURL, timeout)
		if err == nil {
			return body, nil
		}
		lastErr = err
		if !retry {
			break
		}
	}
	if lastErr == nil {
		return nil, fmt.Errorf("fetch subscription: no attempt made")
	}
	return nil, fmt.Errorf("%w | 订阅转换服务暂不可用（已尝试 %d 次）：请稍后重试、改用「文件导入」，或去掉链接中指向 GitHub 的 config= 参数", lastErr, subscriptionMaxAttempts)
}

// fetchSubscriptionOnce issues one GET. retryable is true for transport errors,
// 429 and 5xx, i.e. failures of the converter or its upstream rather than of
// the URL supplied by the user.
func fetchSubscriptionOnce(ctx context.Context, client *http.Client, rawURL string, timeout time.Duration) ([]byte, bool, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, false, fmt.Errorf("fetch subscription: %w", err)
	}
	req.Header.Set("User-Agent", "warp-client/1.0 (+subscription)")
	resp, err := client.Do(req)
	if err != nil {
		return nil, true, fmt.Errorf("fetch subscription: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		retry := resp.StatusCode == 429 || resp.StatusCode >= 500
		return nil, retry, fmt.Errorf("fetch subscription: non-2xx status %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFetchBytes+1))
	if err != nil {
		return nil, true, fmt.Errorf("fetch subscription: read body: %w", err)
	}
	if len(body) > maxFetchBytes {
		return nil, false, fmt.Errorf("fetch subscription: body exceeds %d bytes", maxFetchBytes)
	}
	return body, false, nil
}
