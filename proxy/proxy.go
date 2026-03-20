package proxy

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang/glog"
	netProxy "golang.org/x/net/proxy"
)

// ProxyHandler handles HTTP proxy requests with optional authentication and SOCKS5 forwarding.
type ProxyHandler struct {
	Timeout       time.Duration
	Username      *string
	Password      *string
	LogAuth       bool
	LogHeaders    bool
	Socks5Forward *Socks5Forward
	AllowList     []string
	DenyList      []string
	MaxConnections int
	mu            sync.RWMutex
	activeConns   int
}

// Socks5Forward defines configuration for upstream SOCKS5 proxy.
type Socks5Forward struct {
	Address  string
	Username *string
	Password *string
}

// ConnectionStats returns current connection statistics.
func (p *ProxyHandler) ConnectionStats() (active int, max int) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.activeConns, p.MaxConnections
}

// NewProxyHandler creates a new proxy handler with the specified timeout.
func NewProxyHandler(timeoutSeconds int) *ProxyHandler {
	return &ProxyHandler{
		Timeout: time.Duration(timeoutSeconds) * time.Second,
	}
}

// SetAllowList sets the list of allowed hosts (empty means all allowed).
func (p *ProxyHandler) SetAllowList(hosts []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.AllowList = hosts
}

// SetDenyList sets the list of denied hosts.
func (p *ProxyHandler) SetDenyList(hosts []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.DenyList = hosts
}

// SetMaxConnections sets the maximum number of concurrent connections.
func (p *ProxyHandler) SetMaxConnections(max int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.MaxConnections = max
}

func (p *ProxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	glog.V(1).Infof("Serving '%s' request from '%s' to '%s'\n", r.Method, r.RemoteAddr, r.Host)
	if p.LogHeaders {
		for name, values := range r.Header {
			for i, value := range values {
				glog.V(1).Infof("'%s': [%d] %s", name, i, value)
			}
		}
	}

	// Check authentication first
	if p.Username != nil && p.Password != nil {
		username, password, ok := proxyBasicAuth(r)
		if !ok || username != *p.Username || password != *p.Password {
			if p.LogAuth {
				glog.Errorf("Unauthorized, username: %s, password: %s\n", username, password)
			} else {
				glog.Errorln("Unauthorized")
			}
			w.Header().Set("Proxy-Authenticate", "Basic")
			http.Error(w, "Unauthorized", http.StatusProxyAuthRequired)
			return
		}
	}

	// Check connection limit
	p.mu.Lock()
	if p.MaxConnections > 0 && p.activeConns >= p.MaxConnections {
		p.mu.Unlock()
		glog.Errorf("Max connections (%d) reached, rejecting request from %s\n", p.MaxConnections, r.RemoteAddr)
		http.Error(w, "Proxy capacity exceeded", http.StatusServiceUnavailable)
		return
	}
	p.activeConns++
	p.mu.Unlock()

	defer func() {
		p.mu.Lock()
		p.activeConns--
		p.mu.Unlock()
	}()

	// Check deny list
	host := getHostFromRequest(r)
	if p.isDenied(host) {
		glog.Errorf("Host %s is in deny list, rejecting request from %s\n", host, r.RemoteAddr)
		http.Error(w, "Access denied", http.StatusForbidden)
		return
	}

	// Check allow list (if configured)
	if len(p.AllowList) > 0 && !p.isAllowed(host) {
		glog.Errorf("Host %s is not in allow list, rejecting request from %s\n", host, r.RemoteAddr)
		http.Error(w, "Access denied", http.StatusForbidden)
		return
	}

	if r.Method == http.MethodConnect {
		handleTunneling(w, r, p.Timeout, p.Socks5Forward)
	} else {
		handleHTTP(w, r, p.Timeout)
	}
}

// getHostFromRequest extracts the host from the request.
func getHostFromRequest(r *http.Request) string {
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	// Remove port if present
	if idx := strings.Index(host, ":"); idx != -1 {
		host = host[:idx]
	}
	return strings.ToLower(host)
}

// isDenied checks if a host is in the deny list.
func (p *ProxyHandler) isDenied(host string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, pattern := range p.DenyList {
		if matchPattern(pattern, host) {
			return true
		}
	}
	return false
}

// isAllowed checks if a host is in the allow list.
func (p *ProxyHandler) isAllowed(host string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, pattern := range p.AllowList {
		if matchPattern(pattern, host) {
			return true
		}
	}
	return false
}

// matchPattern checks if a host matches a pattern (supports wildcards).
func matchPattern(pattern, host string) bool {
	pattern = strings.ToLower(pattern)
	if pattern == "*" {
		return true
	}
	if strings.Contains(pattern, "*") {
		// Convert wildcard pattern to regex-like matching
		parts := strings.Split(pattern, "*")
		if len(parts) == 2 {
			if parts[0] == "" && strings.HasSuffix(host, parts[1]) {
				return true
			}
			if parts[1] == "" && strings.HasPrefix(host, parts[0]) {
				return true
			}
			if strings.HasPrefix(host, parts[0]) && strings.HasSuffix(host, parts[1]) {
				return true
			}
		}
	}
	return pattern == host
}

func handleTunneling(w http.ResponseWriter, r *http.Request, timeout time.Duration, socks5Forward *Socks5Forward) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var destConn net.Conn
	var err error

	if socks5Forward == nil {
		var dialer net.Dialer
		destConn, err = dialer.DialContext(ctx, "tcp", r.Host)
	} else {
		var socks5Auth *netProxy.Auth
		if socks5Forward.Username != nil && socks5Forward.Password != nil {
			socks5Auth = &netProxy.Auth{
				User:     *socks5Forward.Username,
				Password: *socks5Forward.Password,
			}
		}

		var socks5Dialer netProxy.Dialer
		socks5Dialer, err = netProxy.SOCKS5("tcp", socks5Forward.Address, socks5Auth, &net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		})

		if err != nil {
			glog.Errorf("Failed to dial socks5 proxy %s, %s\n", socks5Forward.Address, err.Error())
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}

		destConn, err = socks5Dialer.(netProxy.ContextDialer).DialContext(ctx, "tcp", r.Host)
	}

	if err != nil {
		glog.Errorf("Failed to dial host %s, %s\n", r.Host, err.Error())
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer func() {
		if destConn != nil {
			destConn.Close()
		}
	}()

	w.WriteHeader(http.StatusOK)

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		glog.Errorln("Attempted to hijack connection that does not support it")
		http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
		return
	}

	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		glog.Errorf("Failed to hijack connection, %s\n", err.Error())
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer func() {
		if clientConn != nil {
			clientConn.Close()
		}
	}()

	go transfer(destConn, clientConn)
	go transfer(clientConn, destConn)
}

func transfer(destination io.WriteCloser, source io.ReadCloser) {
	defer destination.Close()
	defer source.Close()
	io.Copy(destination, source)
}

func handleHTTP(w http.ResponseWriter, req *http.Request, timeout time.Duration) {
	ctx, cancel := context.WithTimeout(req.Context(), timeout)
	defer cancel()

	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:        100,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}

	req = req.WithContext(ctx)
	req.RequestURI = "" // Clear RequestURI for proper proxying

	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			glog.Errorf("Request to %s timed out\n", req.URL.Host)
			http.Error(w, "Gateway timeout", http.StatusGatewayTimeout)
		} else {
			glog.Errorf("Failed to proxy request to %s, %s\n", req.URL.Host, err.Error())
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
		}
		return
	}
	defer resp.Body.Close()

	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

func copyHeader(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func proxyBasicAuth(r *http.Request) (username, password string, ok bool) {
	auth := r.Header.Get("Proxy-Authorization")
	if auth == "" {
		return
	}
	return parseBasicAuth(auth)
}

// parseBasicAuth parses an HTTP Basic Authentication string.
// "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==" returns ("Aladdin", "open sesame", true).
func parseBasicAuth(auth string) (username, password string, ok bool) {
	const prefix = "Basic "
	if len(auth) < len(prefix) || !equalFold(auth[:len(prefix)], prefix) {
		return
	}
	c, err := base64.StdEncoding.DecodeString(auth[len(prefix):])
	if err != nil {
		return
	}
	cs := string(c)
	s := strings.IndexByte(cs, ':')
	if s < 0 {
		return
	}
	return cs[:s], cs[s+1:], true
}

// EqualFold is strings.EqualFold, ASCII only. It reports whether s and t
// are equal, ASCII-case-insensitively.
func equalFold(s, t string) bool {
	if len(s) != len(t) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if lower(s[i]) != lower(t[i]) {
			return false
		}
	}
	return true
}

// lower returns the ASCII lowercase version of b.
func lower(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}
