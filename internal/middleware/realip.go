package middleware

import (
	"context"
	"net"
	"net/http"
	"strings"
)

// ParseCIDRs parses a list of CIDR strings into IPNet slices.
// Single IPs without CIDR notation are also supported.
func ParseCIDRs(cidrs []string) ([]*net.IPNet, error) {
	var nets []*net.IPNet
	for _, cidr := range cidrs {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			// Try as single IP
			ip := net.ParseIP(cidr)
			if ip == nil {
				return nil, err
			}
			if ip4 := ip.To4(); ip4 != nil {
				ipNet = &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)}
			} else {
				ipNet = &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
			}
		}
		nets = append(nets, ipNet)
	}
	return nets, nil
}

// RealIP creates a middleware that extracts the real client IP from X-Forwarded-For
// header, but only if the request comes from a trusted proxy.
func RealIP(trustedProxies []*net.IPNet) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			clientIP := extractRealIP(r, trustedProxies)
			ctx := context.WithValue(r.Context(), ClientIPKey, clientIP)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// extractRealIP determines the real client IP from the request.
func extractRealIP(r *http.Request, trustedProxies []*net.IPNet) string {
	remoteIP := parseIPFromAddr(r.RemoteAddr)
	if remoteIP == nil {
		return r.RemoteAddr
	}

	// Only trust X-Forwarded-For if request comes from a trusted proxy
	if !isTrustedProxy(remoteIP, trustedProxies) {
		return remoteIP.String()
	}

	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return remoteIP.String()
	}

	// Find the rightmost untrusted IP in the chain
	ips := strings.Split(xff, ",")
	for i := len(ips) - 1; i >= 0; i-- {
		ip := net.ParseIP(strings.TrimSpace(ips[i]))
		if ip != nil && !isTrustedProxy(ip, trustedProxies) {
			return ip.String()
		}
	}

	// All IPs in chain are trusted, use the first one
	return strings.TrimSpace(ips[0])
}

// parseIPFromAddr extracts the IP from an address like "192.168.1.1:8080".
func parseIPFromAddr(addr string) net.IP {
	// Try to split host:port
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		// Maybe it's just an IP without port
		return net.ParseIP(addr)
	}
	return net.ParseIP(host)
}

// isTrustedProxy checks if the IP is in the trusted proxy list.
func isTrustedProxy(ip net.IP, trusted []*net.IPNet) bool {
	for _, cidr := range trusted {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}
