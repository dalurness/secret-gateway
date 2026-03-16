package ssrf

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Validate checks if a URL is safe to proxy (not targeting private/internal addresses).
func Validate(rawURL string, allowedDestinations []string, gatewayAddrs ...string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}

	// Block non-HTTP(S) schemes
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("blocked scheme: %s", u.Scheme)
	}

	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("empty hostname")
	}

	// Check destination allowlist
	if len(allowedDestinations) > 0 {
		allowed := false
		for _, d := range allowedDestinations {
			if strings.EqualFold(host, d) {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("destination %s not in allowlist", host)
		}
	}

	// Block gateway's own addresses
	port := u.Port()
	for _, gw := range gatewayAddrs {
		gwHost, gwPort, _ := net.SplitHostPort(gw)
		if strings.EqualFold(host, gwHost) && (port == gwPort || port == "") {
			return fmt.Errorf("destination is the gateway itself")
		}
		// Also check "localhost" vs "127.0.0.1"
		if isLoopbackName(host) && isLoopbackName(gwHost) && (port == gwPort || port == "") {
			return fmt.Errorf("destination is the gateway itself")
		}
	}

	// Resolve DNS and check all IPs
	ips, err := net.LookupHost(host)
	if err != nil {
		// If DNS fails, also check if host is an IP literal
		ip := net.ParseIP(host)
		if ip == nil {
			return fmt.Errorf("DNS resolution failed: %w", err)
		}
		if isBlockedIP(ip) {
			return fmt.Errorf("destination resolves to blocked IP: %s", ip)
		}
		return nil
	}

	for _, ipStr := range ips {
		ip := net.ParseIP(ipStr)
		if ip != nil && isBlockedIP(ip) {
			return fmt.Errorf("destination resolves to blocked IP: %s", ipStr)
		}
	}

	return nil
}

func isLoopbackName(host string) bool {
	h := strings.ToLower(host)
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "0.0.0.0"
}

func isBlockedIP(ip net.IP) bool {
	if ip.IsLoopback() {
		return true
	}
	if ip.IsPrivate() {
		return true
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if ip.IsUnspecified() {
		return true
	}

	// Check specific ranges that IsPrivate might miss
	// 169.254.0.0/16 (link-local)
	linkLocal := net.IPNet{IP: net.ParseIP("169.254.0.0"), Mask: net.CIDRMask(16, 32)}
	if linkLocal.Contains(ip) {
		return true
	}

	// fc00::/7 (IPv6 unique local)
	ipv6ULA := net.IPNet{IP: net.ParseIP("fc00::"), Mask: net.CIDRMask(7, 128)}
	if ipv6ULA.Contains(ip) {
		return true
	}

	return false
}
