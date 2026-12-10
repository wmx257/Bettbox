package main

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Additional node link / config formats so that pasting what Freebox accepts
// works here as well: snell://, wg://, socks5://, ssh://, Surge style lines,
// Quantumult X style lines and WireGuard INI blocks.

var errExtraFormat = errors.New("unsupported node text")

const echObfsMode = "ech-tls"

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func linkName(u *url.URL, query url.Values, fallback string) string {
	for _, candidate := range []string{
		u.Fragment,
		query.Get("name"),
		query.Get("remarks"),
		query.Get("remark"),
		query.Get("tag"),
	} {
		if name := strings.TrimSpace(candidate); name != "" {
			return name
		}
	}
	return fallback
}

func splitHostPort(raw string, scheme string) (string, int, error) {
	host, portText, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		// Allow "host:port" without brackets and bare hosts.
		if strings.Count(raw, ":") == 1 {
			parts := strings.SplitN(raw, ":", 2)
			host, portText = parts[0], parts[1]
		} else {
			return "", 0, err
		}
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port in %s link", scheme)
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return "", 0, fmt.Errorf("empty host in %s link", scheme)
	}
	return host, port, nil
}

func boolValue(values ...string) bool {
	for _, value := range values {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "1", "true", "yes", "on":
			return true
		}
	}
	return false
}

func splitCSV(value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// parseSnellLink handles snell://PSK@HOST:PORT?version=4&obfs=http&obfs-host=...
func parseSnellLink(link string) (map[string]any, error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, err
	}
	query := u.Query()
	psk := ""
	if u.User != nil {
		psk = u.User.Username()
		if password, ok := u.User.Password(); ok && password != "" && psk == "" {
			psk = password
		}
	}
	if psk == "" {
		psk = query.Get("psk")
	}
	psk = strings.TrimSpace(psk)
	if psk == "" {
		return nil, errors.New("snell link without psk")
	}
	host, port, err := splitHostPort(u.Host, "snell")
	if err != nil {
		return nil, err
	}
	proxy := map[string]any{
		"name":   linkName(u, query, net.JoinHostPort(host, strconv.Itoa(port))),
		"type":   "snell",
		"server": host,
		"port":   port,
		"psk":    psk,
		"udp":    true,
	}
	if version := query.Get("version"); version != "" {
		if parsed, err := strconv.Atoi(version); err == nil && parsed > 0 {
			proxy["version"] = parsed
		}
	}
	obfs := strings.ToLower(query.Get("obfs"))
	switch obfs {
	case "", "none":
	case "ech-tls", "ech":
		opts := map[string]any{"mode": echObfsMode}
		if host := firstNonEmpty(query.Get("obfs-host"), query.Get("sni"), query.Get("peer")); host != "" {
			opts["host"] = host
		}
		if echConfig := firstNonEmpty(query.Get("ech-config"), query.Get("ech_config"), query.Get("ech")); echConfig != "" {
			opts["ech-config"] = echConfig
		}
		if fingerprint := query.Get("fingerprint"); fingerprint != "" {
			opts["fingerprint"] = fingerprint
		}
		if alpn := query.Get("alpn"); alpn != "" {
			opts["alpn"] = alpn
		}
		proxy["obfs-opts"] = opts
	case "http", "tls":
		opts := map[string]any{"mode": obfs}
		if host := strings.TrimSpace(query.Get("obfs-host")); host != "" {
			opts["host"] = host
		}
		proxy["obfs-opts"] = opts
	default:
		// Unknown obfs (ech-tls and friends) is kept as-is so the core can
		// decide instead of silently dropping it.
		opts := map[string]any{"mode": obfs}
		if host := strings.TrimSpace(query.Get("obfs-host")); host != "" {
			opts["host"] = host
		}
		proxy["obfs-opts"] = opts
	}
	return proxy, nil
}

// parseWireGuardLink handles wg:// / wireguard:// links:
// wg://PRIVATE_KEY@HOST:PORT?public-key=...&ip=10.0.0.2/32&mtu=1420
func parseWireGuardLink(link string) (map[string]any, error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, err
	}
	query := u.Query()
	privateKey := ""
	if u.User != nil {
		privateKey = u.User.Username()
		if password, ok := u.User.Password(); ok && password != "" && privateKey == "" {
			privateKey = password
		}
	}
	if privateKey == "" {
		privateKey = query.Get("private-key")
	}
	if privateKey == "" {
		privateKey = query.Get("privatekey")
	}
	if privateKey == "" {
		return nil, errors.New("wireguard link without private key")
	}
	publicKey := query.Get("public-key")
	if publicKey == "" {
		publicKey = query.Get("publickey")
	}
	if publicKey == "" {
		publicKey = query.Get("peer-public-key")
	}
	if publicKey == "" {
		return nil, errors.New("wireguard link without public key")
	}
	host, port, err := splitHostPort(u.Host, "wireguard")
	if err != nil {
		return nil, err
	}
	proxy := map[string]any{
		"name":        linkName(u, query, net.JoinHostPort(host, strconv.Itoa(port))),
		"type":        "wireguard",
		"server":      host,
		"port":        port,
		"private-key": privateKey,
		"public-key":  publicKey,
		"udp":         true,
	}
	if ip := strings.TrimSpace(query.Get("ip")); ip != "" {
		proxy["ip"] = ip
	}
	if ip := strings.TrimSpace(query.Get("ipv6")); ip != "" {
		proxy["ipv6"] = ip
	}
	if address := strings.TrimSpace(query.Get("address")); address != "" {
		for _, item := range splitCSV(address) {
			if strings.Contains(item, ":") {
				if _, ok := proxy["ipv6"]; !ok {
					proxy["ipv6"] = item
				}
				continue
			}
			if _, ok := proxy["ip"]; !ok {
				proxy["ip"] = item
			}
		}
	}
	if mtu := query.Get("mtu"); mtu != "" {
		if parsed, err := strconv.Atoi(mtu); err == nil && parsed > 0 {
			proxy["mtu"] = parsed
		}
	}
	if reserved := query.Get("reserved"); reserved != "" {
		bytes := make([]any, 0, 3)
		for _, item := range splitCSV(reserved) {
			if parsed, err := strconv.Atoi(item); err == nil && parsed >= 0 && parsed <= 255 {
				bytes = append(bytes, parsed)
			}
		}
		if len(bytes) > 0 {
			proxy["reserved"] = bytes
		}
	}
	if psk := query.Get("preshared-key"); psk != "" {
		proxy["preshared-key"] = psk
	}
	if allowed := query.Get("allowed-ips"); allowed != "" {
		proxy["allowed-ips"] = splitCSV(allowed)
	}
	if name := query.Get("name"); name != "" {
		proxy["name"] = name
	}
	return proxy, nil
}

// parseSocksLink handles socks5://user:pass@host:port?tls=true / socks5h://
func parseSocksLink(link string, scheme string) (map[string]any, error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, err
	}
	query := u.Query()
	host, port, err := splitHostPort(u.Host, scheme)
	if err != nil {
		return nil, err
	}
	proxyType := "socks5"
	proxy := map[string]any{
		"name":   linkName(u, query, net.JoinHostPort(host, strconv.Itoa(port))),
		"type":   proxyType,
		"server": host,
		"port":   port,
		"udp":    true,
	}
	if u.User != nil {
		if username := u.User.Username(); username != "" {
			proxy["username"] = username
		}
		if password, ok := u.User.Password(); ok && password != "" {
			proxy["password"] = password
		}
	}
	if strings.Contains(scheme, "tls") || boolValue(query.Get("tls")) {
		proxy["tls"] = true
	}
	if sni := query.Get("sni"); sni != "" {
		proxy["sni"] = sni
	}
	if boolValue(query.Get("skip-cert-verify"), query.Get("allowinsecure")) {
		proxy["skip-cert-verify"] = true
	}
	return proxy, nil
}

// parseSSHLink handles ssh://user:pass@host:port?private-key=...
func parseSSHLink(link string) (map[string]any, error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, err
	}
	query := u.Query()
	host, port, err := splitHostPort(u.Host, "ssh")
	if err != nil {
		return nil, err
	}
	proxy := map[string]any{
		"name":   linkName(u, query, net.JoinHostPort(host, strconv.Itoa(port))),
		"type":   "ssh",
		"server": host,
		"port":   port,
	}
	username := ""
	if u.User != nil {
		username = u.User.Username()
		if password, ok := u.User.Password(); ok && password != "" {
			proxy["password"] = password
		}
	}
	if query.Get("username") != "" {
		username = query.Get("username")
	}
	if username == "" {
		username = "root"
	}
	proxy["username"] = username
	if key := query.Get("private-key"); key != "" {
		proxy["private-key"] = key
	}
	if passphrase := query.Get("private-key-passphrase"); passphrase != "" {
		proxy["private-key-passphrase"] = passphrase
	}
	return proxy, nil
}

// parseSurgeLine handles "Name = snell, host, port, psk=..., version=4".
func parseSurgeLine(line string) (map[string]any, bool) {
	name, rest, ok := strings.Cut(line, "=")
	if !ok {
		return nil, false
	}
	name = strings.TrimSpace(name)
	parts := splitCSV(rest)
	if len(parts) < 3 {
		return nil, false
	}
	kind := strings.ToLower(strings.TrimSpace(parts[0]))
	switch kind {
	case "ss", "shadowsocks", "snell", "socks5", "http", "trojan", "hysteria2", "tuic", "vmess":
	default:
		return nil, false
	}
	host := strings.TrimSpace(parts[1])
	port, err := strconv.Atoi(strings.TrimSpace(parts[2]))
	if err != nil || port <= 0 || port > 65535 {
		return nil, false
	}
	options := map[string]string{}
	for _, part := range parts[3:] {
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		options[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
	}
	proxy := map[string]any{
		"name":   name,
		"server": host,
		"port":   port,
	}
	appendObfsOpts := func(mode string) {
		if mode == "" {
			return
		}
		opts := map[string]any{"mode": strings.ToLower(mode)}
		if host := options["obfs-host"]; host != "" {
			opts["host"] = host
		}
		proxy["obfs-opts"] = opts
	}
	switch kind {
	case "ss", "shadowsocks":
		method := options["encrypt-method"]
		if method == "" {
			method = options["method"]
		}
		proxy["type"] = "ss"
		proxy["cipher"] = method
		proxy["password"] = options["password"]
		proxy["udp"] = true
	case "snell":
		proxy["type"] = "snell"
		proxy["psk"] = options["psk"]
		proxy["udp"] = true
		if version := options["version"]; version != "" {
			if parsed, err := strconv.Atoi(version); err == nil {
				proxy["version"] = parsed
			}
		}
		appendObfsOpts(options["obfs"])
	case "socks5":
		proxy["type"] = "socks5"
		proxy["udp"] = true
		if user := options["username"]; user != "" {
			proxy["username"] = user
		}
		if password := options["password"]; password != "" {
			proxy["password"] = password
		}
	case "trojan":
		proxy["type"] = "trojan"
		proxy["password"] = options["password"]
		proxy["udp"] = true
		if sni := options["sni"]; sni != "" {
			proxy["sni"] = sni
		}
		if boolValue(options["skip-cert-verify"]) {
			proxy["skip-cert-verify"] = true
		}
		if boolValue(options["ws"]) {
			opts := map[string]any{"path": cmpOr(options["ws-path"], "/")}
			if host := options["ws-headers"]; host != "" {
				opts["headers"] = map[string]any{"Host": strings.TrimPrefix(host, "Host:")}
			}
			proxy["network"] = "ws"
			proxy["ws-opts"] = opts
		}
	case "vmess":
		proxy["type"] = "vmess"
		proxy["uuid"] = options["username"]
		proxy["alterId"] = 0
		proxy["cipher"] = "auto"
		proxy["udp"] = true
		if boolValue(options["tls"]) {
			proxy["tls"] = true
		}
		if sni := options["sni"]; sni != "" {
			proxy["servername"] = sni
		}
		if boolValue(options["ws"]) {
			opts := map[string]any{"path": cmpOr(options["ws-path"], "/")}
			if host := options["ws-headers"]; host != "" {
				opts["headers"] = map[string]any{"Host": strings.TrimPrefix(host, "Host:")}
			}
			proxy["network"] = "ws"
			proxy["ws-opts"] = opts
		}
	case "hysteria2":
		proxy["type"] = "hysteria2"
		proxy["password"] = options["password"]
		if sni := options["sni"]; sni != "" {
			proxy["sni"] = sni
		}
		if boolValue(options["skip-cert-verify"]) {
			proxy["skip-cert-verify"] = true
		}
	case "tuic":
		proxy["type"] = "tuic"
		proxy["uuid"] = options["uuid"]
		proxy["password"] = options["password"]
		if sni := options["sni"]; sni != "" {
			proxy["sni"] = sni
		}
		if boolValue(options["skip-cert-verify"]) {
			proxy["skip-cert-verify"] = true
		}
	case "http":
		proxy["type"] = "http"
		if user := options["username"]; user != "" {
			proxy["username"] = user
		}
		if password := options["password"]; password != "" {
			proxy["password"] = password
		}
	}
	return proxy, true
}

// parseQXLine handles "vless=host:port, method=..., password=..., tag=Name".
func parseQXLine(line string) (map[string]any, bool) {
	key, rest, ok := strings.Cut(line, "=")
	if !ok {
		return nil, false
	}
	kind := strings.ToLower(strings.TrimSpace(key))
	switch kind {
	case "vless", "vmess", "trojan", "shadowsocks", "ss", "snell", "hysteria2", "socks5":
	default:
		return nil, false
	}
	parts := splitCSV(rest)
	if len(parts) < 1 {
		return nil, false
	}
	host, port, err := splitHostPort(parts[0], kind)
	if err != nil {
		return nil, false
	}
	options := map[string]string{}
	for _, part := range parts[1:] {
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		options[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
	}
	name := options["tag"]
	if name == "" {
		name = net.JoinHostPort(host, strconv.Itoa(port))
	}
	proxy := map[string]any{
		"name":   name,
		"server": host,
		"port":   port,
	}
	obfs := strings.ToLower(options["obfs"])
	tlsHost := options["tls-host"]
	if tlsHost == "" {
		tlsHost = options["obfs-host"]
	}
	applyWS := func() {
		if obfs != "ws" && obfs != "wss" {
			return
		}
		opts := map[string]any{"path": cmpOr(options["obfs-uri"], "/")}
		if tlsHost != "" {
			opts["headers"] = map[string]any{"Host": tlsHost}
		}
		proxy["network"] = "ws"
		proxy["ws-opts"] = opts
	}
	applyTLS := func() {
		if obfs == "over-tls" || obfs == "wss" || boolValue(options["over-tls"]) || boolValue(options["tls"]) {
			proxy["tls"] = true
			if tlsHost != "" {
				proxy["sni"] = tlsHost
			}
		}
		if strings.EqualFold(options["tls-verification"], "false") {
			proxy["skip-cert-verify"] = true
		}
	}
	switch kind {
	case "vless":
		proxy["type"] = "vless"
		proxy["uuid"] = options["password"]
		proxy["udp"] = true
		if options["method"] != "" && !strings.EqualFold(options["method"], "none") {
			proxy["flow"] = options["flow"]
		}
		applyTLS()
		applyWS()
	case "vmess":
		proxy["type"] = "vmess"
		proxy["uuid"] = options["password"]
		proxy["alterId"] = 0
		proxy["cipher"] = "auto"
		proxy["udp"] = true
		applyTLS()
		applyWS()
	case "trojan":
		proxy["type"] = "trojan"
		proxy["password"] = options["password"]
		proxy["udp"] = true
		applyTLS()
		applyWS()
	case "shadowsocks", "ss":
		proxy["type"] = "ss"
		proxy["cipher"] = options["method"]
		proxy["password"] = options["password"]
		proxy["udp"] = true
	case "snell":
		proxy["type"] = "snell"
		proxy["psk"] = options["psk"]
		proxy["udp"] = true
		if version := options["version"]; version != "" {
			if parsed, err := strconv.Atoi(version); err == nil {
				proxy["version"] = parsed
			}
		}
		if obfs != "" {
			opts := map[string]any{"mode": obfs}
			if tlsHost != "" {
				opts["host"] = tlsHost
			}
			proxy["obfs-opts"] = opts
		}
	case "hysteria2":
		proxy["type"] = "hysteria2"
		proxy["password"] = options["password"]
		if tlsHost != "" {
			proxy["sni"] = tlsHost
		}
		if strings.EqualFold(options["tls-verification"], "false") {
			proxy["skip-cert-verify"] = true
		}
	case "socks5":
		proxy["type"] = "socks5"
		proxy["udp"] = true
		if user := options["username"]; user != "" {
			proxy["username"] = user
		}
		if password := options["password"]; password != "" {
			proxy["password"] = password
		}
	}
	return proxy, true
}

// parseWireGuardINI handles the [Interface]/[Peer] text clipboard format.
func parseWireGuardINI(text string) ([]map[string]any, bool) {
	lower := strings.ToLower(text)
	if !strings.Contains(lower, "[interface]") || !strings.Contains(lower, "[peer]") {
		return nil, false
	}
	var (
		privateKey, address, dns, mtu     string
		publicKey, endpoint, psk, allowed string
		section                           string
	)
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		switch section {
		case "interface":
			switch key {
			case "privatekey":
				privateKey = value
			case "address":
				address = value
			case "dns":
				dns = value
			case "mtu":
				mtu = value
			}
		case "peer":
			switch key {
			case "publickey":
				publicKey = value
			case "endpoint":
				endpoint = value
			case "presharedkey":
				psk = value
			case "allowedips":
				allowed = value
			}
		}
	}
	if privateKey == "" || publicKey == "" || endpoint == "" {
		return nil, false
	}
	host, port, err := splitHostPort(endpoint, "wireguard")
	if err != nil {
		return nil, false
	}
	proxy := map[string]any{
		"name":        net.JoinHostPort(host, strconv.Itoa(port)),
		"type":        "wireguard",
		"server":      host,
		"port":        port,
		"private-key": privateKey,
		"public-key":  publicKey,
		"udp":         true,
	}
	if address != "" {
		for _, item := range splitCSV(address) {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if strings.Contains(item, ":") {
				if _, ok := proxy["ipv6"]; !ok {
					proxy["ipv6"] = item
				}
				continue
			}
			if _, ok := proxy["ip"]; !ok {
				proxy["ip"] = item
			}
		}
	}
	if dns != "" {
		proxy["dns"] = splitCSV(dns)
	}
	if mtu != "" {
		if parsed, err := strconv.Atoi(mtu); err == nil && parsed > 0 {
			proxy["mtu"] = parsed
		}
	}
	if psk != "" {
		proxy["preshared-key"] = psk
	}
	if allowed != "" {
		proxy["allowed-ips"] = splitCSV(allowed)
	}
	return []map[string]any{proxy}, true
}

func cmpOr(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

// convertExtraFormat tries the formats that the V2Ray converter does not handle.
func convertExtraFormat(line string) (map[string]any, error) {
	lower := strings.ToLower(line)
	switch {
	case strings.HasPrefix(lower, "snell://"):
		return parseSnellLink(line)
	case strings.HasPrefix(lower, "wg://"), strings.HasPrefix(lower, "wireguard://"):
		return parseWireGuardLink(line)
	case strings.HasPrefix(lower, "socks5://"),
		strings.HasPrefix(lower, "socks5h://"),
		strings.HasPrefix(lower, "socks5+tls://"),
		strings.HasPrefix(lower, "socks://"):
		scheme := strings.TrimSuffix(strings.SplitN(lower, "://", 2)[0], "://")
		return parseSocksLink(line, scheme)
	case strings.HasPrefix(lower, "ssh://"):
		return parseSSHLink(line)
	}
	if proxy, ok := parseSurgeLine(line); ok {
		return proxy, nil
	}
	if proxy, ok := parseQXLine(line); ok {
		return proxy, nil
	}
	return nil, errExtraFormat
}
