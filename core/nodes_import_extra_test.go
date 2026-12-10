package main

import "testing"

func TestConvertExtraFormats(t *testing.T) {
	cases := []struct {
		name     string
		text     string
		wantType string
	}{
		{"snell", "snell://psk123@1.2.3.4:8388?version=4&obfs=http&obfs-host=example.com#HK", "snell"},
		{"wg", "wg://cHJpdmF0ZQ==@1.2.3.4:51820?public-key=cHVibGlj&ip=10.0.0.2/32&mtu=1420#WG", "wireguard"},
		{"snell-ech", "snell://uuid-1%23oix@1.2.3.4:14888?version=4&obfs=ech-tls&sni=zerohollow.org&ech-config=AEj%2B&fingerprint=chrome#HK-ECH", "snell"},
		{"wireguard-full", "wireguard://a2V5@1.2.3.4:51820?public-key=cHVi&address=10.0.0.2/32,fd00::2/128&reserved=0,0,1", "wireguard"},
		{"socks5", "socks5://user:pass@1.2.3.4:1080#S5", "socks5"},
		{"socks5tls", "socks5+tls://user:pass@1.2.3.4:1080?sni=a.com", "socks5"},
		{"ssh", "ssh://root:pass@1.2.3.4:22#SSH", "ssh"},
		{"surge-snell", "HK = snell, 1.2.3.4, 8388, psk=abc, version=4, obfs=http, obfs-host=a.com", "snell"},
		{"surge-ss", "SS = ss, 1.2.3.4, 443, encrypt-method=aes-128-gcm, password=pw", "ss"},
		{"qx-vless", "vless=1.2.3.4:443, method=none, password=uuid-1, obfs=ws, obfs-host=a.com, obfs-uri=/, tls-verification=false, tag=X", "vless"},
		{"qx-trojan", "trojan=1.2.3.4:443, password=pw, over-tls=true, tls-host=a.com, tag=T", "trojan"},
	}
	for _, tc := range cases {
		proxies, err := convertShareLinks(tc.text)
		if err != nil || len(proxies) == 0 {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := proxies[0]["type"]; got != tc.wantType {
			t.Fatalf("%s: type=%v want %s (%v)", tc.name, got, tc.wantType, proxies[0])
		}
		t.Logf("%s => %v", tc.name, proxies[0])
	}
}

func TestConvertWireGuardINI(t *testing.T) {
	text := `[Interface]
PrivateKey = priv
Address = 10.0.0.2/32
DNS = 1.1.1.1
MTU = 1420

[Peer]
PublicKey = pub
Endpoint = 1.2.3.4:51820
AllowedIPs = 0.0.0.0/0`
	proxies, err := convertShareLinks(text)
	if err != nil || len(proxies) != 1 {
		t.Fatalf("ini: %v %v", err, proxies)
	}
	proxy := proxies[0]
	if proxy["type"] != "wireguard" || proxy["server"] != "1.2.3.4" || proxy["private-key"] != "priv" {
		t.Fatalf("ini parsed wrong: %v", proxy)
	}
	t.Logf("ini => %v", proxy)
}
