package main

import (
	"encoding/json"
	"testing"
)

func TestUserLinks(t *testing.T) {
	link := "vless://67702e1f-da33-4af5-8d90-548a9e52bb5e%23x365@bgp01.365zhuanfac325.com:443?allowInsecure=1&fp=chrome&mode=auto&path=%2Fus&pbk=j-nB37c22JoYowzSbRtceenR6nq9JoseOPgWOHf11zo&security=reality&sid=c7cb949d076c9e93&sni=updates.cdn-apple.com&type=xhttp#%F0%9F%87%BA%F0%9F%87%B8%20%E7%BE%8E%E5%9B%BD"
	proxies, err := convertShareLinks(link)
	if err != nil {
		t.Fatalf("err %v", err)
	}
	out, _ := json.Marshal(proxies[0])
	t.Logf("parsed: %s", out)
}
