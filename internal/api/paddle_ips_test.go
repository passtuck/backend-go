package api

import "testing"

func TestPaddleIPs(t *testing.T) {
	var p paddleIPs
	if ok, known := p.allows("1.2.3.4"); !ok || known {
		t.Fatal("an empty list must not block deliveries")
	}
	p.set(parseCIDRs([]string{"34.194.127.46/32", "54.234.237.108", "garbage"}))
	if ok, _ := p.allows("34.194.127.46"); !ok {
		t.Fatal("listed address rejected")
	}
	if ok, _ := p.allows("54.234.237.108"); !ok {
		t.Fatal("bare address without mask rejected")
	}
	if ok, known := p.allows("8.8.8.8"); ok || !known {
		t.Fatal("unlisted address accepted")
	}
	if ok, _ := p.allows("not-an-ip"); ok {
		t.Fatal("invalid address accepted")
	}
}
