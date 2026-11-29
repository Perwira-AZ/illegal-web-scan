package main

import "testing"

func TestMatchDomain(t *testing.T) {
	cases := []struct {
		domain  string
		want    bool
		wantCat string
	}{
		{"slotgacor88.xyz", true, "gambling"},
		{"toto4d-resmi.vip", true, "gambling"},
		{"slot-777.pages.dev", true, "gambling"},
		{"sl0t-g4c0r.top", true, "gambling"},
		{"brimo-fstvl-hadiah.my.id", true, "phishing"},
		{"klaim-danakaget.web.app", true, "phishing"},
		{"pinjol-kilat.xyz", true, "illegal_lending"},
		{"lk21-nonton2026.vip", true, "piracy"},
		{"bgibola-live.xyz", true, "piracy"},
		{"bokep-indo88.cfd", true, "adult"},
		{"nekopoi-mirror.top", true, "adult"},
		{"bri.co.id", false, ""},
		{"dana.id", false, ""},
		{"example-university.ac.id", false, ""},
		{"normal-bakery.com", false, ""},
	}
	for _, tc := range cases {
		got, cat, _ := MatchDomain(tc.domain)
		if got != tc.want || cat != tc.wantCat {
			t.Errorf("MatchDomain(%q) = (%v, %q), want (%v, %q)", tc.domain, got, cat, tc.want, tc.wantCat)
		}
	}
}

func TestStaticCTCheckpointAndTilePath(t *testing.T) {
	cp := "mon.sunlight.example/2026h2\n1234567\nabcdef==\n"
	size, err := StaticCTCheckpoint(cp)
	if err != nil || size != 1234567 {
		t.Fatalf("StaticCTCheckpoint = (%d, %v), want (1234567, nil)", size, err)
	}
	if got := TilePath("tile/data", 1234, 0); got != "tile/data/x001/234" {
		t.Fatalf("TilePath(1234, 0) = %q, want tile/data/x001/234", got)
	}
	if got := TilePath("tile/data", 5, 17); got != "tile/data/005.p/17" {
		t.Fatalf("TilePath(5, 17) = %q, want tile/data/005.p/17", got)
	}
}
