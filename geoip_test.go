package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/miekg/dns"
)

func writeSet(t *testing.T, body string) *ipSet {
	t.Helper()
	p := filepath.Join(t.TempDir(), "s.txt")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := parseIPSet(p)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestParseIPSetAndMatch(t *testing.T) {
	s := writeSet(t, "# test\n10.0.0.0/8\n203.0.113.7\n8.8.8.0/24\n2001:db8::/32\n")
	if s.Entries != 3 {
		t.Fatalf("Entries = %d, want 3", s.Entries)
	}
	if s.SkippedV6 != 1 {
		t.Fatalf("SkippedV6 = %d, want 1", s.SkippedV6)
	}
	cases := []struct {
		ip   string
		want bool
	}{
		{"10.0.0.1", true},
		{"10.255.255.255", true},
		{"9.255.255.255", false},
		{"11.0.0.0", false},
		{"203.0.113.7", true},
		{"203.0.113.8", false},
		{"8.8.8.8", true},
		{"2001:db8::1", false}, // IPv6 не поддержан — ожидаемо false
	}
	for _, c := range cases {
		if got := s.match(net.ParseIP(c.ip)); got != c.want {
			t.Errorf("match(%s) = %v, want %v", c.ip, got, c.want)
		}
	}
}

func TestParseIPSetMergesOverlaps(t *testing.T) {
	s := writeSet(t, "10.0.0.0/24\n10.0.0.128/25\n10.0.1.0/24\n")
	if len(s.Ranges) != 1 {
		t.Fatalf("диапазоны не слились: %+v", s.Ranges)
	}
	if s.Ranges[0].lo != ip4ToU32(net.ParseIP("10.0.0.0")) || s.Ranges[0].hi != ip4ToU32(net.ParseIP("10.0.1.255")) {
		t.Fatalf("неверный слитый диапазон: %+v", s.Ranges[0])
	}
}

func TestParseIPSetRejectsGarbage(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bad.txt")
	if err := os.WriteFile(p, []byte("10.0.0.0/33\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := parseIPSet(p); err == nil {
		t.Fatal("битый CIDR должен быть ошибкой")
	}
}

func TestApplyAnswerGeoip(t *testing.T) {
	s := writeSet(t, "140.82.0.0/16\n")
	cfg := &Config{GeoipDir: "/sets", geoip: map[string]*ipSet{geoKey(geoDirSrc, "blocked"): s}}

	mk := func(ip string) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("x.example.", dns.TypeA)
		m.Response = true
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: "x.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP(ip),
		})
		return m
	}

	// попал в набор -> nxdomain, ответ очищен
	cfg.AnswerGeoip = []AnswerRule{{Set: "blocked", Action: "nxdomain"}}
	m := mk("140.82.121.3")
	if !cfg.applyAnswerGeoip(m) {
		t.Fatal("ожидалось срабатывание фильтра")
	}
	if m.Rcode != dns.RcodeNameError || len(m.Answer) != 0 {
		t.Fatalf("rcode=%d answer=%d, want NXDOMAIN/0", m.Rcode, len(m.Answer))
	}

	// refused
	cfg.AnswerGeoip = []AnswerRule{{Set: "blocked", Action: "refused"}}
	m = mk("140.82.121.3")
	cfg.applyAnswerGeoip(m)
	if m.Rcode != dns.RcodeRefused {
		t.Fatalf("rcode=%d, want REFUSED", m.Rcode)
	}

	// не попал -> без изменений
	cfg.AnswerGeoip = []AnswerRule{{Set: "blocked", Action: "nxdomain"}}
	m = mk("93.184.216.34")
	if cfg.applyAnswerGeoip(m) {
		t.Fatal("фильтр не должен срабатывать")
	}
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
		t.Fatalf("ответ изменён без причины: rcode=%d answer=%d", m.Rcode, len(m.Answer))
	}
}

func TestBuildDomainSetIncludeAndAttrs(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "geosite", "t"), 0o755)
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, "geosite", "t", name+".txt"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("root", "include:child @ads\ndomain:root.example\n")
	write("child", "domain:child.example @cn\nfull:exact.example\nregexp:^re\\.\n")

	cfg := &Config{GeoCacheDir: dir, geosite: map[string]*domainSet{}, geoip: map[string]*ipSet{}}
	cfg.Geo = Geo{Sources: []GeoSource{{Name: "t", Geosite: []string{"https://t/{name}"}}}}
	if err := cfg.prepareGeo(); err != nil {
		t.Fatal(err)
	}
	f := newGeoFetcher(cfg)
	set, err := f.buildDomainSet(cfg.geoSrc("t"), "root", map[string]bool{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"root.example", "a.child.example", "exact.example"} {
		if !set.match(h) {
			t.Errorf("ожидалось совпадение %q", h)
		}
	}
	if set.match("nope.dev") {
		t.Error("ложное совпадение")
	}
	if set.SkippedUnsupported != 1 {
		t.Errorf("SkippedUnsupported = %d, want 1", set.SkippedUnsupported)
	}
}

// Локальный набор из geoip_dir должен адресоваться явно: "dir@имя".
// Без неймспейса resolveGeoSrc отдаёт первый сетевой источник и фильтр
// молча не срабатывает.
func TestAnswerGeoipDirRef(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "dnsresolvers.txt"), []byte("1.1.1.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := defaultConfig()
	c.GeoipDir = dir
	c.Servers = map[string]string{"q9": "1.1.1.1"}
	c.Routes = []Route{{Match: []string{"*"}, Chain: []string{"q9"}}}
	c.AnswerGeoip = []AnswerRule{{Set: "dir@dnsresolvers", Action: "nxdomain"}}
	if err := c.loadGeoip(); err != nil {
		t.Fatal(err)
	}
	if err := c.validate(); err != nil {
		t.Fatalf("ссылка dir@имя не прошла проверку: %v", err)
	}
	m := new(dns.Msg)
	m.SetQuestion("x.example.", dns.TypeA)
	m.Response = true
	m.Answer = append(m.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: "x.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.ParseIP("1.1.1.1"),
	})
	if !c.applyAnswerGeoip(m) {
		t.Fatal("фильтр по локальному набору не сработал")
	}
	if m.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode=%d, want NXDOMAIN", m.Rcode)
	}
}
