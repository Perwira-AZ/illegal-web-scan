// Radar CT Stream: self-hosted Certificate Transparency matcher supporting
// both static-CT ("tiled" / Sunlight) logs and RFC 6962 logs (DESIGN.md §4.3).
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
)

type SightingPayload struct {
	RawURL       string            `json:"raw_url"`
	Collector    string            `json:"collector"`
	SourceRef    string            `json:"source_ref"`
	CategoryHint string            `json:"category_hint"`
	Context      map[string]string `json:"context"`
}

var (
	// High-signal Indonesian gambling tokens (standalone match)
	strongJudolTokens = []string{
		"gacor", "maxwin", "togel", "toto4d", "judol", "sbobet", "slot88",
		"slot777", "slotgacor", "situstoto", "bandartogel", "rtpslot", "rtplive",
		"mahjongways", "kakekzeus", "scatterhitam", "depoqris", "idnpoker",
	}
	// Context-dependent tokens requiring digits or a companion token
	comboJudolTokens = []string{"slot", "toto", "bandar", "rtp", "zeus", "kasino", "jp", "bet"}
	// Impersonated Indonesian brands
	brandPhishTokens = []string{
		"brimo", "danakaget", "dana-kaget", "bansos", "livinmandiri",
		"mybca", "etilang", "beacukai", "pinjol", "danacepat",
	}
	// High-signal Indonesian piracy mirror tokens (Wave 4)
	piracyTokens = []string{
		"lk21", "layarkaca", "dunia21", "indoxxi", "indoxx1", "rebahin",
		"idlix", "filmapik", "nodrakor", "bioskopkeren", "dutamovie",
		"otakudesu", "samehadaku", "kuramanime", "komikcast", "komikindo",
		"score808", "yallashoot", "bgibola", "nobartv", "jalalive",
	}
	// High-signal Indonesian consenting-adult mirror tokens (Wave 4)
	adultTokens = []string{
		"bokep", "simontok", "nekopoi", "javsub", "javindo", "filmsemi",
	}
	officialSkipSuffixes = []string{
		"bri.co.id", "bca.co.id", "bni.co.id", "bankmandiri.co.id",
		"dana.id", "ovo.id", "gojek.com", "gopay.co.id", "go.id",
	}
	digitRunRE = regexp.MustCompile(`\d+`)
	leetMap    = strings.NewReplacer("0", "o", "1", "i", "3", "e", "4", "a", "5", "s", "7", "t")
)

// NormalizeDomain cleans a SAN/CN hostname for token matching.
func NormalizeDomain(raw string) string {
	d := strings.TrimSpace(strings.ToLower(raw))
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimSuffix(d, ".")
	return d
}

// MatchDomain returns (matched, categoryHint, reason) matching DESIGN.md §4.3.
func MatchDomain(raw string) (bool, string, string) {
	domain := NormalizeDomain(raw)
	if domain == "" || !strings.Contains(domain, ".") {
		return false, "", ""
	}
	for _, sfx := range officialSkipSuffixes {
		if domain == sfx || strings.HasSuffix(domain, "."+sfx) {
			return false, "", ""
		}
	}

	// Split labels on '.' and '-' and also fold leetspeak
	folded := leetMap.Replace(domain)
	tokens := splitDomainTokens(domain)
	foldedTokens := splitDomainTokens(folded)
	allText := domain + " " + folded

	for _, b := range brandPhishTokens {
		if strings.Contains(allText, b) {
			cat := "phishing"
			if b == "pinjol" || b == "danacepat" {
				cat = "illegal_lending"
			}
			return true, cat, "brand:" + b
		}
	}

	for _, s := range strongJudolTokens {
		if strings.Contains(allText, s) {
			return true, "gambling", "strong:" + s
		}
	}

	for _, p := range piracyTokens {
		if strings.Contains(allText, p) {
			return true, "piracy", "piracy:" + p
		}
	}

	for _, a := range adultTokens {
		if strings.Contains(allText, a) {
			return true, "adult", "adult:" + a
		}
	}

	hasDigits := digitRunRE.MatchString(domain)
	comboHits := 0
	var matched []string
	tokenSet := make(map[string]bool)
	for _, t := range append(tokens, foldedTokens...) {
		tokenSet[t] = true
	}
	for _, c := range comboJudolTokens {
		if tokenSet[c] {
			comboHits++
			matched = append(matched, c)
		}
	}
	if comboHits >= 2 || (comboHits >= 1 && hasDigits) {
		return true, "gambling", "combo:" + strings.Join(matched, "+")
	}
	return false, "", ""
}

func splitDomainTokens(domain string) []string {
	var out []string
	parts := strings.FieldsFunc(domain, func(r rune) bool {
		return r == '.' || r == '-' || r == '_' || !unicode.IsLetter(r)
	})
	for _, p := range parts {
		if len(p) >= 2 {
			out = append(out, p)
		}
	}
	return out
}

// StaticCTCheckpoint parses the tree size from a c2sp.org/tlog-checkpoint body.
func StaticCTCheckpoint(body string) (int64, error) {
	lines := strings.Split(strings.TrimSpace(body), "\n")
	if len(lines) < 2 {
		return 0, fmt.Errorf("invalid checkpoint: fewer than 2 lines")
	}
	size, err := strconv.ParseInt(strings.TrimSpace(lines[1]), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid checkpoint size: %w", err)
	}
	return size, nil
}

// TilePath builds a static-CT tile URL path for a given level and tile index (base-1000 encoding).
func TilePath(prefix string, index int64, partial int) string {
	var parts []string
	n := index
	if n == 0 {
		parts = []string{"000"}
	} else {
		for n > 0 {
			parts = append([]string{fmt.Sprintf("%03d", n%1000)}, parts...)
			n /= 1000
		}
	}
	for i := 0; i < len(parts)-1; i++ {
		parts[i] = "x" + parts[i]
	}
	p := strings.TrimRight(prefix, "/") + "/" + strings.Join(parts, "/")
	if partial > 0 && partial < 256 {
		p += fmt.Sprintf(".p/%d", partial)
	}
	return p
}

// ExtractASCIIHostnames scans raw certificate bytes for likely DNS names (lightweight static-CT fallback).
var hostnameRE = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|xyz|top|vip|sbs|cfd|lol|icu|site|online|shop|store|fun|lat|id|dev|app|io|me|cc|co|info|biz|pro)\b`)

func ExtractHostnamesFromTile(data []byte) []string {
	matches := hostnameRE.FindAllString(string(data), -1)
	seen := make(map[string]bool, len(matches))
	var out []string
	for _, m := range matches {
		h := NormalizeDomain(m)
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

func emitSighting(client *http.Client, radarEndpoint string, payload SightingPayload) {
	if radarEndpoint == "" {
		b, _ := json.Marshal(payload)
		fmt.Println(string(b))
		return
	}
	b, _ := json.Marshal(payload)
	req, err := http.NewRequest(http.MethodPost, radarEndpoint, bytes.NewReader(b))
	if err != nil {
		log.Printf("build sighting request error: %v", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if token := os.Getenv("RADAR_INGEST_TOKEN"); token != "" {
		req.Header.Set("X-Radar-Token", token)
	}
	resp, err := client.Do(req)
	if err != nil {
		log.Printf("post sighting error: %v", err)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 300 {
		log.Printf("radar rejected sighting %s: HTTP %d", payload.RawURL, resp.StatusCode)
	}
}

func pollStaticCTLog(ctx context.Context, client *http.Client, logURL, radarEndpoint string, interval time.Duration) {
	var lastTile int64 = -1
	base := strings.TrimRight(logURL, "/")
	log.Printf("starting static-CT poller for %s", base)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/checkpoint", nil)
		resp, err := client.Do(req)
		if err == nil && resp.StatusCode == http.StatusOK {
			bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
			resp.Body.Close()
			if size, err := StaticCTCheckpoint(string(bodyBytes)); err == nil && size > 0 {
				latestTile := (size - 1) / 256
				if lastTile < 0 {
					// Start at the live tip (last 2 tiles) so we don't backfill millions of old certs
					lastTile = max(latestTile-2, 0)
				}
				for t := lastTile; t < latestTile; t++ {
					tileURL := base + "/" + TilePath("tile/data", t, 0)
					tReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, tileURL, nil)
					tResp, tErr := client.Do(tReq)
					if tErr != nil || tResp.StatusCode != http.StatusOK {
						if tResp != nil {
							tResp.Body.Close()
						}
						break
					}
					tileBytes, _ := io.ReadAll(io.LimitReader(tResp.Body, 4<<20))
					tResp.Body.Close()

					for _, host := range ExtractHostnamesFromTile(tileBytes) {
						if ok, cat, reason := MatchDomain(host); ok {
							emitSighting(client, radarEndpoint, SightingPayload{
								RawURL:       "https://" + host,
								Collector:    "ctstream",
								SourceRef:    fmt.Sprintf("static-ct:%d", t),
								CategoryHint: cat,
								Context: map[string]string{
									"log_url": base,
									"reason":  reason,
								},
							})
						}
					}
					lastTile = t + 1
				}
			}
		} else if resp != nil {
			resp.Body.Close()
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func main() {
	radarURL := flag.String("radar-url", os.Getenv("RADAR_INGEST_URL"), "Radar internal sighting POST URL (blank = stdout JSONL)")
	logURLs := flag.String("logs", os.Getenv("CTSTREAM_LOGS"), "Comma-separated static-CT log base URLs")
	interval := flag.Duration("interval", 15*time.Second, "Checkpoint poll interval")
	flag.Parse()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	client := &http.Client{Timeout: 20 * time.Second}
	logs := []string{}
	for _, s := range strings.Split(*logURLs, ",") {
		if t := strings.TrimSpace(s); t != "" {
			logs = append(logs, t)
		}
	}
	if len(logs) == 0 {
		// Default public Sunlight / static-CT endpoints (configurable via CTSTREAM_LOGS)
		logs = []string{
			"https://mon.us-east-1.sunlight.letsencrypt.org/2026h2/",
		}
	}

	for _, l := range logs {
		go pollStaticCTLog(ctx, client, l, *radarURL, *interval)
	}

	<-ctx.Done()
	log.Println("ctstream shutting down cleanly")
}
