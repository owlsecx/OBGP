package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

var cache struct {
	routes []route
	roas   []roa
	src    string
}

func loadRoutesInto() ([]route, string, bool) {
	section("Routes")
	if cache.routes != nil {
		hintMsg(fmt.Sprintf("Loaded: %s (%d routes) — Enter to reuse", cache.src, len(cache.routes)))
		p := cleanPath(ask("BGP table path"))
		if p == "" {
			return cache.routes, cache.src, true
		}
		rs, _, err := loadRoutes(p)
		if !handleErr(err) {
			return nil, "", false
		}
		cache.routes, cache.src = rs, p
		okMsg(fmt.Sprintf("Loaded %d routes.", len(rs)))
		return rs, p, true
	}
	p := askFile("BGP table path (prefix aspath… or show ip bgp)")
	rs, kind, err := loadRoutes(p)
	if !handleErr(err) {
		return nil, "", false
	}
	cache.routes, cache.src = rs, p
	okMsg(fmt.Sprintf("Loaded %d routes (%s format).", len(rs), kind))
	return rs, p, true
}

func askROAsOptional() []roa {
	if cache.roas != nil {
		if askYN(fmt.Sprintf("Use the loaded ROAs (%d)?", len(cache.roas)), true) {
			return cache.roas
		}
	}
	src := CFG.ROAFile
	if src == "" {
		if !askYN("Load a ROA file for RPKI validation?", false) {
			return nil
		}
		src = askFile("ROA file")
	} else if !askYN("Use the default ROA file "+filepath.Base(src)+"?", true) {
		if !askYN("Load a different ROA file?", false) {
			return nil
		}
		src = askFile("ROA file")
	}
	roas, err := loadROAs(src)
	if !handleErr(err) {
		return nil
	}
	cache.roas = roas
	okMsg(fmt.Sprintf("Loaded %d ROAs.", len(roas)))
	return roas
}

func moduleTable(ctx context.Context) {
	printHeader("Show BGP Table")
	routes, src, ok := loadRoutesInto()
	if !ok {
		return
	}
	finishReport(tableReport(routes, askROAsOptional(), src))
}

func moduleAnalyze(ctx context.Context) {
	printHeader("Analyze for Anomalies")
	hintMsg("Bogons, MOAS, RPKI-invalid, path loops, private ASNs, prepending, communities.")
	routes, src, ok := loadRoutesInto()
	if !ok {
		return
	}
	finishReport(analyzeReport(routes, askROAsOptional(), src))
}

func moduleRPKI(ctx context.Context) {
	printHeader("RPKI Validation")
	routes, src, ok := loadRoutesInto()
	if !ok {
		return
	}
	roas := askROAsOptional()
	if len(roas) == 0 {
		warnMsg("RPKI validation needs a ROA file.")
		return
	}
	r := newReport("RPKI Validation", src)
	var rows [][]string
	valid, invalid, unknown := 0, 0, 0
	for _, rt := range routes {
		res := validateRPKI(rt, roas)
		switch res {
		case rpkiValid:
			valid++
		case rpkiInvalid:
			invalid++
		default:
			unknown++
		}
		clr := map[string]string{rpkiValid: cGreen, rpkiInvalid: cRed + cBold, rpkiUnknown: cDim}[res]
		rows = append(rows, []string{rt.Prefix, asLabel(rt.OriginAS), color(strings.ToUpper(res), clr)})
	}
	r.AddRaw("Valid", strconv.Itoa(valid), float64(valid), "", false)
	r.AddRaw("Invalid", strconv.Itoa(invalid), float64(invalid), "", invalid > 0)
	r.AddRaw("Unknown", strconv.Itoa(unknown), float64(unknown), "", false)
	if tot := valid + invalid; tot > 0 {
		r.AddHL("RPKI coverage", fmt.Sprintf("%.1f%% of covered routes valid", float64(valid)/float64(tot)*100))
	}
	analyze(routes, roas, r)
	r.SetTable([]string{"Prefix", "Origin", "RPKI"}, rows)
	finishReport(r)
}

func moduleHijack(ctx context.Context) {
	printHeader("Hijack Risk Scoring")
	routes, src, ok := loadRoutesInto()
	if !ok {
		return
	}
	finishReport(hijackReport(routes, askROAsOptional(), src))
}

func moduleStats(ctx context.Context) {
	printHeader("AS-Path & Prefix Statistics")
	routes, src, ok := loadRoutesInto()
	if !ok {
		return
	}
	r := statsReport(routes, src)
	r.Print()
	r.SkipPrint = true
	finishReport(r)
}

func moduleReference(ctx context.Context) {
	printHeader("BGP Reference")
	section("Well-known ASNs")
	var rows [][]string
	type an struct {
		n    int
		name string
	}
	var list []an
	for n, name := range wellKnownAS {
		list = append(list, an{n, name})
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].n < list[j].n })
	for _, a := range list {
		rows = append(rows, []string{"AS" + strconv.Itoa(a.n), a.name})
	}
	table([]string{"ASN", "Operator"}, rows, []string{cCyan, cWhite})
	section("Well-known communities")
	table([]string{"Community", "Meaning"}, [][]string{
		{"65535:666", "BLACKHOLE (RFC 7999)"}, {"65535:0", "GRACEFUL_SHUTDOWN (RFC 8326)"},
		{"65535:65281", "NO_EXPORT"}, {"65535:65282", "NO_ADVERTISE"},
	}, []string{cYellow, cWhite})
	section("Private / reserved ASN ranges")
	kv("64512-65534", "private 16-bit ASNs")
	kv("4200000000-4294967294", "private 32-bit ASNs")
	kv("23456", "AS_TRANS (RFC 6793)")
	section("RPKI outcomes")
	kv("valid", "a ROA covers the prefix and the origin AS + length match")
	kv("invalid", "a ROA covers it but origin/length conflict — reject")
	kv("unknown", "no ROA covers the prefix")
}

func moduleDemo(ctx context.Context) {
	printHeader("Generate Demo Table + ROAs")
	routesData, roaData := demoFiles()
	section("Save")
	rp := saveToLocation([]byte(routesData), "bgp_demo.txt")
	if rp == "" {
		return
	}
	roaPath := filepath.Join(filepath.Dir(rp), "bgp_demo.roa")
	if err := os.WriteFile(roaPath, []byte(roaData), 0o644); err == nil {
		okMsg("ROAs → " + roaPath)
	}
	logResult("Generate Demo", rp, "demo table + ROAs")
	if askYN("Analyze it now?", true) {
		routes, _, err := loadRoutes(rp)
		if !handleErr(err) {
			return
		}
		roas, _ := loadROAs(roaPath)
		cache.routes, cache.roas, cache.src = routes, roas, rp
		finishReport(analyzeReport(routes, roas, rp))
	}
}

var menuItems []menuItem

func init() {
	menuItems = []menuItem{
		{"1", cGreen, "Show Table", "Parsed routes with RPKI status", moduleTable},
		{"2", cGreen, "Analyze Anomalies", "Bogons, MOAS, loops, leaks, RPKI", moduleAnalyze},
		{"3", cGreen, "RPKI Validation", "Validate origins against ROAs", moduleRPKI},
		{"4", cCyan, "Hijack Risk", "Score each route for hijack risk", moduleHijack},
		{"5", cCyan, "Path & Prefix Stats", "AS appearances, path length, v4/v6", moduleStats},
		{"6", cMagenta, "Reference", "ASNs, communities, RPKI outcomes", moduleReference},
		{"7", cMagenta, "Generate Demo", "Sample table + ROAs with anomalies", moduleDemo},
		{"C", cMagenta, "Compare Reports", "What changed between two JSON reports", moduleCompare},
		{"S", cYellow, "Settings", "Default ROA file, rows", moduleSettings},
		{"H", cYellow, "History", "View & search past analyses", showHistory},
		{"?", cBlue, "Help", "Usage guide", showHelp},
		{"X", cRed, "Exit", "", nil},
	}
}

func toolHelp(h helpBox) {
	h.Hdr("INPUT FORMATS")
	h.Rows("Simple : 203.0.113.0/24 64500 64501 64502 [nexthop] [LP=] [a:b]",
		"         (AS-path left→right, origin AS last)",
		"Cisco  : paste 'show ip bgp' output (flags, network, next hop, path)",
		"ROAs   : 'AS64510 198.51.100.0/24 24'  or rpki-client CSV",
		"Export from your router / a looking glass — OBGP never connects to peers.")
	h.End()
	h.Hdr("CLI USAGE  (scripting)")
	h.Rows("OBGP --help",
		"OBGP --file table.txt                    (show the table)",
		"OBGP --file table.txt --roa roas.txt --analyze --json",
		"OBGP --file table.txt --roa roas.txt --rpki   (exit 3 on invalid)",
		"OBGP --file table.txt --hijack           OBGP --file table.txt --stats",
		"OBGP --demo out.txt                      (also writes out.roa)")
	h.End()
}
