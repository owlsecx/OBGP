package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

func tableReport(routes []route, roas []roa, src string) *Report {
	r := newReport("BGP Table", src)
	r.AddHL("Routes", strconv.Itoa(len(routes)))
	pfxSet := map[string]bool{}
	asSet := map[int]bool{}
	for _, rt := range routes {
		pfxSet[rt.Prefix] = true
		for _, a := range rt.ASPath {
			asSet[a] = true
		}
	}
	r.Add("Unique prefixes", strconv.Itoa(len(pfxSet)))
	r.Add("Unique ASNs", strconv.Itoa(len(asSet)))
	if len(roas) > 0 {
		r.Add("ROAs loaded", strconv.Itoa(len(roas)))
	}
	var rows [][]string
	for i, rt := range routes {
		if i >= CFG.Rows {
			break
		}
		rpki := "-"
		if len(roas) > 0 {
			rpki = map[string]string{rpkiValid: color("valid", cGreen), rpkiInvalid: color("INVALID", cRed+cBold), rpkiUnknown: color("unknown", cDim)}[validateRPKI(rt, roas)]
		}
		flags := ""
		if isBogon(rt.Prefix) {
			flags += color("B", cRed)
		}
		if rt.Best {
			flags += color(">", cGreen)
		}
		rows = append(rows, []string{rt.Prefix, asLabel(rt.OriginAS), trunc(asPathStr(rt.ASPath), 34), rpki, flags})
	}
	r.SetTable([]string{"Prefix", "Origin", "AS-path", "RPKI", ""}, rows)
	return r
}

func analyzeReport(routes []route, roas []roa, src string) *Report {
	r := newReport("BGP Analysis", src)
	r.AddHL("Routes", strconv.Itoa(len(routes)))
	if len(roas) > 0 {
		valid, invalid, unknown := 0, 0, 0
		for _, rt := range routes {
			switch validateRPKI(rt, roas) {
			case rpkiValid:
				valid++
			case rpkiInvalid:
				invalid++
			default:
				unknown++
			}
		}
		r.AddRaw("RPKI valid", strconv.Itoa(valid), float64(valid), "", false)
		r.AddRaw("RPKI invalid", strconv.Itoa(invalid), float64(invalid), "", invalid > 0)
		r.AddRaw("RPKI unknown", strconv.Itoa(unknown), float64(unknown), "", false)
	}
	analyze(routes, roas, r)
	return r
}

func hijackReport(routes []route, roas []roa, src string) *Report {
	r := newReport("Hijack Risk", src)
	type sr struct {
		rt    route
		score int
	}
	var list []sr
	for _, rt := range routes {
		list = append(list, sr{rt, hijackScore(rt, roas)})
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].score > list[j].score })
	var rows [][]string
	flagged := 0
	for i, s := range list {
		if s.score >= 40 {
			flagged++
		}
		if i >= CFG.Rows {
			continue
		}
		clr := cGreen
		if s.score >= 60 {
			clr = cRed + cBold
		} else if s.score >= 40 {
			clr = cOrange
		}
		reasons := []string{}
		if isBogon(s.rt.Prefix) {
			reasons = append(reasons, "bogon")
		}
		if len(roas) > 0 && validateRPKI(s.rt, roas) == rpkiInvalid {
			reasons = append(reasons, "RPKI-invalid")
		}
		if len(privateAS(s.rt.ASPath)) > 0 {
			reasons = append(reasons, "private-AS")
		}
		rows = append(rows, []string{s.rt.Prefix, asLabel(s.rt.OriginAS), color(fmt.Sprintf("%3d", s.score), clr), strings.Join(reasons, ",")})
	}
	r.AddHL("Routes scored", strconv.Itoa(len(list)))
	r.AddRaw("High risk (≥40)", strconv.Itoa(flagged), float64(flagged), "", flagged > 0)
	r.SetTable([]string{"Prefix", "Origin", "Score", "Reasons"}, rows)
	r.Note("Score combines bogon, RPKI-invalid, private-AS, path loops and over-specific prefixes. It is a triage aid, not proof.")
	return r
}

func statsReport(routes []route, src string) *Report {
	r := newReport("AS-Path & Prefix Statistics", src)
	asCount := map[int]int{}
	var pathLens []float64
	v4, v6 := 0, 0
	lenHist := map[int]int{}
	for _, rt := range routes {
		for _, a := range rt.ASPath {
			asCount[a]++
		}
		pathLens = append(pathLens, float64(len(rt.ASPath)))
		if strings.Contains(rt.Prefix, ":") {
			v6++
		} else {
			v4++
		}
		lenHist[prefixLen(rt.Prefix)]++
	}
	st := computeStats(pathLens)
	r.AddHL("Routes", strconv.Itoa(len(routes)))
	r.Add("IPv4 / IPv6", fmt.Sprintf("%d / %d", v4, v6))
	r.Add("AS-path length", fmt.Sprintf("avg %.1f, max %.0f", st.Mean, st.Max))
	type ac struct {
		as, n int
	}
	var top []ac
	for a, n := range asCount {
		top = append(top, ac{a, n})
	}
	sort.SliceStable(top, func(i, j int) bool { return top[i].n > top[j].n })
	var rows [][]string
	for i, t := range top {
		if i >= 20 {
			break
		}
		rows = append(rows, []string{asLabel(t.as), strconv.Itoa(t.n), hbar(float64(t.n)/float64(top[0].n), 24, cCyan)})
	}
	r.SetTable([]string{"AS (by appearances)", "Count", ""}, rows)
	return r
}

func demoFiles() (string, string) {
	routes := `# prefix  as-path (origin last)  nexthop  [communities]
192.0.2.0/24 64500 64501 64502 203.0.113.1
198.51.100.0/24 64500 64510 64520
# MOAS conflict: same prefix from two different origins
203.0.113.0/24 64500 64501 64999
203.0.113.0/24 64500 64502 65050
# RPKI-invalid: origin 64999 but ROA says 64510
10.0.0.0/8 64500 64999
# bogon
192.168.0.0/16 64500 64530
# more-specific hijack attempt
198.51.100.128/25 64500 64700 64999
# path loop
185.1.2.0/24 64500 64510 64500 64510
# blackhole community
185.1.3.0/24 64500 64510 65535:666
# private ASN leak
185.1.4.0/24 64500 65001 64510
`
	roaData := `# ASN prefix maxlen  (rpki-client style)
AS64510 198.51.100.0/24 24
AS64510 10.0.0.0/8 24
AS64510 198.51.100.0/24 24
AS64520 185.1.2.0/23 24
AS64510 185.1.3.0/24 24
AS64510 185.1.4.0/24 24
`
	return routes, roaData
}
