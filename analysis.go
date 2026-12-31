package main

import (
	"fmt"
	"sort"
	"strings"
)

func analyze(routes []route, roas []roa, r *Report) {
	originOf := map[string]map[int]bool{}
	rpkiCounts := map[string]int{}
	for _, rt := range routes {
		sub := rt.Prefix
		if originOf[rt.Prefix] == nil {
			originOf[rt.Prefix] = map[int]bool{}
		}
		originOf[rt.Prefix][rt.OriginAS] = true
		if isBogon(rt.Prefix) {
			r.AddFinding(Finding{ID: "BGP-BOGON", Severity: SevHigh, Title: "Bogon prefix announced: " + rt.Prefix, Subject: sub,
				Evidence: "origin " + asLabel(rt.OriginAS), ATTCK: []string{"T1599"}, CWE: "CWE-290",
				Remediation: "Filter bogons/reserved space at the edge (RFC 6890, Team Cymru bogon list)."})
		}
		if pathHasLoop(rt.ASPath) {
			r.AddFinding(Finding{ID: "BGP-LOOP", Severity: SevMedium, Title: "AS-path loop on " + rt.Prefix, Subject: sub,
				Evidence: asPathStr(rt.ASPath), Description: "A repeated ASN in the path indicates a loop or manipulation."})
		}
		if n := pathPrepend(rt.ASPath); n >= 3 {
			r.AddFinding(Finding{ID: "BGP-PREPEND", Severity: SevLow, Title: fmt.Sprintf("Heavy prepending (×%d) on %s", n, rt.Prefix),
				Subject: sub, Evidence: asPathStr(rt.ASPath), Description: "Traffic-engineering signal; excessive prepending can also hide a hijack."})
		}
		if priv := privateAS(rt.ASPath); len(priv) > 0 {
			r.AddFinding(Finding{ID: "BGP-PRIVAS", Severity: SevMedium, Title: "Private/reserved ASN leaked in path for " + rt.Prefix,
				Subject: sub, Evidence: fmt.Sprintf("%v", priv), Remediation: "Strip private ASNs (remove-private-AS) before eBGP export."})
		}
		for _, c := range rt.Communities {
			if ex := communityExplain(c); ex != "" && strings.Contains(ex, "BLACKHOLE") {
				r.AddFinding(Finding{ID: "BGP-BH", Severity: SevMedium, Title: "Blackhole community on " + rt.Prefix,
					Subject: sub, Evidence: c + " = " + ex, Description: "Traffic to this prefix is being discarded (DDoS mitigation or abuse)."})
			}
		}
		if len(roas) > 0 {
			res := validateRPKI(rt, roas)
			rpkiCounts[res]++
			if res == rpkiInvalid {
				r.AddFinding(Finding{ID: "BGP-RPKI-INV", Severity: SevCritical, Title: "RPKI-invalid route: " + rt.Prefix,
					Subject: sub, Evidence: "origin " + asLabel(rt.OriginAS) + " path " + asPathStr(rt.ASPath),
					ATTCK: []string{"T1599"}, CWE: "CWE-290", Description: "Origin AS or prefix length conflicts with a covering ROA — classic hijack signature.",
					Remediation: "Reject RPKI-invalid routes (RFC 6811); verify with the legitimate holder."})
			}
		}
		if pl := prefixLen(rt.Prefix); pl >= 0 {
			v4 := strings.Contains(rt.Prefix, ".")
			if v4 && pl < 8 {
				r.AddFinding(Finding{ID: "BGP-SHORT", Severity: SevMedium, Title: "Very short prefix " + rt.Prefix, Subject: sub,
					Description: fmt.Sprintf("/%d is unusually large; possible route leak.", pl)})
			}
			if v4 && pl > 24 {
				r.AddFinding(Finding{ID: "BGP-LONG", Severity: SevLow, Title: "More-specific prefix " + rt.Prefix, Subject: sub,
					ATTCK: []string{"T1599"}, Description: fmt.Sprintf("/%d more-specific — traffic engineering, or a sub-prefix hijack.", pl)})
			}
		}
	}
	for pfx, ases := range originOf {
		if len(ases) > 1 {
			var list []string
			for a := range ases {
				list = append(list, asLabel(a))
			}
			sort.Strings(list)
			r.AddFinding(Finding{ID: "BGP-MOAS", Severity: SevHigh, Title: "Multiple Origin AS (MOAS) for " + pfx,
				Subject: pfx, Evidence: strings.Join(list, ", "), ATTCK: []string{"T1599"}, CWE: "CWE-290",
				Description: "The same prefix is originated by more than one AS — a hijack or (legitimately) anycast.",
				Remediation: "Confirm against IRR/RPKI and the known operators of this prefix."})
		}
	}
	if len(r.Findings) == 0 {
		r.AddFinding(Finding{Severity: SevInfo, Title: "No routing anomalies detected", Subject: "table"})
	}
}

func hijackScore(rt route, roas []roa) int {
	s := 0
	if isBogon(rt.Prefix) {
		s += 35
	}
	if len(roas) > 0 && validateRPKI(rt, roas) == rpkiInvalid {
		s += 45
	}
	if len(privateAS(rt.ASPath)) > 0 {
		s += 15
	}
	if pathHasLoop(rt.ASPath) {
		s += 15
	}
	if pl := prefixLen(rt.Prefix); strings.Contains(rt.Prefix, ".") && pl > 24 {
		s += 10
	}
	if len(rt.ASPath) == 1 && rt.OriginAS != 0 {
		s += 5
	}
	return min(s, 100)
}
