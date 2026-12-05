package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

var bogonPrefixes = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	"::/128", "::1/128", "fc00::/7", "fe80::/10", "2001:db8::/32",
}

func prefixLen(p string) int {
	_, n, err := net.ParseCIDR(p)
	if err != nil {
		return -1
	}
	ones, _ := n.Mask.Size()
	return ones
}

// containedIn reports whether prefix a is inside prefix b.
func containedIn(a, b string) bool {
	ipA, netA, e1 := net.ParseCIDR(a)
	_, netB, e2 := net.ParseCIDR(b)
	if e1 != nil || e2 != nil {
		return false
	}
	oa, _ := netA.Mask.Size()
	ob, _ := netB.Mask.Size()
	return ob <= oa && netB.Contains(ipA)
}

func isBogon(prefix string) bool {
	for _, b := range bogonPrefixes {
		if containedIn(prefix, b) {
			return true
		}
	}
	return false
}

const (
	rpkiValid   = "valid"
	rpkiInvalid = "invalid"
	rpkiUnknown = "unknown"
)

func validateRPKI(r route, roas []roa) string {
	covering := false
	for _, ro := range roas {
		if !containedIn(r.Prefix, ro.Prefix) {
			continue
		}
		covering = true
		if prefixLen(r.Prefix) <= ro.MaxLength && r.OriginAS == ro.ASN {
			return rpkiValid
		}
	}
	if covering {
		return rpkiInvalid
	}
	return rpkiUnknown
}

func pathHasLoop(path []int) bool {
	seen := map[int]bool{}
	for _, a := range path {
		if seen[a] {
			return true
		}
		seen[a] = true
	}
	return false
}

func pathPrepend(path []int) int {
	maxRun, run := 0, 1
	for i := 1; i < len(path); i++ {
		if path[i] == path[i-1] {
			run++
		} else {
			run = 1
		}
		maxRun = max(maxRun, run)
	}
	return max(0, maxRun-1)
}

func privateAS(path []int) []int {
	var out []int
	for _, a := range path {
		if (a >= 64512 && a <= 65534) || (a >= 4200000000 && a <= 4294967294) || a == 23456 {
			out = append(out, a)
		}
	}
	return out
}

func asPathStr(p []int) string {
	s := make([]string, len(p))
	for i, a := range p {
		s[i] = strconv.Itoa(a)
	}
	return strings.Join(s, " ")
}

func communityExplain(c string) string {
	a, b, ok := strings.Cut(c, ":")
	if !ok {
		return ""
	}
	asn, val := atoiSafe(a), atoiSafe(b)
	switch {
	case asn == 65535 && val == 666:
		return "BLACKHOLE (RFC 7999)"
	case asn == 65535 && val == 0:
		return "GRACEFUL_SHUTDOWN (RFC 8326)"
	case asn == 65535 && val == 65281:
		return "NO_EXPORT"
	case asn == 65535 && val == 65282:
		return "NO_ADVERTISE"
	case val == 666:
		return "blackhole request to AS" + a
	}
	return ""
}

var wellKnownAS = map[int]string{
	13335: "Cloudflare", 15169: "Google", 16509: "Amazon", 8075: "Microsoft", 32934: "Meta/Facebook",
	20940: "Akamai", 2906: "Netflix", 714: "Apple", 701: "Verizon", 174: "Cogent", 3356: "Lumen/Level3",
	1299: "Arelion/Telia", 6939: "Hurricane Electric", 3257: "GTT", 2914: "NTT", 6453: "TATA", 3549: "Level3",
	7922: "Comcast", 209: "CenturyLink", 15133: "Edgecast", 13414: "Twitter", 54113: "Fastly",
}

func asName(asn int) string { return wellKnownAS[asn] }

func asLabel(asn int) string {
	if n := asName(asn); n != "" {
		return fmt.Sprintf("AS%d (%s)", asn, n)
	}
	return "AS" + strconv.Itoa(asn)
}
