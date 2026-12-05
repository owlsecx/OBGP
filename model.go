package main

import (
	"bufio"
	"errors"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
)

type route struct {
	Prefix      string
	NextHop     string
	ASPath      []int
	OriginAS    int
	Origin      string
	LocalPref   int
	MED         int
	Communities []string
	Best        bool
}

type roa struct {
	Prefix    string
	MaxLength int
	ASN       int
}

func atoiSafe(s string) int { n, _ := strconv.Atoi(strings.TrimSpace(s)); return n }

var ciscoBestRe = regexp.MustCompile(`^\s*([*>sdhrSie ]{0,4})\s*(\d+\.\d+\.\d+\.\d+/\d+|[0-9a-fA-F:]+/\d+)?\s+(\d+\.\d+\.\d+\.\d+|::)\s+`)

// parseBGPLine reads a simple route line: "prefix as as as [nexthop] [LP=] [MED=] [a:b]".
func parseBGPLine(line string) (route, bool) {
	f := strings.Fields(line)
	if len(f) < 2 {
		return route{}, false
	}
	r := route{Prefix: f[0], Origin: "IGP"}
	if !strings.Contains(r.Prefix, "/") {
		if strings.Contains(r.Prefix, ":") {
			r.Prefix += "/128"
		} else {
			r.Prefix += "/32"
		}
	}
	if _, _, err := net.ParseCIDR(r.Prefix); err != nil {
		return route{}, false
	}
	for _, tok := range f[1:] {
		switch {
		case net.ParseIP(tok) != nil:
			r.NextHop = tok
		case tok == "IGP" || tok == "EGP" || tok == "INCOMPLETE" || tok == "?":
			r.Origin = tok
		case strings.HasPrefix(tok, "LP="):
			r.LocalPref = atoiSafe(tok[3:])
		case strings.HasPrefix(tok, "MED="):
			r.MED = atoiSafe(tok[4:])
		case strings.Contains(tok, ":") && !strings.Contains(tok, "."):
			r.Communities = append(r.Communities, tok)
		default:
			for _, p := range strings.Split(tok, ",") {
				if n := atoiSafe(strings.Trim(p, "{}()[]")); n > 0 {
					r.ASPath = append(r.ASPath, n)
				}
			}
		}
	}
	if len(r.ASPath) > 0 {
		r.OriginAS = r.ASPath[len(r.ASPath)-1]
	}
	return r, true
}

// parseCiscoLine reads "show ip bgp" output: flags, network, nexthop, metric, path, origin.
func parseCiscoLine(line string) (route, bool) {
	m := ciscoBestRe.FindStringSubmatch(line)
	if m == nil || m[2] == "" {
		return route{}, false
	}
	r := route{Prefix: m[2], NextHop: m[3], Best: strings.Contains(m[1], ">"), Origin: "IGP"}
	if _, _, err := net.ParseCIDR(r.Prefix); err != nil {
		return route{}, false
	}
	rest := strings.Fields(line[strings.Index(line, m[3])+len(m[3]):])
	for _, tok := range rest {
		switch tok {
		case "i", "IGP":
			r.Origin = "IGP"
		case "e", "EGP":
			r.Origin = "EGP"
		case "?", "INCOMPLETE":
			r.Origin = "INCOMPLETE"
		default:
			if n := atoiSafe(tok); n > 0 && n < 4294967295 {
				r.ASPath = append(r.ASPath, n)
			}
		}
	}
	if len(r.ASPath) > 0 {
		r.OriginAS = r.ASPath[len(r.ASPath)-1]
	}
	return r, true
}

func parseROALine(line string) (roa, bool) {
	line = strings.ReplaceAll(line, ",", " ")
	f := strings.Fields(line)
	if len(f) < 3 {
		return roa{}, false
	}
	// accept "ASN prefix maxlen" or "prefix maxlen ASN"
	var r roa
	for _, tok := range f {
		switch {
		case strings.Contains(tok, "/"):
			r.Prefix = tok
		case strings.HasPrefix(strings.ToUpper(tok), "AS"):
			r.ASN = atoiSafe(tok[2:])
		}
	}
	if r.Prefix == "" {
		return roa{}, false
	}
	// remaining pure numbers: larger = ASN, smaller (<=128) = maxlen
	for _, tok := range f {
		if n, err := strconv.Atoi(tok); err == nil {
			if n <= 128 && r.MaxLength == 0 {
				r.MaxLength = n
			} else if n > 128 && r.ASN == 0 {
				r.ASN = n
			}
		}
	}
	if _, _, err := net.ParseCIDR(r.Prefix); err != nil {
		return roa{}, false
	}
	if r.MaxLength == 0 {
		_, n, _ := net.ParseCIDR(r.Prefix)
		ones, _ := n.Mask.Size()
		r.MaxLength = ones
	}
	return r, true
}

func loadRoutes(path string) ([]route, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	var routes []route
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	fmtKind := ""
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if strings.Contains(line, "Network") && strings.Contains(line, "Next Hop") {
			fmtKind = "cisco"
			continue
		}
		if r, ok := parseCiscoLine(line); ok && (fmtKind == "cisco" || strings.ContainsAny(line, "*>")) {
			routes = append(routes, r)
			fmtKind = "cisco"
			continue
		}
		if r, ok := parseBGPLine(line); ok {
			routes = append(routes, r)
			if fmtKind == "" {
				fmtKind = "simple"
			}
		}
	}
	if len(routes) == 0 {
		return nil, "", errors.New("no BGP routes parsed (expected 'prefix aspath…' or 'show ip bgp' output)")
	}
	return routes, fmtKind, sc.Err()
}

func loadROAs(path string) ([]roa, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var roas []roa
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "URI") {
			continue
		}
		if r, ok := parseROALine(line); ok {
			roas = append(roas, r)
		}
	}
	if len(roas) == 0 {
		return nil, errors.New("no ROAs parsed (expected 'ASN prefix maxlen' or rpki-client CSV)")
	}
	return roas, sc.Err()
}
