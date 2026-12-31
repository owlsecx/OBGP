package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// HTML renders the report as one self-contained page.
func (r *Report) HTML() string {
	r.Finalize()
	e := func(s string) string { return html.EscapeString(stripANSI(s)) }
	var tiles [][3]string
	if r.Grade != "" {
		tiles = append(tiles, [3]string{"Grade", r.Grade, countsLine(r.Findings)})
	}
	for _, m := range r.Metrics {
		tiles = append(tiles, [3]string{m.Name, stripANSI(m.Value), m.Unit})
	}
	body := htmlTiles(tiles)
	if len(r.Findings) > 0 {
		body += "<h2>Findings</h2>" + htmlSearch("Filter by severity, name, text…")
		for _, f := range r.Findings {
			body += `<details class="find"><summary>` + htmlChip(strings.ToLower(f.Severity), f.Severity) + " " + e(f.Title) + " — " + e(f.Subject) + "</summary>"
			for _, p := range [][2]string{{"", f.Description}, {"Evidence", f.Evidence}, {"Fix", f.Remediation},
				{"References", strings.Join(append(append([]string{}, f.ATTCK...), f.CWE, f.Reference), " ")}} {
				if strings.TrimSpace(p[1]) == "" {
					continue
				}
				if p[0] != "" {
					p[0] = "<b>" + p[0] + ":</b> "
				}
				body += "<p>" + p[0] + e(strings.TrimSpace(p[1])) + "</p>"
			}
			body += "</details>\n"
		}
	}
	if len(r.Rows) > 0 {
		var rows [][]string
		for _, row := range r.Rows {
			cells := make([]string, len(r.Headers))
			for i := range cells {
				if i < len(row) {
					cells[i] = e(row[i])
				}
			}
			rows = append(rows, cells)
		}
		body += "<h2>Details</h2>"
		if len(r.Findings) == 0 {
			body += htmlSearch("Filter the table…")
		}
		body += htmlTable(r.Headers, rows, true)
	}
	if r.Body != "" {
		body += "<h2>Output</h2><pre>" + e(r.Body) + "</pre>"
	}
	return htmlPage(appName, appVersion, appAuthor+" · "+appWebsite, r.Test,
		[][2]string{{"Target", stripANSI(r.Target)}, {"Time", r.Timestamp}}, body, stripANSI(strings.Join(r.Notes, " ")))
}

// ---------------------------------------------------------------------------
// COMPARISON with an earlier JSON report
// ---------------------------------------------------------------------------

func readReport(path string) (*Report, error) {
	data, err := os.ReadFile(cleanPath(path))
	if err != nil {
		return nil, err
	}
	var r Report
	if json.Unmarshal(data, &r) != nil || r.Tool != appName || r.Test == "" {
		return nil, fmt.Errorf("%s: not a JSON report of %s", path, appName)
	}
	return &r, nil
}

// drawn columns say nothing that the numbers next to them do not say
func plainRow(headers, row []string) []string {
	var out []string
	for i, c := range row {
		if i < len(headers) && headers[i] != "Distribution" {
			out = append(out, c)
		}
	}
	return out
}

// compareReports makes a report of what changed between two runs of the same
// operation: its findings are the new ones, its table holds the lines that
// came and went.
func compareReports(old, now *Report) (*Report, error) {
	if old.Test != now.Test {
		return nil, fmt.Errorf("two different operations: %q and %q", old.Test, now.Test)
	}
	old.Finalize()
	now.Finalize()
	r := newReport("Comparison: "+now.Test, now.Target)
	r.Add("Before", strings.TrimSpace(old.Timestamp+" "+old.Grade))
	r.Add("Now", strings.TrimSpace(now.Timestamp+" "+now.Grade))
	key := func(f Finding) string { return f.ID + "|" + f.Title + "|" + pidRe.ReplaceAllString(f.Subject, "") }
	minus := func(a, b []Finding) []Finding {
		seen := map[string]bool{}
		for _, f := range b {
			seen[key(f)] = true
		}
		var out []Finding
		for _, f := range a {
			if sevRank(f.Severity) > 1 && !seen[key(f)] {
				seen[key(f)] = true
				out = append(out, f)
			}
		}
		return out
	}
	for _, f := range minus(now.Findings, old.Findings) {
		r.AddFinding(f)
	}
	gone := minus(old.Findings, now.Findings)
	r.AddHL("New findings", strconv.Itoa(len(r.Findings)))
	r.AddHL("Resolved findings", strconv.Itoa(len(gone)))
	var rows [][]string
	for _, f := range gone {
		rows = append(rows, []string{"resolved", f.Severity + "  " + stripANSI(f.Title) + "  " + stripANSI(f.Subject)})
	}
	lines := func(x *Report) (map[string]int, []string) {
		n, order := map[string]int{}, []string{}
		for _, row := range x.Rows {
			k := pidRe.ReplaceAllString(strings.Join(plainRow(x.Headers, row), "  "), "")
			if n[k]++; n[k] == 1 {
				order = append(order, k)
			}
		}
		return n, order
	}
	a, listA := lines(old)
	b, listB := lines(now)
	came, went := 0, 0
	for _, k := range listB {
		if a[k] == 0 {
			came++
			rows = append(rows, []string{color("new", cOrange), k})
		}
	}
	for _, k := range listA {
		if b[k] == 0 {
			went++
			rows = append(rows, []string{color("gone", cGreen), k})
		}
	}
	r.AddHL("New lines", strconv.Itoa(came))
	r.AddHL("Gone lines", strconv.Itoa(went))
	if len(rows) > 0 {
		r.SetTable([]string{"Change", strings.Join(plainRow(now.Headers, now.Headers), " · ")}, rows)
		if len(now.Headers) == 0 {
			r.Headers[1] = "Line"
		}
	} else if len(r.Findings) == 0 {
		r.Note("No differences.")
	}
	return r, nil
}

// pidRe: a restarted process has another number but is the same service.
var pidRe = regexp.MustCompile(`\([0-9]+\)`)

// compareFiles handles --compare OLD.json,NEW.json.
func compareFiles(spec string) (*Report, error) {
	p := strings.SplitN(spec, ",", 2)
	if len(p) != 2 {
		return nil, errors.New("--compare needs two JSON reports: OLD.json,NEW.json")
	}
	old, err := readReport(p[0])
	if err != nil {
		return nil, err
	}
	now, err := readReport(p[1])
	if err != nil {
		return nil, err
	}
	return compareReports(old, now)
}

// hasStrong tells whether a report holds a HIGH or CRITICAL finding.
func hasStrong(r *Report) bool {
	for _, f := range r.Findings {
		if sevRank(f.Severity) >= 4 {
			return true
		}
	}
	return false
}

func moduleCompare(ctx context.Context) {
	printHeader("Compare Two Reports")
	hintMsg("Two saved JSON reports of the same operation.")
	a := ask("Older report (.json)")
	b := ask("Newer report (.json)")
	r, err := compareFiles(a + "," + b)
	if handleErr(err) {
		finishReport(r)
	}
}
