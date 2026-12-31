package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"
	"unsafe"
)

func cliUsage() {
	u := cliUsageWriter{}
	u.Title()
	u.P("Usage: OBGP --file TABLE [ACTION] [OPTIONS]        (no arguments = interactive menu)")
	u.P("DEFENSIVE: analyses exported BGP tables; it does not speak BGP to any peer.")
	u.H("Actions (default: show table)")
	u.F("--analyze", "Full anomaly scan (findings + grade)")
	u.F("--rpki", "RPKI validation (needs --roa)")
	u.F("--hijack", "Per-route hijack risk score")
	u.F("--stats", "AS-path and prefix statistics")
	u.F("--demo OUT", "Write a sample table (+ .roa)")
	u.H("Options")
	u.F("--file PATH", "BGP table (simple or 'show ip bgp')")
	u.F("--roa PATH", "ROA file for RPKI validation")
	u.H("Output")
	u.F("--json", "Print the report as JSON")
	u.F("--save FILE", "Save as .txt .json .md .csv .sarif .html")
	u.F("--baseline FILE", "Show what changed since an earlier JSON report")
	u.F("--compare A,B", "Compare two JSON reports")
	u.F("--no-color", "Disable ANSI colours")
	u.F("--version", "Show version")
	u.P("")
	u.P("Exit status for --analyze/--rpki/--hijack: 0 = clean, 3 = HIGH/CRITICAL.")
}

func cliMain(args []string) int {
	fs := flag.NewFlagSet(appName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		file, roaPath, demo, saveFile                            string
		analyzeF, rpki, hijack, stats, jsonOut, noCol, ver, help bool
	)
	fs.StringVar(&file, "file", "", "")
	fs.StringVar(&file, "f", "", "")
	fs.StringVar(&roaPath, "roa", "", "")
	fs.StringVar(&demo, "demo", "", "")
	fs.BoolVar(&analyzeF, "analyze", false, "")
	fs.BoolVar(&rpki, "rpki", false, "")
	fs.BoolVar(&hijack, "hijack", false, "")
	fs.BoolVar(&stats, "stats", false, "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.StringVar(&saveFile, "save", "", "")
	fs.StringVar(&baselineFile, "baseline", "", "")
	compare := fs.String("compare", "", "")
	fs.BoolVar(&noCol, "no-color", false, "")
	fs.BoolVar(&ver, "version", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			cliUsage()
			return 0
		}
		return cliFail(err.Error())
	}
	if noCol || jsonOut {
		noColor = true
	}
	if help {
		cliUsage()
		return 0
	}
	if ver {
		fmt.Println(appName, appVersion)
		return 0
	}
	if *compare != "" {
		r, err := compareFiles(*compare)
		code := cliFinish(r, err, jsonOut, saveFile)
		if code == 0 && hasStrong(r) {
			return 3
		}
		return code
	}
	if demo != "" {
		rd, ro := demoFiles()
		if err := os.WriteFile(cleanPath(demo), []byte(rd), 0o644); err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		roaOut := strings.TrimSuffix(cleanPath(demo), filepath.Ext(demo)) + ".roa"
		_ = os.WriteFile(roaOut, []byte(ro), 0o644)
		r := newReport("Generate Demo", demo)
		r.AddHL("Table", demo)
		r.Add("ROAs", roaOut)
		return cliFinish(r, nil, jsonOut, saveFile)
	}
	if file == "" && len(pos) > 0 {
		file = pos[0]
	}
	if file == "" {
		return cliFail("--file TABLE is required")
	}
	routes, _, err := loadRoutes(cleanPath(file))
	if err != nil {
		return cliFinish(nil, err, jsonOut, "")
	}
	var roas []roa
	if roaPath == "" {
		roaPath = CFG.ROAFile
	}
	if roaPath != "" {
		if roas, err = loadROAs(cleanPath(roaPath)); err != nil {
			return cliFail(err.Error())
		}
	}
	strong := func(r *Report) int {
		code := cliFinish(r, nil, jsonOut, saveFile)
		if code == 0 {
			for _, f := range r.Findings {
				if sevRank(f.Severity) >= 4 {
					return 3
				}
			}
		}
		return code
	}
	switch {
	case analyzeF:
		return strong(analyzeReport(routes, roas, file))
	case rpki:
		if len(roas) == 0 {
			return cliFail("--rpki needs --roa PATH")
		}
		r := analyzeReport(routes, roas, file)
		r.Test = "RPKI Validation"
		return strong(r)
	case hijack:
		return strong(hijackReport(routes, roas, file))
	case stats:
		return cliFinish(statsReport(routes, file), nil, jsonOut, saveFile)
	default:
		return cliFinish(tableReport(routes, roas, file), nil, jsonOut, saveFile)
	}
}

const (
	cRed     = "\033[91m"
	cGreen   = "\033[92m"
	cYellow  = "\033[93m"
	cCyan    = "\033[96m"
	cWhite   = "\033[97m"
	cBold    = "\033[1m"
	cReset   = "\033[0m"
	cMagenta = "\033[95m"
	cBlue    = "\033[94m"
	cDim     = "\033[2m"
	cOrange  = "\033[38;5;214m"

	cursorHide = "\033[?25l"
	cursorShow = "\033[?25h"
	eraseLine  = "\033[2K"
)

var (
	stdoutTTY = isTTY(os.Stdout)
	noColor   = os.Getenv("NO_COLOR") != "" || !stdoutTTY
	ansiRe    = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
)

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func color(text string, clrs ...string) string {
	if noColor || len(clrs) == 0 {
		return text
	}
	return strings.Join(clrs, "") + text + cReset
}

// stripANSI removes escape codes so widths can be measured.
func stripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }

func visLen(s string) int { return utf8.RuneCountInString(stripANSI(s)) }

func padRight(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

func padLeft(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return strings.Repeat(" ", d) + s
	}
	return s
}

func trunc(s string, n int) string {
	r := []rune(s)
	if n < 2 || len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func clearScreen() {
	if stdoutTTY {
		fmt.Print("\033[H\033[2J\033[3J")
	}
}

type winsize struct{ Row, Col, Xpixel, Ypixel uint16 }

func terminalWidth() int {
	ws := &winsize{}
	for _, fd := range []uintptr{os.Stdout.Fd(), os.Stdin.Fd(), os.Stderr.Fd()} {
		r, _, _ := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(ws)))
		if r == 0 && ws.Col > 0 {
			return int(ws.Col)
		}
	}
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && c > 0 {
		return c
	}
	return 80
}

func lineWidth() int { return min(terminalWidth(), 70) }
