package main

import (
	"path/filepath"
	"strconv"
)

const (
	appName    = "OBGP"
	appVersion = "1.0.1"
	appAuthor  = "khaled.s.haddad"
	appWebsite = "owlsec.org"
	appTagline = "BGP Route & RPKI Analyzer"
	appModules = "Table │ RPKI │ Bogons │ MOAS │ AS-Path │ Communities │ Hijack"
	bannerWord = "OBGP"
)

type Config struct {
	Rows       int    `json:"table_rows"`
	ROAFile    string `json:"default_roa"`
	SaveDir    string `json:"save_dir"`
	Clipboard  bool   `json:"clipboard"`
	MaxHistory int    `json:"max_history"`
	UTC        bool   `json:"utc_timestamps"`
}

func defaultConfig() Config {
	return Config{Rows: 80, SaveDir: filepath.Join(homeDir, "Documents"), Clipboard: true, MaxHistory: 500}
}

func (c *Config) sanitize() { c.Rows = max(10, min(c.Rows, 10000)) }

func toolSettings() []setting {
	return []setting{
		{"Default ROA file", func() string { return firstNonEmpty(CFG.ROAFile, "(none)") }, func() {
			p := cleanPath(ask("Default ROA file ('-' clears)"))
			if p == "-" || p == "" {
				CFG.ROAFile = ""
			} else {
				CFG.ROAFile = p
			}
		}},
		{"Rows in tables", func() string { return strconv.Itoa(CFG.Rows) }, func() {
			CFG.Rows = askInt("Rows in tables", CFG.Rows, 10, 10000)
		}},
	}
}
