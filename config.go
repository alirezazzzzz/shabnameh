package shabnameh

import (
	"os"
	"strconv"
	"strings"
)

// Config: minimal TOML-ish key = value parser (stdlib only).
type Config struct {
	Zone       string
	Zones      []string
	Secret     string
	Mode       string
	RRsetCap   int
	Pipeline   int
	Duplicate  bool
	Compress   bool
	NameBudget int
	Resolvers  []string
	Listen     string
	ProxyAddr  string
	LabelMode  string
	MaxQPS     float64
}

func LoadConfig(path string) (*Config, error) {
	cfg := &Config{Mode: ModeAAAA, RRsetCap: 8, Pipeline: 8, Compress: true, LabelMode: LabelLowEnt,
		NameBudget: 248, Listen: ":53", ProxyAddr: "127.0.0.1:1080"}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"`)
		switch k {
		case "zone":
			cfg.Zone = v
		case "zones":
			cfg.Zones = splitList(v)
		case "secret":
			cfg.Secret = v
		case "mode":
			cfg.Mode = v
		case "rrset_cap":
			cfg.RRsetCap, _ = strconv.Atoi(v)
		case "pipeline":
			cfg.Pipeline, _ = strconv.Atoi(v)
		case "duplicate":
			cfg.Duplicate = v == "true"
		case "compress":
			cfg.Compress = v == "true"
		case "name_budget":
			cfg.NameBudget, _ = strconv.Atoi(v)
		case "resolvers":
			cfg.Resolvers = splitList(v)
		case "listen":
			cfg.Listen = v
		case "proxy":
			cfg.ProxyAddr = v
		case "label_mode":
			cfg.LabelMode = v
		case "max_qps":
			cfg.MaxQPS, _ = strconv.ParseFloat(v, 64)
		}
	}
	if len(cfg.Zones) == 0 && cfg.Zone != "" {
		cfg.Zones = []string{cfg.Zone}
	}
	return cfg, nil
}

func splitList(v string) []string {
	v = strings.Trim(v, "[]")
	var out []string
	for _, p := range strings.Split(v, ",") {
		p = strings.Trim(strings.TrimSpace(p), `"`)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
