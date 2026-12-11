package runtime

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// APIConfig represents the local api.yaml configuration holding multiple model providers.
type APIConfig struct {
	DefaultProvider string                    `json:"default_provider"`
	Providers       map[string]ProviderConfig `json:"providers"`
}

// ProviderConfig holds connection, model, and pricing parameters for a single provider entry.
type ProviderConfig struct {
	Type                  string  `json:"type"` // openai_compat | gemini
	BaseURL               string  `json:"base_url"`
	APIKey                string  `json:"api_key"`
	APIKeyEnv             string  `json:"api_key_env,omitempty"`
	Model                 string  `json:"model"`
	MaxContextTokens      int     `json:"max_context_tokens,omitempty"`
	InputPerMTokUSD       float64 `json:"input_per_mtok_usd"`
	CachedInputPerMTokUSD float64 `json:"cached_input_per_mtok_usd"`
	OutputPerMTokUSD      float64 `json:"output_per_mtok_usd"`
}

// LoadAPIConfig reads and parses a local api.yaml file with zero external dependencies.
func LoadAPIConfig(path string) (*APIConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read api config %q: %w", path, err)
	}
	return ParseAPIConfigYAML(b)
}

// ParseAPIConfigYAML parses the structured api.yaml subset:
//
//	default_provider: deepseek
//	providers:
//	  deepseek:
//	    type: openai_compat
//	    base_url: https://api.deepseek.com/v1
//	    api_key: "..."
//	    model: deepseek-chat
//	    ...
func ParseAPIConfigYAML(data []byte) (*APIConfig, error) {
	cfg := &APIConfig{
		Providers: make(map[string]ProviderConfig),
	}

	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	inProviders := false
	providersIndent := -1
	currentProvider := ""
	currentProviderIndent := -1

	for idx, rawLine := range lines {
		lineNo := idx + 1
		cleaned := stripYAMLComment(rawLine)
		if strings.TrimSpace(cleaned) == "" {
			continue
		}
		if strings.Contains(leadingWhitespace(cleaned), "\t") {
			return nil, fmt.Errorf("api.yaml line %d: tabs are not allowed for YAML indentation", lineNo)
		}
		indent := countLeadingSpaces(cleaned)
		trimmed := strings.TrimSpace(cleaned)

		colonIdx := strings.IndexByte(trimmed, ':')
		if colonIdx <= 0 {
			return nil, fmt.Errorf("api.yaml line %d: expected key: value, got %q", lineNo, trimmed)
		}
		key := strings.TrimSpace(trimmed[:colonIdx])
		valRaw := strings.TrimSpace(trimmed[colonIdx+1:])
		val, err := unquoteYAMLScalar(valRaw)
		if err != nil {
			return nil, fmt.Errorf("api.yaml line %d: %w", lineNo, err)
		}

		// Top-level keys (indent == 0)
		if indent == 0 {
			inProviders = false
			currentProvider = ""
			currentProviderIndent = -1
			switch key {
			case "default_provider":
				cfg.DefaultProvider = val
			case "providers":
				inProviders = true
				providersIndent = 0
			default:
				return nil, fmt.Errorf("api.yaml line %d: unknown top-level key %q", lineNo, key)
			}
			continue
		}

		if !inProviders {
			return nil, fmt.Errorf("api.yaml line %d: unexpected indented key %q outside providers", lineNo, key)
		}

		// Provider name header under providers:
		if currentProvider == "" || indent <= currentProviderIndent {
			if indent <= providersIndent {
				return nil, fmt.Errorf("api.yaml line %d: invalid indentation for provider %q", lineNo, key)
			}
			if valRaw != "" {
				return nil, fmt.Errorf("api.yaml line %d: provider %q must be a mapping block", lineNo, key)
			}
			currentProvider = key
			currentProviderIndent = indent
			if _, exists := cfg.Providers[currentProvider]; !exists {
				cfg.Providers[currentProvider] = ProviderConfig{}
			}
			continue
		}

		// Provider property key/value
		p := cfg.Providers[currentProvider]
		switch key {
		case "type":
			p.Type = val
		case "base_url":
			p.BaseURL = val
		case "api_key":
			p.APIKey = val
		case "api_key_env":
			p.APIKeyEnv = val
		case "model":
			p.Model = val
		case "max_context_tokens":
			if val != "" {
				n, err := strconv.Atoi(val)
				if err != nil {
					return nil, fmt.Errorf("api.yaml line %d: invalid max_context_tokens %q: %w", lineNo, val, err)
				}
				p.MaxContextTokens = n
			}
		case "input_per_mtok_usd":
			if val != "" {
				f, err := strconv.ParseFloat(val, 64)
				if err != nil {
					return nil, fmt.Errorf("api.yaml line %d: invalid input_per_mtok_usd %q: %w", lineNo, val, err)
				}
				p.InputPerMTokUSD = f
			}
		case "cached_input_per_mtok_usd":
			if val != "" {
				f, err := strconv.ParseFloat(val, 64)
				if err != nil {
					return nil, fmt.Errorf("api.yaml line %d: invalid cached_input_per_mtok_usd %q: %w", lineNo, val, err)
				}
				p.CachedInputPerMTokUSD = f
			}
		case "output_per_mtok_usd":
			if val != "" {
				f, err := strconv.ParseFloat(val, 64)
				if err != nil {
					return nil, fmt.Errorf("api.yaml line %d: invalid output_per_mtok_usd %q: %w", lineNo, val, err)
				}
				p.OutputPerMTokUSD = f
			}
		default:
			return nil, fmt.Errorf("api.yaml line %d: unknown provider field %q under %q", lineNo, key, currentProvider)
		}
		cfg.Providers[currentProvider] = p
	}

	return cfg, nil
}

// BuildProvider instantiates a ModelProvider from the named entry in api.yaml (or DefaultProvider if name is empty).
// If api_key is empty in api.yaml, it falls back to api_key_env or a conventional environment variable.
func (c *APIConfig) BuildProvider(name, modelOverride string) (ModelProvider, ProviderConfig, error) {
	if c == nil {
		return nil, ProviderConfig{}, fmt.Errorf("api config is nil")
	}
	target := strings.TrimSpace(name)
	if target == "" {
		target = strings.TrimSpace(c.DefaultProvider)
	}
	if target == "" {
		return nil, ProviderConfig{}, fmt.Errorf("no provider specified and default_provider is empty")
	}
	pc, ok := c.Providers[target]
	if !ok {
		return nil, ProviderConfig{}, fmt.Errorf("provider %q not found in api.yaml (available: %v)", target, c.ProviderNames())
	}

	if strings.TrimSpace(modelOverride) != "" {
		pc.Model = strings.TrimSpace(modelOverride)
	}
	if strings.TrimSpace(pc.Model) == "" {
		return nil, pc, fmt.Errorf("provider %q has empty model", target)
	}

	apiKey := resolveAPIKey(target, pc)
	if apiKey == "" {
		return nil, pc, fmt.Errorf("provider %q has empty api_key (set api_key in api.yaml or export %s)", target, defaultEnvName(target, pc))
	}

	prices := PriceSheet{
		ModelID:            pc.Model,
		InputPerMTokUSD:    pc.InputPerMTokUSD,
		CachedInputPerMTok: pc.CachedInputPerMTokUSD,
		OutputPerMTokUSD:   pc.OutputPerMTokUSD,
	}

	switch strings.ToLower(strings.TrimSpace(pc.Type)) {
	case "", "openai_compat", "openai", "deepseek":
		return NewOpenAICompatProvider(pc.BaseURL, apiKey, pc.Model, pc.MaxContextTokens, prices), pc, nil
	case "gemini":
		gp := NewGeminiProvider(apiKey, pc.Model, prices)
		if strings.TrimSpace(pc.BaseURL) != "" {
			gp.SetBaseURL(pc.BaseURL)
		}
		return gp, pc, nil
	default:
		return nil, pc, fmt.Errorf("unsupported provider type %q for %q (supported: openai_compat, gemini)", pc.Type, target)
	}
}

// ProviderNames returns configured provider names in deterministic sorted order.
func (c *APIConfig) ProviderNames() []string {
	names := make([]string, 0, len(c.Providers))
	for k := range c.Providers {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func resolveAPIKey(name string, pc ProviderConfig) string {
	if k := strings.TrimSpace(pc.APIKey); k != "" {
		return k
	}
	if envName := strings.TrimSpace(pc.APIKeyEnv); envName != "" {
		if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
			return v
		}
	}
	return strings.TrimSpace(os.Getenv(defaultEnvName(name, pc)))
}

func defaultEnvName(name string, pc ProviderConfig) string {
	if envName := strings.TrimSpace(pc.APIKeyEnv); envName != "" {
		return envName
	}
	lowerName := strings.ToLower(name)
	switch {
	case strings.Contains(lowerName, "deepseek"):
		return "DEEPSEEK_API_KEY"
	case strings.ToLower(pc.Type) == "gemini" || strings.Contains(lowerName, "gemini"):
		return "GEMINI_API_KEY"
	default:
		return "OPENAI_API_KEY"
	}
}

func leadingWhitespace(s string) string {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return s[:i]
}

func countLeadingSpaces(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
}

// stripYAMLComment removes unquoted '#' comments while preserving '#' inside single or double quotes.
func stripYAMLComment(line string) string {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble && ch == '\\' {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if ch == '#' && !inSingle && !inDouble {
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				return line[:i]
			}
		}
	}
	return line
}

func unquoteYAMLScalar(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		u, err := strconv.Unquote(s)
		if err != nil {
			return "", fmt.Errorf("invalid double-quoted string %s: %w", s, err)
		}
		return u, nil
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
	}
	return s, nil
}
