package manifests

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
)

// B1 was frozen from the tool catalog and domain descriptions before the formal cases.
const B1FrozenAt = "2026-12-06T12:11:05+08:00"
const B1Hash = "38cfaa3ac4b0b82eff45953d07584936f87cb9c331a5e22bd2fa3f0ae1bbc4c1"

//go:embed b1.json
var b1Mapping []byte

func B1Tools() (map[string][]string, error) {
	// Permit Windows checkout line endings while preserving the frozen logical content.
	var canonical []byte
	for _, b := range b1Mapping {
		if b != '\r' {
			canonical = append(canonical, b)
		}
	}
	if fmt.Sprintf("%x", sha256.Sum256(canonical)) != B1Hash {
		return nil, fmt.Errorf("B1 mapping differs from the frozen hash")
	}
	var mapping map[string][]string
	err := json.Unmarshal(canonical, &mapping)
	return mapping, err
}
