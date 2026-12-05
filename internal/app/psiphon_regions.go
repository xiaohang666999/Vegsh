package app

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// psiphonRegionsFile is the cached egress-region list (psiphon-regions.json in
// the app dir). It survives between runs so the dropdown shows the latest known
// set even before the first connect of a session.
type psiphonRegionsFile struct {
	At      time.Time `json:"at"`
	Regions []string  `json:"regions"`
}

func psiphonRegionsPath() string {
	dir, err := appDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "psiphon-regions.json")
}

// savePsiphonRegions normalises (trim, upper-case, 2-letter, dedupe, sort) and
// writes the cache. Best effort: it runs on the notice-reader goroutine and
// must never disturb the connect path. An unchanged list keeps the old file so
// the recorded timestamp stays "when the set last changed".
func savePsiphonRegions(regions []string) {
	p := psiphonRegionsPath()
	if p == "" {
		return
	}
	seen := map[string]bool{}
	var out []string
	for _, r := range regions {
		r = strings.ToUpper(strings.TrimSpace(r))
		if len(r) != 2 || seen[r] {
			continue
		}
		seen[r] = true
		out = append(out, r)
	}
	if len(out) == 0 {
		return
	}
	sort.Strings(out)
	if old := loadPsiphonRegions(); len(old) == len(out) {
		same := true
		for i := range out {
			if old[i] != out[i] {
				same = false
				break
			}
		}
		if same {
			return
		}
	}
	b, err := json.MarshalIndent(psiphonRegionsFile{At: time.Now(), Regions: out}, "", "  ")
	if err != nil {
		return
	}
	// Atomic replace: the GUI and the connect path read this file concurrently.
	tmp := p + ".tmp"
	if os.WriteFile(tmp, b, 0o644) != nil {
		return
	}
	if os.Rename(tmp, p) != nil {
		_ = os.Remove(tmp)
	}
}

// loadPsiphonRegions reads the cached list; nil when absent or unreadable.
func loadPsiphonRegions() []string {
	p := psiphonRegionsPath()
	if p == "" {
		return nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var f psiphonRegionsFile
	if json.Unmarshal(b, &f) != nil {
		return nil
	}
	return f.Regions
}

// guardPsiphonRegion drops a saved region the latest server list no longer
// offers: Psiphon would silently ignore it anyway, so say so once and fall back
// to automatic. An empty cache (first run / offline) never overrides the pick.
func guardPsiphonRegion(label, region string) string {
	region = strings.ToUpper(strings.TrimSpace(region))
	if region == "" {
		return ""
	}
	regions := loadPsiphonRegions()
	if len(regions) == 0 {
		return region
	}
	for _, r := range regions {
		if r == region {
			return region
		}
	}
	stageMsg(fmt.Sprintf("[%s] 出口地区 %s 已不在 Psiphon 最新地区列表中，本次改用自动选择", label, region))
	return ""
}

// psiphonDataStoreRegionRE matches the plaintext region fields inside Psiphon's
// bolt datastore: server entries are stored as JSON values ("region":"US").
var psiphonDataStoreRegionRE = regexp.MustCompile(`"region"\s*:\s*"([A-Za-z]{2})"`)

// refreshPsiphonRegionsFromDataStore rebuilds the region cache from Psiphon's
// own server-list datastore. The AvailableEgressRegions notice fires before
// the server list finishes downloading (and arrives empty in current builds),
// so notices alone never fill the list; the datastore holds every discovered
// server's region in plaintext once the list is loaded. Best effort: a locked
// or absent file simply keeps the previous cache.
func refreshPsiphonRegionsFromDataStore(dataDir string) {
	if dataDir == "" {
		return
	}
	matches, _ := filepath.Glob(filepath.Join(dataDir, "*", "datastore", "psiphon.boltdb"))
	var regions []string
	for _, m := range matches {
		b, err := os.ReadFile(m)
		if err != nil {
			continue
		}
		for _, hit := range psiphonDataStoreRegionRE.FindAllSubmatch(b, -1) {
			regions = append(regions, string(hit[1]))
		}
	}
	if len(regions) > 0 {
		savePsiphonRegions(regions)
	}
}
