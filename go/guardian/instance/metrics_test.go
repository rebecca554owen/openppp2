package instance

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStatsJSONPathFromArgs(t *testing.T) {
	got := statsJSONPathFromArgs([]string{"--tun=ppp", "--stats-json=/var/log/a.jsonl"})
	if got != "/var/log/a.jsonl" {
		t.Fatalf("path = %q", got)
	}
	if got := statsJSONPathFromArgs([]string{"--stats-json=stdout"}); got != "" {
		t.Fatalf("stdout should be ignored, got %q", got)
	}
}

func TestReadLastStatsLine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "stats.jsonl")
	data := `{"type":"ppp-stats","runtime":{"phase":"connected","mux_active_links":12,"mux_receiver_ordering":"flow_v2","mux_fallback_reason":"","traffic":{"rx_bytes":2048,"tx_bytes":4096}}}` + "\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	line, err := readLastStatsLine(path)
	if err != nil || line == nil {
		t.Fatalf("readLastStatsLine() = %v, %v", line, err)
	}
	if line.Runtime.Phase != "connected" || line.Runtime.MuxActiveLinks != 12 || line.Runtime.Traffic.RxBytes != 2048 {
		t.Fatalf("unexpected parsed line: %+v", line.Runtime)
	}
	if got := formatByteRate(1536); got != "1.50 KB/s" {
		t.Fatalf("formatByteRate = %q", got)
	}
}
