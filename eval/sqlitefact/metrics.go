package sqlitefact

import (
	"os"
	"sync/atomic"
)

// StorageMetricsSnapshot reports structured storage I/O counters used by HYP-04.
type StorageMetricsSnapshot struct {
	BackendClass         string `json:"backend_class"` // "sqlite_embedded" | "none"
	InitOpenCount        int64  `json:"init_open_count"`
	ReadQueryCount       int64  `json:"read_query_count"`
	WriteTxCount         int64  `json:"write_tx_count"`
	AuthoritySyncTxCount int64  `json:"authority_sync_tx_count"`
	FactMutationTxCount  int64  `json:"fact_mutation_tx_count"`
	ArtifactTxCount      int64  `json:"artifact_tx_count"`
	TotalOps             int64  `json:"total_ops"`
	InitialDiskBytes     int64  `json:"initial_disk_bytes"`
	CurrentDiskBytes     int64  `json:"current_disk_bytes"`
	DiskBytesDelta       int64  `json:"disk_bytes_delta"`
}

// storageCounters holds lock-free storage operation counters for one store.
type storageCounters struct {
	initOpen        atomic.Int64
	readQuery       atomic.Int64
	writeTx         atomic.Int64
	authoritySyncTx atomic.Int64
	factMutationTx  atomic.Int64
	artifactTx      atomic.Int64
	initialDisk     atomic.Int64
}

func (c *storageCounters) recordInitOpen()        { c.initOpen.Add(1) }
func (c *storageCounters) recordReadQuery()       { c.readQuery.Add(1) }
func (c *storageCounters) recordAuthoritySyncTx() { c.writeTx.Add(1); c.authoritySyncTx.Add(1) }
func (c *storageCounters) recordFactMutationTx()  { c.writeTx.Add(1); c.factMutationTx.Add(1) }
func (c *storageCounters) recordArtifactTx()      { c.writeTx.Add(1); c.artifactTx.Add(1) }

func (c *storageCounters) snapshot(dbPath string) StorageMetricsSnapshot {
	initial := c.initialDisk.Load()
	current := measureDiskBytes(dbPath)
	delta := current - initial
	if delta < 0 {
		delta = 0
	}
	snapshot := StorageMetricsSnapshot{
		BackendClass:         "sqlite_embedded",
		InitOpenCount:        c.initOpen.Load(),
		ReadQueryCount:       c.readQuery.Load(),
		WriteTxCount:         c.writeTx.Load(),
		AuthoritySyncTxCount: c.authoritySyncTx.Load(),
		FactMutationTxCount:  c.factMutationTx.Load(),
		ArtifactTxCount:      c.artifactTx.Load(),
		InitialDiskBytes:     initial,
		CurrentDiskBytes:     current,
		DiskBytesDelta:       delta,
	}
	snapshot.TotalOps = snapshot.InitOpenCount + snapshot.ReadQueryCount + snapshot.WriteTxCount
	return snapshot
}

// measureDiskBytes sums facts.sqlite, facts.sqlite-wal, and facts.sqlite-shm.
func measureDiskBytes(dbPath string) int64 {
	var total int64
	for _, path := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		total += info.Size()
	}
	return total
}
