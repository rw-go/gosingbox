//go:build linux && !with_low_memory

package shadowaead_2022

import N "github.com/sagernet/sing/common/network"

func (c *clientConn) CreateVectorisedReadWaiter() (N.VectorisedReadWaiter, bool) {
	if c.reader == nil || !c.fullRecords() || c.readWaitOptions.BatchSize < 2 {
		return nil, false
	}
	return c.reader.NewRecordBatch()
}
