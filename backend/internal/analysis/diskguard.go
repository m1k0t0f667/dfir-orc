package analysis

import (
	"fmt"
	"syscall"
)

// freeBytes returns the space available to unprivileged writers on the
// filesystem holding path.
func freeBytes(path string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}

// ErrLowDisk is returned when an analysis stops to protect the database:
// PostgreSQL crashes (PANIC) when its disk fills up.
type ErrLowDisk struct {
	Free, Min uint64
}

func (e *ErrLowDisk) Error() string {
	return fmt.Sprintf("espace disque insuffisant : %.1f Go libres, minimum %.1f Go (MIN_FREE_GB) — libérez de la place puis relancez l'analyse",
		float64(e.Free)/(1<<30), float64(e.Min)/(1<<30))
}

// checkDisk fails when free space under path is below min (0 disables).
func checkDisk(path string, min uint64) error {
	if min == 0 {
		return nil
	}
	free, err := freeBytes(path)
	if err != nil {
		return nil // cannot tell: do not block analyses
	}
	if free < min {
		return &ErrLowDisk{Free: free, Min: min}
	}
	return nil
}
