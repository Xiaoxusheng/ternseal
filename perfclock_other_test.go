//go:build !windows

package tern

import "time"

func performanceClock() func() time.Duration {
	start := time.Now()
	return func() time.Duration { return time.Since(start) }
}
