package main

import (
	"testing"
	"time"
)

func FuzzBuildBeatURLAndSlug(f *testing.F) {
	f.Add("http://[fd7a:eb7a::1]:8080", "nightly-zfs", 0, int64(1200))
	f.Add("http://[fd7a:eb7a::1]:8080", "../evil", 1, int64(-1))
	f.Add("https://example.com\r\nX-Inject: 1", "ok_job.1", 255, int64(0))
	f.Add("", "", 0, int64(0))

	f.Fuzz(func(t *testing.T, endpoint, slug string, exitCode int, durMs int64) {
		_ = isSafeSlug(slug)
		_ = hasControlOrNewline(endpoint)
		_, _ = buildBeatURLWithSchedule(endpoint, slug, exitCode, durMs, time.Hour, 10*time.Minute)
		_, _ = buildCheckURL(endpoint)
	})
}
