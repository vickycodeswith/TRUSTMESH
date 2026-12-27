package security

import (
	"sync"
	"time"
)

type bucket struct {
	tokens   float64
	lastSeen time.Time
}

// RateLimiter implements a memory-bounded per-key token bucket rate limiter.
type RateLimiter struct {
	mu         sync.Mutex
	rate       float64 // tokens per second
	burst      float64
	maxEntries int
	buckets    map[string]*bucket
	nowFn      func() time.Time
}

// NewRateLimiter creates a token-bucket rate limiter capped at maxEntries keys.
func NewRateLimiter(rps float64, burst int, maxEntries int) *RateLimiter {
	if rps <= 0 {
		rps = 10
	}
	if burst <= 0 {
		burst = 20
	}
	if maxEntries <= 0 {
		maxEntries = 4096
	}
	return &RateLimiter{
		rate:       rps,
		burst:      float64(burst),
		maxEntries: maxEntries,
		buckets:    make(map[string]*bucket),
		nowFn:      func() time.Time { return time.Now() },
	}
}

// Allow consumes one token for key and reports whether the request is permitted.
func (rl *RateLimiter) Allow(key string) bool {
	if key == "" {
		key = "anonymous"
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.nowFn()
	b, ok := rl.buckets[key]
	if !ok {
		if len(rl.buckets) >= rl.maxEntries {
			rl.evictOldest(now)
		}
		b = &bucket{
			tokens:   rl.burst,
			lastSeen: now,
		}
		rl.buckets[key] = b
	} else {
		elapsed := now.Sub(b.lastSeen).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * rl.rate
			if b.tokens > rl.burst {
				b.tokens = rl.burst
			}
			b.lastSeen = now
		}
	}

	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func (rl *RateLimiter) evictOldest(now time.Time) {
	var oldestKey string
	var oldestTime time.Time
	cutoff := now.Add(-5 * time.Minute)
	for k, v := range rl.buckets {
		if v.lastSeen.Before(cutoff) {
			delete(rl.buckets, k)
			continue
		}
		if oldestKey == "" || v.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = v.lastSeen
		}
	}
	if len(rl.buckets) >= rl.maxEntries && oldestKey != "" {
		delete(rl.buckets, oldestKey)
	}
}
