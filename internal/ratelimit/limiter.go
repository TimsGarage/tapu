package ratelimit

import (
	"sync"
	"time"
)

type entry struct {
	windowStarted time.Time
	attempts      int
	lastSeen      time.Time
}

type Limiter struct {
	mutex         sync.Mutex
	maxAttempts   int
	window        time.Duration
	maxEntries    int
	entries       map[string]entry
	lastCleanupAt time.Time
}

func New(maxAttempts int, window time.Duration) *Limiter {
	return &Limiter{
		maxAttempts:   maxAttempts,
		window:        window,
		maxEntries:    100_000,
		entries:       make(map[string]entry),
		lastCleanupAt: time.Now(),
	}
}

// NewWithMaxEntries allows callers to tune the entry cap for
// constrained environments.
func NewWithMaxEntries(
	maxAttempts int,
	window time.Duration,
	maxEntries int,
) *Limiter {
	limiter := New(maxAttempts, window)
	if maxEntries > 0 {
		limiter.maxEntries = maxEntries
	}
	return limiter
}

func (l *Limiter) Allow(keys ...string) bool {
	now := time.Now()

	l.mutex.Lock()
	defer l.mutex.Unlock()

	l.cleanup(now)

	for _, key := range keys {
		current := l.entries[key]

		if current.windowStarted.IsZero() ||
			now.Sub(current.windowStarted) >= l.window {
			continue
		}

		if current.attempts >= l.maxAttempts {
			return false
		}
	}

	for _, key := range keys {
		current := l.entries[key]

		if current.windowStarted.IsZero() ||
			now.Sub(current.windowStarted) >= l.window {
			current = entry{
				windowStarted: now,
			}
		}

		current.attempts++
		current.lastSeen = now

		// Bound the map size to prevent unbounded memory growth
		// from attackers spraying unique keys. When the cap is
		// reached, evict expired entries first; if still full,
		// reject the request.
		if len(l.entries) >= l.maxEntries {
			l.evictExpiredLocked(now)
		}

		if _, exists := l.entries[key]; !exists &&
			len(l.entries) >= l.maxEntries {
			return false
		}

		l.entries[key] = current
	}

	return true
}

// evictExpiredLocked removes entries whose window has fully
// elapsed. Caller must hold the mutex.
func (l *Limiter) evictExpiredLocked(now time.Time) {
	for key, current := range l.entries {
		if now.Sub(current.lastSeen) >= 2*l.window {
			delete(l.entries, key)
		}
	}
}

func (l *Limiter) Reset(keys ...string) {
	l.mutex.Lock()
	defer l.mutex.Unlock()

	for _, key := range keys {
		delete(l.entries, key)
	}
}

func (l *Limiter) cleanup(now time.Time) {
	if now.Sub(l.lastCleanupAt) < l.window {
		return
	}

	l.evictExpiredLocked(now)
	l.lastCleanupAt = now
}
