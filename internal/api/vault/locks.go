package vault

import "sync"

// keyedMutex is a set of mutexes by key, freed when unused. It serialises
// uploads of one attachment so the "already uploaded" check and the write
// cannot interleave. One process owns the SQLite database, so an in-process
// lock covers every writer. (Same idea as the sends module's lock; modules
// do not import each other's internals.)
type keyedMutex struct {
	mu sync.Mutex
	m  map[string]*kmEntry
}

type kmEntry struct {
	mu   sync.Mutex
	refs int
}

func (k *keyedMutex) lock(key string) (unlock func()) {
	k.mu.Lock()
	if k.m == nil {
		k.m = map[string]*kmEntry{}
	}
	e := k.m[key]
	if e == nil {
		e = &kmEntry{}
		k.m[key] = e
	}
	e.refs++
	k.mu.Unlock()
	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		k.mu.Lock()
		e.refs--
		if e.refs == 0 {
			delete(k.m, key)
		}
		k.mu.Unlock()
	}
}
