package gate

import "container/list"

// lru is a map with a recency order: get and add move a key to the front,
// oldest returns the least recently used one. Not safe for concurrent use.
type lru[K comparable, V any] struct {
	m map[K]*list.Element
	l *list.List
}

type lruItem[K comparable, V any] struct {
	key K
	val V
}

func newLRU[K comparable, V any]() *lru[K, V] {
	return &lru[K, V]{m: make(map[K]*list.Element), l: list.New()}
}

func (c *lru[K, V]) len() int { return len(c.m) }

// get returns the value and marks the key as most recently used.
func (c *lru[K, V]) get(k K) (V, bool) {
	e, ok := c.m[k]
	if !ok {
		var zero V
		return zero, false
	}
	c.l.MoveToFront(e)
	return e.Value.(*lruItem[K, V]).val, true
}

// add inserts a new key as most recently used (the key must not exist).
func (c *lru[K, V]) add(k K, v V) {
	c.m[k] = c.l.PushFront(&lruItem[K, V]{key: k, val: v})
}

// oldest returns the least recently used entry.
func (c *lru[K, V]) oldest() (K, V, bool) {
	e := c.l.Back()
	if e == nil {
		var k K
		var v V
		return k, v, false
	}
	it := e.Value.(*lruItem[K, V])
	return it.key, it.val, true
}

func (c *lru[K, V]) remove(k K) {
	if e, ok := c.m[k]; ok {
		c.l.Remove(e)
		delete(c.m, k)
	}
}

// each calls fn for every entry from least to most recently used; fn may
// remove the visited key.
func (c *lru[K, V]) each(fn func(K, V)) {
	for e := c.l.Back(); e != nil; {
		prev := e.Prev()
		it := e.Value.(*lruItem[K, V])
		fn(it.key, it.val)
		e = prev
	}
}
