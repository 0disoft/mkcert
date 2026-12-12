package app

import (
	"container/heap"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"sync"
	"time"

	"filippo.io/mkcert/internal/managed"
)

// authority.json is published by atomic replacement. The cache is only used
// for observations. Reservations and commits still reload under publish.lock.
type watchIndex struct {
	mu    sync.Mutex
	file  os.FileInfo
	state managed.Authority
}

func (idx *watchIndex) load(s managedStore, force bool) (managed.Authority, error) {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	info, err := os.Lstat(filepath.Join(s.dir, "authority.json"))
	if err != nil {
		return managed.Authority{}, err
	}
	if !force && idx.file != nil && os.SameFile(info, idx.file) && info.Size() == idx.file.Size() && info.ModTime().Equal(idx.file.ModTime()) {
		return idx.state, nil
	}
	a, err := s.loadIndex()
	if err != nil {
		return a, err
	}
	idx.file, idx.state = info, a
	return a, nil
}

type watchQueue []*watchSchedule

func (q watchQueue) Len() int { return len(q) }
func (q watchQueue) Less(i, j int) bool {
	if q[i].next.Equal(q[j].next) {
		return q[i].id < q[j].id
	}
	return q[i].next.Before(q[j].next)
}
func (q watchQueue) Swap(i, j int) { q[i], q[j] = q[j], q[i]; q[i].pos = i; q[j].pos = j }
func (q *watchQueue) Push(x any) {
	slot := x.(*watchSchedule)
	slot.pos = len(*q)
	*q = append(*q, slot)
}
func (q *watchQueue) Pop() any {
	n := len(*q) - 1
	slot := (*q)[n]
	(*q)[n] = nil
	*q = (*q)[:n]
	slot.pos = -1
	return slot
}

type watchScheduler struct {
	index    watchIndex
	slots    map[string]*watchSchedule
	queue    watchQueue
	revision uint64
	syncAt   time.Time
	claims   *resourceIndex
	journal  *watchJournal
}

func (q *watchScheduler) sync(a managed.Authority, c *managedCommand, now time.Time) ([]string, error) {
	initial := q.slots == nil
	if initial {
		q.slots = map[string]*watchSchedule{}
		q.claims = newResourceIndex(a)
	}
	if now.Before(q.syncAt) && q.revision == a.Revision {
		return nil, nil
	}
	if !c.allProjects {
		if c.project == "" && len(a.ProjectRefs) == 1 {
			for id := range a.ProjectRefs {
				c.project = id
			}
		}
		if c.project == "" || a.ProjectRefs[c.project] == "" {
			return nil, fmt.Errorf("%w: select a registered --project or --all", errWatchScope)
		}
	}
	var removed []string
	if initial && c.allProjects && q.journal != nil {
		for id := range q.journal.Projects {
			if a.ProjectRefs[id] == "" {
				removed = append(removed, id)
			}
		}
	}
	for id, slot := range q.slots {
		if a.ProjectRefs[id] == "" {
			heap.Remove(&q.queue, slot.pos)
			delete(q.slots, id)
			removed = append(removed, id)
		}
	}
	for id := range q.claims.entries {
		if a.ProjectRefs[id] == "" {
			delete(q.claims.entries, id)
		}
	}
	for id, hash := range a.ProjectRefs {
		if !c.allProjects && id != c.project {
			continue
		}
		slot := q.slots[id]
		if slot == nil {
			slot = &watchSchedule{id: id, ref: hash}
			if q.journal != nil {
				q.journal.restore(slot, *c)
			}
			q.slots[id] = slot
			heap.Push(&q.queue, slot)
		} else if slot.ref != hash {
			slot.ref, slot.next, slot.failures = hash, time.Time{}, 0
			heap.Fix(&q.queue, slot.pos)
		}
	}
	q.syncAt = now.Add(min(c.interval, 5*time.Minute))
	q.revision = a.Revision
	return removed, nil
}

func (q *watchScheduler) due(now time.Time) []string {
	var ids []string
	for len(q.queue) > 0 && !q.queue[0].next.After(now) {
		ids = append(ids, heap.Pop(&q.queue).(*watchSchedule).id)
	}
	return ids
}

func (q *watchScheduler) deadline() time.Time {
	if len(q.queue) > 0 && q.queue[0].next.Before(q.syncAt) {
		return q.queue[0].next
	}
	return q.syncAt
}

func (slot *watchSchedule) reschedule(row *watchResult, now time.Time, interval time.Duration) {
	if row.ref != "" {
		slot.ref = row.ref
	}
	if row.failed {
		slot.failures++
		slot.next = now.Add(min(interval, retryDelay(slot.failures)))
		return
	}
	slot.failures = 0
	// Spread periodic checks without ever delaying a renewal or approval deadline.
	h := fnv.New32a()
	h.Write([]byte(slot.id))
	jitter := min(interval/20, 30*time.Second) * time.Duration(h.Sum32()%32) / 32
	slot.next = now.Add(interval - jitter)
	if !row.due.IsZero() && row.due.Before(slot.next) {
		slot.next = row.due
	}
}

func (q *watchScheduler) enqueue(slot *watchSchedule) {
	if slot.pos < 0 {
		heap.Push(&q.queue, slot)
	} else {
		heap.Fix(&q.queue, slot.pos)
	}
}
