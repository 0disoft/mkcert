package app

import (
	"fmt"
	"testing"
	"time"
)

func TestWatchQueueChanges(t *testing.T) {
	s, a := snapshotFixture(t, 3)
	now := time.Now().UTC()
	c := managedCommand{allProjects: true, interval: time.Hour}
	q := watchScheduler{}
	if _, err := q.sync(a, &c, now); err != nil {
		t.Fatal(err)
	}
	ids := q.due(now)
	if len(ids) != 3 || ids[0] != "p0" {
		t.Fatal(ids)
	}
	for _, id := range ids {
		slot := q.slots[id]
		slot.reschedule(&watchResult{}, now, c.interval)
		if slot.next.Before(now.Add(c.interval-30*time.Second)) || slot.next.After(now.Add(c.interval)) {
			t.Fatal(slot.next)
		}
		q.enqueue(slot)
	}
	if len(q.due(now)) != 0 {
		t.Fatal("unexpected immediate check")
	}
	if _, err := q.index.load(s, false); err != nil {
		t.Fatal(err)
	}
	delete(a.Projects, "p2")
	slot := a.LookupProject("p1")
	slot.Revision++
	a.SetProject(slot)
	a.Revision++
	if err := s.saveChanges(&a, "p1", "p2"); err != nil {
		t.Fatal(err)
	}
	current, err := q.index.load(s, false)
	if err != nil || current.Revision != a.Revision {
		t.Fatal("stale cache", err)
	}
	removed, err := q.sync(current, &c, now)
	if err != nil || len(removed) != 1 || removed[0] != "p2" {
		t.Fatal(removed, err)
	}
	if ids := q.due(now); len(ids) != 1 || ids[0] != "p1" {
		t.Fatal(ids)
	}
}

func BenchmarkWatchSchedule(b *testing.B) {
	for _, n := range []int{10, 100, 1000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			s, a := snapshotFixture(b, n)
			now := time.Now().UTC()
			c := managedCommand{allProjects: true, interval: time.Hour}
			q := watchScheduler{}
			if _, err := q.sync(a, &c, now); err != nil {
				b.Fatal(err)
			}
			for _, id := range q.due(now) {
				slot := q.slots[id]
				slot.next = now.Add(time.Hour)
				q.enqueue(slot)
			}
			b.Run("idle", func(b *testing.B) {
				for b.Loop() {
					if _, err := q.sync(a, &c, now); err != nil || len(q.due(now)) != 0 {
						b.Fatal(err)
					}
				}
			})
			for _, cached := range []bool{false, true} {
				b.Run(map[bool]string{false: "reload", true: "cached"}[cached], func(b *testing.B) {
					if _, err := q.index.load(s, true); err != nil {
						b.Fatal(err)
					}
					for b.Loop() {
						for id := range a.ProjectRefs {
							if cached {
								state, err := q.index.load(s, false)
								if err != nil {
									b.Fatal(err)
								}
								if _, err = s.materialize(state, id); err != nil {
									b.Fatal(err)
								}
							} else if _, err := s.loadProjects(id); err != nil {
								b.Fatal(err)
							}
						}
					}
				})
			}
		})
	}
}
