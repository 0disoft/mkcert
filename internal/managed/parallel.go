package managed

import (
	"context"
	"sync"
)

// Workers own distinct result indices. Wait for started jobs even on cancellation.
func ParallelJobs(ctx context.Context, count, parallel int, check func(int)) {
	jobs := make(chan int)
	var workers sync.WaitGroup
	for range min(count, max(parallel, 1)) {
		workers.Go(func() {
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				check(i)
			}
		})
	}
	defer func() {
		close(jobs)
		workers.Wait()
	}()
	for i := range count {
		select {
		case jobs <- i:
		case <-ctx.Done():
			return
		}
	}
}
