package adapter

import (
	"context"
	"errors"
	"time"

	"evertrace/core/security"
)

type PlanBudgetTracker struct {
	remainingItems        int
	remainingBytes        int64
	trackBytes            bool
	deadline              time.Time
	budgetErr             error
	PreserveContextCancel bool
	hadItemCap            bool
	hadByteCap            bool
}

func NewPlanBudgetTracker(
	budget *PlanBudget,
	defaultItems int,
	defaultBytes int64,
	budgetErr error,
) PlanBudgetTracker {
	if budgetErr == nil {
		budgetErr = ErrInventoryBudget
	}
	t := PlanBudgetTracker{
		remainingItems: defaultItems,
		remainingBytes: defaultBytes,
		trackBytes:     defaultBytes > 0,
		budgetErr:      budgetErr,
	}
	if budget != nil {
		if budget.MaxItems > 0 {
			t.remainingItems = budget.MaxItems
			t.hadItemCap = true
		}
		if budget.MaxBytes > 0 {
			t.remainingBytes = budget.MaxBytes
			t.trackBytes = true
			t.hadByteCap = true
		}
		t.deadline = budget.Deadline
	}
	return t
}

func (b *PlanBudgetTracker) RemainingItems() int { return b.remainingItems }

func (b *PlanBudgetTracker) RemainingBytes() int64 { return b.remainingBytes }

func (b *PlanBudgetTracker) Deadline() time.Time { return b.deadline }

func (b *PlanBudgetTracker) WithDeadline(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !b.deadline.IsZero() {
		return context.WithDeadline(ctx, b.deadline)
	}
	return ctx, func() {}
}

func (b *PlanBudgetTracker) CheckTime(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		if b.PreserveContextCancel && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return ctx.Err()
		}
		return b.budgetErr
	}
	if !b.deadline.IsZero() && !time.Now().Before(b.deadline) {
		return b.budgetErr
	}
	return nil
}

func (b *PlanBudgetTracker) ConsumeItem(ctx context.Context) error {
	if err := b.CheckTime(ctx); err != nil {
		return err
	}
	if b.remainingItems <= 0 {
		return b.budgetErr
	}
	b.remainingItems--
	return nil
}

func (b *PlanBudgetTracker) ConsumeBytes(n int64) error {
	if !b.trackBytes {
		return nil
	}
	if n < 0 || n > b.remainingBytes {
		return b.budgetErr
	}
	b.remainingBytes -= n
	return nil
}

func (b *PlanBudgetTracker) WriteBack(budget *PlanBudget) {
	if budget == nil {
		return
	}
	if b.hadItemCap {
		budget.MaxItems = b.remainingItems
	}
	if b.hadByteCap {
		budget.MaxBytes = b.remainingBytes
	}
}

type ConfinedWalkOptions struct {
	PageSize  int
	Include   func(parentRel, name string) bool
	OnListErr func(err error) error
}

func WalkConfinedDir(
	ctx context.Context,
	root *security.ConfinedRoot,
	budget *PlanBudgetTracker,
	opts ConfinedWalkOptions,
	visit func(childRel string, depth int, entry security.DirectoryEntry) (descend bool, err error),
) error {
	pageSize := opts.PageSize
	if pageSize <= 0 {
		pageSize = 256
	}
	type walkFrame struct {
		rel   string
		depth int
	}
	stack := []walkFrame{{rel: "", depth: 0}}

	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		var include func(string) bool
		if opts.Include != nil {
			parentRel := cur.rel
			include = func(name string) bool { return opts.Include(parentRel, name) }
		}

		var childDirs []string
		after := ""
		for {
			if err := budget.CheckTime(ctx); err != nil {
				return err
			}
			winLimit := min(pageSize, max(1, budget.RemainingItems()))
			entries, hasMore, err := root.ListDirectoryWindow(ctx, cur.rel, after, winLimit, include)
			if err != nil {
				if opts.OnListErr != nil {
					return opts.OnListErr(err)
				}
				return err
			}
			for _, e := range entries {
				if err := budget.ConsumeItem(ctx); err != nil {
					return err
				}
				childRel := e.Name
				if cur.rel != "" {
					childRel = cur.rel + "/" + e.Name
				}
				descend, err := visit(childRel, cur.depth, e)
				if err != nil {
					return err
				}
				if descend {
					childDirs = append(childDirs, childRel)
				}
			}
			if !hasMore || len(entries) == 0 {
				break
			}
			after = entries[len(entries)-1].Name
		}

		for i := len(childDirs) - 1; i >= 0; i-- {
			stack = append(stack, walkFrame{rel: childDirs[i], depth: cur.depth + 1})
		}
	}
	return nil
}
