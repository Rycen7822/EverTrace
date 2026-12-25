package governance

import (
	"sync"
	"testing"

	"evertrace/internal/config"
)

func TestReviewServiceLiveConfigSnapshotAndConcurrency(t *testing.T) {
	initHash := revTestHash(0x10)
	initGP := config.GlobalPromotionConfig{
		Atom:           config.PromotionSemiAuto,
		Procedure:      config.PromotionManual,
		CoreMembership: config.PromotionManual,
	}
	env := newRevTestEnv(
		t,
		WithReviewConfigHash(initHash),
		WithReviewGlobalPromotion(initGP),
	)

	// 1. Before UpdateLiveConfig, live getters fall back to immutable startup values.
	if got := env.svc.liveConfigHash(); got != initHash {
		t.Fatalf("initial liveConfigHash = %x, want %x", got, initHash)
	}
	if got := env.svc.liveGlobalPromotion(); got != initGP {
		t.Fatalf("initial liveGlobalPromotion = %+v, want %+v", got, initGP)
	}

	// 2. UpdateLiveConfig atomically updates live snapshots WITHOUT mutating
	// startup fields (keeping concurrent reads of startup fields race-free).
	nextHash := revTestHash(0x22)
	nextGP := config.GlobalPromotionConfig{
		Atom:           config.PromotionFullAuto,
		Procedure:      config.PromotionSemiAuto,
		CoreMembership: config.PromotionFullAuto,
	}
	env.svc.UpdateLiveConfig(nextHash, nextGP)

	if got := env.svc.LiveConfigHash(); got != nextHash {
		t.Fatalf("updated LiveConfigHash = %x, want %x", got, nextHash)
	}
	if got := env.svc.LiveGlobalPromotion(); got != nextGP {
		t.Fatalf("updated LiveGlobalPromotion = %+v, want %+v", got, nextGP)
	}
	if env.svc.configHash != initHash || env.svc.globalPromotion != initGP {
		t.Fatalf("UpdateLiveConfig mutated immutable startup fields")
	}

	// 3. Concurrent UpdateLiveConfig + live/startup reads must be 100% -race clean.
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			gp := initGP
			if i%2 == 1 {
				gp = nextGP
			}
			env.svc.UpdateLiveConfig(revTestHash(byte(i)), gp)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_ = env.svc.LiveConfigHash()
			_ = env.svc.LiveGlobalPromotion()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			if env.svc.configHash != initHash || env.svc.globalPromotion != initGP {
				t.Errorf("startup field unexpectedly changed")
				return
			}
		}
	}()
	wg.Wait()
}
