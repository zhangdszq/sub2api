package service

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

type AccessEvent struct {
	ID             string              `json:"id,omitempty"`
	Time           time.Time           `json:"time"`
	IP             string              `json:"ip"`
	Status         int                 `json:"status"`
	Upstream       int                 `json:"upstream"`
	Platform       string              `json:"platform"`
	Category       string              `json:"category"`
	Model          string              `json:"model"`
	Route          string              `json:"route"`
	RequestID      string              `json:"requestId"`
	LocalRejection *AccessErrorMessage `json:"localRejection,omitempty"`
	Blockable      bool                `json:"blockable"`
}

type AccessFilter struct {
	IP, Category, Platform string
	Page, Status           int
}

type AccessReport struct {
	Events  []AccessEvent        `json:"events"`
	Counts  map[string]int       `json:"counts"`
	Blocked map[string]time.Time `json:"blocked"`
	Dropped uint64               `json:"dropped"`
}

type AccessRepository interface {
	AccessError(context.Context, int64) (*AccessEvent, *OpsErrorLogDetail, error)
	InsertAccessEvents(context.Context, []AccessEvent) error
	PruneAccessEvents(context.Context) error
	AccessReport(context.Context, AccessFilter) (*AccessReport, error)
	BlockedIPs(context.Context) (map[string]time.Time, error)
	SetIPBlocked(context.Context, string, bool) error
}

type AccessRisk struct {
	repo    AccessRepository
	queue   chan AccessEvent
	dropped atomic.Uint64
	blocked atomic.Pointer[map[string]*atomic.Int64]
	mu      sync.Mutex
}

func (s *OpsService) AccessRisk() *AccessRisk {
	if s == nil {
		return nil
	}
	return s.accessRisk
}

func (s *OpsService) LocalAccessProxy() (bool, []string) {
	if s.cfg == nil || s.cfg.Server.TrustedProxiesConfigured {
		return false, nil
	}
	return true, s.cfg.Server.AccessRiskLoadBalancers
}

func NewAccessRisk(repo AccessRepository) *AccessRisk {
	return &AccessRisk{repo: repo, queue: make(chan AccessEvent, 4096)}
}

var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

func BlockableIP(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	return addr.IsGlobalUnicast() && !addr.IsPrivate() && !carrierNAT.Contains(addr)
}

func (r *AccessRisk) Blocked(ip string) bool {
	snapshot := r.blocked.Load()
	if snapshot == nil {
		return false
	}
	_, ok := (*snapshot)[ip]
	return ok
}

func (r *AccessRisk) Record(event AccessEvent) {
	// Bound repeated denials per rule, including across snapshot refreshes.
	if event.Category == "blocked" {
		snapshot := r.blocked.Load()
		if snapshot == nil {
			return
		}
		last := (*snapshot)[event.IP]
		if last == nil {
			return
		}
		previous := last.Load()
		if event.Time.Unix()-previous < 10 || !last.CompareAndSwap(previous, event.Time.Unix()) {
			return
		}
	}
	select {
	case r.queue <- event:
	default:
		r.dropped.Add(1)
	}
}

func (r *AccessRisk) Report(ctx context.Context, f AccessFilter) (*AccessReport, error) {
	result, err := r.repo.AccessReport(ctx, f)
	if err != nil {
		return nil, err
	}
	result.Blocked, err = r.repo.BlockedIPs(ctx)
	result.Dropped = r.dropped.Load()
	for i := range result.Events {
		result.Events[i].Blockable = BlockableIP(result.Events[i].IP)
	}
	return result, err
}

// Serialize writes with refreshes so an old snapshot cannot overwrite a local change.
func (r *AccessRisk) SetBlocked(ctx context.Context, ip string, blocked bool) error {
	if !BlockableIP(ip) {
		return errors.New("invalid public IP")
	}
	ip = netip.MustParseAddr(ip).Unmap().String()
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.repo.SetIPBlocked(ctx, ip, blocked); err != nil {
		return err
	}
	if err := r.load(ctx); err != nil {
		return err
	}
	if r.Blocked(ip) != blocked {
		return errors.New("IP rule changed concurrently")
	}
	return nil
}

func (r *AccessRisk) load(ctx context.Context) error {
	ips, err := r.repo.BlockedIPs(ctx)
	if err == nil {
		old := r.blocked.Load()
		next := make(map[string]*atomic.Int64, len(ips))
		for address := range ips {
			if old != nil && (*old)[address] != nil {
				next[address] = (*old)[address]
			} else {
				next[address] = new(atomic.Int64)
			}
		}
		r.blocked.Store(&next)
	}
	return err
}

func (r *AccessRisk) refresh(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := r.load(ctx); err != nil {
		slog.Warn("access risk: keeping previous IP rules", "error", err)
	}
}

// The request path only reads a snapshot and enqueues bounded metadata.
func (r *AccessRisk) run(ctx context.Context) {
	var workers sync.WaitGroup
	defer workers.Wait()
	workers.Go(func() {
		timer := time.NewTicker(2 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				r.refresh(ctx)
			}
		}
	})
	workers.Go(func() {
		timer := time.NewTicker(time.Minute)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				timeout, cancel := context.WithTimeout(ctx, 3*time.Second)
				err := r.repo.PruneAccessEvents(timeout)
				cancel()
				if err != nil && ctx.Err() == nil {
					slog.Warn("access risk: cleanup failed", "error", err)
				}
			}
		}
	})
	flush := time.NewTicker(500 * time.Millisecond)
	defer flush.Stop()
	batch := make([]AccessEvent, 0, 256)
	write := func() {
		if len(batch) == 0 {
			return
		}
		timeout, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := r.repo.InsertAccessEvents(timeout, batch); err != nil {
			r.dropped.Add(uint64(len(batch)))
			slog.Warn("access risk: could not store events", "count", len(batch), "error", err)
		}
		batch = batch[:0]
	}
	for {
		select {
		case <-ctx.Done():
			for n := len(r.queue); n > 0; n-- {
				batch = append(batch, <-r.queue)
			}
			write()
			return
		case event := <-r.queue:
			batch = append(batch, event)
			if len(batch) >= 256 {
				write()
			}
		case <-flush.C:
			write()
		}
	}
}
