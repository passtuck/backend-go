package events

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/database"
)

type Event struct {
	Type  string `json:"type"`
	OrgID string `json:"orgId,omitempty"`
}

const SupportChannel = "root:support"

type listener chan Event

type Hub struct {
	db      *database.DB
	log     *slog.Logger
	mu      sync.Mutex
	subs    map[string]map[listener]struct{}
	pending map[string]bool
}

func NewHub(db *database.DB, log *slog.Logger) *Hub {
	return &Hub{db: db, log: log, subs: map[string]map[listener]struct{}{}, pending: map[string]bool{}}
}

func (h *Hub) Subscribe(userID string) (<-chan Event, func()) {
	ch := make(listener, 16)
	h.mu.Lock()
	if h.subs[userID] == nil {
		h.subs[userID] = map[listener]struct{}{}
	}
	h.subs[userID][ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		delete(h.subs[userID], ch)
		if len(h.subs[userID]) == 0 {
			delete(h.subs, userID)
		}
		h.mu.Unlock()
	}
}

func (h *Hub) emit(userIDs []string, e Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, id := range userIDs {
		for ch := range h.subs[id] {
			select {
			case ch <- e:
			default:
			}
		}
	}
}

func (h *Hub) User(userID string, kind string) {
	h.emit([]string{userID}, Event{Type: kind})
}

func (h *Hub) Orgs(userIDs ...string) {
	ids := append([]string(nil), userIDs...)
	time.AfterFunc(150*time.Millisecond, func() { h.emit(ids, Event{Type: "orgs"}) })
}

func (h *Hub) Org(orgID string) {
	h.mu.Lock()
	if h.pending[orgID] {
		h.mu.Unlock()
		return
	}
	h.pending[orgID] = true
	h.mu.Unlock()
	time.AfterFunc(200*time.Millisecond, func() {
		h.mu.Lock()
		delete(h.pending, orgID)
		h.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		rows, err := h.db.Query(ctx, `SELECT user_id FROM org_members WHERE org_id = $1 AND status <> 'removed'`, orgID)
		if err != nil {
			h.log.Warn("load org members for event", "error", err)
			return
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return
		}
		h.emit(ids, Event{Type: "org", OrgID: orgID})
	})
}
