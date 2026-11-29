package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/passtuck/backend-go/internal/access"
	"github.com/passtuck/backend-go/internal/database"
	"github.com/passtuck/backend-go/internal/httpx"
)

func decode(r *http.Request, dst any) error { return httpx.Decode(r, dst) }

func pathID(r *http.Request, name string) (string, error) {
	v := r.PathValue(name)
	if !httpx.IsUUID(v) {
		return "", httpx.ErrInvalidRequest
	}
	return v, nil
}

func ok(w http.ResponseWriter) error {
	httpx.WriteJSON(w, 200, httpx.OK)
	return nil
}

func reply(w http.ResponseWriter, status int, v any) error {
	httpx.WriteJSON(w, status, v)
	return nil
}

func ptr[T any](v T) *T { return access.Ptr(v) }

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

type label struct {
	Label *string `json:"label"`
}

func labelOf(r *http.Request) (*string, error) {
	var b label
	if err := decode(r, &b); err != nil {
		return nil, err
	}
	if b.Label != nil && !httpx.IsSmallCipher(*b.Label) {
		return nil, httpx.ErrInvalidRequest
	}
	return b.Label, nil
}

func trimmed(s *string) *string {
	if s == nil {
		return nil
	}
	v := strings.TrimSpace(*s)
	return &v
}

type optional[T any] struct {
	Set   bool
	Value *T
}

func (o *optional[T]) UnmarshalJSON(b []byte) error {
	o.Set = true
	if string(b) == "null" {
		return nil
	}
	return json.Unmarshal(b, &o.Value)
}

func me(r *http.Request) string { return httpx.UserID(r) }

func isUnique(err error) bool { return database.IsUniqueViolation(err) }
