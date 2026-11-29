package httpx

import (
	"errors"
	"fmt"
)

type Error struct {
	Status int
	Code   string
}

func (e *Error) Error() string { return fmt.Sprintf("%d %s", e.Status, e.Code) }

func Fail(status int, code string) *Error { return &Error{Status: status, Code: code} }

var (
	ErrInvalidRequest = Fail(400, "invalid_request")
	ErrUnauthorized   = Fail(401, "unauthorized")
	ErrForbidden      = Fail(403, "forbidden")
	ErrNotFound       = Fail(404, "not_found")
	ErrRateLimited    = Fail(429, "rate_limited")
)

func AsError(err error) (*Error, bool) {
	var e *Error
	ok := errors.As(err, &e)
	return e, ok
}
