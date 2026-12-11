package orgs

import (
	"net/http"
	"sync/atomic"

	"github.com/JanWelker/wardend/internal/httpx"
)

// errMemberChanged answers a membership write whose guard failed: another
// request changed the member's status or role after this one decided.
var errMemberChanged = httpx.Errorf(http.StatusConflict,
	"The member was changed by another request. Reload and try again.")

// guarded turns the result of a guarded membership write into a handler error.
func guarded(ok bool, err error) error {
	if err != nil {
		return httpx.Internal(err)
	}
	if !ok {
		return errMemberChanged
	}
	return nil
}

// beforeMemberWrite, when set, runs immediately before a handler writes a
// membership it decided on earlier in the request (point names the handler).
// Tests use it to change the row in between, deterministically. Only _test.go
// files assign it; it is not reachable from configuration or the environment.
var beforeMemberWrite atomic.Pointer[func(point, memberID string)]

func memberWriteHook(point, memberID string) {
	if f := beforeMemberWrite.Load(); f != nil {
		(*f)(point, memberID)
	}
}
