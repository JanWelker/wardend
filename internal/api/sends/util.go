package sends

import (
	"time"

	"github.com/JanWelker/wardend/internal/store"
)

func fmtOpt(t *time.Time) any {
	if t == nil {
		return nil
	}
	return store.FormatTime(*t)
}

// time0 disables Last-Modified handling in http.ServeContent.
var time0 time.Time
