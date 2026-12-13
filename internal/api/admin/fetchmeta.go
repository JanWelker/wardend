package admin

import "net/http"

// fetchMetadataOK applies the Fetch Metadata request headers browsers send
// (Sec-Fetch-Site, -Mode, -Dest). The panel shares its origin with the web
// vault, so script running in the vault (or in a page that frames or fetches
// the panel) must not be able to drive it with the operator's cookie; the
// cookie's SameSite=Strict, the Origin check and the CSRF token stay in
// force on top of this.
//
// Rules, for requests that carry any of the headers:
//   - a request the browser says embeds the panel (iframe, frame, embed,
//     object) is refused;
//   - a top-level navigation (mode navigate, destination document) from
//     same-origin or none (typed address, bookmark) passes; from another site
//     it passes for GET and HEAD only. Those pages change nothing, and
//     Strict cookies are not sent on such a navigation, so the visitor lands
//     on the login page; a link to the panel in a mail or chat keeps working.
//     A state-changing request must be same-origin or none;
//   - the stylesheet the panel's own pages load (no-cors, destination style,
//     same-origin) passes; every other fetch, XHR, WebSocket or sub-resource
//     request (mode cors, no-cors, websocket, ...) is refused, as is any
//     unknown value.
//
// A request without the headers (older browsers, curl with the admin token)
// is not judged here.
func fetchMetadataOK(r *http.Request) bool {
	site := r.Header.Get("Sec-Fetch-Site")
	mode := r.Header.Get("Sec-Fetch-Mode")
	dest := r.Header.Get("Sec-Fetch-Dest")
	if site == "" && mode == "" && dest == "" {
		return true
	}
	switch dest {
	case "iframe", "frame", "embed", "object", "fencedframe":
		return false
	}
	safeMethod := r.Method == http.MethodGet || r.Method == http.MethodHead
	ownSite := site == "" || site == "same-origin" || site == "none"
	switch mode {
	case "navigate":
		if dest != "" && dest != "document" {
			return false
		}
		switch site {
		case "", "same-origin", "none":
			return true
		case "same-site", "cross-site":
			return safeMethod
		}
		return false
	case "no-cors":
		return dest == "style" && site == "same-origin" && safeMethod
	case "":
		// Some of the headers without a mode: nothing says it is a
		// navigation, so only the own-site rule applies.
		return ownSite
	}
	return false
}
