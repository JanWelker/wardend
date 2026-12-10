package vault

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// vaultCiphers returns the cipher responses of the user's own vault (sync
// and GET /api/ciphers), loading everything in a fixed number of queries.
func (h *handler) vaultCiphers(ctx context.Context, userID string, withSSHKeys bool) ([]any, error) {
	s := h.d.Store
	ua, err := loadUserAccess(ctx, s, userID)
	if err != nil {
		return nil, err
	}
	orgIDs := make([]string, 0, len(ua.Members))
	for id := range ua.Members {
		orgIDs = append(orgIDs, id)
	}
	ciphers, err := s.ListCiphersForUserAndOrgs(ctx, userID, orgIDs)
	if err != nil {
		return nil, fmt.Errorf("list ciphers: %w", err)
	}
	links, err := s.CipherCollectionsOfOrgs(ctx, orgIDs)
	if err != nil {
		return nil, fmt.Errorf("list cipher collections: %w", err)
	}
	byCipher := map[string][]store.VaultCipherCollection{}
	for _, l := range links {
		byCipher[l.CipherID] = append(byCipher[l.CipherID], l)
	}
	atts, err := s.ListAttachmentsForUserAndOrgs(ctx, userID, orgIDs)
	if err != nil {
		return nil, fmt.Errorf("list attachments: %w", err)
	}
	attsBy := map[string][]*model.Attachment{}
	for _, a := range atts {
		attsBy[a.CipherID] = append(attsBy[a.CipherID], a)
	}
	folders, err := s.CipherFoldersOfUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	favs, err := s.FavoritesOfUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	archives, err := s.ArchivesOfUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(ciphers))
	for _, c := range ciphers {
		if c.Type == typeSSHKey && !withSSHKeys {
			continue
		}
		cols := ua.cipherCols(byCipher[c.ID])
		if !ua.visible(c, byCipher[c.ID]) {
			continue
		}
		acc := ua.access(c, cols, scopeUser)
		if !acc.ok() {
			continue
		}
		v := cipherView{
			Attachments: attsBy[c.ID], CollectionIDs: ua.visibleCollections(c, cols, scopeUser),
			FolderID: folders[c.ID], Favorite: favs[c.ID], Access: acc.best(), BaseURL: h.baseURL(),
		}
		if t, ok := archives[c.ID]; ok {
			v.ArchivedAt = &t
		}
		out = append(out, cipherJSON(c, v))
	}
	return out, nil
}

// clientAtLeast reports whether the Bitwarden-Client-Version header is at
// least major.minor.patch. Clients without the header count as old.
func clientAtLeast(r *http.Request, want [3]int) bool {
	v := strings.TrimSpace(r.Header.Get("Bitwarden-Client-Version"))
	if v == "" {
		return false
	}
	if i := strings.IndexAny(v, "-+ "); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	var got [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return false
		}
		got[i] = n
	}
	for i := 0; i < 3; i++ {
		if got[i] != want[i] {
			return got[i] > want[i]
		}
	}
	return true
}

// syncSection returns a section contributed by another module, or [] when
// nobody registered it.
func (h *handler) syncSection(ctx context.Context, name, userID string) (any, error) {
	f, ok := h.d.Hooks.SyncSection(name)
	if !ok {
		return []any{}, nil
	}
	v, err := f(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("sync section %s: %w", name, err)
	}
	if v == nil {
		return []any{}, nil
	}
	return v, nil
}

func (h *handler) sync(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	profile, err := accounts.Profile(ctx, h.d, u)
	if err != nil {
		return httpx.Internal(err)
	}
	// SSH keys break clients older than 2024.12.0, which do not know the type.
	ciphers, err := h.vaultCiphers(ctx, u.ID, clientAtLeast(r, [3]int{2024, 12, 0}))
	if err != nil {
		return httpx.Internal(err)
	}
	folders, err := h.folderList(ctx, u.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	out := map[string]any{
		"profile": profile,
		"folders": folders,
		"ciphers": ciphers,
		"object":  "sync",
	}
	if out["userDecryption"], err = accounts.UserDecryption(ctx, h.d.Store, u); err != nil {
		return httpx.Internal(err)
	}
	for _, name := range []string{"collections", "policies", "sends"} {
		if out[name], err = h.syncSection(ctx, name, u.ID); err != nil {
			return httpx.Internal(err)
		}
	}
	if strings.EqualFold(r.URL.Query().Get("excludeDomains"), "true") {
		out["domains"] = nil
	} else {
		out["domains"] = domainsJSON(u, true)
	}
	return httpx.JSON(w, out)
}

// ---- equivalent domains ----

//go:embed global_domains.json
var globalDomainsJSON []byte

type globalDomain struct {
	Type     int      `json:"type"`
	Domains  []string `json:"domains"`
	Excluded bool     `json:"excluded"`
}

var globalDomains = func() []globalDomain {
	var g []globalDomain
	if err := json.Unmarshal(globalDomainsJSON, &g); err != nil {
		panic("vault: invalid global_domains.json: " + err.Error())
	}
	return g
}()

// domainsJSON is the "domains" object: the user's own equivalent domains
// and the global list with the user's exclusions (dropped entirely in sync).
func domainsJSON(u *model.User, dropExcluded bool) map[string]any {
	var eq [][]string
	if json.Unmarshal([]byte(u.EquivalentDomains), &eq) != nil || eq == nil {
		eq = [][]string{}
	}
	var excluded []int
	_ = json.Unmarshal([]byte(u.ExcludedGlobals), &excluded)
	ex := map[int]bool{}
	for _, t := range excluded {
		ex[t] = true
	}
	globals := make([]globalDomain, 0, len(globalDomains))
	for _, g := range globalDomains {
		g.Excluded = ex[g.Type]
		if dropExcluded && g.Excluded {
			continue
		}
		globals = append(globals, g)
	}
	return map[string]any{"equivalentDomains": eq, "globalEquivalentDomains": globals, "object": "domains"}
}

func (h *handler) getDomains(w http.ResponseWriter, r *http.Request) error {
	return httpx.JSON(w, domainsJSON(auth.User(r.Context()), false))
}

const (
	maxEquivalentGroups  = 1000
	maxDomainsPerGroup   = 100
	maxDomainLen         = 253
	maxExcludedGlobalIDs = 1000
)

func (h *handler) putDomains(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		ExcludedGlobalEquivalentDomains []int      `json:"excludedGlobalEquivalentDomains"`
		EquivalentDomains               [][]string `json:"equivalentDomains"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if len(req.EquivalentDomains) > maxEquivalentGroups || len(req.ExcludedGlobalEquivalentDomains) > maxExcludedGlobalIDs {
		return httpx.BadRequest("Too many equivalent domains.")
	}
	eq := make([][]string, 0, len(req.EquivalentDomains))
	for _, g := range req.EquivalentDomains {
		if len(g) > maxDomainsPerGroup {
			return httpx.BadRequest("Too many equivalent domains.")
		}
		group := make([]string, 0, len(g))
		for _, d := range g {
			d = strings.TrimSpace(d)
			if d == "" || len(d) > maxDomainLen {
				return httpx.BadRequest("Invalid domain.")
			}
			group = append(group, d)
		}
		eq = append(eq, group)
	}
	excluded := req.ExcludedGlobalEquivalentDomains
	if excluded == nil {
		excluded = []int{}
	}
	eqJSON, _ := json.Marshal(eq)
	exJSON, _ := json.Marshal(excluded)
	ctx := r.Context()
	u := auth.User(ctx)
	u.EquivalentDomains, u.ExcludedGlobals = string(eqJSON), string(exJSON)
	u.UpdatedAt = h.d.Now()
	if err := h.d.Store.UpdateUser(ctx, u); err != nil {
		return accounts.SaveError(err)
	}
	h.notifyUser(r, app.SyncSettings, u.ID)
	return httpx.JSON(w, domainsJSON(u, false))
}
