package vault_test

import (
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/JanWelker/wardend/internal/testutil"
)

// countStatements returns the number of statements srv's store runs during fn.
func countStatements(srv *testutil.Server, fn func()) int64 {
	var n atomic.Int64
	stop := srv.Deps.Store.ObserveStatements(func(string) { n.Add(1) })
	defer stop()
	fn()
	return n.Load()
}

// An import and a key rotation write their items in multi-row statements:
// the number of statements they run while holding the writer lock does not
// grow with every item. Measured with 1000 ciphers in 10 folders, every
// third a favorite.
func TestImportAndRotationStatementCounts(t *testing.T) {
	const ciphers, folders = 1000, 10
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	cs := make([]any, ciphers)
	rels := make([]any, ciphers)
	for i := range cs {
		b := loginBody(alice, "item")
		b["favorite"] = i%3 == 0
		cs[i] = b
		rels[i] = map[string]any{"key": i, "value": i % folders}
	}
	fs := make([]any, folders)
	for i := range fs {
		fs[i] = map[string]any{"name": alice.UserKey.EncryptString("folder")}
	}
	body := map[string]any{"ciphers": cs, "folders": fs, "folderRelationships": rels}
	var st int
	imported := countStatements(srv, func() { st = alice.PostJSON("/api/ciphers/import", body, nil) })
	if st != http.StatusOK {
		t.Fatalf("import: %d", st)
	}

	var sync struct {
		Ciphers []struct {
			ID       string  `json:"id"`
			FolderID *string `json:"folderId"`
			Favorite bool    `json:"favorite"`
		} `json:"ciphers"`
		Folders []struct {
			ID string `json:"id"`
		} `json:"folders"`
	}
	alice.MustGetJSON("/api/sync", &sync)
	if len(sync.Ciphers) != ciphers || len(sync.Folders) != folders {
		t.Fatalf("imported %d ciphers, %d folders", len(sync.Ciphers), len(sync.Folders))
	}
	favorites, inFolder := 0, 0
	cipherIDs := make([]string, 0, ciphers)
	for _, c := range sync.Ciphers {
		cipherIDs = append(cipherIDs, c.ID)
		if c.Favorite {
			favorites++
		}
		if c.FolderID != nil {
			inFolder++
		}
	}
	if favorites != (ciphers+2)/3 || inFolder != ciphers {
		t.Fatalf("%d favorites, %d in a folder", favorites, inFolder)
	}
	folderIDs := make([]string, 0, folders)
	for _, f := range sync.Folders {
		folderIDs = append(folderIDs, f.ID)
	}

	db := srv.Deps.Store.DB()
	var before int
	if err := db.QueryRow(`SELECT COUNT(DISTINCT name) FROM ciphers`).Scan(&before); err != nil || before != ciphers {
		t.Fatalf("%d distinct names before the rotation (%v)", before, err)
	}
	var oldName string
	if err := db.QueryRow(`SELECT name FROM ciphers WHERE uuid=?`, cipherIDs[0]).Scan(&oldName); err != nil {
		t.Fatal(err)
	}
	newKey := testutil.NewSymmetricKey()
	rb := rotationBody(alice, newKey, cipherIDs, folderIDs)
	// As clients send it: every cipher keeps its folder and favorite.
	for i, c := range rb["accountData"].(map[string]any)["ciphers"].([]any) {
		c.(map[string]any)["folderId"] = sync.Ciphers[i].FolderID
		c.(map[string]any)["favorite"] = sync.Ciphers[i].Favorite
	}
	rotated := countStatements(srv, func() { st = alice.PostJSON(rotatePath, rb, nil) })
	if st != http.StatusOK {
		t.Fatalf("rotation: %d", st)
	}
	t.Logf("statements for %d ciphers in %d folders: import %d, key rotation %d", ciphers, folders, imported, rotated)
	var kept, favs int
	if err := db.QueryRow(`SELECT COUNT(*) FROM folders_ciphers`).Scan(&kept); err != nil || kept != ciphers {
		t.Fatalf("%d ciphers in a folder after the rotation (%v)", kept, err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM favorites`).Scan(&favs); err != nil || favs != favorites {
		t.Fatalf("%d favorites after the rotation (%v)", favs, err)
	}
	var stale int
	if err := db.QueryRow(`SELECT COUNT(*) FROM ciphers WHERE name=?`, oldName).Scan(&stale); err != nil || stale != 0 {
		t.Fatalf("%d ciphers keep their old name (%v)", stale, err)
	}
	if imported > 100 || rotated > 150 {
		t.Fatalf("import ran %d statements, key rotation %d: one per item, not batched", imported, rotated)
	}
}
