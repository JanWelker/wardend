package emergency

import (
	"context"
	"errors"
	"net/http"

	"github.com/JanWelker/wardend/internal/api/vault"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// cipherViews renders the grantor's personal ciphers (never organization
// ciphers) with the vault module's renderer, read-only for the grantee.
func (h *handler) cipherViews(ctx context.Context, grantorID string) ([]any, error) {
	ciphers, err := h.d.Store.ListEmergencyCiphers(ctx, grantorID)
	if err != nil {
		return nil, err
	}
	atts, err := h.d.Store.ListEmergencyAttachments(ctx, grantorID)
	if err != nil {
		return nil, err
	}
	byCipher := map[string][]*model.Attachment{}
	for _, a := range atts {
		byCipher[a.CipherID] = append(byCipher[a.CipherID], a)
	}
	out := make([]any, 0, len(ciphers))
	for _, c := range ciphers {
		out = append(out, vault.ReadOnlyCipherJSON(h.d, c, byCipher[c.ID]))
	}
	return out, nil
}

// attachment is GET /api/emergency-access/{id}/{cipherId}/attachment/{attId}:
// the attachment with a signed download URL, for a grantee whose View
// access was approved (the grants that may call /view), only for the
// grantor's personal ciphers (what the view lists) and only for an
// attachment of that cipher.
func (h *handler) attachment(w http.ResponseWriter, r *http.Request) error {
	e, err := h.granteeAction(r, TypeView)
	if err != nil {
		return err
	}
	cid, aid := r.PathValue("cipherId"), r.PathValue("attId")
	if !crypto.IsUUID(cid) {
		return httpx.NotFound("Cipher doesn't exist")
	}
	ctx := r.Context()
	c, err := h.d.Store.GetCipher(ctx, cid)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return httpx.NotFound("Cipher doesn't exist")
	case err != nil:
		return httpx.Internal(err)
	}
	if c.OrgID != nil || c.UserID == nil || *c.UserID != e.GrantorID {
		return httpx.NotFound("Cipher doesn't exist")
	}
	a, err := h.d.Store.GetAttachment(ctx, aid, c.ID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return httpx.NotFound("Attachment doesn't exist")
	case err != nil:
		return httpx.Internal(err)
	}
	j, err := vault.AttachmentJSON(h.d, a)
	if err != nil {
		return httpx.Internal(err)
	}
	return httpx.JSON(w, j)
}
