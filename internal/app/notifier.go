package app

import (
	"context"
	"sync"
	"time"
)

// UpdateType is the push/websocket notification type, numbered as the
// official clients expect.
type UpdateType int

// Update types (vaultwarden notifications.rs / Bitwarden PushType).
const (
	SyncCipherUpdate    UpdateType = 0
	SyncCipherCreate    UpdateType = 1
	SyncLoginDelete     UpdateType = 2
	SyncFolderDelete    UpdateType = 3
	SyncCiphers         UpdateType = 4
	SyncVault           UpdateType = 5
	SyncOrgKeys         UpdateType = 6
	SyncFolderCreate    UpdateType = 7
	SyncFolderUpdate    UpdateType = 8
	SyncSettings        UpdateType = 10
	LogOut              UpdateType = 11
	SyncSendCreate      UpdateType = 12
	SyncSendUpdate      UpdateType = 13
	SyncSendDelete      UpdateType = 14
	AuthRequest         UpdateType = 15
	AuthRequestResponse UpdateType = 16
	UpdateNone          UpdateType = 100
)

// Notifier pushes change notifications to connected clients. The notify
// module implements it with the websocket hub; until then NopNotifier is
// used. Methods never fail the calling request: implementations log errors.
//
// actingDeviceID is the device that caused the change ("" for none); it is
// excluded from the push so the client does not re-sync its own change.
type Notifier interface {
	// UserUpdate covers SyncVault, SyncOrgKeys, SyncSettings, SyncCiphers.
	UserUpdate(ctx context.Context, t UpdateType, userID string, revision time.Time, actingDeviceID string)
	// Logout tells every device of the user (except the acting one) to log out.
	Logout(ctx context.Context, userID string, actingDeviceID string)
	FolderUpdate(ctx context.Context, t UpdateType, folderID, userID string, revision time.Time, actingDeviceID string)
	// CipherUpdate notifies userIDs about a cipher; orgID and collectionIDs
	// are set for organization ciphers.
	CipherUpdate(ctx context.Context, t UpdateType, cipherID string, userIDs []string, orgID string, collectionIDs []string, revision time.Time, actingDeviceID string)
	SendUpdate(ctx context.Context, t UpdateType, sendID, userID string, revision time.Time, actingDeviceID string)
	AuthRequest(ctx context.Context, userID, authRequestID, actingDeviceID string)
	AuthResponse(ctx context.Context, userID, authRequestID, actingDeviceID string)
}

// Notification is one recorded notification.
type Notification struct {
	Type     UpdateType
	UserIDs  []string
	ObjectID string
	Acting   string
}

// RecordingNotifier records notifications; it is the no-op default.
type RecordingNotifier struct {
	mu  sync.Mutex
	All []Notification
}

// NopNotifier is the notifier used before the notify module provides one.
type NopNotifier = RecordingNotifier

func (n *RecordingNotifier) rec(t UpdateType, users []string, obj, acting string) {
	n.mu.Lock()
	if len(n.All) >= 1000 {
		n.All = n.All[1:]
	}
	n.All = append(n.All, Notification{Type: t, UserIDs: users, ObjectID: obj, Acting: acting})
	n.mu.Unlock()
}

// Recorded returns a copy of the recorded notifications.
func (n *RecordingNotifier) Recorded() []Notification {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]Notification(nil), n.All...)
}

func (n *RecordingNotifier) UserUpdate(_ context.Context, t UpdateType, userID string, _ time.Time, acting string) {
	n.rec(t, []string{userID}, userID, acting)
}
func (n *RecordingNotifier) Logout(_ context.Context, userID, acting string) {
	n.rec(LogOut, []string{userID}, userID, acting)
}
func (n *RecordingNotifier) FolderUpdate(_ context.Context, t UpdateType, folderID, userID string, _ time.Time, acting string) {
	n.rec(t, []string{userID}, folderID, acting)
}
func (n *RecordingNotifier) CipherUpdate(_ context.Context, t UpdateType, cipherID string, userIDs []string, _ string, _ []string, _ time.Time, acting string) {
	n.rec(t, userIDs, cipherID, acting)
}
func (n *RecordingNotifier) SendUpdate(_ context.Context, t UpdateType, sendID, userID string, _ time.Time, acting string) {
	n.rec(t, []string{userID}, sendID, acting)
}
func (n *RecordingNotifier) AuthRequest(_ context.Context, userID, id, acting string) {
	n.rec(AuthRequest, []string{userID}, id, acting)
}
func (n *RecordingNotifier) AuthResponse(_ context.Context, userID, id, acting string) {
	n.rec(AuthRequestResponse, []string{userID}, id, acting)
}

var _ Notifier = (*RecordingNotifier)(nil)
