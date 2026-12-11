package vault

import (
	"testing"

	"github.com/JanWelker/wardend/internal/model"
)

func TestMergeHiddenFieldsAndLogin(t *testing.T) {
	sp := func(s string) *string { return &s }
	cases := []struct {
		name           string
		stored, update *string
		want           *string
	}{
		{"no hidden anywhere", sp(`[{"type":0,"value":"a"}]`), sp(`[{"type":0,"value":"b"}]`), sp(`[{"type":0,"value":"b"}]`)},
		{"keeps position", sp(`[{"type":0,"value":"a"},{"type":1,"value":"H"},{"type":0,"value":"c"}]`),
			sp(`[{"type":0,"value":"A"},{"type":1,"value":"X"},{"type":0,"value":"C"}]`),
			sp(`[{"type":0,"value":"A"},{"type":1,"value":"H"},{"type":0,"value":"C"}]`)},
		{"removed visible", sp(`[{"type":0,"value":"a"},{"type":0,"value":"b"},{"type":1,"value":"H"}]`),
			sp(`[]`), sp(`[{"type":1,"value":"H"}]`)},
		{"null request", sp(`[{"Type":"1","Value":"H"}]`), nil, sp(`[{"Type":"1","Value":"H"}]`)},
		{"untyped counts as hidden", sp(`[{"value":"H"}]`), sp(`[{"type":0,"value":"v"}]`), sp(`[{"value":"H"},{"type":0,"value":"v"}]`)},
		{"planted hidden dropped", nil, sp(`[{"type":1,"value":"X"}]`), nil},
	}
	for _, c := range cases {
		got, err := mergeHiddenFields(c.stored, c.update)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if (got == nil) != (c.want == nil) || (got != nil && *got != *c.want) {
			g := "<nil>"
			if got != nil {
				g = *got
			}
			t.Errorf("%s: got %s", c.name, g)
		}
	}

	stored := &model.Cipher{Type: typeLogin, Data: `{"Password":"P","Totp":"T","username":"u"}`}
	upd := &model.Cipher{Type: typeLogin, Data: `{"password":"X","TOTP":"Y","fido2Credentials":[1],"username":"v"}`}
	if err := keepHidden(stored, upd); err != nil {
		t.Fatal(err)
	}
	if upd.Data != `{"Password":"P","Totp":"T","username":"v"}` {
		t.Errorf("login data: %s", upd.Data)
	}
}
