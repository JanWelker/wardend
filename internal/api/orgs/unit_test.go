package orgs

import (
	"encoding/json"
	"testing"

	"github.com/JanWelker/wardend/internal/model"
)

func TestParseType(t *testing.T) {
	tests := []struct {
		in   string
		want int
		ok   bool
	}{
		{"0", model.MembershipOwner, true}, {"1", model.MembershipAdmin, true}, {"2", model.MembershipUser, true},
		{"3", model.MembershipManager, true}, {"4", model.MembershipCustom, true}, {"Owner", model.MembershipOwner, true},
		{"5", 0, false}, {"-1", 0, false}, {"", 0, false}, {"owner", 0, false},
	}
	for _, tc := range tests {
		got, ok := parseType(tc.in)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("parseType(%q) = %d, %v", tc.in, got, ok)
		}
	}
}

func TestCanManageRole(t *testing.T) {
	h := &handler{cfg: modConfig{customRoles: true}}
	types := []int{model.MembershipOwner, model.MembershipAdmin, model.MembershipUser, model.MembershipManager, model.MembershipCustom}
	may := map[int]map[int]bool{
		model.MembershipOwner:   {0: true, 1: true, 2: true, 3: true, 4: true},
		model.MembershipAdmin:   {1: true, 2: true, 3: true, 4: true},
		model.MembershipCustom:  {2: true, 4: true},
		model.MembershipManager: {},
		model.MembershipUser:    {},
	}
	for _, c := range types {
		for _, tgt := range types {
			err := h.canManageRole(&model.Membership{Type: c, Status: model.MembershipConfirmed}, tgt)
			if (err == nil) != may[c][tgt] {
				t.Errorf("caller %d target %d: %v", c, tgt, err)
			}
		}
	}
}

func TestValidatePolicyData(t *testing.T) {
	tests := []struct {
		typ  int
		data string
		ok   bool
	}{
		{policyMasterPwd, `{"minLength":12,"minComplexity":4}`, true},
		{policyMasterPwd, `{"minLength":11}`, false},
		{policyMasterPwd, `{"minLength":129}`, false},
		{policyMasterPwd, `{"minComplexity":-1}`, false},
		{policyMasterPwd, `{"requireUpper":"yes"}`, false},
		{policyMasterPwd, `null`, true},
		{policyMasterPwd, ``, true},
		{policyResetPassword, `{"autoEnrollEnabled":true}`, true},
		{policyResetPassword, `{"autoEnrollEnabled":1}`, false},
		{policyTwoFactor, `[1]`, false},
		{policyTwoFactor, `{}`, true},
	}
	for _, tc := range tests {
		if err := validatePolicyData(tc.typ, json.RawMessage(tc.data)); (err == nil) != tc.ok {
			t.Errorf("type %d data %s: %v", tc.typ, tc.data, err)
		}
	}
}

func TestRequestedPerms(t *testing.T) {
	raw := map[string]json.RawMessage{"manageUsers": json.RawMessage("true"), "managePolicies": json.RawMessage("false"),
		"manageSso": json.RawMessage("true"), "accessReports": json.RawMessage("null")}
	got, err := requestedPerms(raw)
	if err != nil || len(got) != 1 || !got[permManageUsers] {
		t.Fatalf("requestedPerms = %v, %v", got, err)
	}
	if _, err := requestedPerms(map[string]json.RawMessage{"manageUsers": json.RawMessage(`"true"`)}); err == nil {
		t.Error("string permission accepted")
	}
}

// FuzzPolicyData: policy data comes from admins and is read by every
// member's client and by the server's policy merge.
func FuzzPolicyData(f *testing.F) {
	for _, s := range []string{`{"minLength":14,"requireUpper":true}`, `null`, `{"minComplexity":4}`, `[`, `{"minLength":1e309}`} {
		f.Add(0, s)
		f.Add(1, s)
	}
	f.Fuzz(func(t *testing.T, typ int, data string) {
		if validatePolicyData(typ, json.RawMessage(data)) != nil {
			return
		}
		// Accepted master password data merges without panicking.
		if typ == policyMasterPwd {
			var d struct {
				MinLength *int `json:"minLength"`
			}
			if json.Unmarshal([]byte(data), &d) == nil && d.MinLength != nil && (*d.MinLength < 12 || *d.MinLength > 128) {
				t.Fatalf("accepted minLength %d", *d.MinLength)
			}
		}
		_, _ = requestedPerms(map[string]json.RawMessage{"manageUsers": json.RawMessage(data)})
	})
}
