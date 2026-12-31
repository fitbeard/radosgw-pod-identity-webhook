package arn

import "testing"

func TestParse(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantScope ScopeKind
		wantAcct  string
		wantPath  string
		wantRole  string
		wantErr   bool
	}{
		{
			name:      "standalone simple",
			input:     "arn:aws:iam:::role/s3-reader",
			wantScope: ScopeStandalone,
			wantAcct:  "",
			wantPath:  "/",
			wantRole:  "s3-reader",
		},
		{
			name:      "standalone with nested path",
			input:     "arn:aws:iam:::role/apps/prod/s3-writer",
			wantScope: ScopeStandalone,
			wantAcct:  "",
			wantPath:  "/apps/prod/",
			wantRole:  "s3-writer",
		},
		{
			name:      "account-scoped Squid 19+",
			input:     "arn:aws:iam::RGW12345678901234567:role/app-role",
			wantScope: ScopeAccount,
			wantAcct:  "RGW12345678901234567",
			wantPath:  "/",
			wantRole:  "app-role",
		},
		{
			name:      "account-scoped with path",
			input:     "arn:aws:iam::RGW00000000000000001:role/service/backup_role.v1",
			wantScope: ScopeAccount,
			wantAcct:  "RGW00000000000000001",
			wantPath:  "/service/",
			wantRole:  "backup_role.v1",
		},
		{
			name:      "tenant-scoped",
			input:     "arn:aws:iam::team_alpha:role/bucket-admin",
			wantScope: ScopeTenant,
			wantAcct:  "team_alpha",
			wantPath:  "/",
			wantRole:  "bucket-admin",
		},
		{
			name:      "tenant-scoped with path",
			input:     "arn:aws:iam::tenant1:role/k8s/workload@prod",
			wantScope: ScopeTenant,
			wantAcct:  "tenant1",
			wantPath:  "/k8s/",
			wantRole:  "workload@prod",
		},
		{
			name:    "empty string",
			input:   "",
			wantErr: true,
		},
		{
			name:    "wrong partition",
			input:   "arn:ceph:iam:::role/foo",
			wantErr: true,
		},
		{
			name:    "non-empty region",
			input:   "arn:aws:iam:us-east-1::role/foo",
			wantErr: true,
		},
		{
			name:    "user instead of role",
			input:   "arn:aws:iam:::user/alice",
			wantErr: true,
		},
		{
			name:    "invalid tenant character dash",
			input:   "arn:aws:iam::bad-tenant:role/foo",
			wantErr: true,
		},
		{
			name:    "empty role name",
			input:   "arn:aws:iam:::role/",
			wantErr: true,
		},
		{
			name:    "leading slash after role/",
			input:   "arn:aws:iam:::role//foo",
			wantErr: true,
		},
		{
			name:    "trailing slash",
			input:   "arn:aws:iam:::role/foo/",
			wantErr: true,
		},
		{
			name:    "path traversal segment",
			input:   "arn:aws:iam:::role/../foo",
			wantErr: true,
		},
		{
			name:    "extra colon section",
			input:   "arn:aws:iam:::role/foo:bar",
			wantErr: true,
		},
		{
			name:    "role name with space",
			input:   "arn:aws:iam:::role/my role",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Parse(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Parse(%q) expected error, got %+v", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse(%q) unexpected error: %v", tc.input, err)
			}
			if got.Scope != tc.wantScope || got.AccountID != tc.wantAcct || got.Path != tc.wantPath || got.RoleName != tc.wantRole {
				t.Fatalf("Parse(%q) = %+v, want scope=%q acct=%q path=%q role=%q",
					tc.input, got, tc.wantScope, tc.wantAcct, tc.wantPath, tc.wantRole)
			}
		})
	}
}
