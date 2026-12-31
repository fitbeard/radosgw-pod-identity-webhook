package arn

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ScopeKind identifies which Ceph RGW namespace/account form an IAM Role ARN uses.
type ScopeKind string

const (
	ScopeStandalone ScopeKind = "standalone"
	ScopeAccount    ScopeKind = "account"
	ScopeTenant     ScopeKind = "tenant"
)

// RoleARN represents a parsed and validated Ceph RGW IAM Role ARN.
type RoleARN struct {
	Raw       string
	Scope     ScopeKind
	AccountID string // Empty for standalone, "RGW<17 digits>" for account, or "<tenant>" for tenant.
	Path      string // Always starts and ends with "/", e.g. "/" or "/app/s3/".
	RoleName  string
}

var (
	rgwAccountRE = regexp.MustCompile(`^RGW[0-9]{17}$`)
	rgwTenantRE  = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	roleNameRE   = regexp.MustCompile(`^[A-Za-z0-9+=,.@_-]{1,64}$`)
	pathSegRE    = regexp.MustCompile(`^[!-~]+$`)
)

// Parse validates and parses a Ceph RGW IAM Role ARN.
//
// Supported forms:
//   - Standalone:     arn:aws:iam:::role/<optional-path>/<name>
//   - Account-scoped: arn:aws:iam::RGW<17-digits>:role/<optional-path>/<name>
//   - Tenant-scoped:  arn:aws:iam::<tenant>:role/<optional-path>/<name>
func Parse(raw string) (RoleARN, error) {
	if raw == "" {
		return RoleARN{}, errors.New("role ARN must not be empty")
	}
	parts := strings.Split(raw, ":")
	if len(parts) != 6 {
		return RoleARN{}, fmt.Errorf("invalid RGW role ARN %q: expected 6 colon-separated sections", raw)
	}
	if parts[0] != "arn" || parts[1] != "aws" || parts[2] != "iam" || parts[3] != "" {
		return RoleARN{}, fmt.Errorf("invalid RGW role ARN %q: must start with 'arn:aws:iam::'", raw)
	}

	acct := parts[4]
	var scope ScopeKind
	switch {
	case acct == "":
		scope = ScopeStandalone
	case rgwAccountRE.MatchString(acct):
		scope = ScopeAccount
	case rgwTenantRE.MatchString(acct):
		scope = ScopeTenant
	default:
		return RoleARN{}, fmt.Errorf("invalid RGW role ARN %q: invalid account/tenant segment %q", raw, acct)
	}

	resource := parts[5]
	if !strings.HasPrefix(resource, "role/") {
		return RoleARN{}, fmt.Errorf("invalid RGW role ARN %q: resource %q must start with 'role/'", raw, resource)
	}
	rest := strings.TrimPrefix(resource, "role/")
	if rest == "" || strings.HasPrefix(rest, "/") || strings.HasSuffix(rest, "/") || strings.Contains(rest, "//") {
		return RoleARN{}, fmt.Errorf("invalid RGW role ARN %q: malformed role path/name %q", raw, rest)
	}

	segs := strings.Split(rest, "/")
	roleName := segs[len(segs)-1]
	if !roleNameRE.MatchString(roleName) {
		return RoleARN{}, fmt.Errorf("invalid RGW role ARN %q: invalid role name %q", raw, roleName)
	}

	rolePath := "/"
	if len(segs) > 1 {
		for _, seg := range segs[:len(segs)-1] {
			if seg == "" || seg == "." || seg == ".." || !pathSegRE.MatchString(seg) {
				return RoleARN{}, fmt.Errorf("invalid RGW role ARN %q: invalid path segment %q", raw, seg)
			}
		}
		rolePath = "/" + strings.Join(segs[:len(segs)-1], "/") + "/"
	}

	return RoleARN{
		Raw:       raw,
		Scope:     scope,
		AccountID: acct,
		Path:      rolePath,
		RoleName:  roleName,
	}, nil
}

// Validate checks whether raw is a valid Ceph RGW IAM Role ARN.
func Validate(raw string) error {
	_, err := Parse(raw)
	return err
}
