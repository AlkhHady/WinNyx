//go:build !windows

package platform

import (
	"context"
	"errors"

	"github.com/go-ldap/ldap/v3"
)

func dialDirectory(context.Context, string) (*ldap.Conn, error) {
	return nil, errors.New("Active Directory enumeration with integrated authentication is supported on Windows only")
}
