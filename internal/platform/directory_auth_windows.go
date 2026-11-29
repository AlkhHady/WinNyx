//go:build windows

package platform

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/go-ldap/ldap/v3/gssapi"
)

func dialDirectory(ctx context.Context, endpoint string) (*ldap.Conn, error) {
	host, port := endpoint, "389"
	if parsedHost, parsedPort, err := net.SplitHostPort(endpoint); err == nil {
		host, port = parsedHost, parsedPort
	}
	host = strings.Trim(host, "[]")
	if net.ParseIP(host) != nil {
		return nil, fmt.Errorf("integrated Kerberos authentication requires a domain controller hostname, not an IP address")
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return nil, fmt.Errorf("invalid LDAP port %q", port)
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	networkConn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	conn := ldap.NewConn(networkConn, true)
	conn.Start()
	conn.SetTimeout(30 * time.Second)
	watchDone := make(chan struct{})
	defer close(watchDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-watchDone:
		}
	}()
	_ = networkConn.SetDeadline(time.Now().Add(30 * time.Second))

	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if err := conn.StartTLS(tlsConfig); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("start TLS on LDAP connection: %w", err)
	}

	client, err := gssapi.NewSSPIClient()
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("acquire current Windows Kerberos credentials: %w", err)
	}
	bindErr := conn.GSSAPIBind(client, "ldap/"+host, "")
	closeErr := client.Close()
	if bindErr != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("bind with current Windows logon context: %w", bindErr)
	}
	if closeErr != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("release Windows Kerberos context: %w", closeErr)
	}
	_ = networkConn.SetDeadline(time.Time{})

	return conn, nil
}
