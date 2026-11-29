# WinNyx

WinNyx is a Windows CLI tool for checking a host, reviewing local privilege risks, and looking around an Active Directory environment.

Pick one phase per run. When it is done, WinNyx writes JSON and HTML reports for you. It is read only. It does not exploit findings, change system settings, grab credentials, set up persistence, or move between machines.

## What it can check

1. **Host Enumeration**: Windows details, local users and groups, processes, services, scheduled tasks, installed software, network info, and selected security settings.
2. **Privilege Escalation Assessment**: Token privileges, service and task settings, registry, autoruns, PATH folders, and related permissions.
3. **Active Directory Enumeration**: Domain details, users, groups, computers, OUs, GPO links, SPNs, delegation settings, domain controllers, and trusts.
4. **AD Security Assessment**: Selected Kerberos, delegation, ACL, privileged group, and account settings.
5. **Reports**: Timestamped JSON and HTML reports with evidence, recommendations, collection summaries, and any errors WinNyx ran into.

## Menu preview

```text
WinNyx
Windows Harvesting & Security Assessment

  [1] Host Enumeration
  [2] Privilege Escalation Assessment
  [3] Active Directory Enumeration
  [4] Active Directory Security Assessment
  [0] Exit

[nyx]>
```

## Build

You will need Go 1.27 or newer. On Windows, run:

```powershell
go build -o WinNyx.exe .
```

Building from another system works too. For 64 bit Windows, run:

```sh
GOOS=windows GOARCH=amd64 go build -o WinNyx.exe .
```

For 32 bit Windows, use:

```sh
GOOS=windows GOARCH=386 go build -o WinNyx-386.exe .
```

## Run it

Start the executable without arguments:

```powershell
.\WinNyx.exe
```

Choose one of the four phases from the menu. WinNyx ain't take command line flags or arguments. The AD phases ask for a domain controller hostname and search base DN. Press Enter to use discovery and the default search base. Each phase runs only the collectors it needs. The two AD phases collect their own directory data, so either one can run on its own.

Reports go in the current working folder:

```text
reports/
  <hostname>/
    <timestamp>/
      report.json
      report.html
```

## Reports

Reports include the tool version, run time, selected phase, execution context, collection summary, findings, evidence, recommendations, and collection errors. What shows up depends on the machine and the access available to WinNyx.

WinNyx masks common patterns such as `password=value` and bearer tokens in report text. Raw AD security descriptors and raw RBCD descriptors are left out of the JSON report. Report files get restricted permissions where the operating system supports them. They can still contain account names, file paths, and network details, so keep them somewhere sensible.

## A few limits

1. Host and local privilege collection need Windows. Other builds are useful for development and tests, but those collectors return `UNSUPPORTED_OS`.
2. AD collection uses the current Windows logon context through SSPI GSSAPI. WinNyx does not ask for or save a username or password.
3. The domain controller needs LDAP StartTLS and a certificate trusted by Windows. Kerberos needs a hostname, so an IP address will not work. There is no plain LDAP fallback.
4. Automatic discovery uses `USERDNSDOMAIN` and an LDAP SRV lookup for that domain. If discovery does not work, enter the domain controller hostname yourself.
5. AD ACL checks do not evaluate every effective permission. DCSync and dangerous ACEs granted to custom principals are not classified. ACL inheritance, nested trustees, and application requirements may need a manual review.
6. WinNyx collects GPO links and directory ACLs, but it does not read policy files or check SYSVOL permissions.
7. Old account observations use `lastLogonTimestamp` with a 90 day threshold. That value is approximate, so it does not prove an account is unused.
8. Network checks report local shares and connected mapped resources. WinNyx does not scan other hosts or the network.
9. A successful build does not prove that Windows APIs or LDAP work as expected on a live system.

## Tests

Run the automated tests and static checks with:

```sh
go test ./...
go vet ./...
```

To build Windows versions from another system:

```sh
GOOS=windows GOARCH=amd64 go build -o /tmp/WinNyx-amd64.exe .
GOOS=windows GOARCH=386 go build -o /tmp/WinNyx-386.exe .
```

Automated tests cover phase selection, collector execution, assessment rules, ACL parsing, report generation, HTML escaping, and common secret masking. WinNyx has also been tried on Windows. The exact coverage depends on the test environment. If you have not checked these yet, try a standard user and an administrator, a standalone and a domain joined machine, access and LDAP failures, empty and large result sets, and interrupted collection.

## Use it with permission

Only run WinNyx on systems and directories you own or have permission to assess. Check the scope before running an AD phase, and treat the reports as sensitive data. Be careful guyss
