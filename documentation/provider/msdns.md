This provider updates a Microsoft DNS server.

It interacts with the server via PowerShell commands. DNSControl normally runs
on Windows (Windows PowerShell, `powershell.exe`).

DNSControl will use `New-PSSession` to execute the commands remotely if
`pssession` is set in `creds.json` (see below).

# Caveats

* Two systems updating a zone is never a good idea. If Windows Dynamic
  DNS and DNSControl are both updating a zone, there will be
  unhappiness.  DNSControl will blindly remove the dynamic records
  unless precautions such as `IGNORE*` and `NO_PURGE` are in use.

# Running on Non-Windows systems

The DnsServer PowerShell module only exists on Windows. On Linux and macOS,
DNSControl launches PowerShell Core (`pwsh`, which must be in the `PATH`) and
requires `pssession` to be set so that every command is run on a remote
Windows host. If `pssession` is not set, the provider reports an error.

This mode has only been tested with unit tests, not against a live server.

## Configuration

To use this provider, add an entry to `creds.json` with `TYPE` set to `MSDNS`
along with other settings:

* `dnsserver`: (optional) the name of the Microsoft DNS Server to communicate with.
* `pssession`: (optional) run the PowerShell commands on this remote host via `New-PSSession`.
  Required when DNSControl is not running on Windows.
* `psusername`: (optional) the username to connect to the PowerShell PSSession host.
* `pspassword`: (optional) the password to connect to the PowerShell PSSession host.

Example:

{% code title="creds.json" %}
```json
{
  "msdns": {
    "TYPE": "MSDNS",
    "dnsserver": "ny-dc01",
    "psusername": "mywindowsusername",
    "pspassword": "mysupersecurepassword"
  }
}
```
{% endcode %}

An example DNS configuration:

{% code title="dnsconfig.js" %}
```javascript
var REG_NONE = NewRegistrar("none");
var DSP_MSDNS = NewDnsProvider("msdns");

D("example.com", REG_NONE, DnsProvider(DSP_MSDNS),
      A("test", "1.2.3.4"),
);
```
{% endcode %}

## Apex NS records

Windows DNS maintains the apex NS records itself (in Active Directory
integrated zones there is one per DNS server, and AD relies on them), so
this provider **never deletes or changes apex NS records unless
`dnsconfig.js` declares at least one**. With none declared, the existing
apex NS records are left alone.

If you declare any apex NS record, with
[`NAMESERVER()`](../language-reference/domain-modifiers/NAMESERVER.md) or
`NS("@", ...)`, you take over the whole apex NS set: any apex NS record
not in `dnsconfig.js` is deleted. Declare every nameserver, and use
`NAMESERVER_TTL()` if the TTL is not 300. NS records below the apex
(delegations) are always managed like any other record.

## TXT records

Verified against Windows Server 2022 (2026-11-28):

* Each TXT record is a single string of at most 254 characters
  (`Add-DnsServerResourceRecord` rejects 255). Multi-string TXT records are
  joined into one string.
* Empty strings, backslashes (the server drops them), line breaks and NUL
  characters are not supported. Quotes, backticks, `$` and `;` are fine.

## TTLs

The largest TTL is 2147483647. Windows DNS keeps a TTL per record, so
records with the same name and type may have different TTLs.

## Unsupported record types

`CAA` and `DNAME` records can not be created with the DnsServer PowerShell
cmdlets. If one already exists in a zone, DNSControl prints a warning and
leaves it alone. Use [`IGNORE()`](../language-reference/domain-modifiers/IGNORE.md)
if you want to silence the warning.

<!-- provider-features-start -->
- Support Level and Type
  - [Official Support](../provider/index.md#providers-with-official-support): ❌
  - DNS Provider: ✅
  - Registrar: ❌
- API-level Features
  - [Concurrent fetching](../advanced-features/concurrency-verified.md): ❌
  - [dual host](../advanced-features/dual-host.md): ❌
  - create-domains: ❌
  - [get-zones](../commands/get-zones.md): ✅
  - [AUTODNSSEC](../language-reference/domain-modifiers/AUTODNSSEC_ON.md): ❌
- Supported Record Types
  - [A](../language-reference/domain-modifiers/A.md) [AAAA](../language-reference/domain-modifiers/AAAA.md) [CNAME](../language-reference/domain-modifiers/CNAME.md) [MX](../language-reference/domain-modifiers/MX.md) [NAPTR](../language-reference/domain-modifiers/NAPTR.md) [NS](../language-reference/domain-modifiers/NS.md) [PTR](../language-reference/domain-modifiers/PTR.md) [SRV](../language-reference/domain-modifiers/SRV.md) [TXT](../language-reference/domain-modifiers/TXT.md)
    - Unimplemented: [CAA](../language-reference/domain-modifiers/CAA.md) (Add-DnsServerResourceRecord has no -CAA switch)
    - Unimplemented: [DNAME](../language-reference/domain-modifiers/DNAME.md) (There is no PowerShell cmdlet to create them)
<!-- provider-features-end -->
