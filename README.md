# rootcheck

`rootcheck` asks the DNS root servers directly for a TLD delegation. When you
pass a full domain, it follows the root referral to the parent registry servers
and reports that domain's NS delegation.

```sh
make
./rootcheck example.com
./rootcheck io
./rootcheck example.com -s
./rootcheck example.com --all
```

Build and test targets:

```sh
make build
make test
make install
make clean
```

By default it queries all 13 root servers over IPv4, summarizes the delegation
records they return, and shows each root server's response status. For full
domains, it also queries the parent registry servers found through root glue.
It does not use your recursive resolver.

Flags:

```text
  -a, -all, --all
        show every root server response instead of a consensus summary
  -h, --help
        show help
  -i, -ip, --ip string
        root server address family: 4 or 6 (default "4")
  -s, -short, --short
        short output: show only records returned by the root
  -t, -timeout, --timeout duration
        per-query timeout (default 3s)
  -v, -verbosity, --verbosity string
        output verbosity: short, summary, or all (default "summary")
```
