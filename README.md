# rootcheck

`rootcheck` asks the DNS root servers directly what they have for a domain's
top-level domain.

```sh
go build -o rootcheck .
./rootcheck example.com
./rootcheck io
./rootcheck example.com --all
```

By default it queries all 13 root servers over IPv4, summarizes the delegation
records they return, and shows each root server's response status. It does not
use your recursive resolver.

Flags:

```text
  -all
        show every root server response instead of a consensus summary
  -ip string
        root server address family: 4 or 6 (default "4")
  -timeout duration
        per-query timeout (default 3s)
```
