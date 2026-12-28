# email-dns-lookup

Look up the SPF, DMARC and BIMI records for a domain, in a web page or from the
command line.

## Web page

Open `index.html` in a browser. There is nothing to install, and it can be
hosted on any static site host, including GitHub Pages.

Enter up to 50 domains at once. To link straight to results, add the domains to
the address: `index.html?domains=example.com,example.org`.

Lookups go from the browser to Cloudflare DNS, or to Google DNS if Cloudflare is
unavailable. BIMI logos load from the address in the record.

## Command line

Requirements:

- Python 3
- `dig` (included with macOS; install `dnsutils` or `bind-utils` on Linux)

```sh
./email_dns_lookup.py                           # prompt for domains
./email_dns_lookup.py example.com example.org   # check the given domains
./email_dns_lookup.py -r 1.1.1.1 example.com    # use a specific DNS server
./email_dns_lookup.py -s brand example.com      # use a non-default BIMI selector
```

You can enter a domain, a URL or an email address.

If a subdomain has no DMARC or BIMI record, its parent domains are checked and
any inherited record is labelled.

## Limitations

Neither version counts SPF's 10-lookup limit, follows SPF includes, or
validates BIMI logos and certificates.
