# CertPing DNS sync

A GitHub Action that keeps the DNS records CertPing serves for your domains in line with a YAML file in your repository. On a pull request it shows what would change; on a push to `main` it makes the changes.

It uses the token API and the API keys you already create on the CertPing API keys page. The key decides what the action can see and do: its domains, its permissions, its IP allowlist and its expiry all apply.

## Usage

Add `certping-dns.yaml` to the repository:

```yaml
zones:
  example.com:
    records:
      - {type: A,   host: www, value: 203.0.113.10, ttl: 300}
      - {type: MX,  host: "@", value: mx1.example.net, priority: 10}
      - {type: TXT, host: _dmarc, value: "v=DMARC1; p=reject"}
```

Store an API key as the repository secret `CERTPING_API_TOKEN`, and add the workflow:

```yaml
on:
  pull_request: {paths: [certping-dns.yaml]}
  push: {branches: [main], paths: [certping-dns.yaml]}
jobs:
  dns:
    runs-on: ubuntu-latest
    permissions: {contents: read, pull-requests: write}
    steps:
      - uses: actions/checkout@v4
      - uses: certping-labs/dns-sync-action@v1
        with:
          api-token: ${{ secrets.CERTPING_API_TOKEN }}
          mode: ${{ github.event_name == 'push' && 'apply' || 'plan' }}
```

The key needs DNS "Read and write" on the domains in the file. A key with DNS "Read" only is enough for `plan`.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `api-token` | required | The API key, `${{ secrets.CERTPING_API_TOKEN }}` |
| `file` | `certping-dns.yaml` | Records file |
| `mode` | `plan` | `plan` shows the changes, `apply` makes them |
| `prune` | `false` | Also delete live records that are not in the file |
| `max-deletes` | `20` | Stop when the plan deletes more records than this, unless the pull request has the override label |
| `comment-on-pr` | `true` | Post the plan as one pull request comment, updated on each push |
| `fail-on-drift` | `false` | In `plan` mode, fail when any change is needed |
| `base-url` | `https://dns-api.certping.com/api/v1/domains/token-api` | Token API base URL |
| `override-label` | `dns-delete-override` | Pull request label that lifts `max-deletes` |
| `github-token` | `${{ github.token }}` | Token for the comment and the label check |
| `version` | the ref you use | Release to download, such as `v1.2.3` |
| `build-from-source` | `false` | Build the tool with Go instead of downloading a release |

## Outputs

`changes`, `creates`, `updates` and `deletes` are counts. `plan-json` is the whole plan as JSON: the changes, the file records left alone and why, the live records not in the file, and any warnings.

## The file

`zones` maps each domain to its records. Each record has `type`, `host` and `value`, and `ttl` (60 to 86400, default 3600). MX records need `priority`; SRV records need `priority`, `weight` and `port`; CAA records need `caa_flag` and `caa_tag`.

Hosts are relative to the domain. `@` is the domain itself, `*` and `*.dev` are wildcards, and `www` and `www.example.com` are the same name. Names are compared the way CertPing stores them: lower case, internationalised names as `xn--` labels, targets without the trailing dot.

The file is checked against the rules the API applies before anything is sent: supported types, the TTL range, no CNAME, NS or DS at `@`, a CNAME alone at its name, one SPF and one DMARC record per name, CAA tags and values, and no record listed twice. Every problem is reported at once, with its line.

`zones: "*"`, or no `zones` key, means every domain the key covers. With no records listed, that is a drift report: the plan lists the live records of each domain. Listing domains narrows the run to those, and every listed domain must be covered by the key, or the run stops before reading anything else.

A `domains:` section (nameservers, auto-renew and so on) is refused with "Domain management through the API is not enabled yet", until the API has routes for it.

## How changes are worked out

A file record and a live record are the same record when their type, host and value match (and the tag, for CAA). A difference in TTL, priority, weight, port or CAA flag is an update to that record, which keeps its ID. Anything else in the file is created.

A name holds only one CNAME, one SPF and one DMARC record, so a changed one updates the record already there instead of adding a second. When a new record needs a name that a CNAME holds (or a new CNAME needs a name other records hold), those records are deleted first. Such deletes appear in the plan and count towards `max-deletes`, even without `prune`.

Live records that are not in the file are kept and listed, unless `prune` is on, in which case they are deleted. `prune` needs an explicit `zones` list.

The action never changes records CertPing manages (shown as system managed, such as the domain's own NS records), and never changes the root MX while email forwarding or CertPing mailboxes receive the domain's mail.

## Apply

Changes are made one at a time: deletes that make way for a CNAME first, then updates, then creates, then pruned deletes. A write the API accepts as `202 PENDING` is followed until the record is `ACTIVE` or `FAILED` (up to five minutes). A `429` is retried after the time the API asks for. The run stops at the first failure and the job summary shows what was done.

Apply refuses to start when the plan is over `max-deletes` without the override label, or when a domain with changes is in a status the API does not accept writes for.

There is no locking on the API side yet: if someone edits the same records in the portal between the plan and the apply, the apply works from the records it reads at the start of its own run.

## How the action runs

The action downloads the `certping-dns-sync` binary for the runner's OS and architecture from this repository's release that matches the ref you use (`@v1` resolves to the newest `v1.x.y` release), and checks it against the release's `SHA256SUMS` before running it. Releases also carry a GitHub build provenance attestation, which you can check with `gh attestation verify`.

Linux, macOS and Windows runners on x64 and arm64 are supported.

### Before a release exists

To try a branch or a commit, use it as the ref and set `build-from-source`. The action then sets up Go with `actions/setup-go` and builds the tool from the action's own source, which takes about half a minute:

```yaml
      - uses: certping-labs/dns-sync-action@main
        with:
          api-token: ${{ secrets.CERTPING_API_TOKEN }}
          build-from-source: "true"
```

A ref that is not a release tag builds from source even without the input.

## Running it locally

The tool works outside Actions too:

```sh
export CERTPING_API_TOKEN=cpk_live_...
certping-dns-sync --file certping-dns.yaml              # plan
certping-dns-sync --file certping-dns.yaml --mode apply
certping-dns-sync --help
```

## Development

```sh
go vet ./...
go test ./...
```

On Windows machines where Smart App Control blocks locally built binaries, run them in Docker:

```sh
docker run --rm -v "$PWD:/src" -v gomod:/go/pkg/mod -w /src golang:1.27.4 go test ./...
```

`internal/certping` is the API client. It has no dependencies on the rest of the repository, so it can move into a shared Go SDK.

The module path is `github.com/certping-labs/dns-sync-action`. To move the repository, change it with `go mod edit -module <new path>` and replace the old path in the imports. `action.yml` finds its releases from the repository it is used from, so it needs no change.

## Releasing

Push a tag such as `v1.2.3`. The release workflow runs the tests, builds the binaries with GoReleaser, publishes them with `SHA256SUMS`, attests them, and moves the `v1` tag to the new release.

## Licence

MIT. See [LICENSE](LICENSE).
