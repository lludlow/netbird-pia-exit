# Contributing

Bug reports, fixes, and improvements are welcome. For a large change, open an issue first so that we can agree on the approach.

## Build

You need Go (the version is in `go.mod`) and Docker.

```sh
go build ./cmd/pia-wg
docker build -t pia-wg:dev .
```

`pia-wg` runs on Linux only. On other systems, the binary builds, but the tunnel functions are not available.

## Tests

Run the unit tests:

```sh
go test -race ./...
```

The firewall tests make sure that `nft` accepts the ruleset. These tests need `nft` and root permissions. If `nft` is not available, the tests are skipped.

```sh
go test -c -o firewall.test ./internal/firewall
sudo ./firewall.test -test.v
```

### Live tests

The live tests connect to the real PIA servers. They do not run by default.

Test the TLS verification. This test does not need credentials:

```sh
PIA_LIVE=1 go test -run TestLiveTLS -v ./internal/pia
```

Test the login and the key registration. This test needs PIA credentials in files:

```sh
PIA_LIVE=1 PIA_USERNAME_FILE=/path/to/username PIA_PASSWORD_FILE=/path/to/password \
  go test -run TestLiveAddKey -v ./internal/pia
```

## Pull requests

Before you open a pull request, make sure that these commands pass:

```sh
gofmt -l .
go vet ./...
go test -race ./...
```

The CI workflow runs the same checks. It also cross-compiles for `amd64`, `arm64`, and `armv7`.

Use [Conventional Commits](https://www.conventionalcommits.org) for commit messages, for example `fix: retry when the server list is empty`.

## Documentation style

The documentation uses US English and follows the rules of [ASD-STE100 Simplified Technical English](https://www.asd-ste100.org). The most important rules are:

- Write short sentences. A procedural sentence has a maximum of 20 words. A descriptive sentence has a maximum of 25 words.
- Write one instruction in each step. Use the imperative: "Start the containers."
- Use the active voice: "`pia-wg` installs the table," not "The table is installed."
- Use one word for one meaning. For example, use "exit node" every time. Do not also use "exit server" or "gateway."
- Write "make sure that" for checks, "for example" for examples, and "approximately" for estimates.
- Do not use contractions or idioms.
- Put commands, file names, and values in code format.
- Use a table when you compare items or give many values.

## Release

1. Update the image tags in the examples if the minor version changes.
2. Make a tag on `main`, for example `v0.1.0`, and push it.
3. The image workflow publishes `ghcr.io/lludlow/pia-wg` for `linux/amd64`, `linux/arm64`, and `linux/arm/v7`.
