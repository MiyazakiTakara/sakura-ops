// Command sakuraops-release writes, signs and verifies the manifest of the SakuraOps agent release artefacts (NEXT-024, ADR-0004,
// docs/dev/release.md). The packages themselves are built by scripts/release-build.sh (it starts the compiler and the native rpmbuild;
// this program starts no process). It never publishes, tags or uploads anything and holds no key: the signing key is a file the
// caller names, and it must be 0600/0400, owned by the caller and not a symlink.
//
//	sakuraops-release manifest -dir DIR -version V -commit HEX -public-key FILE -source-date-epoch N -agent-binary FILE
//	sakuraops-release deb -stage DIR -version V -arch amd64|arm64 -source-date-epoch N -out FILE.deb
//	sakuraops-release rpmspec -stage DIR -version V -arch amd64|arm64 -source-date-epoch N
//	sakuraops-release sign   -dir DIR -key FILE
//	sakuraops-release verify -dir DIR -public-key FILE -min-version V [-arch amd64|arm64]
//
// Exit codes: 0 ok, 1 refusal or failure, 2 usage.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/transport"
	"github.com/MiyazakiTakara/sakura-ops/internal/release"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: sakuraops-release manifest -dir DIR -version V -commit HEX -public-key FILE -source-date-epoch N -agent-binary FILE")
	fmt.Fprintln(w, "       sakuraops-release deb -stage DIR -version V -arch amd64|arm64 -source-date-epoch N -out FILE.deb")
	fmt.Fprintln(w, "       sakuraops-release rpmspec -stage DIR -version V -arch amd64|arm64 -source-date-epoch N")
	fmt.Fprintln(w, "       sakuraops-release sign -dir DIR -key FILE")
	fmt.Fprintln(w, "       sakuraops-release verify -dir DIR -public-key FILE -min-version V [-arch amd64|arm64]")
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	switch args[0] {
	case "manifest":
		dir := fs.String("dir", "", "directory holding only the built packages; manifest.json is created in it")
		version := fs.String("version", "", "SemVer version without build metadata")
		commit := fs.String("commit", "", "source commit, lower-case hex")
		pub := fs.String("public-key", "", "release public key (SPKI PEM); only its key id is used")
		sde := fs.Int64("source-date-epoch", 0, "the build time (seconds) the packages were stamped with")
		bin := fs.String("agent-binary", "", "a compiled agent binary of this build (its embedded Go version is recorded)")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *dir == "" || *version == "" || *commit == "" || *pub == "" || *sde == 0 || *bin == "" {
			usage(stderr)
			return 2
		}
		pk, err := release.LoadPublicKey(*pub)
		if err != nil {
			return fail(stderr, err)
		}
		m, err := release.WriteManifest(release.ManifestOptions{Dir: *dir, Version: *version, Commit: *commit, SourceDateEpoch: *sde, PublicKey: pk,
			MinProtocol: release.Protocol{Major: transport.ProtocolMajor, Minor: transport.ProtocolMinor}, AgentBinary: *bin})
		if err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintf(stdout, "built %s %s (unsigned): %d artefacts in %s\n", m.Product, m.Version, len(m.Artefacts), *dir)
		for _, a := range m.Artefacts {
			fmt.Fprintf(stdout, "  %s  %s  %s\n", a.SHA256, a.Arch, a.File)
		}
		return 0
	case "deb", "rpmspec":
		stage := fs.String("stage", "", "stage directory with the compiled agent, the unit, the config and scripts/")
		version := fs.String("version", "", "SemVer version without build metadata")
		arch := fs.String("arch", "", "amd64 or arm64")
		sde := fs.Int64("source-date-epoch", 0, "the build time (seconds) every package entry is stamped with")
		out := fs.String("out", "", "deb only: output file (created, never overwritten)")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *stage == "" || *version == "" || *arch == "" || *sde <= 0 || (args[0] == "deb") != (*out != "") {
			usage(stderr)
			return 2
		}
		if args[0] == "rpmspec" {
			abs, err := filepath.Abs(*stage)
			if err != nil {
				return fail(stderr, err)
			}
			spec, err := release.RPMSpec(release.RPMSpecOptions{Version: *version, Arch: *arch, SourceDateEpoch: *sde, StageDir: abs,
				Meta: release.AgentMeta, Layout: release.AgentLayout, Scriptlets: release.AgentScriptlets})
			if err != nil {
				return fail(stderr, err)
			}
			fmt.Fprint(stdout, spec)
			return 0
		}
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) // #nosec G304 -- the caller names its own output file
		if err != nil {
			return fail(stderr, err)
		}
		werr := release.WriteDeb(f, release.DebOptions{StageDir: *stage, Version: *version, Arch: *arch, SourceDateEpoch: *sde,
			Meta: release.AgentMeta, Layout: release.AgentLayout, Scriptlets: release.AgentScriptlets})
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			os.Remove(*out)
			return fail(stderr, werr)
		}
		return 0
	case "sign":
		dir := fs.String("dir", "", "release directory holding manifest.json")
		key := fs.String("key", "", "Ed25519 private key file (PKCS#8 PEM, mode 0600 or 0400, owned by you, not a symlink)")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *dir == "" || *key == "" {
			usage(stderr)
			return 2
		}
		priv, err := release.LoadPrivateKey(*key)
		if err != nil {
			return fail(stderr, err)
		}
		m, err := release.SignDir(*dir, priv)
		if err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintf(stdout, "signed %s %s with %s\n", m.Product, m.Version, m.KeyID)
		return 0
	case "verify":
		dir := fs.String("dir", "", "release directory (manifest.json, manifest.json.sig and the artefacts)")
		pub := fs.String("public-key", "", "pinned release public key (SPKI PEM) from the panel or an independent channel, never from the download")
		minV := fs.String("min-version", "", "lowest acceptable version (anti-downgrade); 0.0.0-0 accepts any version, on purpose")
		arch := fs.String("arch", "", "require an artefact for this architecture")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *dir == "" || *pub == "" || *minV == "" {
			usage(stderr)
			return 2
		}
		pk, err := release.LoadPublicKey(*pub)
		if err != nil {
			return fail(stderr, err)
		}
		v, err := release.Verify(release.VerifyOptions{Dir: *dir, PublicKey: pk, MinVersion: *minV, Arch: *arch})
		if err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintf(stdout, "verified %s %s signed by %s\n", v.Manifest.Product, v.Manifest.Version, v.Manifest.KeyID)
		for _, a := range v.Manifest.Artefacts {
			fmt.Fprintf(stdout, "  ok  %s  %s  %s  %s\n", a.Arch, a.Format, a.Maturity, a.File)
		}
		return 0
	}
	usage(stderr)
	return 2
}

func fail(w io.Writer, err error) int {
	fmt.Fprintln(w, "sakuraops-release:", err)
	return 1
}
