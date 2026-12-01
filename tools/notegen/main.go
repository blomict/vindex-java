// Command notegen writes signed-note, checkpoint and signature test vectors for the Java
// implementation, using Go's reference implementations as the oracle:
//
//   - golang.org/x/mod/sumdb/note for signed notes and Ed25519 note signatures (type 0x01)
//   - filippo.io/torchwood for checkpoint cosignatures, Ed25519 (0x04) and ML-DSA-44 (0x06)
//   - crypto/ed25519 and crypto/mldsa for the Wycheproof signature verdicts
//
// Keys are derived from fixed seeds and cosignatures use fixed timestamps, so the output is
// deterministic. Every generated note is opened with the reference verifiers before it is
// written, and the verdicts recorded in the output are the reference verdicts.
//
// Usage:
//
//	go run . -wycheproof <path to a C2SP/wycheproof checkout> \
//	    -out ../../note/src/test/resources/com/blomict/vindex/note
package main

import (
	"bufio"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
)

func main() {
	wycheproofDir := flag.String("wycheproof", "", "path to a C2SP/wycheproof checkout")
	outDir := flag.String("out", "", "output directory")
	flag.Parse()
	if *wycheproofDir == "" || *outDir == "" {
		log.Fatal("both -wycheproof and -out are required")
	}
	writeFile(filepath.Join(*outDir, "go-note-vectors.txt"), writeNoteVectors)
	writeFile(filepath.Join(*outDir, "go-unicode-spaces.txt"), writeUnicodeSpaces)
	commit := gitHead(*wycheproofDir)
	writeFile(filepath.Join(*outDir, "wycheproof-ed25519.txt"), func(w *bufio.Writer) {
		writeEd25519Wycheproof(w, *wycheproofDir, commit)
	})
	writeFile(filepath.Join(*outDir, "wycheproof-mldsa44.txt"), func(w *bufio.Writer) {
		writeMLDSA44Wycheproof(w, *wycheproofDir, commit)
	})
}

// --- Keys -------------------------------------------------------------------------------

func seed(label string) []byte {
	s := sha256.Sum256([]byte("vindex-java/notegen " + label))
	return s[:]
}

type ed25519LogKey struct {
	signer note.Signer
	vkey   string
}

func newEd25519LogKey(name string) ed25519LogKey {
	priv := ed25519.NewKeyFromSeed(seed(name + " ed25519"))
	vkey, err := note.NewEd25519VerifierKey(name, priv.Public().(ed25519.PublicKey))
	check(err)
	v, err := note.NewVerifier(vkey)
	check(err)
	skey := fmt.Sprintf("PRIVATE+KEY+%s+%08x+%s", name, v.KeyHash(),
		base64.StdEncoding.EncodeToString(append([]byte{1}, priv.Seed()...)))
	signer, err := note.NewSigner(skey)
	check(err)
	return ed25519LogKey{signer, vkey}
}

// cosigner signs checkpoints with a fixed timestamp. The signed-message formats are written
// out here so the timestamp can be fixed; torchwood's verifier is the oracle that checks them.
type cosigner struct {
	name      string
	keyHash   uint32
	vkey      string
	timestamp uint64
	sign      func(text []byte, timestamp uint64) []byte
}

func (c *cosigner) Name() string    { return c.name }
func (c *cosigner) KeyHash() uint32 { return c.keyHash }
func (c *cosigner) Sign(text []byte) ([]byte, error) {
	sig := binary.BigEndian.AppendUint64(nil, c.timestamp)
	return append(sig, c.sign(text, c.timestamp)...), nil
}

func (c *cosigner) at(timestamp uint64) *cosigner {
	copy := *c
	copy.timestamp = timestamp
	return &copy
}

func newEd25519Cosigner(name string) *cosigner {
	priv := ed25519.NewKeyFromSeed(seed(name + " cosignature/ed25519"))
	v, err := torchwood.NewCosignatureVerifierFromKey(name, priv.Public())
	check(err)
	return &cosigner{
		name:    name,
		keyHash: v.KeyHash(),
		vkey:    v.String(),
		sign: func(text []byte, t uint64) []byte {
			msg := fmt.Sprintf("cosignature/v1\ntime %d\n%s", t, text)
			return ed25519.Sign(priv, []byte(msg))
		},
	}
}

func newMLDSA44Cosigner(name string) *cosigner {
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed(name+" cosignature/ml-dsa-44"))
	check(err)
	v, err := torchwood.NewCosignatureVerifierFromKey(name, priv.PublicKey())
	check(err)
	return &cosigner{
		name:    name,
		keyHash: v.KeyHash(),
		vkey:    v.String(),
		sign: func(text []byte, t uint64) []byte {
			c, err := torchwood.ParseCheckpoint(string(text))
			check(err)
			// struct { label[12]; name<1..255>; uint64 timestamp; origin<1..255>;
			//          uint64 start; uint64 end; hash[32] } CosignedSubtree
			m := []byte("subtree/v1\n\x00")
			m = append(m, byte(len(name)))
			m = append(m, name...)
			m = binary.BigEndian.AppendUint64(m, t)
			m = append(m, byte(len(c.Origin)))
			m = append(m, c.Origin...)
			m = binary.BigEndian.AppendUint64(m, 0)
			m = binary.BigEndian.AppendUint64(m, uint64(c.N))
			m = append(m, c.Hash[:]...)
			sig, err := priv.SignDeterministic(m, crypto.Hash(0))
			check(err)
			return sig
		},
	}
}

// --- Notes and checkpoints --------------------------------------------------------------

type noteCase struct {
	id      string
	comment string
	text    string
	signers []note.Signer
	trusted []string
	// raw, if set, is used verbatim instead of signing text.
	raw string
}

func writeNoteVectors(w *bufio.Writer) {
	fmt.Fprintln(w, "# Signed notes and checkpoints, verified with golang.org/x/mod/sumdb/note and")
	fmt.Fprintln(w, "# filippo.io/torchwood. Generated by tools/notegen; do not edit.")
	fmt.Fprintln(w, "#")
	fmt.Fprintln(w, "# case <id>")
	fmt.Fprintln(w, "# trust <vkey>                           (zero or more)")
	fmt.Fprintln(w, "# note <base64 of the signed note bytes>")
	fmt.Fprintln(w, "# verified <key name> <key ID> <timestamp or ->  (in note order, zero or more)")
	fmt.Fprintln(w, "# end")

	sofa := "example.com/behind-the-sofa"
	sofaLog := newEd25519LogKey(sofa)
	sofaPQLog := newMLDSA44Cosigner(sofa)
	witnessEd := newEd25519Cosigner("example.com/witness-ed25519")
	witnessPQ := newMLDSA44Cosigner("example.com/witness-ml-dsa-44")
	strangerEd := newEd25519Cosigner("example.com/stranger")
	impostorLog := newEd25519LogKey(sofa + "-impostor")

	sofaCheckpoint := sofa + "\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n"
	emptyCheckpoint := "example.com/empty\n0\n47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n"
	extendedCheckpoint := sofa + "\n20852164\nnND/nri/U0xuHUrYSy0HtMeal2vzD9V4k/BO79C+QeI=\n" +
		"first extension line\nsecond extension — with an em dash\n"
	emptyLog := newEd25519LogKey("example.com/empty")

	cases := []noteCase{
		{
			id:      "spec-signed-note-example",
			comment: "The example from c2sp.org/signed-note.",
			raw: "This is an example message.\n\n— example.com/foo " +
				"Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n",
			trusted: []string{"example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k"},
		},
		{
			id:      "text-with-empty-lines",
			comment: "Note text may contain empty lines; the last empty line separates the signatures.",
			text:    "Line one\n\nLine three, after an empty line\n\n",
			signers: []note.Signer{sofaLog.signer},
			trusted: []string{sofaLog.vkey},
		},
		{
			id:      "text-unicode",
			comment: "Non-ASCII UTF-8 text, including U+007F and a non-breaking space.",
			text:    "Ognuno sta solo sul cuor della terra\ntrafitto da un raggio di sole:\n\ned è subito sera.\x7f \n",
			signers: []note.Signer{sofaLog.signer},
			trusted: []string{sofaLog.vkey},
		},
		{
			id:      "checkpoint-all-signature-types",
			comment: "Ed25519 log signature, Ed25519 cosignature and ML-DSA-44 cosignature.",
			text:    sofaCheckpoint,
			signers: []note.Signer{sofaLog.signer, witnessEd.at(1679315147), witnessPQ.at(1764633600)},
			trusted: []string{sofaLog.vkey, witnessEd.vkey, witnessPQ.vkey},
		},
		{
			id:      "checkpoint-trust-subset",
			comment: "Same note, trusting only the ML-DSA-44 witness; the other signatures are ignored.",
			text:    sofaCheckpoint,
			signers: []note.Signer{sofaLog.signer, witnessEd.at(1679315147), witnessPQ.at(1764633600)},
			trusted: []string{witnessPQ.vkey},
		},
		{
			id:      "checkpoint-ml-dsa-44-log",
			comment: "A log authenticating itself with an ML-DSA-44 cosignature named after its origin.",
			text:    sofaCheckpoint,
			signers: []note.Signer{sofaPQLog.at(1764633601)},
			trusted: []string{sofaPQLog.vkey},
		},
		{
			id:      "checkpoint-empty-tree",
			comment: "Tree size 0 with the empty root, and boundary timestamps 0 and 2^63-1.",
			text:    emptyCheckpoint,
			signers: []note.Signer{emptyLog.signer, witnessEd.at(math.MaxInt64), witnessPQ.at(0)},
			trusted: []string{emptyLog.vkey, witnessEd.vkey, witnessPQ.vkey},
		},
		{
			id:      "checkpoint-extension-lines",
			comment: "Extension lines are signed by Ed25519 signatures and cosignatures.",
			text:    extendedCheckpoint,
			signers: []note.Signer{sofaLog.signer, witnessEd.at(1764633602)},
			trusted: []string{sofaLog.vkey, witnessEd.vkey, witnessPQ.vkey},
		},
		{
			id:      "checkpoint-unknown-signers",
			comment: "Signatures from unknown keys, including one with the log's name, are ignored.",
			text:    sofaCheckpoint,
			signers: []note.Signer{
				strangerEd.at(1764633603), sofaLog.signer, renamed(impostorLog.signer, sofa),
			},
			trusted: []string{sofaLog.vkey},
		},
	}

	for _, c := range cases {
		msg := []byte(c.raw)
		if c.raw == "" {
			var err error
			msg, err = note.Sign(&note.Note{Text: c.text}, c.signers...)
			check(err)
		}
		var verifiers []note.Verifier
		types := map[string]byte{}
		for _, vkey := range c.trusted {
			v := referenceVerifier(vkey)
			verifiers = append(verifiers, v)
			types[fmt.Sprintf("%s %08x", v.Name(), v.KeyHash())] = vkeyType(vkey)
		}
		n, err := note.Open(msg, note.VerifierList(verifiers...))
		check(err)

		fmt.Fprintln(w)
		fmt.Fprintf(w, "# %s\n", c.comment)
		fmt.Fprintf(w, "case %s\n", c.id)
		for _, vkey := range c.trusted {
			fmt.Fprintf(w, "trust %s\n", vkey)
		}
		fmt.Fprintf(w, "note %s\n", base64.StdEncoding.EncodeToString(msg))
		for _, sig := range n.Sigs {
			id := fmt.Sprintf("%s %08x", sig.Name, sig.Hash)
			timestamp := "-"
			if types[id] != 1 {
				t, err := torchwood.CosignatureTimestamp(sig)
				check(err)
				timestamp = fmt.Sprint(t)
			}
			fmt.Fprintf(w, "verified %s %s\n", id, timestamp)
		}
		fmt.Fprintln(w, "end")
	}
}

// renamed signs with s but claims another key name, producing a signature line whose name
// matches a trusted key but whose key ID does not.
func renamed(s note.Signer, name string) note.Signer {
	return renamedSigner{s, name}
}

type renamedSigner struct {
	note.Signer
	name string
}

func (r renamedSigner) Name() string { return r.name }

func vkeyType(vkey string) byte {
	_, rest, _ := strings.Cut(vkey, "+")
	_, key64, _ := strings.Cut(rest, "+")
	key, err := base64.StdEncoding.DecodeString(key64)
	check(err)
	return key[0]
}

func referenceVerifier(vkey string) note.Verifier {
	switch vkeyType(vkey) {
	case 1:
		v, err := note.NewVerifier(vkey)
		check(err)
		return v
	case 4, 6:
		v, err := torchwood.NewCosignatureVerifier(vkey)
		check(err)
		return v
	default:
		log.Fatalf("unsupported vkey type in %s", vkey)
		return nil
	}
}

// --- Unicode spaces ---------------------------------------------------------------------

func writeUnicodeSpaces(w *bufio.Writer) {
	fmt.Fprintln(w, "# Every code point for which Go's unicode.IsSpace is true. Key names in")
	fmt.Fprintln(w, "# golang.org/x/mod/sumdb/note must not contain any of them.")
	fmt.Fprintf(w, "# Go %s, Unicode %s. Generated by tools/notegen; do not edit.\n",
		goVersion(), unicode.Version)
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if unicode.IsSpace(r) {
			fmt.Fprintf(w, "%04x\n", r)
		}
	}
}

// --- Wycheproof --------------------------------------------------------------------------

type wycheproofFile struct {
	Algorithm  string `json:"algorithm"`
	TestGroups []struct {
		PublicKey json.RawMessage `json:"publicKey"`
		Tests     []struct {
			TcID   int    `json:"tcId"`
			Msg    string `json:"msg"`
			Sig    string `json:"sig"`
			Ctx    string `json:"ctx"`
			Result string `json:"result"`
		} `json:"tests"`
	} `json:"testGroups"`
}

func readWycheproof(dir, name string) wycheproofFile {
	data, err := os.ReadFile(filepath.Join(dir, "testvectors_v1", name))
	check(err)
	var f wycheproofFile
	check(json.Unmarshal(data, &f))
	return f
}

func writeWycheproofHeader(w *bufio.Writer, commit, name, reference string) {
	fmt.Fprintf(w, "# Wycheproof %s at C2SP/wycheproof@%s (Apache-2.0),\n", name, commit)
	fmt.Fprintf(w, "# with the verdict of Go's %s (%s). Generated by tools/notegen; do not edit.\n",
		reference, goVersion())
	fmt.Fprintln(w, "#")
	fmt.Fprintln(w, "# <tcId> <public key hex> <message hex or -> <signature hex or -> <wycheproof result> <go verdict>")
}

func writeEd25519Wycheproof(w *bufio.Writer, dir, commit string) {
	f := readWycheproof(dir, "ed25519_test.json")
	writeWycheproofHeader(w, commit, "ed25519_test.json", "crypto/ed25519")
	for _, g := range f.TestGroups {
		var pk struct {
			Pk string `json:"pk"`
		}
		check(json.Unmarshal(g.PublicKey, &pk))
		key := mustHex(pk.Pk)
		for _, t := range g.Tests {
			msg, sig := mustHex(t.Msg), mustHex(t.Sig)
			ok := len(key) == ed25519.PublicKeySize && ed25519.Verify(key, msg, sig)
			writeWycheproofLine(w, t.TcID, pk.Pk, t.Msg, t.Sig, t.Result, ok)
		}
	}
}

func writeMLDSA44Wycheproof(w *bufio.Writer, dir, commit string) {
	f := readWycheproof(dir, "mldsa_44_verify_test.json")
	writeWycheproofHeader(w, commit, "mldsa_44_verify_test.json", "crypto/mldsa")
	fmt.Fprintln(w, "# Only tests with an empty context are included: C2SP cosignatures use none.")
	for _, g := range f.TestGroups {
		var pkHex string
		check(json.Unmarshal(g.PublicKey, &pkHex))
		for _, t := range g.Tests {
			if t.Ctx != "" {
				continue
			}
			ok := false
			if pk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), mustHex(pkHex)); err == nil {
				ok = mldsa.Verify(pk, mustHex(t.Msg), mustHex(t.Sig), nil) == nil
			}
			writeWycheproofLine(w, t.TcID, pkHex, t.Msg, t.Sig, t.Result, ok)
		}
	}
}

func writeWycheproofLine(w *bufio.Writer, id int, pk, msg, sig, result string, ok bool) {
	verdict := "invalid"
	if ok {
		verdict = "valid"
	}
	fmt.Fprintf(w, "%d %s %s %s %s %s\n", id, orDash(pk), orDash(msg), orDash(sig), result, verdict)
}

// --- Helpers -----------------------------------------------------------------------------

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	check(err)
	return b
}

func goVersion() string {
	return runtime.Version()
}

func gitHead(dir string) string {
	out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	check(err)
	return strings.TrimSpace(string(out))
}

func writeFile(path string, write func(*bufio.Writer)) {
	f, err := os.Create(path)
	check(err)
	w := bufio.NewWriter(f)
	write(w)
	check(errors.Join(w.Flush(), f.Close()))
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
