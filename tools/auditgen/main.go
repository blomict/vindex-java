// Command auditgen writes c2sp.org/tlog-vindex auditing fixtures for the Java auditor.
//
// It serves an input log and several output logs as c2sp.org/tlog-tiles directories:
//
//	input/            an input log of 3000 text entries, signed by an Ed25519 log key
//	honest/           the output log of an honest index over the input log, with four states
//	forked-input/     state 1 commits to an input log root from a different history
//	injected-key/     state 2 files an entry under a key the entry does not contain
//	dropped-entry/    state 3 leaves out one occurrence of a key
//	suffix/           an honest index of the input log from entry 500 onward
//
// The output logs are signed by an Ed25519 log key and cosigned by an Ed25519 witness.
// expected.txt says which state of each output log an auditor must reject, and why.
// input-checkpoint-1000 is a signed input checkpoint at size 1000; input-checkpoint-forked is a
// signed input checkpoint at size 3000 with a root from a different history.
//
// The index uses the reference Merkle Patricia Trie (filippo.io/torchwood/mpt) and this mapping
// function, defined in prose so that auditors can implement it independently:
//
//	The keys of an entry are its fields, as split by Go's bytes.Fields (at runs of Unicode white
//	space, reading the entry as UTF-8), that are canonical keys.
//
// map-vectors.txt records the keys this function extracts from awkward entries.
//
// reference-responses.txt holds keys and values responses for the honest index's last state,
// proven with the reference trie and accepted by the reference client, for testing an indexer.
//
// Usage: go run . ../../auditor/src/test/resources/com/blomict/vindex/auditor
package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unicode"

	"filippo.io/torchwood"
	"filippo.io/torchwood/mpt"
	"github.com/transparency-dev/incubator/vindex/client"
	"github.com/transparency-dev/merkle/compact"
	"github.com/transparency-dev/merkle/rfc6962"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

const (
	inputOrigin  = "example.com/audit-input"
	outputOrigin = "example.com/audit-output"
	witnessName  = "example.com/audit-witness"
	inputSize    = 3000
)

var b64 = base64.StdEncoding.EncodeToString

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: auditgen <output directory>")
	}
	dir := os.Args[1]
	check(os.RemoveAll(filepath.Join(dir, "logs")))

	inputSigner, inputVKey := ed25519Signer(inputOrigin)
	outputSigner, outputVKey := ed25519Signer(outputOrigin)
	witnessPriv := ed25519.NewKeyFromSeed(seed("witness"))
	witnessVerifier, err := torchwood.NewCosignatureVerifierFromKey(witnessName, witnessPriv.Public())
	check(err)
	witness := &cosigner{name: witnessName, keyHash: witnessVerifier.KeyHash(), priv: witnessPriv}

	entries := inputEntries()
	inputRoots := writeLog(filepath.Join(dir, "logs", "input"), inputOrigin, entries, []int64{1000}, inputSigner)
	write(filepath.Join(dir, "input-checkpoint-1000"), signCheckpoint(inputOrigin, 1000, inputRoots[1000], inputSigner))
	write(filepath.Join(dir, "input-checkpoint-forked"),
		signCheckpoint(inputOrigin, inputSize, sha256.Sum256([]byte("a different input history")), inputSigner))

	sizes := []int64{0, 700, 1500, inputSize}
	outputs := []struct {
		name     string
		from     int64
		sizes    []int64
		expected string
		tweak    func(index int, keys []string) []string
		forkAt   int
	}{
		{"honest", 0, sizes, "- -", nil, -1},
		{"forked-input", 0, sizes, "1 INPUT_ROOT_MISMATCH", nil, 1},
		{"injected-key", 0, sizes, "2 MPT_ROOT_MISMATCH", func(index int, keys []string) []string {
			if index == 1000 {
				return append(keys, "evil.example.")
			}
			return keys
		}, -1},
		{"dropped-entry", 0, sizes, "3 MPT_ROOT_MISMATCH", dropOne(entries, 1500, "golang.org/x/crypto"), -1},
		{"suffix", 500, []int64{500, 1500, inputSize}, "- -", nil, -1},
	}
	expected, err := os.Create(filepath.Join(dir, "expected.txt"))
	check(err)
	fmt.Fprintln(expected, "# <output log> <from> <first state an auditor rejects> <reason>, or - -")
	for _, o := range outputs {
		idx := states(entries, o.from, o.sizes, inputRoots, o.tweak, o.forkAt)
		logDir := filepath.Join(dir, "logs", o.name)
		writeLog(logDir, outputOrigin, idx.entries, nil, outputSigner, witness)
		fmt.Fprintf(expected, "%s %d %s\n", o.name, o.from, o.expected)
		if o.name == "honest" {
			checkpoint, err := os.ReadFile(filepath.Join(logDir, "checkpoint"))
			check(err)
			writeReferenceResponses(filepath.Join(dir, "reference-responses.txt"), idx, checkpoint,
				must(note.NewVerifier(outputVKey)), witnessVerifier)
		}
	}
	check(expected.Close())

	f, err := os.Create(filepath.Join(dir, "keys.txt"))
	check(err)
	fmt.Fprintf(f, "input-log %s\noutput-log %s\nwitness %s\n", inputVKey, outputVKey, witnessVerifier.String())
	check(f.Close())

	writeMapVectors(filepath.Join(dir, "map-vectors.txt"))
}

// --- The input log ------------------------------------------------------------------------

var vocabulary = []string{
	"golang.org/x/crypto", "golang.org/x/net", "golang.org/x/mod", "golang.org/x/!text",
	"com.example.", "com.example.mail.", "com.example.www.", "org.golang.", "a", "~", "!",
	"github.com/blomict/vindex-java", "k8s.io/client-go", "rsc.io/quote",
}

// inputEntries is deterministic text built from the vocabulary, with separators and noise
// that a careless tokenizer would handle differently from bytes.Fields.
func inputEntries() [][]byte {
	separators := []string{" ", "\t", "\n", "  ", " ", "\u0085", " ", "\v\f\r"}
	noise := []string{"naïve", "\xff\xfe", strings.Repeat("z", 1025), " ", ""}
	var entries [][]byte
	for i := 0; i < inputSize; i++ {
		h := sha256.Sum256([]byte(fmt.Sprint("entry ", i)))
		var b strings.Builder
		for j := 0; j < 1+int(h[0])%4; j++ {
			b.WriteString(vocabulary[int(h[1+j])%len(vocabulary)])
			b.WriteString(separators[int(h[5+j])%len(separators)])
		}
		if h[9]%5 == 0 {
			b.WriteString(noise[int(h[10])%len(noise)])
		}
		if h[11]%7 == 0 {
			fmt.Fprintf(&b, " unique/%d", i)
		}
		entries = append(entries, []byte(b.String()))
	}
	return entries
}

// --- The mapping function ----------------------------------------------------------------

func isCanonicalKey(b []byte) bool {
	if len(b) == 0 || len(b) > 1024 {
		return false
	}
	for _, c := range b {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func mapKeys(entry []byte) []string {
	var keys []string
	for _, field := range bytes.Fields(entry) {
		if isCanonicalKey(field) && !slices.Contains(keys, string(field)) {
			keys = append(keys, string(field))
		}
	}
	slices.Sort(keys)
	return keys
}

func writeMapVectors(path string) {
	f, err := os.Create(path)
	check(err)
	w := bufio.NewWriter(f)
	fmt.Fprintln(w, "# Keys extracted by the mapping function from awkward entries, with Go's bytes.Fields.")
	fmt.Fprintf(w, "# %s. Generated by tools/auditgen; do not edit.\n", runtime.Version())
	fmt.Fprintln(w, "# spaces <every code point for which unicode.IsSpace is true, in hex>")
	fmt.Fprintln(w, "# <base64 entry> <keys, separated by spaces>")
	var spaces []string
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if unicode.IsSpace(r) {
			spaces = append(spaces, fmt.Sprintf("%x", r))
		}
	}
	fmt.Fprintf(w, "spaces %s\n", strings.Join(spaces, ","))
	for _, e := range []string{
		"", " ", "a", "a b", "a  b\tc\nd", "a b", "a\u0085b", "a b", "a　b",
		"a​b", "a\x1cb", "a\x7fb", "\xff a \xfe", "a\xffb c", "naïve x", "x x x",
		strings.Repeat("y", 1024) + " " + strings.Repeat("y", 1025),
		"\v\fa\r\n", "a,b c,d",
		// Invalid UTF-8 never separates fields: overlong spaces, surrogates, truncated sequences.
		"a\xc0\xa0b", "a\xe0\x80\xa0b", "a\xe0\x82\x85b", "a\xed\xa0\x80b", "a\xe2\x80",
		"a\xe2\x80 b", "a\xe2\x80\xa8", "\xe2\x80\xa8a", "a\xe1\x9a\x80b", "a\xe3\x80\x80b",
		"a\xf0\x9f\x98\x80b", "a\x80\xa0b", "a\xc2\xc2\xa0b",
	} {
		fmt.Fprintln(w, strings.Join(append([]string{b64([]byte(e))}, mapKeys([]byte(e))...), " "))
	}
	for _, e := range inputEntries()[:200] {
		fmt.Fprintln(w, strings.Join(append([]string{b64(e)}, mapKeys(e)...), " "))
	}
	check(w.Flush())
	check(f.Close())
}

// --- Index states ------------------------------------------------------------------------

// dropOne returns a tweak that leaves key out of the first entry at or after start that has it.
func dropOne(entries [][]byte, start int, key string) func(int, []string) []string {
	target := -1
	for i := start; i < len(entries) && target < 0; i++ {
		if slices.Contains(mapKeys(entries[i]), key) {
			target = i
		}
	}
	if target < 0 {
		log.Fatalf("no entry from %d has %s", start, key)
	}
	return func(index int, keys []string) []string {
		if index == target {
			return slices.DeleteFunc(keys, func(k string) bool { return k == key })
		}
		return keys
	}
}

// states returns the state entries of an index over the input entries at each size. tweak, if
// set, changes the keys an entry is filed under; forkAt, if not -1, replaces that state's input
// root with a root from a different history.
// index is an index's published state entries, and its trie and occurrences at the last one.
type index struct {
	entries     [][]byte
	tree        mpt.Tree
	occurrences map[string][]uint64
	from, size  int64
}

func states(entries [][]byte, from int64, sizes []int64, inputRoots map[int64]tlog.Hash,
	tweak func(int, []string) []string, forkAt int) *index {
	tree := mpt.NewMemTree()
	occurrences := map[string][]uint64{}
	var out [][]byte
	prev := from
	for version, size := range sizes {
		changed := map[string]bool{}
		for i := prev; i < size; i++ {
			keys := mapKeys(entries[i])
			if tweak != nil {
				keys = tweak(int(i), keys)
			}
			for _, k := range keys {
				occurrences[k] = append(occurrences[k], uint64(i))
				changed[k] = true
			}
		}
		var keys []string
		for k := range changed {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			root := valueRoot(occurrences[k])
			check(tree.Set(mpt.Key(k), mpt.Val(root[:])))
		}
		snap, err := tree.Snap(int64(version))
		check(err)
		inputRoot := [32]byte(inputRoots[size])
		if version == forkAt {
			inputRoot = sha256.Sum256([]byte("a different input history"))
		}
		out = append(out, []byte(fmt.Sprintf(
			"c2sp.org/tlog-vindex-state@v1\ninput-origin %s\nfrom %d\ninput-size %d\ninput-root %s\nmpt-root %s\n",
			inputOrigin, from, size, b64(inputRoot[:]), b64(snap.Hash[:]))))
		prev = size
	}
	return &index{entries: out, tree: tree, occurrences: occurrences, from: from, size: prev}
}

func valueRoot(indices []uint64) [32]byte {
	rf := compact.RangeFactory{Hash: rfc6962.DefaultHasher.HashChildren}
	r := rf.NewEmptyRange(0)
	for _, idx := range indices {
		check(r.Append(rfc6962.DefaultHasher.HashLeaf(binary.BigEndian.AppendUint64(nil, idx)), nil))
	}
	root, err := r.GetRootHash(nil)
	check(err)
	return [32]byte(root)
}

// --- Tiled logs --------------------------------------------------------------------------

// writeLog writes a tlog-tiles log of the entries, signed by the signers, and returns the root
// hash at every size. The log also serves the tiles of earlier published checkpoints.
func writeLog(dir, origin string, entries [][]byte, published []int64, signers ...note.Signer) map[int64]tlog.Hash {
	var stored []tlog.Hash
	hashes := tlog.HashReaderFunc(func(ids []int64) ([]tlog.Hash, error) {
		out := make([]tlog.Hash, len(ids))
		for i, id := range ids {
			out[i] = stored[id]
		}
		return out, nil
	})
	roots := map[int64]tlog.Hash{0: tlog.Hash(sha256.Sum256(nil))}
	for i, e := range entries {
		h, err := tlog.StoredHashes(int64(i), e, hashes)
		check(err)
		stored = append(stored, h...)
		root, err := tlog.TreeHash(int64(i+1), hashes)
		check(err)
		roots[int64(i+1)] = root
	}
	n := int64(len(entries))
	// A log keeps the partial tiles of every checkpoint it published.
	for _, size := range append(published, n) {
		for _, t := range tlog.NewTiles(torchwood.TileHeight, 0, size) {
			data, err := tlog.ReadTileData(t, hashes)
			check(err)
			write(filepath.Join(dir, torchwood.TilePath(t)), data)
		}
		for b := int64(0); b*256 < size; b++ {
			width := min(256, size-b*256)
			var bundle []byte
			for _, e := range entries[b*256 : b*256+width] {
				var err error
				bundle, err = torchwood.AppendTileEntry(bundle, e)
				check(err)
			}
			t := tlog.Tile{H: torchwood.TileHeight, L: -1, N: b, W: int(width)}
			write(filepath.Join(dir, torchwood.TilePath(t)), bundle)
		}
	}
	root := roots[n]
	write(filepath.Join(dir, "checkpoint"), signCheckpoint(origin, n, root, signers...))
	return roots
}

func signCheckpoint(origin string, size int64, root [32]byte, signers ...note.Signer) []byte {
	text := fmt.Sprintf("%s\n%d\n%s\n", origin, size, b64(root[:]))
	signed, err := note.Sign(&note.Note{Text: text}, signers...)
	check(err)
	return signed
}

func write(path string, data []byte) {
	check(os.MkdirAll(filepath.Dir(path), 0o755))
	check(os.WriteFile(path, data, 0o644))
}

// --- Signing -----------------------------------------------------------------------------

func ed25519Signer(name string) (note.Signer, string) {
	priv := ed25519.NewKeyFromSeed(seed(name))
	vkey, err := note.NewEd25519VerifierKey(name, priv.Public().(ed25519.PublicKey))
	check(err)
	v, err := note.NewVerifier(vkey)
	check(err)
	signer, err := note.NewSigner(fmt.Sprintf("PRIVATE+KEY+%s+%08x+%s", name, v.KeyHash(),
		b64(append([]byte{1}, priv.Seed()...))))
	check(err)
	return signer, vkey
}

type cosigner struct {
	name    string
	keyHash uint32
	priv    ed25519.PrivateKey
}

func (c *cosigner) Name() string    { return c.name }
func (c *cosigner) KeyHash() uint32 { return c.keyHash }
func (c *cosigner) Sign(text []byte) ([]byte, error) {
	const timestamp = 1764633600
	msg := fmt.Sprintf("cosignature/v1\ntime %d\n%s", timestamp, text)
	return append(binary.BigEndian.AppendUint64(nil, timestamp), ed25519.Sign(c.priv, []byte(msg))...), nil
}

func seed(label string) []byte {
	s := sha256.Sum256([]byte("vindex-java/auditgen " + label))
	return s[:]
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// --- Reference responses -----------------------------------------------------------------

const pageSize = 16

func must[T any](v T, err error) T {
	check(err)
	return v
}

// writeReferenceResponses writes keys and values responses for the index's last state, each
// accepted by the reference client.
func writeReferenceResponses(path string, idx *index, checkpoint []byte, logVerifier, witness note.Verifier) {
	policy, err := client.WitnessPolicy(outputOrigin, logVerifier, []note.Verifier{witness}, 1)
	check(err)
	cfg := client.Config{
		ExpectedOutputLogOrigin: outputOrigin,
		OutputLogPolicy:         policy,
		ExpectedInputLogOrigin:  inputOrigin,
	}
	proof := tlogProof(idx.entries, checkpoint)

	f, err := os.Create(path)
	check(err)
	w := bufio.NewWriter(f)
	fmt.Fprintln(w, "# Responses for the last state of logs/honest, proven with filippo.io/torchwood/mpt and")
	fmt.Fprintf(w, "# accepted by github.com/transparency-dev/incubator/vindex/client. %s.\n", runtime.Version())
	fmt.Fprintln(w, "# Generated by tools/auditgen; do not edit. Values pages hold up to 16 entries.")
	fmt.Fprintln(w, "# keys <key|prefix> <target> <base64 body>")
	fmt.Fprintln(w, "# values <key> <before> <base64 body>")

	var keys []string
	for k, all := range idx.occurrences {
		if len(upTo(all, idx.size)) > 0 {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	targets := append(slices.Clone(keys), "absent", "golang.org/x/cryptography", "!!", "a!", "~~",
		"com.example.mail.x", "unique/0", "unique/99999", "z", strings.Repeat("~", 1024))
	for _, target := range targets {
		body := keysBody(idx, proof, target, false)
		if _, err := client.VerifyKeysResponse(body, target, false, cfg); err != nil {
			log.Fatalf("reference client rejected key %q: %v", target, err)
		}
		fmt.Fprintf(w, "keys key %s %s\n", target, b64(body))
	}
	for _, prefix := range []string{"!", "a", "c", "com.", "com.example.", "com.example.m", "g",
		"golang.org/x/", "golang.org/x/c", "golang.org/x/!", "k", "o", "r", "u", "unique/", "unique/1",
		"unique/2", "~", "z", "zz", "b", "evil", "golang.org/x/crypto/"} {
		body := keysBody(idx, proof, prefix, true)
		if _, err := client.VerifyKeysResponse(body, prefix, true, cfg); err != nil {
			log.Fatalf("reference client rejected prefix %q: %v", prefix, err)
		}
		fmt.Fprintf(w, "keys prefix %s %s\n", prefix, b64(body))
	}
	for _, k := range keys {
		all := upTo(idx.occurrences[k], idx.size)
		root := valueRoot(all)
		before := uint64(idx.size)
		for {
			body, preceding, first := valuesBody(all, before)
			if _, err := client.VerifyValuesResponse(body, root, uint64(idx.from), before); err != nil {
				log.Fatalf("reference client rejected values of %q before %d: %v", k, before, err)
			}
			fmt.Fprintf(w, "values %s %d %s\n", k, before, b64(body))
			if preceding == 0 {
				break
			}
			root = valueRoot(all[:preceding])
			before = first
		}
	}
	check(w.Flush())
	check(f.Close())
}

func upTo(all []uint64, size int64) []uint64 {
	var out []uint64
	for _, x := range all {
		if int64(x) < size {
			out = append(out, x)
		}
	}
	return out
}

// tlogProof is the c2sp.org/tlog-proof@v1 that the last entry is in the log at checkpoint.
func tlogProof(entries [][]byte, checkpoint []byte) []byte {
	var stored []tlog.Hash
	hashes := tlog.HashReaderFunc(func(ids []int64) ([]tlog.Hash, error) {
		out := make([]tlog.Hash, len(ids))
		for i, id := range ids {
			out[i] = stored[id]
		}
		return out, nil
	})
	for i, e := range entries {
		stored = append(stored, must(tlog.StoredHashes(int64(i), e, hashes))...)
	}
	n := int64(len(entries))
	inclusion := must(tlog.ProveRecord(n, n-1, hashes))
	var b strings.Builder
	fmt.Fprintf(&b, "c2sp.org/tlog-proof@v1\nextra %s\nindex %d\n", b64(entries[n-1]), n-1)
	for _, h := range inclusion {
		fmt.Fprintf(&b, "%s\n", b64(h[:]))
	}
	b.WriteString("\n")
	b.Write(checkpoint)
	return []byte(b.String())
}

func keysBody(idx *index, tlogProof []byte, target string, prefix bool) []byte {
	path := must(idx.tree.Path(mpt.Key(target)))
	var proof mpt.Proof
	var matches []string
	if prefix {
		var err error
		_, proof, err = mpt.ProvePrefix([]byte(target), path)
		check(err)
		for k, all := range idx.occurrences {
			if strings.HasPrefix(k, target) && len(upTo(all, idx.size)) > 0 {
				matches = append(matches, k)
			}
		}
		slices.Sort(matches)
	} else {
		_, ok, p, err := mpt.ProveLookup(mpt.Key(target), path)
		check(err)
		proof = p
		if ok {
			matches = []string{target}
		}
	}
	var b strings.Builder
	b.WriteString("c2sp.org/tlog-vindex-keys@v1\n")
	if len(proof) == 0 {
		b.WriteString("proof\n")
	} else {
		fmt.Fprintf(&b, "proof %s\n", b64(proof))
	}
	for _, k := range matches {
		root := valueRoot(upTo(idx.occurrences[k], idx.size))
		fmt.Fprintf(&b, "%s %s\n", k, b64(root[:]))
	}
	b.WriteString("\n")
	b.Write(tlogProof)
	return []byte(b.String())
}

// valuesBody is the newest page of occurrences before the cursor, the number of older ones, and
// the first entry index on the page.
func valuesBody(all []uint64, before uint64) (body []byte, preceding, first uint64) {
	var older []uint64
	for _, x := range all {
		if x < before {
			older = append(older, x)
		}
	}
	page := older[max(0, len(older)-pageSize):]
	prev := older[:len(older)-len(page)]
	var b strings.Builder
	fmt.Fprintf(&b, "c2sp.org/tlog-vindex-values@v1\npreceding %d\n", len(prev))
	if len(prev) > 0 {
		rf := compact.RangeFactory{Hash: rfc6962.DefaultHasher.HashChildren}
		r := rf.NewEmptyRange(0)
		for _, idx := range prev {
			check(r.Append(rfc6962.DefaultHasher.HashLeaf(binary.BigEndian.AppendUint64(nil, idx)), nil))
		}
		for _, h := range r.Hashes() {
			fmt.Fprintf(&b, "%s\n", b64(h))
		}
	}
	b.WriteString("\n")
	for _, x := range page {
		fmt.Fprintf(&b, "%d\n", x)
	}
	return []byte(b.String()), uint64(len(prev)), page[0]
}
