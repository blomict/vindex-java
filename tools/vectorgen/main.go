// Command vectorgen writes RFC 6962 Merkle tree test vectors using Go's reference
// implementation (golang.org/x/mod/sumdb/tlog), so the Java implementation can be checked
// byte for byte against it.
//
// Leaf i contains the ASCII bytes "leaf-<i>". Output format, one record per line:
//
//	root <size> <base64 root>
//	incl <size> <index> <base64 hash>,<base64 hash>,... (or "-" if empty)
//	cons <old size> <new size> <base64 hash>,... (or "-" if empty)
//
// Usage: go run . > ../../merkle/src/test/resources/com/blomict/vindex/merkle/go-tlog-vectors.txt
package main

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"os"
	"strings"

	"golang.org/x/mod/sumdb/tlog"
)

const maxSize = 257

func main() {
	var stored []tlog.Hash
	reader := tlog.HashReaderFunc(func(indexes []int64) ([]tlog.Hash, error) {
		out := make([]tlog.Hash, len(indexes))
		for i, x := range indexes {
			out[i] = stored[x]
		}
		return out, nil
	})
	for n := int64(0); n < maxSize; n++ {
		hashes, err := tlog.StoredHashes(n, []byte(fmt.Sprintf("leaf-%d", n)), reader)
		check(err)
		stored = append(stored, hashes...)
	}

	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()

	for _, size := range sizes() {
		root, err := tlog.TreeHash(size, reader)
		check(err)
		fmt.Fprintf(w, "root %d %s\n", size, b64(root))
		for _, index := range indexes(size) {
			proof, err := tlog.ProveRecord(size, index, reader)
			check(err)
			fmt.Fprintf(w, "incl %d %d %s\n", size, index, join(proof))
		}
		for _, old := range indexes(size + 1) {
			if old == 0 || old > size {
				continue
			}
			proof, err := tlog.ProveTree(size, old, reader)
			check(err)
			fmt.Fprintf(w, "cons %d %d %s\n", old, size, join(proof))
		}
	}
}

// sizes covers every tree up to 33 leaves, then boundaries around powers of two.
func sizes() []int64 {
	var out []int64
	for n := int64(1); n <= 33; n++ {
		out = append(out, n)
	}
	return append(out, 63, 64, 65, 127, 128, 129, 255, 256, 257)
}

// indexes covers every index for small trees and the edges and middle for larger ones.
func indexes(size int64) []int64 {
	if size <= 33 {
		out := make([]int64, size)
		for i := range out {
			out[i] = int64(i)
		}
		return out
	}
	return []int64{0, 1, size / 2, size - 2, size - 1}
}

func join(proof []tlog.Hash) string {
	if len(proof) == 0 {
		return "-"
	}
	parts := make([]string, len(proof))
	for i, h := range proof {
		parts[i] = b64(h)
	}
	return strings.Join(parts, ",")
}

func b64(h tlog.Hash) string { return base64.StdEncoding.EncodeToString(h[:]) }

func check(err error) {
	if err != nil {
		panic(err)
	}
}
