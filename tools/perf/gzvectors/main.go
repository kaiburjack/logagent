// gzvectors writes tests/unit/inflate_vectors.h: gzip files as the kubelet
// makes them -- Go's compress/gzip -- for test_inflate.c to decode.
//
//	cd tools/perf/gzvectors && go run . > ../../../tests/unit/inflate_vectors.h
//
// The plain texts are made by the same small generators test_inflate.c has,
// so the header holds only the compressed bytes and their lengths.
package main

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"strings"
)

// xorshift32, as in test_inflate.c.
type rng uint32

func (r *rng) next() uint32 {
	x := uint32(*r)
	x ^= x << 13
	x ^= x >> 17
	x ^= x << 5
	*r = rng(x)
	return x
}

// CRI lines with a counter and a little noise: what a container writes.
func criLines(n int) []byte {
	var b bytes.Buffer
	r := rng(12345)
	for i := 0; i < n; i++ {
		stream := "stdout"
		if r.next()%7 == 0 {
			stream = "stderr"
		}
		fmt.Fprintf(&b, "2026-12-12T16:01:%02d.%09dZ %s F {\"seq\":%d,\"msg\":\"request served\",\"ms\":%d}\n",
			i%60, r.next()%1000000000, stream, i, r.next()%5000)
	}
	return b.Bytes()
}

// A random kilobyte, then five copies of it each 32,700 bytes after the last
// with one byte changed and a run of 'x' between: matches as far back as a
// distance reaches, across three slides of a 64 KB window.
func farMatches() []byte {
	r := rng(777)
	block := make([]byte, 1024)
	for i := range block {
		block[i] = byte(r.next())
	}
	var b bytes.Buffer
	for k := 0; k < 6; k++ {
		c := append([]byte(nil), block...)
		c[(k*131)%len(c)] ^= byte(k + 1)
		b.Write(c)
		b.Write(bytes.Repeat([]byte{'x'}, 32700-len(c)))
	}
	return b.Bytes()
}

func compress(plain []byte, level int, name string) []byte {
	var b bytes.Buffer
	w, err := gzip.NewWriterLevel(&b, level)
	if err != nil {
		panic(err)
	}
	w.Name = name
	if _, err := w.Write(plain); err != nil {
		panic(err)
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return b.Bytes()
}

func emit(out *strings.Builder, name string, gz []byte, plainLen int) {
	fmt.Fprintf(out, "/* %d byte(s), %d plain */\nstatic const unsigned char %s[] = {", len(gz), plainLen, name)
	for i, c := range gz {
		if i%16 == 0 {
			out.WriteString("\n   ")
		}
		fmt.Fprintf(out, " 0x%02x,", c)
	}
	out.WriteString("\n};\n\n")
}

func main() {
	var out strings.Builder
	out.WriteString("/* inflate_vectors.h -- written by tools/perf/gzvectors; do not edit.\n" +
		" * Go's compress/gzip, as the kubelet compresses a rotated log. */\n" +
		"#ifndef LOGAGENT_INFLATE_VECTORS_H\n#define LOGAGENT_INFLATE_VECTORS_H\n\n")
	cri := criLines(150)
	emit(&out, "GZ_CRI_DEFAULT", compress(cri, gzip.DefaultCompression, ""), len(cri))
	emit(&out, "GZ_CRI_STORED", compress(cri[:1000], gzip.NoCompression, ""), 1000)
	emit(&out, "GZ_CRI_NAMED", compress(cri[:500], gzip.BestSpeed, "0.log.20261212-160116"), 500)
	far := farMatches()
	emit(&out, "GZ_FAR", compress(far, gzip.BestCompression, ""), len(far))
	out.WriteString("#endif\n")
	os.Stdout.WriteString(out.String())
}
