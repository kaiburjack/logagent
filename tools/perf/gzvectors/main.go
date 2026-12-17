package main

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"strings"
)

type rng uint32

func (r *rng) next() uint32 {
	x := uint32(*r)
	x ^= x << 13
	x ^= x >> 17
	x ^= x << 5
	*r = rng(x)
	return x
}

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

func emit(out *strings.Builder, name string, gz []byte) {
	fmt.Fprintf(out, "static const unsigned char %s[] = {", name)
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
	out.WriteString("#ifndef LOGAGENT_INFLATE_VECTORS_H\n#define LOGAGENT_INFLATE_VECTORS_H\n\n")
	cri := criLines(150)
	emit(&out, "GZ_CRI_DEFAULT", compress(cri, gzip.DefaultCompression, ""))
	emit(&out, "GZ_CRI_STORED", compress(cri[:1000], gzip.NoCompression, ""))
	emit(&out, "GZ_CRI_NAMED", compress(cri[:500], gzip.BestSpeed, "0.log.20261212-160116"))
	far := farMatches()
	emit(&out, "GZ_FAR", compress(far, gzip.BestCompression, ""))
	out.WriteString("#endif\n")
	os.Stdout.WriteString(out.String())
}
