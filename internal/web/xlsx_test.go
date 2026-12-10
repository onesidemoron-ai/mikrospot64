package web

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestWriteXLSX(t *testing.T) {
	var b bytes.Buffer
	if err := writeXLSX(&b, "Sessions", []string{"A", "B"}, [][]any{{"x", int64(42)}, {nil, "y"}}); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
	if err != nil {
		t.Fatal(err)
	}
	var sheet string
	for _, f := range zr.File {
		if f.Name == "xl/worksheets/sheet1.xml" {
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(rc)
			rc.Close()
			sheet = string(raw)
		}
	}
	if sheet == "" {
		t.Fatal("sheet1.xml is missing")
	}
	for _, want := range []string{`<t xml:space="preserve">x</t>`, `<v>42</v>`, `<t xml:space="preserve">y</t>`} {
		if !strings.Contains(sheet, want) {
			t.Fatalf("sheet misses %q: %s", want, sheet)
		}
	}
}
