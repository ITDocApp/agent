// Command ouigen downloads the IEEE MA-L registry and writes the table the
// agent embeds (internal/oui/oui.txt). Run at build time: `make oui`.
package main

import (
	"encoding/csv"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

const defaultSource = "https://standards-oui.ieee.org/oui/oui.csv"

func main() {
	source := flag.String("source", defaultSource, "IEEE oui.csv URL or local file")
	out := flag.String("out", "internal/oui/oui.txt", "table to write")
	flag.Parse()

	reader, err := open(*source)
	if err != nil {
		fail(err)
	}
	defer reader.Close()

	records := csv.NewReader(reader)
	records.FieldsPerRecord = -1
	vendors := map[string]string{}
	for {
		record, err := records.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			fail(err)
		}
		// Registry, Assignment, Organization Name, Organization Address
		if len(record) < 3 || record[0] != "MA-L" || len(record[1]) != 6 {
			continue
		}
		name := strings.Join(strings.Fields(record[2]), " ")
		if name != "" {
			vendors[strings.ToUpper(record[1])] = name
		}
	}
	if len(vendors) < 1000 {
		fail(fmt.Errorf("only %d entries read: not the IEEE registry", len(vendors)))
	}

	prefixes := make([]string, 0, len(vendors))
	for prefix := range vendors {
		prefixes = append(prefixes, prefix)
	}
	sort.Strings(prefixes)

	var b strings.Builder
	fmt.Fprintf(&b, "# OUI → vendor, IEEE MA-L registry of %s (tools/ouigen).\n", time.Now().UTC().Format("2006-01-02"))
	for _, prefix := range prefixes {
		fmt.Fprintf(&b, "%s\t%s\n", prefix, vendors[prefix])
	}
	if err := os.WriteFile(*out, []byte(b.String()), 0o644); err != nil {
		fail(err)
	}
	fmt.Printf("%d vendors written to %s\n", len(prefixes), *out)
}

func open(source string) (io.ReadCloser, error) {
	if !strings.HasPrefix(source, "https://") {
		return os.Open(source)
	}
	client := &http.Client{Timeout: 2 * time.Minute}
	response, err := client.Get(source)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		return nil, fmt.Errorf("%s: %s", source, response.Status)
	}
	return response.Body, nil
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "ouigen:", err)
	os.Exit(1)
}
