// Says what Go's crypto/x509 makes of each chain in a file: "T" and the serial
// numbers of the chain it found, or "F" and why. See chains.sh.
package main

import (
	"bufio"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

type chain struct {
	ID      string
	Chain   string
	Options struct {
		CurrentTime int64
		DNSName     string
		KeyUsages   []string
	}
}

var uses = map[string]x509.ExtKeyUsage{
	"KeyUsageAny":         x509.ExtKeyUsageAny,
	"KeyUsageServerAuth":  x509.ExtKeyUsageServerAuth,
	"KeyUsageClientAuth":  x509.ExtKeyUsageClientAuth,
	"KeyUsageCodeSigning": x509.ExtKeyUsageCodeSigning,
}

// As OPA's parse_and_verify_certificates_with_options: the first certificate is
// the root, the last the leaf.
func verify(c chain) string {
	der, err := base64.StdEncoding.DecodeString(c.Chain)
	if err != nil {
		return "F " + err.Error()
	}
	certs, err := x509.ParseCertificates(der)
	if err != nil {
		return "F " + err.Error()
	}
	last := len(certs) - 1
	options := x509.VerifyOptions{
		Roots:         x509.NewCertPool(),
		Intermediates: x509.NewCertPool(),
		CurrentTime:   time.Unix(0, c.Options.CurrentTime),
		DNSName:       c.Options.DNSName,
	}
	options.Roots.AddCert(certs[0])
	for _, cert := range certs[1:last] {
		options.Intermediates.AddCert(cert)
	}
	for _, use := range c.Options.KeyUsages {
		options.KeyUsages = append(options.KeyUsages, uses[use])
	}
	found, err := certs[last].Verify(options)
	if err != nil {
		return "F " + err.Error()
	}
	serials := []string{}
	for _, cert := range found[0] {
		serials = append(serials, cert.SerialNumber.String())
	}
	return "T " + strings.Join(serials, ",")
}

func main() {
	file, err := os.Open(os.Args[1])
	if err != nil {
		panic(err)
	}
	lines := bufio.NewScanner(file)
	lines.Buffer(nil, 1<<26)
	for lines.Scan() {
		var c chain
		if err := json.Unmarshal(lines.Bytes(), &c); err != nil {
			panic(err)
		}
		answer, err := json.Marshal(verify(c))
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s\t%s\n", c.ID, answer)
	}
	if err := lines.Err(); err != nil {
		panic(err)
	}
}
