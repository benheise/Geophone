package main

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// CAInfo describes the root CA that ZAP signs its per-host certificates with.
type CAInfo struct {
	Cert        *x509.Certificate
	CertPEM     []byte
	Fingerprint string // SHA-256, colon separated
}

func (c *CAInfo) DaysLeft(now time.Time) int {
	return int(c.Cert.NotAfter.Sub(now).Hours() / 24)
}

// ParseCA reads a PEM file holding the CA certificate and its PKCS#8 private
// key, the format ZAP's -certfulldump writes and -certload reads. ZAP only
// accepts RSA keys for its root CA.
func ParseCA(data []byte) (*CAInfo, error) {
	var info *CAInfo
	var signer crypto.Signer
	for rest := data; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		switch b.Type {
		case "CERTIFICATE":
			if info != nil {
				continue // ZAP uses the first certificate
			}
			cert, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, fmt.Errorf("certificate: %w", err)
			}
			if !cert.IsCA {
				return nil, errors.New("certificate is not a CA (basicConstraints CA:TRUE missing)")
			}
			sum := sha256.Sum256(cert.Raw)
			hexes := make([]string, len(sum))
			for i, x := range sum {
				hexes[i] = fmt.Sprintf("%02X", x)
			}
			info = &CAInfo{
				Cert:        cert,
				CertPEM:     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}),
				Fingerprint: strings.Join(hexes, ":"),
			}
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
			if err != nil {
				return nil, fmt.Errorf("private key: %w", err)
			}
			s, ok := k.(crypto.Signer)
			if !ok {
				return nil, errors.New("private key: unsupported type")
			}
			if signer == nil {
				signer = s
			}
		case "RSA PRIVATE KEY", "EC PRIVATE KEY":
			return nil, fmt.Errorf("private key is %s; ZAP needs an unencrypted PKCS#8 \"PRIVATE KEY\" block (openssl pkcs8 -topk8 -nocrypt)", b.Type)
		case "ENCRYPTED PRIVATE KEY":
			return nil, errors.New("private key is encrypted; ZAP needs an unencrypted PKCS#8 key")
		}
	}
	if info == nil {
		return nil, errors.New("no certificate found")
	}
	if signer == nil {
		return nil, errors.New("no private key found (the file must hold the certificate and its PKCS#8 key)")
	}
	if pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(info.Cert.PublicKey) {
		return nil, errors.New("private key does not match the certificate")
	}
	if info.Cert.PublicKeyAlgorithm != x509.RSA {
		return nil, fmt.Errorf("CA key is %s; ZAP only uses RSA root CAs", info.Cert.PublicKeyAlgorithm)
	}
	return info, nil
}

// EnsureCA makes sure a root CA exists, generating one with ZAP itself on
// first start, and refreshes the public copy in CACertFile. ZAP keeps its CA
// only in config.xml, which it saves on a clean shutdown alone, so without
// this a container that is ever killed comes back with a new CA.
func EnsureCA(ctx context.Context, c *Config, javaArgs []string) (*CAInfo, error) {
	if _, err := os.Stat(c.CAFile); errors.Is(err, os.ErrNotExist) {
		if c.CAFile != CAFile {
			return nil, fmt.Errorf("ZAP_CA_FILE %s does not exist", c.CAFile)
		}
		logf("no root CA yet: generating one valid for %d days in %s", c.CADays, CAFile)
		tmp := CAFile + ".new"
		_ = os.Remove(tmp)
		args := append(append([]string{}, javaArgs...),
			"-jar", ZapJar, "-cmd", "-silent", "-notel", "-installdir", ZapInstall, "-dir", ZapDir,
			"-config", fmt.Sprintf("network.serverCertificates.rootCa.certValidityDays=%d", c.CADays),
			"-certfulldump", tmp)
		cmd := exec.CommandContext(ctx, javaCmd, args...)
		out, err := cmd.CombinedOutput()
		if ctx.Err() != nil {
			return nil, fmt.Errorf("interrupted while generating the root CA")
		}
		if err != nil {
			return nil, fmt.Errorf("generating the root CA with ZAP failed: %v\n%s", err, tail(out, 20))
		}
		data, err := os.ReadFile(tmp)
		if err != nil {
			return nil, fmt.Errorf("ZAP did not write the root CA: %w\n%s", err, tail(out, 20))
		}
		if _, err := ParseCA(data); err != nil {
			return nil, fmt.Errorf("ZAP wrote an unusable root CA: %w", err)
		}
		if err := writeFileAtomic(CAFile, data, 0o600); err != nil {
			return nil, err
		}
		_ = os.Remove(tmp)
	} else if err != nil {
		return nil, err
	}

	data, err := os.ReadFile(c.CAFile)
	if err != nil {
		return nil, err
	}
	info, err := ParseCA(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", c.CAFile, err)
	}
	if fi, err := os.Stat(c.CAFile); err == nil && c.CAFile == CAFile && fi.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(c.CAFile, 0o600); err != nil {
			return nil, fmt.Errorf("%s is readable by others and could not be fixed: %w", c.CAFile, err)
		}
	}
	if err := writeFileAtomic(CACertFile, info.CertPEM, 0o644); err != nil {
		return nil, err
	}
	return info, nil
}

// LoadPublicCA reads the public CA copy (healthcheck and "ca" command).
func LoadPublicCA() (*CAInfo, error) {
	data, err := os.ReadFile(CACertFile)
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(data)
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s holds no certificate", CACertFile)
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(cert.Raw)
	hexes := make([]string, len(sum))
	for i, x := range sum {
		hexes[i] = fmt.Sprintf("%02X", x)
	}
	return &CAInfo{Cert: cert, CertPEM: data, Fingerprint: strings.Join(hexes, ":")}, nil
}

func tail(b []byte, n int) string {
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
