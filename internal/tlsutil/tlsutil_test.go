package tlsutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureGeneratesAndLoadsSelfSigned(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	cert, err := Ensure(certFile, keyFile, []string{"portal.test", "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.Certificate) == 0 {
		t.Fatal("empty certificate")
	}
	if _, err := os.Stat(keyFile); err != nil {
		t.Fatal(err)
	}
	name, _, err := CertInfo(certFile, keyFile)
	if err != nil || name == "" {
		t.Fatalf("cert info: %q, %v", name, err)
	}
	certPEM, _ := os.ReadFile(certFile)
	keyPEM, _ := os.ReadFile(keyFile)
	if err := ValidatePair(certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
}

func TestHostsFromURLs(t *testing.T) {
	got := HostsFromURLs("https://auth.1side.ru:8443/portal", "http://192.168.88.1:8081", "")
	if len(got) != 2 || got[0] != "auth.1side.ru" || got[1] != "192.168.88.1" {
		t.Fatalf("hosts = %#v", got)
	}
}
