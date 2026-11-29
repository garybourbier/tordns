package relais

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func TestProxyJoignable(t *testing.T) {
	ecoute, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	adresse := ecoute.Addr().String()
	if err := ProxyJoignable(adresse, time.Second); err != nil {
		t.Fatalf("SOCKS local refusé : %v", err)
	}
	ecoute.Close()
	if err := ProxyJoignable(adresse, 200*time.Millisecond); err == nil {
		t.Fatal("SOCKS fermé accepté")
	}
}

func TestProxyJoignableUnix(t *testing.T) {
	dossier := t.TempDir()
	sock := filepath.Join(dossier, "tor-socks.sock")
	ecoute, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ecoute.Close()

	if err := ProxyJoignable(sock, time.Second); err != nil {
		t.Fatalf("SOCKS Unix direct refusé : %v", err)
	}
	if err := ProxyJoignable("unix:"+sock, time.Second); err != nil {
		t.Fatalf("SOCKS unix: prefix refusé : %v", err)
	}

	ecoute.Close()
	if err := ProxyJoignable(sock, 100*time.Millisecond); err == nil {
		t.Fatal("SOCKS Unix fermé accepté")
	}
}

func TestClientDoHUnix(t *testing.T) {
	dossier := t.TempDir()
	sock := filepath.Join(dossier, "tor-doh.sock")
	ecoute, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ecoute.Close()

	go func() {
		conn, err := ecoute.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		// Poignée SOCKS5 : version 5, 1 méthode (sans auth).
		var poignee [3]byte
		if _, err := io.ReadFull(conn, poignee[:]); err != nil {
			return
		}
		if poignee != [3]byte{0x05, 0x01, 0x00} {
			return
		}
		conn.Write([]byte{0x05, 0x00})

		// CONNECT vers onion:80
		var connectFixe [4]byte
		if _, err := io.ReadFull(conn, connectFixe[:]); err != nil {
			return
		}
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return
		}
		domaine := make([]byte, int(l[0])+2) // domaine + port uint16
		if _, err := io.ReadFull(conn, domaine); err != nil {
			return
		}
		// Réponse SOCKS5 : succès, BND.ADDR 127.0.0.1:80
		conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80})

		// Échange HTTP DoH
		lecteur := bufio.NewReader(conn)
		req, err := http.ReadRequest(lecteur)
		if err != nil {
			return
		}
		defer req.Body.Close()
		corps, _ := io.ReadAll(req.Body)

		reponse := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: %d\r\n\r\n", len(corps))
		conn.Write([]byte(reponse))
		conn.Write(corps)
	}()

	client := nouveauClientDoH("testonionadresse.onion", sock, time.Second, 1)
	cn, err := client.emprunter()
	if err != nil {
		t.Fatalf("échec d'ouverture SOCKS Unix : %v", err)
	}
	defer cn.Close()

	dnsMsg := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00, 0x00, 0x01, 0x00, 0x01}
	rep, err := client.poster(cn, dnsMsg)
	if err != nil {
		t.Fatalf("POST DoH sur socket Unix échoué : %v", err)
	}
	if string(rep) != string(dnsMsg) {
		t.Fatalf("réponse inattendue : %v", rep)
	}
}
