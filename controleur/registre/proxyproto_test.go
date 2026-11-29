package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAnalyserProxyV1TorIPv6(t *testing.T) {
	// Format réel émis par Tor avec HiddenServiceExportCircuitID haproxy.
	ligne := "PROXY TCP6 fc00:dead:beef:4dad::ffff:ffff ::1 65535 42\r\nGET /etat HTTP/1.1\r\n\r\n"
	br := bufio.NewReader(strings.NewReader(ligne))

	source, circuit, err := analyserProxy(br)
	if err != nil {
		t.Fatalf("analyserProxy : %v", err)
	}
	if circuit != "4294967295" {
		t.Fatalf("circuit attendu %q, obtenu %q", "4294967295", circuit)
	}
	tcp, ok := source.(*net.TCPAddr)
	if !ok || !tcp.IP.Equal(net.ParseIP("fc00:dead:beef:4dad::ffff:ffff")) || tcp.Port != 65535 {
		t.Fatalf("source = %#v", source)
	}
	// Vérifier que le reste du flux est bien la requête HTTP intacte
	reste, err := io.ReadAll(br)
	if err != nil {
		t.Fatal(err)
	}
	if string(reste) != "GET /etat HTTP/1.1\r\n\r\n" {
		t.Fatalf("reste inattendu : %q", string(reste))
	}
}

func TestAnalyserProxyV1AutreCircuit(t *testing.T) {
	// Circuit avec les 32 derniers bits valant 0x00010002 = 65538
	ligne := "PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1 65535 42\r\n"
	br := bufio.NewReader(strings.NewReader(ligne))

	_, circuit, err := analyserProxy(br)
	if err != nil {
		t.Fatalf("analyserProxy : %v", err)
	}
	if circuit != "65538" {
		t.Fatalf("circuit attendu %q, obtenu %q", "65538", circuit)
	}
}

func TestAnalyserProxyV1IPv4(t *testing.T) {
	ligne := "PROXY TCP4 192.0.2.1 198.51.100.1 1234 80\r\n"
	br := bufio.NewReader(strings.NewReader(ligne))

	source, circuit, err := analyserProxy(br)
	if err != nil {
		t.Fatalf("analyserProxy : %v", err)
	}
	if circuit != "3221225985" { // 0xc0000201 = 3221225985
		t.Fatalf("circuit = %q", circuit)
	}
	tcp, ok := source.(*net.TCPAddr)
	if !ok || !tcp.IP.Equal(net.IPv4(192, 0, 2, 1)) || tcp.Port != 1234 {
		t.Fatalf("source = %#v", source)
	}
}

func TestAnalyserProxyV1Unknown(t *testing.T) {
	ligne := "PROXY UNKNOWN\r\nGET / HTTP/1.1\r\n\r\n"
	br := bufio.NewReader(strings.NewReader(ligne))

	source, circuit, err := analyserProxy(br)
	if err != nil {
		t.Fatalf("analyserProxy : %v", err)
	}
	if source != nil || circuit != "" {
		t.Fatalf("source=%v circuit=%q attendus vides", source, circuit)
	}
	reste, _ := io.ReadAll(br)
	if string(reste) != "GET / HTTP/1.1\r\n\r\n" {
		t.Fatalf("reste inattendu : %q", string(reste))
	}
}

func TestConnexionTorAvecProxyV1NeProvoquePas400(t *testing.T) {
	// Scénario complet du constat : Tor envoie la ligne PROXY v1 avant la requête HTTP.
	// Sans lecture du PROXY v1, net/http recevait la ligne PROXY comme requête et renvoyait 400.
	var circuitRecu string
	gestionnaire := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, ok := r.Context().Value(cleCircuit).(string); ok {
			circuitRecu = c
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	serveur := httptest.NewUnstartedServer(gestionnaire)
	serveur.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if cp, ok := c.(*connProxy); ok && cp.circuit != "" {
			return context.WithValue(ctx, cleCircuit, cp.circuit)
		}
		return ctx
	}
	serveur.Listener = ecouteurProxy{serveur.Listener}
	serveur.Start()
	defer serveur.Close()

	conn, err := net.Dial("tcp", serveur.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Tor envoie l'en-tête v1 puis la requête HTTP
	requete := "PROXY TCP6 fc00:dead:beef:4dad::ffff:ffff ::1 65535 42\r\nGET / HTTP/1.1\r\nHost: registre.local\r\n\r\n"
	if _, err := conn.Write([]byte(requete)); err != nil {
		t.Fatal(err)
	}

	rep, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("lecture réponse : %v", err)
	}
	defer rep.Body.Close()

	if rep.StatusCode != http.StatusOK {
		corps, _ := io.ReadAll(rep.Body)
		t.Fatalf("code HTTP %d (attendu 200), corps: %s", rep.StatusCode, string(corps))
	}
	if circuitRecu != "4294967295" {
		t.Fatalf("circuit reçu par le gestionnaire : %q", circuitRecu)
	}
}
