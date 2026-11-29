// TorDNS — lecture du protocole PROXY de Tor (v1 texte ou v2 binaire).
//
// `HiddenServiceExportCircuitID haproxy` fait précéder chaque connexion d'un
// en-tête PROXY v1 texte dont l'adresse source encode sur ses 32 derniers bits
// l'identifiant unique de circuit Tor. Le registre s'en sert pour limiter les
// inscriptions par circuit, pas par adresse réseau (derrière Tor, toutes les
// connexions viennent du même conteneur).
//
// Une connexion sans en-tête (healthcheck local) est acceptée telle quelle,
// sans circuit : la limite retombe alors sur l'adresse réseau.
package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
)

var signatureProxyV2 = []byte{'\r', '\n', '\r', '\n', 0, '\r', '\n', 'Q', 'U', 'I', 'T', '\n'}
var signatureProxy = signatureProxyV2

var prefixeProxyV1 = []byte("PROXY ")

const typeUniqueID = 0x05

type connProxy struct {
	net.Conn
	lecteur *bufio.Reader
	source  net.Addr
	circuit string
}

func (c *connProxy) Read(p []byte) (int, error) { return c.lecteur.Read(p) }

func (c *connProxy) RemoteAddr() net.Addr {
	if c.source != nil {
		return c.source
	}
	return c.Conn.RemoteAddr()
}

// circuitDepuisIP extrait les 32 derniers bits de l'adresse source où Tor
// place l'identifiant global de circuit.
func circuitDepuisIP(ip net.IP) string {
	if ip == nil {
		return ""
	}
	var circuitID uint32
	if v4 := ip.To4(); v4 != nil {
		circuitID = binary.BigEndian.Uint32(v4)
	} else if v6 := ip.To16(); v6 != nil {
		circuitID = binary.BigEndian.Uint32(v6[12:16])
	} else {
		return ""
	}
	return strconv.FormatUint(uint64(circuitID), 10)
}

// analyserProxyV1 lit un en-tête PROXY version 1 (texte).
// Tor avec `HiddenServiceExportCircuitID haproxy` émet une ligne v1 :
// "PROXY TCP6 fc00:dead:beef:4dad::ffff:ffff ::1 65535 42\r\n"
func analyserProxyV1(br *bufio.Reader) (net.Addr, string, error) {
	ligne, err := br.ReadSlice('\n')
	if err != nil {
		return nil, "", err
	}
	if len(ligne) > 108 || !bytes.HasSuffix(ligne, []byte("\r\n")) {
		return nil, "", errors.New("en-tête PROXY v1 invalide")
	}
	corps := string(ligne[:len(ligne)-2])
	champs := strings.Split(corps, " ")
	if len(champs) < 2 || champs[0] != "PROXY" {
		return nil, "", errors.New("en-tête PROXY v1 invalide")
	}
	if champs[1] == "UNKNOWN" {
		return nil, "", nil
	}
	if champs[1] != "TCP4" && champs[1] != "TCP6" {
		return nil, "", errors.New("protocole PROXY v1 non supporté")
	}
	if len(champs) != 6 {
		return nil, "", errors.New("en-tête PROXY v1 mal formé")
	}
	srcIP := net.ParseIP(champs[2])
	if srcIP == nil {
		return nil, "", errors.New("adresse source PROXY v1 invalide")
	}
	if champs[1] == "TCP4" && srcIP.To4() == nil {
		return nil, "", errors.New("adresse IPv4 attendue")
	}
	if champs[1] == "TCP6" && srcIP.To4() != nil {
		return nil, "", errors.New("adresse IPv6 attendue")
	}
	srcPort, err := strconv.Atoi(champs[4])
	if err != nil || srcPort < 0 || srcPort > 65535 {
		return nil, "", errors.New("port source PROXY v1 invalide")
	}
	dstPort, err := strconv.Atoi(champs[5])
	if err != nil || dstPort < 0 || dstPort > 65535 {
		return nil, "", errors.New("port destination PROXY v1 invalide")
	}
	source := &net.TCPAddr{
		IP:   srcIP,
		Port: srcPort,
	}
	circuit := circuitDepuisIP(srcIP)
	return source, circuit, nil
}

// analyserProxyV2 lit un en-tête PROXY version 2 (binaire).
func analyserProxyV2(br *bufio.Reader) (net.Addr, string, error) {
	_, _ = br.Discard(len(signatureProxyV2))
	var entete [4]byte
	if _, err := io.ReadFull(br, entete[:]); err != nil {
		return nil, "", err
	}
	version := entete[0] >> 4
	commande := entete[0] & 0x0f
	if version != 2 || (commande != 0 && commande != 1) {
		return nil, "", errors.New("en-tête PROXY v2 invalide")
	}
	taille := int(binary.BigEndian.Uint16(entete[2:4]))
	if taille > 4096 {
		return nil, "", errors.New("en-tête PROXY v2 trop grand")
	}
	bloc := make([]byte, taille)
	if _, err := io.ReadFull(br, bloc); err != nil {
		return nil, "", err
	}
	if commande == 0 { // LOCAL : aucune adresse
		return nil, "", nil
	}
	famille := entete[1] >> 4
	var source net.Addr
	var apres int
	switch famille {
	case 1: // IPv4
		if len(bloc) < 12 {
			return nil, "", errors.New("adresse PROXY v2 tronquée")
		}
		source = &net.TCPAddr{
			IP:   net.IP(append([]byte(nil), bloc[0:4]...)),
			Port: int(binary.BigEndian.Uint16(bloc[8:10])),
		}
		apres = 12
	case 2: // IPv6
		if len(bloc) < 36 {
			return nil, "", errors.New("adresse PROXY v2 tronquée")
		}
		source = &net.TCPAddr{
			IP:   net.IP(append([]byte(nil), bloc[0:16]...)),
			Port: int(binary.BigEndian.Uint16(bloc[32:34])),
		}
		apres = 36
	default:
		return nil, "", nil
	}
	circuit := ""
	for apres+3 <= len(bloc) {
		typ := bloc[apres]
		long := int(binary.BigEndian.Uint16(bloc[apres+1 : apres+3]))
		apres += 3
		if apres+long > len(bloc) {
			break
		}
		if typ == typeUniqueID {
			circuit = string(bloc[apres : apres+long])
		}
		apres += long
	}
	if circuit == "" && source != nil {
		if tcp, ok := source.(*net.TCPAddr); ok && tcp.IP != nil {
			circuit = circuitDepuisIP(tcp.IP)
		}
	}
	return source, circuit, nil
}

// analyserProxy lit l'en-tête PROXY (v1 ou v2) s'il est présent.
// Sans en-tête, il ne consomme rien et renvoie un circuit vide.
func analyserProxy(br *bufio.Reader) (net.Addr, string, error) {
	debut, err := br.Peek(len(prefixeProxyV1))
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, bufio.ErrBufferFull) {
			return nil, "", nil
		}
		return nil, "", err
	}
	if bytes.Equal(debut, prefixeProxyV1) {
		return analyserProxyV1(br)
	}
	if bytes.Equal(debut, signatureProxyV2[:len(prefixeProxyV1)]) {
		debut12, err := br.Peek(len(signatureProxyV2))
		if err == nil && bytes.Equal(debut12, signatureProxyV2) {
			return analyserProxyV2(br)
		}
	}
	return nil, "", nil
}

type ecouteurProxy struct{ net.Listener }

func (e ecouteurProxy) Accept() (net.Conn, error) {
	c, err := e.Listener.Accept()
	if err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(c, 4096)
	source, circuit, err := analyserProxy(br)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return &connProxy{Conn: c, lecteur: br, source: source, circuit: circuit}, nil
}
